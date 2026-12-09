"""Independent bridge supervising the unprivileged bench-analysis-mcp companion process."""

from __future__ import annotations

import asyncio
import logging
from typing import Any

from .bridge import ToolDescriptor, ToolInvocation, _extract_tool_result, parse_bench_error_text
from .config import McpCommandSpec, PanelConfig
from .events import EventHub
from .upstream import UpstreamRequests, discovery_pages, open_upstream, stop_runner, transport_lost

logger = logging.getLogger("bench_panel.analysis_bridge")


class AnalysisBridge:
    """Supervises one unprivileged bench-analysis-mcp stdio process independently of hardware."""

    def __init__(
        self,
        config: PanelConfig,
        events: EventHub,
        *,
        session_override: Any | None = None,
    ) -> None:
        self.config = config
        self.events = events
        self._session_override = session_override

        self._status: str = "disabled" if config.disable_analysis else "stopped"
        self._error: str | None = None
        self._command_spec: McpCommandSpec | None = None
        self._session: Any | None = None
        self._tools: dict[str, ToolDescriptor] = {}

        self._runner_task: asyncio.Task[None] | None = None
        self._stop_event: asyncio.Event | None = None
        self._reconnect_lock = asyncio.Lock()
        self._requests = UpstreamRequests()

    @property
    def connected(self) -> bool:
        return self._status == "connected" and self._session is not None

    def _has_live_transport(self) -> bool:
        return self.connected and self._stop_event is not None and not self._stop_event.is_set()

    @property
    def status(self) -> str:
        return self._status

    @property
    def error(self) -> str | None:
        return self._error

    def tool_descriptors(self) -> list[dict[str, Any]]:
        return [t.to_dict() for t in self._tools.values()]

    def registered_tool_names(self) -> list[str]:
        return list(self._tools.keys())

    def has_tool(self, name: str) -> bool:
        return name in self._tools

    def status_dict(self) -> dict[str, Any]:
        return {
            "status": self._status,
            "connected": self.connected,
            "error": self._error,
            "tools": self.registered_tool_names(),
            "command": (
                f"{self._command_spec.command} {' '.join(self._command_spec.args)}"
                if self._command_spec
                else None
            ),
        }

    def _publish_status(self) -> None:
        if self.events.has_live_subscribers():
            self.events.publish_nowait("analysis_status", {"analysis": self.status_dict()})

    async def start(self) -> None:
        async with self._reconnect_lock:
            if self._has_live_transport():
                return
            if await self._stop_locked():
                await self._start_locked()
            self._publish_status()

    async def _start_locked(self) -> None:
        self._error = None
        stop_event = asyncio.Event()
        self._stop_event = stop_event
        if self.config.disable_analysis:
            self._status = "disabled"
            return
        if self._session_override is not None:
            await self._attach_session(self._session_override, stop_event)
            return
        await self._connect_stdio(stop_event)

    async def stop(self) -> None:
        async with self._reconnect_lock:
            await self._stop_locked()

    def _detach(self, status: str) -> None:
        self._session = None
        self._tools.clear()
        self._status = status

    async def _stop_locked(self) -> bool:
        self._detach("disabled" if self.config.disable_analysis else "stopped")
        stop_event, self._stop_event = self._stop_event, None
        if stop_event is not None:
            stop_event.set()
        try:
            requests_stopped = await self._requests.cancel_all()
        finally:
            if self._runner_task is not None and await stop_runner(self._runner_task):
                self._runner_task = None
        if requests_stopped and self._runner_task is None:
            return True
        self._status = "error"
        self._error = "Previous analysis session is still closing; retry reconnect after it stops."
        return False

    async def try_reconnect(self) -> dict[str, Any]:
        """Reconnect only when the companion does not already have a live session."""
        async with self._reconnect_lock:
            if self._has_live_transport():
                return self.status_dict()
            if await self._stop_locked():
                await self._start_locked()
            snap = self.status_dict()
            self.events.publish_nowait("analysis_status", {"analysis": snap})
            return snap

    async def _connect_stdio(self, stop_event: asyncio.Event) -> None:
        spec = self.config.resolve_analysis_command()
        self._command_spec = spec
        if spec is None:
            self._status = "unavailable"
            self._error = (
                "bench-analysis-mcp not installed/discovered; firmware triage, Ghidra, and Python sandbox "
                "tools are inactive."
            )
            return

        self._status = "starting"
        ready = asyncio.Event()
        self._runner_task = asyncio.create_task(
            self._stdio_lifecycle(spec, stop_event, ready), name="analysis-mcp-bridge"
        )
        try:
            async with asyncio.timeout(20):
                await ready.wait()
        except TimeoutError:
            if await self._stop_locked():
                self._status = "error"
                self._error = "Timed out starting bench-analysis-mcp (20s)."
        except asyncio.CancelledError:
            await self._stop_locked()
            raise

    async def _stdio_lifecycle(self, spec: McpCommandSpec, stop_event: asyncio.Event, ready: asyncio.Event) -> None:
        try:
            async with open_upstream(spec, stop_event) as session:
                if self._stop_event is not stop_event:
                    return
                await self._attach_session(session, stop_event)
                if self._stop_event is not stop_event or self._session is not session:
                    return
                ready.set()
                await stop_event.wait()
                if self._stop_event is stop_event and self._session is session:
                    self._disconnect(session, "stdio stream closed")
                    self._publish_status()
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            if self._stop_event is not stop_event:
                return
            logger.warning("bench-analysis-mcp bridge exited/failed: %s", exc)
            self._detach("error")
            self._error = f"bench-analysis-mcp unavailable ({type(exc).__name__}: {exc})"
            if ready.is_set():
                self._publish_status()
        finally:
            if self._stop_event is stop_event:
                self._detach(self._status if self._status != "connected" else "stopped")
            ready.set()

    def _disconnect(self, session: Any, reason: str) -> str:
        message = f"bench-analysis-mcp disconnected ({reason})"
        if self._session is session:
            self._detach("error")
            self._error = message
            if self._stop_event is not None:
                self._stop_event.set()
        return message

    async def _attach_session(self, session: Any, stop_event: asyncio.Event) -> None:
        tools: dict[str, ToolDescriptor] = {}
        async for page in discovery_pages(session.list_tools, stop_event):
            for t in page.tools:
                tools[t.name] = ToolDescriptor(
                    name=t.name,
                    description=t.description or "",
                    input_schema=t.inputSchema,
                    output_schema=t.outputSchema,
                )
        self._session = session
        self._tools = tools
        self._status = "connected"

    async def call_tool(
        self,
        name: str,
        arguments: dict[str, Any] | None = None,
        *,
        source: str = "web-ui",
        session_id: str | None = None,
    ) -> ToolInvocation:
        session = self._session
        if not self.connected or session is None:
            return ToolInvocation.failed(
                "analysis_error", self._error or "bench-analysis-mcp companion is not connected."
            )
        if name not in self._tools:
            return ToolInvocation.failed("tool_input_error", f"Analysis tool {name!r} is not registered.")
        return await self._requests.run(self._invoke_tool(session, name, arguments or {}, source, session_id))

    async def _invoke_tool(
        self, session: Any, name: str, args: dict[str, Any], source: str, session_id: str | None
    ) -> ToolInvocation:
        op = self.events.start_op(name, source=source, arguments=args, session_id=session_id)
        try:
            raw_result = await session.call_tool(name, args)
            ok, data, error_code, error_message, audit_id = _extract_tool_result(raw_result)
        except asyncio.CancelledError:
            self.events.finish_op(
                op, ok=False, error_code="cancelled", error_message="Bridge stopped before the outcome was confirmed."
            )
            raise
        except Exception as exc:
            if transport_lost(exc):
                current = self._session is session
                message = self._disconnect(session, f"{type(exc).__name__}: {exc}")
                self.events.finish_op(op, ok=False, error_code="analysis_error", error_message=message)
                if current:
                    logger.warning("bench-analysis-mcp transport lost during %s: %s", name, exc)
                    self._publish_status()
                return ToolInvocation.failed("analysis_error", message, op_id=op.op_id)
            code, msg, audit_id = parse_bench_error_text(str(exc))
            if code == "bench_error":
                code = "analysis_error"
            self.events.finish_op(op, ok=False, error_code=code, error_message=msg, audit_id=audit_id)
            return ToolInvocation.failed(code, msg, op_id=op.op_id, audit_id=audit_id)

        if not ok and (not error_code or error_code == "bench_error"):
            error_code = "analysis_error"
        entry = self.events.finish_op(
            op,
            ok=ok,
            error_code=error_code,
            error_message=error_message,
            audit_id=audit_id,
            result=data if ok else None,
        )
        if ok:
            return ToolInvocation(
                {"ok": True, "op_id": op.op_id, "duration_ms": entry.duration_ms, "result": data, "audit_id": audit_id},
                raw_result,
            )
        return ToolInvocation.failed(
            error_code or "analysis_error",
            error_message or "Analysis tool invocation failed",
            op_id=op.op_id,
            duration_ms=entry.duration_ms,
            audit_id=audit_id,
            upstream=raw_result,
        )
