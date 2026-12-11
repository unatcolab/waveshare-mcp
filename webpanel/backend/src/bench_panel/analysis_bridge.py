"""Independent bridge supervising the unprivileged bench-analysis-mcp companion process."""

from __future__ import annotations

import asyncio
import logging
from typing import Any

from .bridge import (
    TASK_REQUIRED_MESSAGE,
    ToolCatalog,
    ToolInvocation,
    _extract_tool_result,
    discover_tools,
    parse_bench_error_text,
)
from .config import McpCommandSpec, PanelConfig
from .copilot_gate import GATED_WRITE_TOOLS
from .events import EventHub, McpRequest
from .upstream import (
    STDIO_START_TIMEOUT,
    UpstreamRequests,
    open_upstream,
    stdio_failure_detail,
    stop_runner,
    transport_lost,
)

logger = logging.getLogger("bench_panel.analysis_bridge")
_RESERVED_HARDWARE_TOOLS = frozenset(GATED_WRITE_TOOLS) | {"jtag_probe_and_dump"}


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
        self._command: str | None = None
        self._session: Any | None = None
        self._tools = ToolCatalog()

        self._runner: tuple[asyncio.Task[None], asyncio.Event] | None = None
        self._stop_event: asyncio.Event | None = None
        self._reconnect_lock = asyncio.Lock()
        self._requests = UpstreamRequests()

    @property
    def connected(self) -> bool:
        stop_event = self._stop_event
        return self._session is not None and stop_event is not None and not stop_event.is_set()

    @property
    def status(self) -> str:
        return "error" if self._status == "connected" and not self.connected else self._status

    @property
    def error(self) -> str | None:
        return self._error

    def tool_descriptors(self) -> list[dict[str, Any]]:
        return list(self._tools.available.values()) if self.connected else []

    def registered_tool_names(self) -> list[str]:
        return list(self._tools.available) if self.connected else []

    def has_tool(self, name: str) -> bool:
        return self.connected and name in self._tools.available

    def requires_task(self, name: str) -> bool:
        return self.connected and name in self._tools.task_only

    def status_dict(self) -> dict[str, Any]:
        return {
            "status": self.status,
            "connected": self.connected,
            "error": self._error,
            "tools": self.registered_tool_names(),
            "command": self._command,
        }

    def _publish_status(self) -> None:
        if self.events.has_live_subscribers():
            self.events.publish_nowait("analysis_status", {"analysis": self.status_dict()})

    async def start(self) -> None:
        async with self._reconnect_lock:
            if self.connected:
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
            await self._requests.cancel_all()
        finally:
            if self._runner is not None and await stop_runner(*self._runner):
                self._runner = None
        if self._runner is None and self._requests.drained:
            return True
        self._status = "error"
        self._error = "Previous analysis session is still closing; retry reconnect after it stops."
        return False

    async def try_reconnect(self) -> dict[str, Any]:
        """Reconnect only when the companion does not already have a live session."""
        async with self._reconnect_lock:
            if self.connected:
                return self.status_dict()
            if await self._stop_locked():
                await self._start_locked()
            snap = self.status_dict()
            self.events.publish_nowait("analysis_status", {"analysis": snap})
            return snap

    async def _connect_stdio(self, stop_event: asyncio.Event) -> None:
        spec = self.config.resolve_analysis_command()
        self._command = spec.command if spec is not None else None
        if spec is None:
            self._status = "unavailable"
            self._error = (
                "bench-analysis-mcp not installed/discovered; firmware triage, Ghidra, and Python sandbox "
                "tools are inactive."
            )
            return

        self._status = "starting"
        ready, closing = asyncio.Event(), asyncio.Event()
        task = asyncio.create_task(
            self._stdio_lifecycle(spec, stop_event, ready, closing), name="analysis-mcp-bridge"
        )
        self._runner = task, closing
        try:
            async with asyncio.timeout(STDIO_START_TIMEOUT):
                await ready.wait()
        except (TimeoutError, asyncio.CancelledError) as exc:
            if not closing.is_set() and not task.cancelling():
                task.cancel()
            closed = await self._stop_locked()
            if isinstance(exc, asyncio.CancelledError):
                raise
            self._status = "error"
            timeout = f"Timed out starting bench-analysis-mcp ({STDIO_START_TIMEOUT:g}s)."
            self._error = timeout if closed else f"{timeout} {self._error}"

    async def _stdio_lifecycle(
        self, spec: McpCommandSpec, stop_event: asyncio.Event, ready: asyncio.Event, closing: asyncio.Event
    ) -> None:
        try:
            async with open_upstream(spec, stop_event, closing) as session:
                if self._stop_event is not stop_event:
                    return
                phase = "MCP initialization"
                try:
                    await session.initialize()
                    if self._stop_event is not stop_event:
                        return
                    phase = "catalog discovery"
                    await self._attach_session(session, stop_event)
                except Exception as exc:
                    if self._stop_event is stop_event:
                        self._record_stdio_failure(phase, exc)
                    ready.set()
                    return
                if self._stop_event is not stop_event or self._session is not session:
                    return
                ready.set()
                await stop_event.wait()
                if self._stop_event is stop_event and self._session is session:
                    self._disconnect(session)
                    self._publish_status()
        except Exception as exc:
            if self._stop_event is not stop_event:
                return
            self._record_stdio_failure("stdio shutdown" if ready.is_set() else "stdio launch", exc)
            if ready.is_set():
                self._publish_status()
        finally:
            if self._stop_event is stop_event:
                self._detach(self._status if self._status != "connected" else "stopped")
            ready.set()

    def _record_stdio_failure(self, phase: str, exc: Exception) -> None:
        detail = stdio_failure_detail(exc)
        logger.warning("bench-analysis-mcp failed during %s: %s", phase, detail)
        self._detach("error")
        if self._error is None:
            self._error = f"bench-analysis-mcp failed during {phase}: {detail}"

    def _disconnect(self, session: Any) -> str:
        message = "bench-analysis-mcp disconnected (stdio stream closed)"
        if self._session is session:
            self._detach("error")
            self._error = message
            if self._stop_event is not None:
                self._stop_event.set()
        return message

    async def _attach_session(self, session: Any, stop_event: asyncio.Event) -> None:
        tools = await discover_tools(session.list_tools, stop_event, reserved=_RESERVED_HARDWARE_TOOLS)
        self._session = session
        self._tools = tools
        self._status = "connected"

    async def call_tool(
        self,
        name: str,
        arguments: dict[str, Any] | None = None,
        *,
        source: str = "web-ui",
        mcp_request: McpRequest | None = None,
    ) -> ToolInvocation:
        session = self._session
        if not self.connected or session is None:
            return ToolInvocation.failed(
                "analysis_error", self._error or "bench-analysis-mcp companion is not connected."
            )
        if name not in self._tools.available:
            if name in self._tools.task_only:
                return ToolInvocation.failed("tool_input_error", TASK_REQUIRED_MESSAGE)
            return ToolInvocation.failed("tool_input_error", f"Analysis tool {name!r} is not registered.")
        session_id = mcp_request.session_id if mcp_request is not None else None
        return await self._requests.run(
            self._invoke_tool(session, name, arguments or {}, source, session_id), mcp_request=mcp_request,
        )

    async def _invoke_tool(
        self, session: Any, name: str, args: dict[str, Any], source: str, session_id: str | None
    ) -> ToolInvocation:
        op = self.events.start_op(name, source=source, arguments=args, session_id=session_id)
        try:
            raw_result = await session.call_tool(name, args)
            ok, data, error_code, error_message, audit_id = _extract_tool_result(raw_result)
        except asyncio.CancelledError:
            await self.events.finish_op(
                op, ok=False, error_code="cancelled", error_message="Bridge stopped before the outcome was confirmed."
            )
            raise
        except Exception as exc:
            if transport_lost(exc):
                current = self._session is session
                message = self._disconnect(session)
                await self.events.finish_op(op, ok=False, error_code="analysis_error", error_message=message)
                if current:
                    logger.warning("bench-analysis-mcp transport lost during tool call '%s'", name)
                    self._publish_status()
                return ToolInvocation.failed("analysis_error", message, op_id=op.op_id)
            code, msg, audit_id = parse_bench_error_text(str(exc))
            if code == "bench_error":
                code = "analysis_error"
            await self.events.finish_op(op, ok=False, error_code=code, error_message=msg, audit_id=audit_id)
            return ToolInvocation.failed(code, msg, op_id=op.op_id, audit_id=audit_id)

        if not ok and (not error_code or error_code == "bench_error"):
            error_code = "analysis_error"
        entry = await self.events.finish_op(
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
