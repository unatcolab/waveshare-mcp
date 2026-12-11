"""Hybrid MCP Bridge manager: owns one waveshare-bench-mcp stdio session with Observer fallback."""

from __future__ import annotations

import asyncio
import json
import logging
import re
import stat
import time
from collections.abc import Awaitable, Callable
from contextlib import aclosing
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import watchfiles
from mcp.shared.exceptions import McpError
from mcp.types import CallToolResult, ListToolsResult, ReadResourceResult, TextContent, TextResourceContents
from pydantic import AnyUrl, ValidationError

from .audit_tail import ReadOnlyAuditTailer
from .config import McpCommandSpec, PanelConfig
from .copilot_gate import GATED_WRITE_TOOLS, ApprovalRejection
from .events import EventHub, McpRequest
from .file_io import join_file_io
from .upstream import (
    STDIO_START_TIMEOUT,
    CatalogDiscoveryError,
    UpstreamRequests,
    discovery_pages,
    open_upstream,
    stdio_failure_detail,
    stop_runner,
    transport_lost,
)
from .workspace import is_artifact_listing_path

logger = logging.getLogger("bench_panel.bridge")

_ERROR_CODE_RE = re.compile(r"^([a-z][a-z0-9_]{2,48}):\s*(.+)$", re.DOTALL)
_AUDIT_ID_RE = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}")
_AUDIT_ID_SUFFIX_RE = re.compile(rf" \(audit_id=({_AUDIT_ID_RE.pattern})\)\Z")
_WORKSPACE_WATCH_INTERVAL_SEC = 1.0
_AUDIT_SUMMARY_FIELDS = (
    "epoch",
    "revision",
    "latched",
    "unresolved_ids",
    "latched_ids",
    "total_transactions",
    "ledger_exists",
    "read_unavailable",
    "malformed_lines",
    "incomplete_trailing_line",
)

# Known waveshare-bench-mcp error codes (mirrors errors.py)
KNOWN_ERROR_CODES = frozenset(
    {
        "bench_error",
        "startup_error",
        "write_not_permitted",
        "device_class_error",
        "adapter_busy",
        "adapter_not_found",
        "adapter_identity",
        "ambiguous_adapter",
        "adapter_permission",
        "adapter_driver_bound",
        "wrong_adapter_mode",
        "dependency_missing",
        "workspace_violation",
        "verification_failed",
        "indeterminate_hardware",
        "post_transmit_error",
        "missing_verified_backup",
        "target_identity_mismatch",
        "unsupported_erase_state",
        "indeterminate_audit",
        "can_protocol_error",
        "can_configuration_unconfirmed",
        "can_restore_failed",
        "tool_input_error",
        "analysis_error",
        "sandbox_unavailable",
        "sandbox_timeout",
        "sandbox_failed",
        "ghidra_unavailable",
        "ghidra_error",
        "ghidra_program_not_loaded",
        "resource_not_found",
        "untrusted_host",
        "payload_too_large",
    }
)


TASK_REQUIRED_MESSAGE = "Tool requires MCP task augmentation, which the panel does not support."
_TOOL_WIRE_FIELDS = {"name", "description", "inputSchema", "outputSchema", "annotations", "title", "icons", "meta"}


@dataclass(slots=True)
class ToolCatalog:
    available: dict[str, dict[str, Any]] = field(default_factory=dict)
    task_only: set[str] = field(default_factory=set)

    def clear(self) -> None:
        self.available.clear()
        self.task_only.clear()


async def discover_tools(
    fetch: Callable[..., Awaitable[ListToolsResult]], stopped: asyncio.Event, *,
    reserved: frozenset[str] = frozenset(),
) -> ToolCatalog:
    catalog = ToolCatalog()
    async for batch in discovery_pages(fetch, lambda page: page.tools, stopped):
        for tool in batch:
            if tool.name in reserved:
                continue
            if tool.name in catalog.available or tool.name in catalog.task_only:
                raise CatalogDiscoveryError("Upstream discovery returned duplicate tool names")
            if tool.execution is not None and tool.execution.taskSupport == "required":
                catalog.task_only.add(tool.name)
                continue
            descriptor = tool.model_dump(mode="json", by_alias=True, exclude_none=True, include=_TOOL_WIRE_FIELDS)
            descriptor.setdefault("description", "")
            catalog.available[tool.name] = descriptor
    return catalog


@dataclass(slots=True)
class ToolInvocation:
    panel: dict[str, Any]
    upstream: CallToolResult | None = None

    @classmethod
    def failed(
        cls,
        error_code: str,
        message: str,
        *,
        audit_id: str | None = None,
        op_id: str | None = None,
        duration_ms: int | None = None,
        upstream: CallToolResult | None = None,
    ) -> ToolInvocation:
        panel: dict[str, Any] = {"ok": False, "error_code": error_code, "message": message, "audit_id": audit_id}
        if op_id is not None:
            panel["op_id"] = op_id
        if duration_ms is not None:
            panel["duration_ms"] = duration_ms
        return cls(panel, upstream)


def _panel_resource_contents(result: ReadResourceResult) -> list[dict[str, Any]]:
    contents: list[dict[str, Any]] = []
    for item in result.contents:
        entry: dict[str, Any] = {"uri": str(item.uri)}
        if item.mimeType:
            entry["mimeType"] = item.mimeType
        if isinstance(item, TextResourceContents):
            entry["text"] = item.text
        else:
            entry["blob"] = item.blob
        contents.append(entry)
    return contents


@dataclass(slots=True)
class ResourceRead:
    panel: dict[str, Any]
    upstream: ReadResourceResult | None = None

    def to_panel(self) -> dict[str, Any]:
        if self.upstream is None:
            return self.panel
        return {**self.panel, "contents": _panel_resource_contents(self.upstream)}


def _resource_preview(result: ReadResourceResult) -> Any:
    for item in result.contents:
        if isinstance(item, TextResourceContents):
            if len(item.text) <= 16_384:
                try:
                    parsed = json.loads(item.text)
                except (ValueError, RecursionError):
                    pass
                else:
                    if parsed is not None:
                        return parsed
            return {"text": item.text}
    return {"contents": _panel_resource_contents(result)}


@dataclass
class ResourceDescriptor:
    uri: str
    name: str
    description: str = ""
    mime_type: str | None = None

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "uri": self.uri,
            "name": self.name,
        }
        if self.description:
            out["description"] = self.description
        if self.mime_type:
            out["mimeType"] = self.mime_type
        return out


def parse_bench_error_text(text: str) -> tuple[str, str, str | None]:
    """Parse structured BenchError strings and the authoritative audit ID suffix."""
    cleaned = text.strip()
    # FastMCP wraps tool exceptions as "Error executing tool <name>: <code>: <msg>"
    if cleaned.startswith("Error executing tool "):
        colon = cleaned.find(": ")
        if colon != -1:
            cleaned = cleaned[colon + 2 :].strip()

    code = "bench_error"
    message = cleaned or "Unknown bench error"
    match = _ERROR_CODE_RE.match(cleaned)
    if match and match.group(1) in KNOWN_ERROR_CODES:
        code = match.group(1)
        message = match.group(2).strip()
    elif "validation error" in cleaned.lower():
        code = "tool_input_error"

    suffix = _AUDIT_ID_SUFFIX_RE.search(message)
    audit_id = suffix.group(1) if suffix else None
    return code, message, audit_id


def _extract_tool_result(call_result: CallToolResult) -> tuple[bool, Any, str | None, str | None, str | None]:
    """Project an upstream result for the panel without replacing its wire representation."""
    structured = call_result.structuredContent
    audit_id = structured.get("audit_id") if structured is not None else None
    if not isinstance(audit_id, str) or not _AUDIT_ID_RE.fullmatch(audit_id):
        audit_id = None
    if call_result.isError:
        text = "\n".join(block.text for block in call_result.content if isinstance(block, TextContent))
        code, message, text_audit_id = parse_bench_error_text(text)
        return False, None, code, message, audit_id or text_audit_id
    if structured is not None:
        return True, structured, None, None, audit_id
    # Text is not structured data even if it happens to contain JSON.
    content = [block.model_dump(mode="json", by_alias=True, exclude_none=True) for block in call_result.content]
    return True, {"content": content}, None, None, None


class McpBridge:
    """Manages a single owned waveshare-bench-mcp stdio session or Observer fallback."""

    def __init__(
        self,
        config: PanelConfig,
        events: EventHub,
        audit_tailer: ReadOnlyAuditTailer,
        *,
        session_override: Any | None = None,
        analysis_status_provider: Callable[[], dict[str, Any]] | None = None,
        approvals_provider: Callable[[], list[dict[str, Any]]] | None = None,
    ) -> None:
        self.config = config
        self.events = events
        self.audit_tailer = audit_tailer
        self._session_override = session_override
        self._analysis_status_provider = analysis_status_provider
        self._approvals_provider = approvals_provider

        self._mode: str = "observer" if config.observe_only else "starting"
        self._bridge_error: str | None = None
        self._bridge_warning: str | None = None
        self._command: str | None = None
        self._started_at: float = time.monotonic()

        self._session: Any | None = None
        self._tools = ToolCatalog()
        self._resources: dict[str, ResourceDescriptor] = {}
        self._inventory: dict[str, Any] | None = None

        self._runner: tuple[asyncio.Task[None], asyncio.Event] | None = None
        self._disconnect_status_task: asyncio.Task[None] | None = None
        self._stop_event: asyncio.Event | None = None
        self._startup_attempted: bool = False
        self._refresh_task: asyncio.Task[ToolInvocation] | None = None
        self._requests = UpstreamRequests()
        self._reconnect_lock = asyncio.Lock()

    @property
    def mode(self) -> str:
        return "observer" if self._mode == "bridge" and not self.connected else self._mode

    @property
    def connected(self) -> bool:
        stop_event = self._stop_event
        return self._session is not None and stop_event is not None and not stop_event.is_set()

    @property
    def inventory_snapshot(self) -> dict[str, Any] | None:
        return self._inventory if self.connected else None

    @property
    def transport_token(self) -> object | None:
        """Identity of the live ownership attempt; never reused across reconnects."""
        return self._stop_event if self.connected else None

    def tool_descriptors(self) -> list[dict[str, Any]]:
        return list(self._tools.available.values()) if self.connected else []

    def registered_tool_names(self) -> list[str]:
        return list(self._tools.available) if self.connected else []

    def has_tool(self, name: str) -> bool:
        return self.connected and name in self._tools.available

    def requires_task(self, name: str) -> bool:
        return self.connected and name in self._tools.task_only

    def resource_descriptors(self) -> list[dict[str, Any]]:
        return [r.to_dict() for r in self._resources.values()] if self.connected else []

    def _build_status_payload(self, audit_snap: dict[str, Any]) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "mode": self.mode,
            "connected": self.connected,
            "observe_only": self.config.observe_only,
            "bridge_error": self._bridge_error,
            "bridge_warning": self._bridge_warning,
            "mcp_command": self._command,
            "workspace_dir": str(self.config.workspace),
            "devices_path": str(self.config.devices) if self.config.devices else None,
            "uptime_sec": int(time.monotonic() - self._started_at),
            "registered_tools": self.registered_tool_names(),
            "resources": self.resource_descriptors(),
            "inventory": self.inventory_snapshot,
            "wch_lock_active": self.events.wch_lock_active(),
            "active_operations": self.events.active_operations(),
            "recent_activity": self.events.recent_activity(),
            "mcp_sessions": self.events.mcp_sessions(),
            "audit_summary": {key: audit_snap[key] for key in _AUDIT_SUMMARY_FIELDS},
            "auth_required": bool(self.config.auth_token),
            "copilot_gate_enabled": bool(self.config.copilot_gate),
            "pending_approvals": self._approvals_provider() if self._approvals_provider is not None else [],
        }
        if self._analysis_status_provider is not None:
            payload["analysis"] = self._analysis_status_provider()
        return payload

    async def status_snapshot(self) -> dict[str, Any]:
        """Non-blocking status snapshot that runs audit file I/O in a worker thread."""
        pending = asyncio.get_running_loop().run_in_executor(None, self.audit_tailer.summary)
        _, audit_snap = await join_file_io(pending)
        return self._build_status_payload(audit_snap)

    async def _publish_status(self) -> None:
        if self.events.has_live_subscribers():
            self.events.publish_nowait("status", await self.status_snapshot())

    def _queue_disconnect_status(self) -> None:
        task = self._disconnect_status_task
        if self.events.has_live_subscribers() and (task is None or task.done()):
            # Audit I/O must not delay closing the transport that owns the bench.
            self._disconnect_status_task = asyncio.create_task(
                self._report_disconnect_status(), name="mcp-disconnect-status"
            )

    async def _report_disconnect_status(self) -> None:
        try:
            await self._publish_status()
        except Exception:
            logger.exception("Failed to publish hardware disconnect status")

    async def start(self) -> None:
        async with self._reconnect_lock:
            if self.connected:
                return
            # A missing command or failed launch must not save clearance for a reconnect.
            allow_clearance = not self._startup_attempted
            self._startup_attempted = True
            if await self._stop_locked():
                await self._start_locked(allow_clearance=allow_clearance)
            await self._publish_status()

    async def _start_locked(self, *, allow_clearance: bool) -> None:
        self._bridge_error = None
        # Each ownership attempt has its own stop token, even if it stays in Observer Mode.
        stop_event = asyncio.Event()
        self._stop_event = stop_event
        if self.config.observe_only:
            self._mode = "observer"
            self._bridge_warning = (
                "Hardware is disabled by --observe-only. Workspace and audit access remain available."
            )
            return
        if self._session_override is not None:
            await self._attach_session(self._session_override, stop_event)
            return
        await self._connect_stdio(stop_event, allow_clearance=allow_clearance)

    async def stop(self) -> None:
        async with self._reconnect_lock:
            await self._stop_locked()

    def _detach(self) -> None:
        self._session = None
        self._tools.clear()
        self._resources.clear()
        self._inventory = None
        self._mode = "observer"

    async def _stop_locked(self) -> bool:
        self._detach()
        status_task, self._disconnect_status_task = self._disconnect_status_task, None
        if status_task is not None:
            status_task.cancel()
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
        self._bridge_error = "Previous hardware session is still closing; retry reconnect after it stops."
        return False

    async def try_reconnect(self) -> dict[str, Any]:
        """Attempt to (re)connect as the Bridge owner when disconnected, without disrupting a live owner."""
        async with self._reconnect_lock:
            if self.connected:
                return await self.status_snapshot()
            self._startup_attempted = True
            if await self._stop_locked():
                await self._start_locked(allow_clearance=False)
            snap = await self.status_snapshot()
            self.events.publish_nowait("status", snap)
            return snap

    async def _connect_stdio(self, stop_event: asyncio.Event, *, allow_clearance: bool) -> None:
        spec = self.config.resolve_mcp_command(allow_resolve_indeterminate=allow_clearance)
        self._command = spec.command if spec is not None else None
        if spec is None:
            self._mode = "observer"
            self._bridge_error = (
                "Could not locate waveshare-bench-mcp. Pass --mcp-dir <checkout> or --mcp-cmd <cmd>; "
                "running in read-only Observer Mode."
            )
            return

        self._bridge_warning = None
        self._mode = "starting"
        ready, closing = asyncio.Event(), asyncio.Event()
        task = asyncio.create_task(
            self._stdio_lifecycle(spec, stop_event, ready, closing), name="mcp-stdio-bridge"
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
            timeout = f"Timed out starting waveshare-bench-mcp ({STDIO_START_TIMEOUT:g}s)."
            self._bridge_error = timeout if closed else f"{timeout} {self._bridge_error}"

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
                    # Report startup failure before SDK teardown, without releasing runner ownership.
                    ready.set()
                    return
                if self._stop_event is not stop_event or self._session is not session:
                    return
                ready.set()
                await stop_event.wait()
                if self._stop_event is stop_event and self._session is session:
                    self._disconnect(session)
                    self._queue_disconnect_status()
        except Exception as exc:
            if self._stop_event is not stop_event:
                return
            self._record_stdio_failure("stdio shutdown" if ready.is_set() else "stdio launch", exc)
            if ready.is_set():
                self._queue_disconnect_status()
        finally:
            if self._stop_event is stop_event:
                self._detach()
            ready.set()

    def _record_stdio_failure(self, phase: str, exc: Exception) -> None:
        detail = stdio_failure_detail(exc)
        logger.warning("waveshare-bench-mcp failed during %s: %s", phase, detail)
        self._detach()
        if self._bridge_error is None:
            lease_hint = (
                " (another MCP server may already hold the workspace lease)"
                if phase == "MCP initialization" and transport_lost(exc)
                else ""
            )
            self._bridge_error = (
                f"waveshare-bench-mcp failed during {phase}: {detail}{lease_hint}. Running in read-only Observer Mode."
            )

    def _disconnect(self, session: Any) -> str:
        message = (
            "waveshare-bench-mcp stdio session disconnected (stdio stream closed). "
            "Click Reconnect to re-establish Bridge ownership."
        )
        if self._session is session:
            self._detach()
            self._bridge_error = message
            if self._stop_event is not None:
                self._stop_event.set()
        return message

    async def _attach_session(self, session: Any, stop_event: asyncio.Event) -> None:
        tools = await discover_tools(session.list_tools, stop_event)
        resources: dict[str, ResourceDescriptor] = {}
        list_res_fn = getattr(session, "list_resources", None)
        if callable(list_res_fn):
            try:
                async for batch in discovery_pages(list_res_fn, lambda page: page.resources, stop_event):
                    for r in batch:
                        uri = str(r.uri)
                        if uri in resources:
                            raise CatalogDiscoveryError("Upstream discovery returned duplicate resource URIs")
                        resources[uri] = ResourceDescriptor(
                            uri=uri, name=r.name or uri, description=r.description or "", mime_type=r.mimeType
                        )
            except Exception as exc:
                if stop_event.is_set() or transport_lost(exc):
                    raise
                resources.clear()
                logger.debug("Initial list_resources skipped/failed: %s", stdio_failure_detail(exc))
        self._session = session
        self._tools = tools
        self._resources = resources
        self._inventory = None
        self._mode = "bridge"
        try:
            await self.refresh_inventory(source="system")
        except Exception as exc:
            logger.warning("Initial list_hardware failed: %s", stdio_failure_detail(exc))

    async def refresh_inventory(self, *, source: str = "web-ui") -> dict[str, Any]:
        """Coalesced list_hardware call so concurrent tabs share one USB/toolchain census."""
        session = self._session
        if not self.connected or session is None:
            return {
                "ok": False,
                "error_code": "observer_mode",
                "message": "Panel is in read-only Observer Mode; cannot run list_hardware.",
            }
        if not self.has_tool("list_hardware"):
            return ToolInvocation.failed("write_not_permitted", "list_hardware is not registered.").panel
        task = self._refresh_task
        if task is None or task.done():
            task = self._requests.start(self._invoke_tool(session, "list_hardware", {}, source, None))
            self._refresh_task = task
            task.add_done_callback(self._forget_refresh)
        return (await asyncio.shield(task)).panel

    def _forget_refresh(self, task: asyncio.Task[ToolInvocation]) -> None:
        if task is self._refresh_task:
            self._refresh_task = None

    async def call_tool(
        self,
        name: str,
        arguments: dict[str, Any] | None = None,
        *,
        source: str = "web-ui",
        mcp_request: McpRequest | None = None,
        begin_dispatch: Callable[[], Awaitable[ApprovalRejection | None]] | None = None,
    ) -> ToolInvocation:
        session = self._session
        if not self.connected or session is None:
            return ToolInvocation.failed(
                "observer_mode", "Panel is in read-only Observer Mode (no owned waveshare-bench-mcp session)."
            )
        if name not in self._tools.available:
            if name in self._tools.task_only:
                return ToolInvocation.failed("tool_input_error", TASK_REQUIRED_MESSAGE)
            if name in GATED_WRITE_TOOLS:
                return ToolInvocation.failed(
                    "write_not_permitted",
                    f"Tool {name!r} is not registered on this server instance. "
                    "Write capabilities are immutable after process startup; restart with "
                    "--allow-writes and --write-capabilities to register gated tools.",
                )
            return ToolInvocation.failed("tool_input_error", f"Unknown hardware bench tool {name!r}.")
        return await self._requests.run(
            self._invoke_tool(session, name, arguments or {}, source, mcp_request, begin_dispatch),
            mcp_request=mcp_request,
            forwarded=begin_dispatch is None,
        )

    async def _invoke_tool(
        self,
        session: Any,
        name: str,
        args: dict[str, Any],
        source: str,
        mcp_request: McpRequest | None,
        begin_dispatch: Callable[[], Awaitable[ApprovalRejection | None]] | None = None,
    ) -> ToolInvocation:
        rejection = await begin_dispatch() if begin_dispatch is not None else None
        session_id = mcp_request.session_id if mcp_request is not None else None
        op = self.events.start_op(name, source=source, arguments=args, session_id=session_id)
        if rejection is not None:
            entry = await self.events.finish_op(
                op, ok=False, error_code=rejection.code, error_message=rejection.message,
            )
            return ToolInvocation.failed(
                rejection.code, rejection.message, op_id=op.op_id, duration_ms=entry.duration_ms,
            )
        if begin_dispatch is not None and mcp_request is not None:
            mcp_request.mark_forwarded()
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
                await self.events.finish_op(op, ok=False, error_code="observer_mode", error_message=message)
                if current:
                    logger.warning("MCP stdio transport lost during tool call '%s'", name)
                    await self._publish_status()
                return ToolInvocation.failed("observer_mode", message, op_id=op.op_id)
            error_code, error_message, audit_id = parse_bench_error_text(str(exc))
            ok, data, raw_result = False, None, None

        entry = await self.events.finish_op(
            op,
            ok=ok,
            error_code=error_code,
            error_message=error_message,
            audit_id=audit_id,
            result=data if ok else None,
        )

        if self._session is session and self.connected and ok and name == "list_hardware" and isinstance(data, dict):
            self._inventory = data
            self.events.publish_nowait("inventory", {"inventory": self._inventory})

        # If a tool triggered a latch/indeterminate error, push refreshed audit state off-loop
        if error_code in ("indeterminate_hardware", "indeterminate_audit", "can_restore_failed", "post_transmit_error"):
            await self._publish_status()

        if ok:
            return ToolInvocation(
                {"ok": True, "op_id": op.op_id, "duration_ms": entry.duration_ms, "result": data, "audit_id": audit_id},
                raw_result,
            )
        return ToolInvocation.failed(
            error_code or "bench_error",
            error_message or "Tool invocation failed",
            op_id=op.op_id,
            duration_ms=entry.duration_ms,
            audit_id=audit_id,
            upstream=raw_result,
        )

    async def read_resource(
        self,
        uri: str,
        *,
        source: str = "web-ui",
        mcp_request: McpRequest | None = None,
    ) -> ResourceRead:
        session = self._session
        if not self.connected or session is None:
            return ResourceRead({
                "ok": False,
                "error_code": "observer_mode",
                "message": "Panel is in read-only Observer Mode (no owned waveshare-bench-mcp session).",
            })
        try:
            target_uri = AnyUrl(uri)
        except ValidationError:
            return ResourceRead({"ok": False, "error_code": "tool_input_error", "message": "Invalid resource URI."})
        # The discovery list is not an allowlist: a tool can link to an unlisted resource.
        session_id = mcp_request.session_id if mcp_request is not None else None
        return await self._requests.run(
            self._read_resource(session, target_uri, source, session_id), mcp_request=mcp_request,
        )

    async def _read_resource(
        self, session: Any, uri: AnyUrl, source: str, session_id: str | None
    ) -> ResourceRead:
        op = self.events.start_op(
            f"resource:{uri}",
            source=source,
            arguments={"uri": str(uri)},
            session_id=session_id,
        )
        try:
            raw_resp: ReadResourceResult = await session.read_resource(uri)
        except asyncio.CancelledError:
            await self.events.finish_op(
                op, ok=False, error_code="cancelled", error_message="Bridge stopped before the read completed."
            )
            raise
        except Exception as exc:
            if transport_lost(exc):
                current = self._session is session
                message = self._disconnect(session)
                await self.events.finish_op(op, ok=False, error_code="observer_mode", error_message=message)
                if current:
                    logger.warning("MCP stdio transport lost during resource read '%s'", uri)
                    await self._publish_status()
                return ResourceRead({"ok": False, "op_id": op.op_id, "error_code": "observer_mode", "message": message})
            code, msg, _ = parse_bench_error_text(str(exc))
            if (isinstance(exc, McpError) and exc.error.code == -32002) or (
                code == "bench_error" and "unknown resource" in msg.lower()
            ):
                code = "resource_not_found"
            await self.events.finish_op(op, ok=False, error_code=code, error_message=msg)
            return ResourceRead({
                "ok": False,
                "op_id": op.op_id,
                "error_code": code,
                "message": msg,
            })

        entry = await self.events.finish_op(
            op,
            ok=True,
            result=_resource_preview(raw_resp),
        )
        return ResourceRead(
            {"ok": True, "op_id": op.op_id, "duration_ms": entry.duration_ms},
            raw_resp,
        )


def _directory_identity(path: Path) -> tuple[int, int] | None:
    try:
        st = path.stat(follow_symlinks=False)
    except (FileNotFoundError, NotADirectoryError):
        return None
    return (st.st_dev, st.st_ino) if stat.S_ISDIR(st.st_mode) else None


async def watch_workspace_loop(
    workspace: Path,
    audit_tailer: ReadOnlyAuditTailer,
    events: EventHub,
    stop_event: asyncio.Event,
) -> None:
    """Watch published artifacts and reconcile audit state even when notifications are lost."""
    watch_root = workspace.absolute()
    root_name = str(watch_root)
    prefix = root_name.rstrip("/") + "/"
    artifact_notice = {"workspace_dir": str(workspace)}
    last_audit_revision = 0
    root_was_present = False

    async def check_audit_and_emit() -> None:
        nonlocal last_audit_revision
        if stop_event.is_set() or not events.has_live_subscribers():
            return
        updated = await asyncio.to_thread(audit_tailer.summary_since, last_audit_revision)
        if updated is None or stop_event.is_set():
            return
        last_audit_revision, snap = updated
        events.publish_nowait(
            "audit_append",
            {"summary": {key: snap[key] for key in _AUDIT_SUMMARY_FIELDS}},
        )

    while not stop_event.is_set():
        try:
            # Losing the watch root must not hide a new latch or an unreadable audit ledger.
            await check_audit_and_emit()
            if stop_event.is_set():
                break
            root_id = await asyncio.to_thread(_directory_identity, watch_root)
            if stop_event.is_set():
                break
            if root_id is None:
                if root_was_present:
                    events.publish_nowait("artifact_changed", artifact_notice)
                root_was_present = False
            else:
                root_was_present = True
                catch_up = True
                rebind = False
                watcher = watchfiles.awatch(
                    watch_root,
                    stop_event=stop_event,
                    watch_filter=None,
                    debounce=250,
                    step=150,
                    yield_on_timeout=True,
                    rust_timeout=max(1, round(_WORKSPACE_WATCH_INTERVAL_SEC * 1000)),
                )
                async with aclosing(watcher) as batches:
                    next_check = time.monotonic() + _WORKSPACE_WATCH_INTERVAL_SEC
                    while not stop_event.is_set():
                        try:
                            changes = await anext(batches)
                        except StopAsyncIteration:
                            break
                        except RuntimeError as exc:
                            # watchfiles can report native backend failures as RuntimeError.
                            logger.debug("Workspace watcher restarted after %s", exc)
                            break
                        if stop_event.is_set():
                            break
                        # The first batch proves the new watch is armed. Refresh after that
                        # boundary so changes made while attaching cannot be missed.
                        reconcile = catch_up or not changes or time.monotonic() >= next_check
                        audit_touched = False
                        artifact_touched = catch_up
                        for _, path in changes:
                            if path == root_name:
                                reconcile = True
                            elif path.startswith(prefix):
                                rel = path[len(prefix):]
                                if rel == ".audit" or rel.startswith(".audit/"):
                                    audit_touched = True
                                elif not artifact_touched and is_artifact_listing_path(rel):
                                    artifact_touched = True
                        if reconcile:
                            if await asyncio.to_thread(_directory_identity, watch_root) != root_id:
                                rebind = True
                                break  # A watcher attached to the old inode cannot see the replacement.
                            next_check = time.monotonic() + _WORKSPACE_WATCH_INTERVAL_SEC
                        if reconcile or audit_touched:
                            await check_audit_and_emit()
                        if stop_event.is_set():
                            break
                        if artifact_touched:
                            events.publish_nowait("artifact_changed", artifact_notice)
                        catch_up = False
                if rebind:
                    continue
        except OSError as exc:
            logger.debug("Workspace watcher restarted after %s", exc)

        # Wait for recreation or retry a filesystem error; stop promptly on shutdown.
        try:
            async with asyncio.timeout(_WORKSPACE_WATCH_INTERVAL_SEC):
                await stop_event.wait()
        except TimeoutError:
            pass
