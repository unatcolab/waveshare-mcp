"""Async SSE event bus and live in-flight operation tracker."""

from __future__ import annotations

import asyncio
import json
import math
import re
import time
import uuid
from collections import OrderedDict, deque
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from itertools import islice
from json.encoder import encode_basestring_ascii
from typing import Any

_MAX_PAYLOAD_PREVIEW_BYTES = 16_384
_MAX_NESTED_STRING_BYTES = 8_192
_MAX_NESTED_COLLECTION_BYTES = 10_240
_MAX_RECURSION_DEPTH = 12
_MAX_COLLECTION_ITEMS = 256
_MAX_MCP_SESSIONS = 64
_MAX_MCP_PENDING_PER_SESSION = 32
_MAX_MCP_PENDING_REQUESTS = 256
_MAX_SSE_SUBSCRIBERS = 32
_MAX_SSE_PENDING_FRAMES = 256
_MAX_SSE_PENDING_BYTES = 4 * 1024 * 1024
_PLAIN_JSON_STR_RE = re.compile(r"[\x20\x21\x23-\x5b\x5d-\x7e]*+")
_OMITTED = object()

_ARTIFACT_RESULT_KEYS = (
    "raw_path",
    "preview_log_path",
    "log_path",
    "output_path",
    "backup_path",
    "image_path",
)

# Map each bench & analysis MCP tool to its lock/category group for UI telemetry.
TOOL_LOCK_GROUP: dict[str, str] = {
    "list_hardware": "census",
    "resource:bench://config": "census",
    "capture_serial": "uart",
    "estimate_uart_baud": "uart",
    "write_serial": "uart",
    "modbus_rtu_poll": "uart",
    "listen_can": "wch",
    "send_can_frames": "wch",
    "uds_request": "wch",
    "uds_sweep_dids": "wch",
    "probe_spi_flash": "wch",
    "dump_spi_flash_verified": "wch",
    "write_spi_flash_verified": "wch",
    "erase_spi_flash_chip": "wch",
    "jtag_probe_and_dump": "wch",
    "jtag_write_image": "wch",
    "control_jtag_target": "wch",
    "list_workspace_files": "analysis",
    "read_workspace_text": "analysis",
    "inspect_binary_headers": "analysis",
    "scan_entropy": "analysis",
    "extract_binary_strings": "analysis",
    "read_binary_slice": "analysis",
    "unpack_firmware_signatures": "analysis",
    "diff_workspace_binaries": "analysis",
    "diff_can_logs": "analysis",
    "reconstruct_binary_dump": "analysis",
    "re_list_languages": "ghidra",
    "re_open_binary": "ghidra",
    "re_list_functions": "ghidra",
    "re_get_xrefs": "ghidra",
    "re_decompile_function": "ghidra",
    "re_disassemble_function": "ghidra",
    "re_get_strings_xrefs": "ghidra",
    "re_annotate_function": "ghidra",
    "re_label_address": "ghidra",
    "re_define_struct": "ghidra",
    "re_retype_function": "ghidra",
    "re_define_function": "ghidra",
    "re_read_memory": "ghidra",
    "re_search_bytes": "ghidra",
    "re_analyze_range": "ghidra",
    "run_analysis_python": "sandbox",
}


class _Budget:
    __slots__ = ("remaining", "truncated")

    def __init__(self, limit: int) -> None:
        self.remaining = limit
        self.truncated = False

    def consume(self, n: int) -> bool:
        if n <= self.remaining:
            self.remaining -= n
            return True
        # Leave unused bytes available to sibling fields.
        self.truncated = True
        return False


def _json_str_cost(s: str) -> int:
    """Return exact ASCII-escaped JSON byte length of s (including surrounding quotes)."""
    if s.isascii() and _PLAIN_JSON_STR_RE.fullmatch(s) is not None:
        return len(s) + 2
    return len(encode_basestring_ascii(s))


def _fit_string(value: str, limit: int) -> tuple[str, int]:
    """Return a JSON string and its exact wire cost, examining only a bounded prefix."""
    prefix = value[: limit - 2]
    cost = _json_str_cost(prefix)
    if cost <= limit:
        return prefix, cost
    lo, hi = 0, len(prefix) - 1
    lo_cost = 2
    while lo < hi:
        mid = (lo + hi + 1) // 2
        # Escapes are additive: price only the characters not already known to fit.
        cost = lo_cost + _json_str_cost(prefix[lo:mid]) - 2
        if cost <= limit:
            lo, lo_cost = mid, cost
        else:
            hi = mid - 1
    return prefix[:lo], lo_cost


def _sanitize_nonfinite(value: Any) -> Any:
    """Recursively replace NaN/Infinity floats with None (fallback path only)."""
    if isinstance(value, float):
        return value if math.isfinite(value) else None
    if isinstance(value, dict):
        return {k: _sanitize_nonfinite(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_sanitize_nonfinite(v) for v in value]
    if isinstance(value, tuple):
        return [_sanitize_nonfinite(v) for v in value]
    return value


def safe_json_dumps(payload: Any) -> str:
    """Serialize payload as compact strict RFC 8259 JSON without ever failing on NaN/Infinity."""
    try:
        return json.dumps(payload, separators=(",", ":"), ensure_ascii=True, allow_nan=False, default=str)
    except ValueError:
        return json.dumps(
            _sanitize_nonfinite(payload),
            separators=(",", ":"),
            ensure_ascii=True,
            allow_nan=False,
            default=str,
        )


def encode_sse_frame(event_type: str, payload: dict[str, Any]) -> bytes:
    return f"event: {event_type}\ndata: {safe_json_dumps(payload)}\n\n".encode()


def _bound_value(value: Any, budget: _Budget, depth: int = 0) -> Any:
    if value is None:
        return None if budget.consume(4) else _OMITTED
    if isinstance(value, bool):
        return value if budget.consume(4 if value else 5) else _OMITTED
    if isinstance(value, int):
        if value.bit_length() <= budget.remaining * 4:
            try:
                width = len(str(value))
            except ValueError:
                pass
            else:
                return value if budget.consume(width) else _OMITTED
        budget.truncated = True
        return _OMITTED
    if isinstance(value, float):
        if not math.isfinite(value):
            return None if budget.consume(4) else _OMITTED
        return value if budget.consume(len(repr(value))) else _OMITTED
    if not isinstance(value, str) and depth >= _MAX_RECURSION_DEPTH:
        budget.truncated = True
        value = "<max-depth>"
    if isinstance(value, str):
        if budget.remaining < 2:
            budget.truncated = True
            return _OMITTED
        limit = min(budget.remaining, _MAX_NESTED_STRING_BYTES) if depth else budget.remaining
        prefix, cost = _fit_string(value, limit)
        budget.remaining -= cost
        budget.truncated |= len(prefix) != len(value)
        return prefix

    if not isinstance(value, (dict, list, tuple)):
        return _bound_value(str(value), budget, depth)
    if budget.remaining < 2:
        budget.truncated = True
        return _OMITTED

    sub_limit = min(budget.remaining, _MAX_NESTED_COLLECTION_BYTES) if depth else budget.remaining
    sub = _Budget(sub_limit - 2)  # Opening and closing delimiter.
    if isinstance(value, dict):
        result: Any = {}
        for idx, (key, item) in enumerate(value.items()):
            ks = key if isinstance(key, str) else str(key)
            before = sub.remaining
            # Charge key quotes, colon and comma without scanning an oversized key.
            if idx >= _MAX_COLLECTION_ITEMS or len(ks) + 3 + bool(idx) > before:
                sub.truncated = True
                break
            if not sub.consume(_json_str_cost(ks) + 1 + bool(idx)):
                break
            bounded = _bound_value(item, sub, depth + 1)
            if bounded is _OMITTED:
                sub.remaining = before
                break
            result[ks] = bounded
    else:
        result = []
        for idx, item in enumerate(value):
            before = sub.remaining
            if idx >= _MAX_COLLECTION_ITEMS:
                sub.truncated = True
                break
            if not sub.consume(bool(idx)):
                break
            bounded = _bound_value(item, sub, depth + 1)
            if bounded is _OMITTED:
                sub.remaining = before
                break
            result.append(bounded)
    budget.remaining -= sub_limit - sub.remaining
    budget.truncated |= sub.truncated
    return result


def bound_payload(value: Any, max_bytes: int = _MAX_PAYLOAD_PREVIEW_BYTES) -> tuple[Any, bool]:
    """Return a strict-JSON-safe snapshot bounded to max_bytes in a single pass."""
    if max_bytes < 4:
        raise ValueError("JSON preview budget must fit null")
    budget = _Budget(max_bytes)
    bounded = _bound_value(value, budget)
    return (None if bounded is _OMITTED else bounded), budget.truncated


def extract_artifact_paths(result: Any, tool_name: str = "") -> list[str]:
    """Extract workspace artifact file paths reported by a tool result."""
    if not isinstance(result, dict):
        return []
    paths: list[str] = []
    seen: set[str] = set()
    for key in _ARTIFACT_RESULT_KEYS:
        val = result.get(key)
        if isinstance(val, str) and val and val not in seen:
            seen.add(val)
            paths.append(val)
    # Surface individual file paths from sandbox saved_outputs and binwalk unpacked manifests (bounded).
    # Why skip "files" for list_workspace_files: directory listings enumerate existing files rather than
    # producing new artifacts; stamping them as produced artifacts confuses the Live Feed trail.
    list_keys = ("saved_outputs",) if tool_name == "list_workspace_files" else ("saved_outputs", "files")
    for list_key in list_keys:
        items = result.get(list_key)
        if not isinstance(items, list):
            continue
        added = 0
        for item in islice(items, _MAX_COLLECTION_ITEMS):
            if added >= 16:
                break
            if isinstance(item, dict):
                rel = item.get("rel_path")
                if isinstance(rel, str) and rel and rel not in seen:
                    seen.add(rel)
                    paths.append(rel)
                    added += 1
    return paths


@dataclass
class ActiveOperation:
    op_id: str
    tool: str
    source: str  # "web-ui" | "mcp-client" | "system"
    adapter_group: str
    started_at: str
    started_monotonic: float
    summary: str
    arguments: Any = None
    arguments_truncated: bool = False
    session_id: str | None = None
    _activity_sink: _ActivitySink | None = field(default=None, repr=False, compare=False)

    def to_dict(self) -> dict[str, Any]:
        return {
            "op_id": self.op_id,
            "tool": self.tool,
            "source": self.source,
            "adapter_group": self.adapter_group,
            "started_at": self.started_at,
            "elapsed_ms": max(0, int((time.monotonic() - self.started_monotonic) * 1000)),
            "summary": self.summary,
            "arguments": self.arguments,
            "arguments_truncated": self.arguments_truncated,
            "session_id": self.session_id,
        }


@dataclass
class ActivityEntry:
    op_id: str
    tool: str
    source: str
    adapter_group: str
    started_at: str
    finished_at: str
    duration_ms: int
    ok: bool
    error_code: str | None = None
    error_message: str | None = None
    audit_id: str | None = None
    summary: str = ""
    arguments: Any = None
    arguments_truncated: bool = False
    result: Any = None
    result_truncated: bool = False
    artifact_paths: list[str] = field(default_factory=list)
    session_id: str | None = None

    def to_dict(self) -> dict[str, Any]:
        # Shallow dict avoids dataclasses.asdict()'s expensive recursive deepcopy on bounded snapshots
        return {
            "op_id": self.op_id,
            "tool": self.tool,
            "source": self.source,
            "adapter_group": self.adapter_group,
            "started_at": self.started_at,
            "finished_at": self.finished_at,
            "duration_ms": self.duration_ms,
            "ok": self.ok,
            "error_code": self.error_code,
            "error_message": self.error_message,
            "audit_id": self.audit_id,
            "summary": self.summary,
            "arguments": self.arguments,
            "arguments_truncated": self.arguments_truncated,
            "result": self.result,
            "result_truncated": self.result_truncated,
            "artifact_paths": list(self.artifact_paths),
            "session_id": self.session_id,
        }


_ActivitySink = Callable[[ActivityEntry], Awaitable[None]]


def summarize_arguments(tool: str, arguments: dict[str, Any]) -> str:
    """Create a short human-readable summary without leaking raw payloads."""
    if not arguments:
        return ""
    parts: list[str] = []
    for key in (
        "uri",
        "path",
        "path_a",
        "path_b",
        "baseline_path",
        "action_path",
        "program_id",
        "address_or_name",
        "address",
        "label",
        "name",
        "start_address",
        "pattern_hex",
        "query",
        "format",
        "tx_id",
        "service_id",
        "start_did",
        "end_did",
        "slave_id",
        "function_code",
        "device_alias_or_port",
        "baudrate",
        "can_bitrate",
        "spispeed",
        "chip_name",
        "mode",
        "action",
        "target_cfg",
        "target_mode",
        "output_filename",
        "image_path",
        "duration_sec",
    ):
        val = arguments.get(key)
        if isinstance(val, (str, bool, int, float)) and val != "":
            preview = val[:160] if isinstance(val, str) else str(val)[:160]
            parts.append(f"{key}={preview}")
            if len(parts) >= 3:
                break
    if not parts and tool == "send_can_frames":
        frames = arguments.get("frames")
        if isinstance(frames, list):
            parts.append(f"frames={len(frames)}")
    return ", ".join(parts)


@dataclass(slots=True)
class _McpSession:
    client_name: str
    client_version: str
    protocol_version: str
    connected_at: str
    last_seen_at: str
    call_count: int = 0
    forwarded_calls: int = 0

    request_ids: set[str | int] = field(default_factory=set)

    def to_dict(self, session_id: str) -> dict[str, Any]:
        return {
            "session_id": session_id,
            "client_name": self.client_name,
            "client_version": self.client_version,
            "connected_at": self.connected_at,
            "last_seen_at": self.last_seen_at,
            "call_count": self.call_count,
        }


class McpRequestConflict(Exception):
    """The request ID is already reserved by this session."""


class McpRequestCapacity(Exception):
    """No slot is available for another outstanding request."""


@dataclass(slots=True)
class McpRequest:
    """Keep an ID and admission slot until both the HTTP handler and upstream worker finish."""

    session_id: str
    _id: str | int
    _session: _McpSession
    _hub: EventHub
    _http_pending: bool = True
    _worker_pending: bool = False
    _forwarded: bool = False

    def own_worker(self, worker: asyncio.Task[Any], *, forwarded: bool) -> None:
        self._worker_pending = True
        if forwarded:
            self.mark_forwarded()
        worker.add_done_callback(self._worker_done)

    def mark_forwarded(self) -> None:
        self._forwarded = True
        self._session.forwarded_calls += 1

    def _worker_done(self, _worker: asyncio.Task[Any]) -> None:
        if self._forwarded:
            self._session.forwarded_calls -= 1
        self._worker_pending = False
        if not self._http_pending:
            self._hub._release_mcp_request(self._session, self._id)

    def finish_http(self) -> None:
        self._http_pending = False
        if not self._worker_pending:
            self._hub._release_mcp_request(self._session, self._id)


class EventSubscription:
    """Bounded stream inbox; None tells the consumer to reconnect for fresh state."""

    def __init__(self) -> None:
        self._frames: deque[bytes | None] = deque()
        self._ready = asyncio.Event()
        self._pending_bytes = 0
        self._closed_future: asyncio.Future[None] | None = None
        self.closed = False

    def full(self) -> bool:
        return len(self._frames) >= _MAX_SSE_PENDING_FRAMES

    def empty(self) -> bool:
        return not self._frames

    def offer(self, frame: bytes) -> None:
        pending = self._pending_bytes + len(frame)
        if pending > _MAX_SSE_PENDING_BYTES:
            self.close()
        else:
            self._frames.append(frame)
            self._ready.set()
            self._pending_bytes = pending

    async def get(self) -> bytes | None:
        while not self._frames:
            await self._ready.wait()
        return self.get_nowait()

    def get_nowait(self) -> bytes | None:
        if not self._frames:
            raise asyncio.QueueEmpty
        frame = self._frames.popleft()
        if frame is not None:
            self._pending_bytes -= len(frame)
        if not self._frames:
            self._ready.clear()
        return frame

    def when_closed(self) -> asyncio.Future[None]:
        if self._closed_future is None:
            self._closed_future = asyncio.get_running_loop().create_future()
            if self.closed:
                self._closed_future.set_result(None)
        return self._closed_future

    def close(self) -> None:
        if self.closed:
            return
        self.closed = True
        if self._closed_future is not None:
            self._closed_future.set_result(None)
        self._frames.clear()
        self._pending_bytes = 0
        self._frames.append(None)
        self._ready.set()


class EventHub:
    """Zero-backpressure fan-out SSE hub, active operation tracker, and MCP client registry."""

    def __init__(self, max_activity: int = 120) -> None:
        self._subscribers: set[EventSubscription] = set()
        self._active_ops: dict[str, ActiveOperation] = {}
        self._recent_activity: deque[ActivityEntry] = deque(maxlen=max_activity)
        self._mcp_sessions: OrderedDict[str, _McpSession] = OrderedDict()
        self._pending_mcp_requests = 0
        self._mcp_session_closed: Callable[[str], None] | None = None
        self._select_activity_sink: Callable[[], _ActivitySink | None] | None = None

    def set_activity_sink_selector(self, select: Callable[[], _ActivitySink | None] | None) -> None:
        self._select_activity_sink = select

    def hydrate_activity(self, entries: list[ActivityEntry]) -> None:
        """Seed in-memory recent activity (newest-first) from persisted journal without duplicating op_ids."""
        if not entries:
            return
        seen = {e.op_id for e in self._recent_activity}
        merged = list(self._recent_activity)
        for entry in entries:
            if entry.op_id not in seen:
                seen.add(entry.op_id)
                merged.append(entry)
        self._recent_activity.clear()
        maxlen = self._recent_activity.maxlen or 120
        self._recent_activity.extend(merged[:maxlen])

    def has_live_subscribers(self) -> bool:
        for queue in self._subscribers:
            if not queue.closed:
                return True
        return False

    def active_operations(self) -> list[dict[str, Any]]:
        return [op.to_dict() for op in reversed(self._active_ops.values())]

    def activity_snapshot(self) -> tuple[ActivityEntry, ...]:
        return tuple(self._recent_activity)

    def recent_activity(self) -> list[dict[str, Any]]:
        return [entry.to_dict() for entry in self._recent_activity]

    def mcp_session_protocol(self, session_id: str) -> str | None:
        session = self._mcp_sessions.get(session_id)
        return session.protocol_version if session is not None else None

    def mcp_sessions(self) -> list[dict[str, Any]]:
        return [session.to_dict(sid) for sid, session in reversed(self._mcp_sessions.items())]

    def wch_lock_active(self) -> bool:
        return any(op.adapter_group == "wch" for op in self._active_ops.values())

    def _publish_mcp_sessions(self) -> None:
        if self.has_live_subscribers():
            self.publish_nowait("mcp_sessions", {"mcp_sessions": self.mcp_sessions()})

    def set_mcp_session_closed_handler(self, handler: Callable[[str], None]) -> None:
        self._mcp_session_closed = handler

    def _remove_mcp_session(self, session_id: str) -> bool:
        if self._mcp_sessions.pop(session_id, None) is None:
            return False
        if self._mcp_session_closed is not None:
            self._mcp_session_closed(session_id)
        return True

    def register_mcp_session(
        self,
        *,
        client_name: str,
        client_version: str,
        protocol_version: str,
        pending_approval_sessions: Callable[[], set[str]] | None = None,
    ) -> str | None:
        if len(self._mcp_sessions) >= _MAX_MCP_SESSIONS:
            approvals = pending_approval_sessions() if pending_approval_sessions is not None else ()
            evict_id = None
            for sid, session in self._mcp_sessions.items():
                if session.forwarded_calls:
                    continue
                if sid not in approvals:
                    evict_id = sid
                    break
                if evict_id is None:
                    evict_id = sid
            if evict_id is None:
                return None  # Backpressure: never evict work already forwarded upstream.
            self._remove_mcp_session(evict_id)
        session_id = str(uuid.uuid4())
        now = datetime.now(UTC).isoformat()
        self._mcp_sessions[session_id] = _McpSession(client_name, client_version, protocol_version, now, now)
        self._publish_mcp_sessions()
        return session_id

    def admit_mcp_request(self, session_id: str, request_id: str | int, *, own_work: bool) -> McpRequest | None:
        session = self._mcp_sessions[session_id]
        if request_id in session.request_ids:
            raise McpRequestConflict
        if not own_work:
            # Synchronous RPCs cannot outlive this turn, but still cannot reuse a pending ID.
            return None
        if (
            len(session.request_ids) >= _MAX_MCP_PENDING_PER_SESSION
            or self._pending_mcp_requests >= _MAX_MCP_PENDING_REQUESTS
        ):
            raise McpRequestCapacity
        session.request_ids.add(request_id)
        self._pending_mcp_requests += 1
        return McpRequest(session_id, request_id, session, self)

    def _release_mcp_request(self, session: _McpSession, request_id: str | int) -> None:
        session.request_ids.remove(request_id)
        self._pending_mcp_requests -= 1

    def touch_mcp_session(self, session_id: str, *, increment_calls: bool = False) -> None:
        session = self._mcp_sessions[session_id]
        session.last_seen_at = datetime.now(UTC).isoformat()
        if increment_calls:
            session.call_count += 1
        self._mcp_sessions.move_to_end(session_id)
        self._publish_mcp_sessions()

    def unregister_mcp_session(self, session_id: str) -> None:
        if self._remove_mcp_session(session_id):
            self._publish_mcp_sessions()

    def publish_nowait(self, event_type: str, payload: dict[str, Any]) -> None:
        """Serialize the SSE frame once and fan out non-blockingly to all connected tabs."""
        if not self._subscribers:
            return
        frame: bytes | None = None
        for queue in self._subscribers:
            if queue.closed:
                continue
            if queue.full():
                # Losing a delta can strand stale audit, inventory, or operation state.
                queue.close()
                continue
            if frame is None:
                frame = encode_sse_frame(event_type, payload)
            queue.offer(frame)

    def start_op(
        self,
        tool: str,
        *,
        source: str,
        arguments: dict[str, Any] | None = None,
        session_id: str | None = None,
    ) -> ActiveOperation:
        bounded_args, args_truncated = bound_payload(arguments or {})
        op = ActiveOperation(
            op_id=str(uuid.uuid4()),
            tool=tool,
            source=source,
            adapter_group=TOOL_LOCK_GROUP.get(tool, "none"),
            started_at=datetime.now(UTC).isoformat(),
            started_monotonic=time.monotonic(),
            summary=summarize_arguments(tool, arguments or {}),
            arguments=bounded_args,
            arguments_truncated=args_truncated,
            session_id=session_id,
            _activity_sink=self._select_activity_sink() if self._select_activity_sink is not None else None,
        )
        self._active_ops[op.op_id] = op
        if self.has_live_subscribers():
            self.publish_nowait(
                "op_started", {"operation": op.to_dict(), "wch_lock_active": self.wch_lock_active()}
            )
        return op

    async def finish_op(
        self,
        op: ActiveOperation,
        *,
        ok: bool,
        error_code: str | None = None,
        error_message: str | None = None,
        audit_id: str | None = None,
        result: Any = None,
    ) -> ActivityEntry:
        duration_ms = max(0, int((time.monotonic() - op.started_monotonic) * 1000))
        bounded_result, result_truncated = bound_payload(result) if ok else (None, False)
        artifact_paths = extract_artifact_paths(result, op.tool) if ok else []
        entry = ActivityEntry(
            op_id=op.op_id,
            tool=op.tool,
            source=op.source,
            adapter_group=op.adapter_group,
            started_at=op.started_at,
            finished_at=datetime.now(UTC).isoformat(),
            duration_ms=duration_ms,
            ok=ok,
            error_code=error_code,
            error_message=_fit_string(error_message, _MAX_NESTED_STRING_BYTES)[0] if error_message else error_message,
            audit_id=audit_id,
            summary=op.summary,
            arguments=op.arguments,
            arguments_truncated=op.arguments_truncated,
            result=bounded_result,
            result_truncated=result_truncated,
            artifact_paths=artifact_paths,
            session_id=op.session_id,
        )
        self._active_ops.pop(op.op_id, None)
        self._recent_activity.appendleft(entry)
        if self.has_live_subscribers():
            self.publish_nowait(
                "op_finished", {"activity": entry.to_dict(), "wch_lock_active": self.wch_lock_active()}
            )
        if op._activity_sink is not None:
            await op._activity_sink(entry)
        return entry

    def subscribe(self) -> EventSubscription:
        """Register a subscriber before the caller awaits its initial status snapshot."""
        if len(self._subscribers) >= _MAX_SSE_SUBSCRIBERS:
            raise RuntimeError("Too many concurrent SSE streams")
        queue = EventSubscription()
        self._subscribers.add(queue)
        return queue

    def unsubscribe(self, queue: EventSubscription) -> None:
        self._subscribers.discard(queue)

    def close_streams(self) -> None:
        for queue in self._subscribers:
            queue.close()
