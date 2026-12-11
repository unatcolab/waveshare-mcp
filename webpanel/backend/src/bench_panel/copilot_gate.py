"""Immutable startup-configured Co-Pilot Approval Gate for destructive MCP agent calls.

Strictly a narrowing layer: cannot enable writes or bypass FastMCP's startup policy, cannot be
disabled from the browser, and rejects requests whose artifact or transport changes before dispatch.
FastMCP still checks the preview digest against the staged bytes before programming.
"""

from __future__ import annotations

import asyncio
import hashlib
import os
import re
import threading
import time
import uuid
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from datetime import UTC, datetime
from functools import partial
from pathlib import Path
from typing import Any, Literal, TypedDict

from .events import EventHub, bound_payload, summarize_arguments
from .workspace import (
    WorkspaceAccessError,
    _open_artifact_snapshot,
    _pread_exact,
    _require_current_workspace_file,
    pin_workspace_root,
)

DEFAULT_GATE_TIMEOUT_SEC = 60.0
MIN_GATE_TIMEOUT_SEC = 5.0
MAX_GATE_TIMEOUT_SEC = 300.0
_MAX_APPROVAL_CALLS = 32
_MAX_PREVIEW_HASH_BYTES = 16 * 1024 * 1024
_PREVIEW_CHUNK_BYTES = 256 * 1024
_TRANSPORT_CHECK_SEC = 0.25
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_ApprovalDecision = Literal["approved", "denied", "cancelled", "timeout"]
_RequestKey = tuple[str, str | int]

# Every write-capability tool in FastMCP (including spi_acquire and jtag_control)
GATED_WRITE_TOOLS: dict[str, str] = {
    "write_serial": "serial_tx",
    "modbus_rtu_poll": "serial_tx",
    "send_can_frames": "can_tx",
    "uds_request": "can_tx",
    "uds_sweep_dids": "can_tx",
    "dump_spi_flash_verified": "spi_acquire",
    "write_spi_flash_verified": "spi_program",
    "erase_spi_flash_chip": "spi_erase",
    "jtag_write_image": "jtag_program",
    "control_jtag_target": "jtag_control",
}


def required_capability_for_call(tool_name: str, arguments: dict[str, Any]) -> str | None:
    """Return the FastMCP write capability gated for this tool call, or None if read-only."""
    cap = GATED_WRITE_TOOLS.get(tool_name)
    if cap is not None:
        return cap
    if tool_name == "jtag_probe_and_dump":
        if arguments.get("mode") == "dump_memory" or bool(arguments.get("target_cfg")):
            return "jtag_control"
    return None


class _ImagePreview(TypedDict):
    ok: Literal[True]
    path: str
    size_bytes: int
    sha256: str
    head_hex: str


@dataclass(frozen=True, slots=True)
class _VerifiedImage:
    preview: _ImagePreview
    root_stat: os.stat_result
    image_stat: os.stat_result


def _compute_image_preview(
    workspace: Path, raw_image_path: str, stopped: threading.Event
) -> _VerifiedImage | None:
    """Read a workspace image safely (O_NOFOLLOW) to compute SHA-256 and head preview for human review."""
    if stopped.is_set():
        return None
    rel = raw_image_path
    if raw_image_path.startswith("/"):
        image_path = Path(raw_image_path)
        root = workspace.absolute()
        if not image_path.is_relative_to(root):
            root = workspace.resolve()
            if not image_path.is_relative_to(root):
                raise WorkspaceAccessError("image_path must name a file inside the workspace.")
        rel = image_path.relative_to(root).as_posix()
    else:
        if "\x00" in raw_image_path or "\\" in raw_image_path:
            raise WorkspaceAccessError("Path traversal is not permitted.")
        raw_parts = [p for p in raw_image_path.split("/") if p]
        if any(p == ".." for p in raw_parts):
            raise WorkspaceAccessError("Path traversal is not permitted.")
        norm_parts = [p for p in raw_parts if p != "."]
        if not norm_parts:
            raise WorkspaceAccessError("Path must name a file inside the workspace.")
        rel = "/".join(norm_parts)
    with _open_artifact_snapshot(workspace, rel) as snapshot:
        st = snapshot.stat
        if not 0 < st.st_size <= _MAX_PREVIEW_HASH_BYTES:
            raise WorkspaceAccessError(
                f"Image size ({st.st_size} B) outside 1..{_MAX_PREVIEW_HASH_BYTES} B programming bounds."
            )
        digest = hashlib.sha256()
        head = b""
        for offset in range(0, st.st_size, _PREVIEW_CHUNK_BYTES):
            if stopped.is_set():
                return None
            count = min(_PREVIEW_CHUNK_BYTES, st.st_size - offset)
            chunk = _pread_exact(snapshot.fd, count, offset, snapshot.path)
            if offset == 0:
                head = chunk[:64]
            digest.update(chunk)
        if stopped.is_set():
            return None
        snapshot.require_current()
        assert snapshot.root.fd is not None
        preview: _ImagePreview = {
            "ok": True,
            "path": snapshot.path,
            "size_bytes": st.st_size,
            "sha256": digest.hexdigest(),
            "head_hex": head.hex(" "),
        }
        return _VerifiedImage(preview, os.fstat(snapshot.root.fd), st)


def _recheck_image(workspace: Path, image: _VerifiedImage, stopped: threading.Event) -> _VerifiedImage | None:
    if stopped.is_set():
        return None
    with pin_workspace_root(workspace) as root:
        if root.fd is None or not os.path.samestat(os.fstat(root.fd), image.root_stat):
            raise WorkspaceAccessError("Workspace directory changed after the image preview")
        _require_current_workspace_file(root, image.preview["path"], image.image_stat)
        root.require_current()
    return image


@dataclass(slots=True)
class _ApprovalCall:
    cancelled: asyncio.Future[str]
    transport_invalid_reason: Callable[[], str | None] | None
    approval_id: str | None = None
    image_check: asyncio.Task[_VerifiedImage | None] | None = None
    image_stop: threading.Event | None = None

    def invalid_reason(self) -> str | None:
        if self.cancelled.done():
            return self.cancelled.result()
        return self.transport_invalid_reason() if self.transport_invalid_reason is not None else None


@dataclass(frozen=True, slots=True)
class ApprovalRejection:
    code: str
    message: str


@dataclass(frozen=True, slots=True)
class AuthorizedCall:
    arguments: dict[str, Any]
    begin_dispatch: Callable[[], Awaitable[ApprovalRejection | None]] | None = None


@dataclass
class PendingApproval:
    approval_id: str
    tool: str
    capability: str
    session_id: str
    created_at: str
    expires_at_monotonic: float
    timeout_sec: float
    summary: str
    arguments: Any
    arguments_truncated: bool
    image_preview: _ImagePreview | None
    call: _ApprovalCall = field(repr=False)
    future: asyncio.Future[tuple[_ApprovalDecision, str | None]] = field(repr=False)

    def to_dict(self) -> dict[str, Any]:
        remaining = max(0.0, round(self.expires_at_monotonic - time.monotonic(), 1))
        return {
            "approval_id": self.approval_id,
            "tool": self.tool,
            "capability": self.capability,
            "session_id": self.session_id,
            "created_at": self.created_at,
            "timeout_sec": self.timeout_sec,
            "remaining_sec": remaining,
            "summary": self.summary,
            "arguments": self.arguments,
            "arguments_truncated": self.arguments_truncated,
            "image_preview": self.image_preview,
        }


class CoPilotGate:
    """Pauses destructive /mcp tool calls for 1-click human Approve/Deny in the Web Panel."""

    def __init__(
        self,
        *,
        enabled: bool,
        workspace: Path,
        events: EventHub,
        timeout_sec: float = DEFAULT_GATE_TIMEOUT_SEC,
    ) -> None:
        self.enabled = bool(enabled)
        self.workspace = workspace
        self.events = events
        self.timeout_sec = float(min(max(timeout_sec, MIN_GATE_TIMEOUT_SEC), MAX_GATE_TIMEOUT_SEC))
        self._pending: dict[str, PendingApproval] = {}
        self._calls: dict[_RequestKey, _ApprovalCall] = {}

    def pending_list(self) -> list[dict[str, Any]]:
        return [item.to_dict() for item in self._pending.values()]

    def pending_session_ids(self) -> set[str]:
        return {
            session_id
            for (session_id, _), call in self._calls.items()
            if not call.cancelled.done() and (call.image_stop is None or not call.image_stop.is_set())
        }

    def _resolve(self, approval_id: str, decision: _ApprovalDecision, reason: str | None) -> None:
        entry = self._pending.pop(approval_id, None)
        if entry is None:
            return
        entry.future.set_result((decision, reason))
        self.events.publish_nowait(
            "approval_resolved",
            {"approval_id": approval_id, "tool": entry.tool, "decision": decision, "reason": reason},
        )

    def _expire(self, entry: PendingApproval) -> None:
        self._resolve(
            entry.approval_id,
            "timeout",
            f"Co-Pilot Gate timed out after {entry.timeout_sec:g}s waiting for approval of {entry.tool}.",
        )

    def decide(self, approval_id: str, *, approve: bool, reason: str | None = None) -> tuple[bool, str]:
        """Atomically resolve a still-valid approval (single-winner across browser tabs)."""
        entry = self._pending.get(approval_id)
        if entry is None:
            return False, "Approval request not found or already resolved."
        if time.monotonic() >= entry.expires_at_monotonic:
            self._expire(entry)
            return False, "Approval request expired."
        if (invalid := entry.call.invalid_reason()) is not None:
            self._resolve(approval_id, "cancelled", invalid)
            return False, invalid
        clean_reason = (reason or "").strip()[:256] or None
        decision = "approved" if approve else "denied"
        self._resolve(approval_id, decision, clean_reason)
        return True, decision

    def _cancel(self, call: _ApprovalCall, reason: str) -> None:
        if not call.cancelled.done():
            call.cancelled.set_result(reason)
            if call.image_stop is not None:
                call.image_stop.set()
            if call.approval_id is not None:
                self._resolve(call.approval_id, "cancelled", reason)

    async def _watch_disconnect(self, call: _ApprovalCall, wait_disconnected: Callable[[], Awaitable[None]]) -> None:
        await wait_disconnected()
        self._cancel(call, "MCP client disconnected before forwarding.")

    def cancel_request(self, session_id: str, request_id: int | str) -> None:
        call = self._calls.get((session_id, request_id))
        if call is not None:
            self._cancel(call, "MCP client cancelled the request before forwarding.")

    def cancel_session(self, session_id: str) -> None:
        for (owner, _), call in self._calls.items():
            if session_id == owner:
                self._cancel(call, "MCP session closed before forwarding.")

    def cancel_all(self, reason: str = "Bench panel shutting down") -> None:
        for call in self._calls.values():
            self._cancel(call, reason)

    def _retire(self, key: _RequestKey, image_check: asyncio.Task[_VerifiedImage | None] | None) -> None:
        del self._calls[key]
        if image_check is not None and not image_check.cancelled():
            image_check.exception()

    @asynccontextmanager
    async def authorize(
        self,
        *,
        tool_name: str,
        arguments: dict[str, Any],
        session_id: str,
        request_id: int | str,
        wait_disconnected: Callable[[], Awaitable[None]] | None = None,
        invalid_reason: Callable[[], str | None] | None = None,
    ) -> AsyncIterator[AuthorizedCall | ApprovalRejection]:
        """Keep an approved request cancellable until its upstream worker takes ownership."""
        capability = required_capability_for_call(tool_name, arguments) if self.enabled else None
        if capability is None:
            yield AuthorizedCall(arguments)
            return

        key = (session_id, request_id)
        if key in self._calls:
            yield ApprovalRejection("tool_input_error", "An approval is already in progress for this request ID.")
            return
        if len(self._calls) >= _MAX_APPROVAL_CALLS:
            yield ApprovalRejection(
                "approval_queue_full", "Co-Pilot approval capacity is full; retry when an earlier request finishes.",
            )
            return

        call = _ApprovalCall(asyncio.get_running_loop().create_future(), invalid_reason)
        self._calls[key] = call
        disconnect = (
            asyncio.create_task(self._watch_disconnect(call, wait_disconnected))
            if wait_disconnected is not None
            else None
        )
        dispatched = False

        async def begin_dispatch(image: _VerifiedImage | None) -> ApprovalRejection | None:
            nonlocal dispatched
            if (invalid := call.invalid_reason()) is not None:
                return ApprovalRejection("approval_cancelled", invalid)
            if image is not None:
                checked = await self._check_image(call, partial(_recheck_image, self.workspace, image))
                if isinstance(checked, ApprovalRejection):
                    return checked
            if disconnect is not None and disconnect.done():
                disconnect.result()
            # No await separates this handoff from entering the upstream call.
            dispatched = True
            self._retire(key, call.image_check)
            if disconnect is not None:
                disconnect.cancel()
            return None

        try:
            result = await self._await_admitted(call, tool_name, capability, arguments, session_id)
            if isinstance(result, ApprovalRejection):
                yield result
            else:
                forwarded, image = result
                yield AuthorizedCall(forwarded, partial(begin_dispatch, image))
        finally:
            if not dispatched:
                self._cancel(call, "Request ended before forwarding.")
                image_check = call.image_check
                if image_check is not None and not image_check.done():
                    # Keep admission charged until the uninterruptible file check exits.
                    image_check.add_done_callback(lambda done: self._retire(key, done))
                else:
                    self._retire(key, image_check)
                if disconnect is not None and not disconnect.done():
                    disconnect.cancel()
            if disconnect is not None:
                if not disconnect.done():
                    await asyncio.wait((disconnect,))
                if not disconnect.cancelled():
                    disconnect.result()

    @staticmethod
    async def _check_image(
        call: _ApprovalCall, check: Callable[[threading.Event], _VerifiedImage | None],
    ) -> _VerifiedImage | ApprovalRejection:
        call.image_stop = stopped = threading.Event()
        if (invalid := call.invalid_reason()) is not None:
            return ApprovalRejection("approval_cancelled", invalid)
        call.image_check = worker = asyncio.create_task(asyncio.to_thread(check, stopped))
        wait_for = (worker, call.cancelled)
        while True:
            await asyncio.wait(
                wait_for,
                timeout=_TRANSPORT_CHECK_SEC if call.transport_invalid_reason is not None else None,
                return_when=asyncio.FIRST_COMPLETED,
            )
            if (invalid := call.invalid_reason()) is not None:
                stopped.set()
                return ApprovalRejection("approval_cancelled", invalid)
            if worker.done():
                break
        try:
            result = worker.result()
        except (WorkspaceAccessError, OSError) as exc:
            return ApprovalRejection("verification_failed", f"Could not verify image: {exc}")
        assert result is not None  # A stopped check belongs to a cancelled call.
        return result

    async def _await_admitted(
        self,
        call: _ApprovalCall,
        tool_name: str,
        capability: str,
        arguments: dict[str, Any],
        session_id: str,
    ) -> tuple[dict[str, Any], _VerifiedImage | None] | ApprovalRejection:
        if (invalid := call.invalid_reason()) is not None:
            return ApprovalRejection("approval_cancelled", invalid)
        forwarded = dict(arguments)
        image: _VerifiedImage | None = None
        if tool_name in ("write_spi_flash_verified", "jtag_write_image"):
            raw_img = arguments.get("image_path")
            if not isinstance(raw_img, str) or not raw_img.strip():
                return ApprovalRejection("tool_input_error", "image_path must be a non-empty workspace file path.")
            supplied_sha = arguments.get("expected_sha256")
            if supplied_sha is not None and (
                not isinstance(supplied_sha, str) or _SHA256_RE.fullmatch(supplied_sha) is None
            ):
                return ApprovalRejection("tool_input_error", "expected_sha256 must be 64 lowercase hex characters")
            checked = await self._check_image(call, partial(_compute_image_preview, self.workspace, raw_img))
            if isinstance(checked, ApprovalRejection):
                return checked
            image = checked
            preview_sha = image.preview["sha256"]
            if supplied_sha is not None and supplied_sha != preview_sha:
                return ApprovalRejection(
                    "verification_failed",
                    f"Co-Pilot Gate preview SHA-256 ({preview_sha}) does not match caller expected_sha256.",
                )
            forwarded["expected_sha256"] = preview_sha

        bounded_args, args_trunc = bound_payload(forwarded)
        loop = asyncio.get_running_loop()
        fut: asyncio.Future[tuple[_ApprovalDecision, str | None]] = loop.create_future()
        approval_id = str(uuid.uuid4())
        entry = PendingApproval(
            approval_id=approval_id,
            tool=tool_name,
            capability=capability,
            session_id=session_id,
            created_at=datetime.now(UTC).isoformat(),
            expires_at_monotonic=time.monotonic() + self.timeout_sec,
            timeout_sec=self.timeout_sec,
            summary=summarize_arguments(tool_name, forwarded),
            arguments=bounded_args,
            arguments_truncated=args_trunc,
            image_preview=image.preview if image is not None else None,
            call=call,
            future=fut,
        )
        call.approval_id = approval_id
        self._pending[approval_id] = entry
        self.events.publish_nowait("approval_requested", {"approval": entry.to_dict()})

        try:
            while not fut.done():
                remaining = entry.expires_at_monotonic - time.monotonic()
                if remaining <= 0:
                    self._expire(entry)
                    break
                if (invalid := call.invalid_reason()) is not None:
                    self._resolve(approval_id, "cancelled", invalid)
                    break
                sleep = min(_TRANSPORT_CHECK_SEC, remaining) if call.transport_invalid_reason is not None else remaining
                await asyncio.wait((fut,), timeout=sleep)

            decision, reason = fut.result()
            if decision == "approved":
                return forwarded, image
            if decision == "denied":
                msg = f"Operator denied {tool_name} in Co-Pilot Gate" + (f": {reason}" if reason else ".")
                return ApprovalRejection("approval_denied", msg)
            assert reason is not None
            return ApprovalRejection(f"approval_{decision}", reason)
        finally:
            self._resolve(approval_id, "cancelled", "Request ended before approval.")
