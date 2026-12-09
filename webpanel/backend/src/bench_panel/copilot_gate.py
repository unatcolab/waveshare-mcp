"""Immutable startup-configured Co-Pilot Approval Gate for destructive MCP agent calls.

Strictly a narrowing layer: cannot enable writes or bypass FastMCP's startup policy, cannot be
disabled from the browser, binds image previews to FastMCP's expected_sha256 to eliminate TOCTOU,
and auto-cancels pending requests immediately if the MCP HTTP client disconnects or times out.
"""

from __future__ import annotations

import asyncio
import hashlib
import os
import re
import time
import uuid
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from .events import EventHub, bound_payload, summarize_arguments
from .workspace import WorkspaceAccessError, open_workspace_file_ro

DEFAULT_GATE_TIMEOUT_SEC = 60.0
MIN_GATE_TIMEOUT_SEC = 5.0
MAX_GATE_TIMEOUT_SEC = 300.0
_MAX_PENDING_APPROVALS = 32
_MAX_PREVIEW_HASH_BYTES = 16 * 1024 * 1024
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")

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


def _compute_image_preview(workspace: Path, raw_image_path: str) -> dict[str, Any]:
    """Read a workspace image safely (O_NOFOLLOW) to compute SHA-256 and head preview for human review."""
    try:
        rel = raw_image_path
        for prefix in (
            str(workspace.absolute()).rstrip("/") + "/",
            str(workspace.resolve()).rstrip("/") + "/",
        ):
            if raw_image_path.startswith(prefix):
                rel = raw_image_path[len(prefix) :]
                break
        fd, st, clean_rel = open_workspace_file_ro(workspace, rel)
    except WorkspaceAccessError as exc:
        return {"ok": False, "error": exc.message}

    try:
        if st.st_size <= 0 or st.st_size > _MAX_PREVIEW_HASH_BYTES:
            return {
                "ok": False,
                "path": clean_rel,
                "size_bytes": st.st_size,
                "error": f"Image size ({st.st_size} B) outside 1..{_MAX_PREVIEW_HASH_BYTES} B programming bounds",
            }
        digest = hashlib.sha256()
        head = b""
        remaining = st.st_size
        while remaining > 0:
            chunk = os.read(fd, min(65536, remaining))
            if not chunk:
                return {"ok": False, "path": clean_rel, "error": "Image shortened while hashing preview"}
            if not head:
                head = chunk[:64]
            digest.update(chunk)
            remaining -= len(chunk)
        return {
            "ok": True,
            "path": clean_rel,
            "size_bytes": st.st_size,
            "sha256": digest.hexdigest(),
            "head_hex": head.hex(" "),
        }
    except OSError as exc:
        return {"ok": False, "error": str(exc)}
    finally:
        os.close(fd)


@dataclass
class PendingApproval:
    approval_id: str
    tool: str
    capability: str
    session_id: str | None
    created_at: str
    expires_at_monotonic: float
    timeout_sec: float
    summary: str
    arguments: Any
    arguments_truncated: bool
    image_preview: dict[str, Any] | None
    future: asyncio.Future[tuple[bool, str | None]] = field(repr=False)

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

    def pending_list(self) -> list[dict[str, Any]]:
        return [item.to_dict() for item in self._pending.values()]

    def decide(self, approval_id: str, *, approve: bool, reason: str | None = None) -> tuple[bool, str]:
        """Atomically resolve a pending approval (single-winner across concurrent browser tabs)."""
        entry = self._pending.pop(approval_id, None)
        if entry is None:
            return False, "Approval request not found or already resolved."
        if entry.future.done():
            return False, "Approval request already resolved."
        clean_reason = (reason or "").strip()[:256] or None
        entry.future.set_result((bool(approve), clean_reason))
        self.events.publish_nowait(
            "approval_resolved",
            {
                "approval_id": approval_id,
                "tool": entry.tool,
                "decision": "approved" if approve else "denied",
                "reason": clean_reason,
            },
        )
        return True, "approved" if approve else "denied"

    def cancel_all(self, reason: str = "Bench panel shutting down") -> None:
        for approval_id in list(self._pending.keys()):
            entry = self._pending.pop(approval_id, None)
            if entry is not None and not entry.future.done():
                entry.future.set_result((False, reason))
                self.events.publish_nowait(
                    "approval_resolved",
                    {
                        "approval_id": approval_id,
                        "tool": entry.tool,
                        "decision": "cancelled",
                        "reason": reason,
                    },
                )

    async def await_approval(
        self,
        *,
        tool_name: str,
        arguments: dict[str, Any],
        session_id: str | None,
        is_disconnected: Callable[[], Awaitable[bool]] | None = None,
    ) -> tuple[bool, dict[str, Any], str | None, str | None]:
        """Gate a destructive /mcp call.

        Returns ``(approved, forwarded_arguments, error_code, error_message)``.
        """
        if not self.enabled:
            return True, arguments, None, None

        capability = required_capability_for_call(tool_name, arguments)
        if capability is None:
            return True, arguments, None, None

        if len(self._pending) >= _MAX_PENDING_APPROVALS:
            return (
                False,
                arguments,
                "approval_queue_full",
                "Too many pending Co-Pilot approval requests; resolve existing prompts first.",
            )

        forwarded = dict(arguments)
        image_preview: dict[str, Any] | None = None
        if tool_name in ("write_spi_flash_verified", "jtag_write_image"):
            raw_img = arguments.get("image_path")
            if isinstance(raw_img, str) and raw_img.strip():
                image_preview = await asyncio.to_thread(_compute_image_preview, self.workspace, raw_img.strip())
                if image_preview.get("ok") and isinstance(image_preview.get("sha256"), str):
                    preview_sha = image_preview["sha256"]
                    supplied_sha = arguments.get("expected_sha256")
                    if supplied_sha is not None:
                        if not isinstance(supplied_sha, str) or _SHA256_RE.fullmatch(supplied_sha) is None:
                            return (
                                False,
                                arguments,
                                "tool_input_error",
                                "expected_sha256 must be 64 lowercase hex characters",
                            )
                        if supplied_sha != preview_sha:
                            return (
                                False,
                                arguments,
                                "verification_failed",
                                f"Co-Pilot Gate preview SHA-256 ({preview_sha}) does not match caller expected_sha256.",
                            )
                    # Bind approved preview hash into FastMCP staging to prevent TOCTOU swaps.
                    forwarded["expected_sha256"] = preview_sha

        bounded_args, args_trunc = bound_payload(forwarded)
        loop = asyncio.get_running_loop()
        fut: asyncio.Future[tuple[bool, str | None]] = loop.create_future()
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
            image_preview=image_preview,
            future=fut,
        )
        self._pending[approval_id] = entry
        self.events.publish_nowait("approval_requested", {"approval": entry.to_dict()})

        try:
            deadline = entry.expires_at_monotonic
            while not fut.done():
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    self._pending.pop(approval_id, None)
                    self.events.publish_nowait(
                        "approval_resolved",
                        {
                            "approval_id": approval_id,
                            "tool": tool_name,
                            "decision": "timeout",
                            "reason": f"Timed out after {self.timeout_sec:g}s",
                        },
                    )
                    return (
                        False,
                        arguments,
                        "approval_timeout",
                        f"Co-Pilot Gate timed out after {self.timeout_sec:g}s waiting for approval of {tool_name}.",
                    )
                if is_disconnected is not None and await is_disconnected():
                    self._pending.pop(approval_id, None)
                    self.events.publish_nowait(
                        "approval_resolved",
                        {
                            "approval_id": approval_id,
                            "tool": tool_name,
                            "decision": "cancelled",
                            "reason": "MCP client disconnected before approval",
                        },
                    )
                    return (
                        False,
                        arguments,
                        "approval_cancelled",
                        "MCP client disconnected before human approval.",
                    )
                try:
                    await asyncio.wait_for(asyncio.shield(fut), timeout=min(0.25, remaining))
                except TimeoutError:
                    continue

            approved, reason = fut.result()
            if approved:
                return True, forwarded, None, None
            msg = f"Operator denied {tool_name} in Co-Pilot Gate" + (f": {reason}" if reason else ".")
            return False, arguments, "approval_denied", msg
        except asyncio.CancelledError:
            if self._pending.pop(approval_id, None) is not None:
                self.events.publish_nowait(
                    "approval_resolved",
                    {
                        "approval_id": approval_id,
                        "tool": tool_name,
                        "decision": "cancelled",
                        "reason": "Request cancelled before approval",
                    },
                )
            raise
