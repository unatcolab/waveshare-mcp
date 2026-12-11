"""Panel-owned persistent activity journal and 1-click Markdown lab report generator.

Stored under workspace/.panel/activity_journal.jsonl (0700 dir, 0600 file, O_NOFOLLOW) —
separate from the FastMCP write ledger and excluded from the panel's artifact APIs.
"""

from __future__ import annotations

import asyncio
import errno
import fcntl
import logging
import os
import stat
import time
from collections.abc import AsyncIterator, Awaitable, Callable, Iterable, Iterator
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, asynccontextmanager, contextmanager, suppress
from dataclasses import dataclass
from datetime import UTC, datetime
from itertools import chain
from pathlib import Path
from typing import Any

from anyio import CancelScope

from .events import ActivityEntry, safe_json_dumps
from .wire_json import SURROGATE_RE, decode_wire_json
from .workspace import WorkspaceAccessError, WorkspaceRoot, _pread_exact, open_workspace_root

logger = logging.getLogger("bench_panel.session_journal")

PANEL_STATE_DIR_NAME = ".panel"
JOURNAL_FILENAME = "activity_journal.jsonl"
JOURNAL_ROTATED_FILENAME = "activity_journal.1.jsonl"
_JOURNAL_NEXT_FILENAME = ".activity_journal.next"
MAX_JOURNAL_BYTES = 8 * 1024 * 1024  # 8 MiB active + 1 rotated backup = 16 MiB cap
_MAX_JOURNAL_LINE_BYTES = 64 * 1024
_MAX_PENDING_JOURNAL_WRITES = 256
_FLOCK_TIMEOUT_SEC = 5.0
_SHUTDOWN_DRAIN_TIMEOUT_SEC = 5.0


def _acquire_flock(fd: int, operation: int, timeout: float = _FLOCK_TIMEOUT_SEC) -> None:
    """Acquire an advisory flock within a bounded deadline so external lock holders cannot wedge shutdown."""
    deadline = time.monotonic() + timeout
    pause = 0.002
    while True:
        try:
            fcntl.flock(fd, operation | fcntl.LOCK_NB)
            return
        except BlockingIOError:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise BlockingIOError(errno.EAGAIN, "Timed out waiting for panel activity journal lock") from None
            time.sleep(min(pause, remaining))
            pause = min(pause * 2, 0.05)
_DIR_FLAGS = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
_FILE_FLAGS = os.O_NOFOLLOW | os.O_NONBLOCK


@dataclass(frozen=True, slots=True)
class _JournalDirs:
    workspace: Path
    ws_fd: int
    panel_fd: int
    ws_info: os.stat_result
    panel_info: os.stat_result

    def require_current(self, *, check_workspace: bool = True) -> None:
        current = os.stat(PANEL_STATE_DIR_NAME, dir_fd=self.ws_fd, follow_symlinks=False)
        if (
            current.st_uid != os.geteuid()
            or current.st_mode & 0o077
            or not os.path.samestat(current, self.panel_info)
            or (check_workspace and not os.path.samestat(self.workspace.lstat(), self.ws_info))
        ):
            raise OSError(errno.ESTALE, "activity journal directory changed")


@contextmanager
def _open_panel_dirs(
    workspace: Path, *, create: bool, root: WorkspaceRoot | None = None
) -> Iterator[_JournalDirs | None]:
    ws_fd = dir_fd = None
    try:
        try:
            ws_fd = open_workspace_root(workspace, root)
            try:
                dir_fd = os.open(PANEL_STATE_DIR_NAME, _DIR_FLAGS, dir_fd=ws_fd)
            except FileNotFoundError:
                if not create:
                    raise
                with suppress(FileExistsError):
                    os.mkdir(PANEL_STATE_DIR_NAME, 0o700, dir_fd=ws_fd)
                dir_fd = os.open(PANEL_STATE_DIR_NAME, _DIR_FLAGS, dir_fd=ws_fd)
            st = os.fstat(dir_fd)
            if st.st_uid != os.geteuid() or st.st_mode & 0o077:
                raise PermissionError("activity journal directory is not private")
            dirs = _JournalDirs(workspace, ws_fd, dir_fd, os.fstat(ws_fd), st)
        except OSError:
            yield None
            return
        yield dirs
    finally:
        if dir_fd is not None:
            os.close(dir_fd)
        if ws_fd is not None:
            os.close(ws_fd)


def _entry_from_dict(raw: dict[str, Any]) -> ActivityEntry | None:
    if not all(
        isinstance(raw.get(key), str)
        for key in ("op_id", "tool", "source", "adapter_group", "started_at", "finished_at")
    ):
        return None
    dur = raw.get("duration_ms")
    ok = raw.get("ok")
    if type(dur) is not int or dur < 0 or type(ok) is not bool:
        return None
    artifacts_raw = raw.get("artifact_paths")
    artifacts = [str(p) for p in artifacts_raw if isinstance(p, str)] if isinstance(artifacts_raw, list) else []
    return ActivityEntry(
        op_id=raw["op_id"],
        tool=raw["tool"],
        source=raw["source"],
        adapter_group=raw["adapter_group"],
        started_at=raw["started_at"],
        finished_at=raw["finished_at"],
        duration_ms=dur,
        ok=ok,
        error_code=str(raw["error_code"]) if isinstance(raw.get("error_code"), str) else None,
        error_message=str(raw["error_message"]) if isinstance(raw.get("error_message"), str) else None,
        audit_id=str(raw["audit_id"]) if isinstance(raw.get("audit_id"), str) else None,
        summary=str(raw.get("summary") or ""),
        arguments=raw.get("arguments"),
        arguments_truncated=raw.get("arguments_truncated") is True,
        result=raw.get("result"),
        result_truncated=raw.get("result_truncated") is True,
        artifact_paths=artifacts,
        session_id=str(raw["session_id"]) if isinstance(raw.get("session_id"), str) else None,
    )


def _decode_entry(line: bytes) -> ActivityEntry | None:
    try:
        parsed = decode_wire_json(line)
    except (ValueError, RecursionError):
        return None
    return _entry_from_dict(parsed) if isinstance(parsed, dict) else None


def _journal_stat(fd: int) -> os.stat_result:
    st = os.fstat(fd)
    if not stat.S_ISREG(st.st_mode) or st.st_uid != os.geteuid() or st.st_nlink != 1:
        raise OSError(errno.EPERM, "journal entry is not a private regular file")
    return st


def _require_journal_entry(dir_fd: int, name: str, expected: os.stat_result, size: int) -> None:
    current = os.stat(name, dir_fd=dir_fd, follow_symlinks=False)
    if (
        not os.path.samestat(current, expected)
        or current.st_nlink != 1
        or current.st_mode & 0o077
        or current.st_uid != os.geteuid()
        or current.st_size != size
    ):
        raise OSError(errno.ESTALE, "activity journal file changed")


def _read_journal_bytes(fd: int, count: int, offset: int) -> bytes:
    try:
        return _pread_exact(fd, count, offset, JOURNAL_FILENAME)
    except WorkspaceAccessError as exc:
        raise OSError(errno.ESTALE, "activity journal shrank during read") from exc


def _complete_journal_size(fd: int, size: int, *, lower: int = 0) -> int:
    """Find the last committed line boundary without including a crash-truncated tail."""
    if not size:
        return 0
    if _read_journal_bytes(fd, 1, size - 1) == b"\n":
        return size
    end = size
    while end > lower:
        start = max(lower, end - _MAX_JOURNAL_LINE_BYTES)
        data = _read_journal_bytes(fd, end - start, start)
        if (newline := data.rfind(b"\n")) >= 0:
            return start + newline + 1
        end = start
    return 0


def _write_entry(fd: int, line: bytes, size: int) -> None:
    offset = 0
    try:
        while offset < len(line):
            written = os.write(fd, memoryview(line)[offset:] if offset else line)
            if written <= 0:
                raise OSError(errno.EIO, "short write to panel journal")
            offset += written
    except OSError:
        if offset:
            # If rollback also fails, the next append repairs this incomplete line.
            with suppress(OSError):
                os.ftruncate(fd, size)
        raise


class ActivityJournal:
    """Thread-safe append-only JSONL journal under workspace/.panel/ with bounded rotation."""

    def __init__(
        self,
        workspace: Path,
        *,
        max_bytes: int = MAX_JOURNAL_BYTES,
    ) -> None:
        self.workspace = workspace
        self._max_bytes = max(4096, int(max_bytes))

    def _read_file_entries(self, fd: int, end: int) -> Iterator[ActivityEntry]:
        """Read newest complete entries first, without scanning beyond the captured size."""
        lower = max(0, end - self._max_bytes)
        end -= 1  # The snapshot ends at a complete line's newline.
        suffix: bytes | None = b""
        while end > lower:
            start = max(lower, end - _MAX_JOURNAL_LINE_BYTES)
            data = _read_journal_bytes(fd, end - start, start)
            right = len(data)
            while (newline := data.rfind(b"\n", 0, right)) >= 0:
                if suffix is not None and right - newline + len(suffix) <= _MAX_JOURNAL_LINE_BYTES:
                    if (entry := _decode_entry(data[newline + 1 : right] + suffix)) is not None:
                        yield entry
                suffix = b""
                right = newline
            if suffix is not None:
                suffix = data[:right] + suffix if right + len(suffix) < _MAX_JOURNAL_LINE_BYTES else None
            end = start
        if suffix and (not lower or _read_journal_bytes(fd, 1, lower - 1) == b"\n"):
            if (entry := _decode_entry(suffix)) is not None:
                yield entry

    def load_recent(self, limit: int = 120, *, root: WorkspaceRoot | None = None) -> list[ActivityEntry]:
        """Pin both journal generations under the directory lock; parse after releasing it."""
        limit = max(1, min(int(limit), 2000))
        with _open_panel_dirs(self.workspace, create=False, root=root) as dirs, ExitStack() as files:
            if dirs is None:
                return []
            dir_fd = dirs.panel_fd
            # A report already owns the workspace descriptor and checks that binding at publication.
            check_workspace = root is None
            snapshots: list[tuple[int, int]] = []
            try:
                _acquire_flock(dir_fd, fcntl.LOCK_SH)
                try:
                    dirs.require_current(check_workspace=check_workspace)
                    for filename in (JOURNAL_FILENAME, JOURNAL_ROTATED_FILENAME):
                        try:
                            fd = os.open(filename, os.O_RDONLY | _FILE_FLAGS, dir_fd=dir_fd)
                        except OSError:
                            continue
                        files.callback(os.close, fd)
                        try:
                            st = _journal_stat(fd)
                            if not st.st_mode & 0o077:
                                end = _complete_journal_size(fd, st.st_size, lower=max(0, st.st_size - self._max_bytes))
                                if end:
                                    snapshots.append((fd, end))
                        except OSError:
                            continue
                finally:
                    fcntl.flock(dir_fd, fcntl.LOCK_UN)

                entries: list[ActivityEntry] = []
                seen: set[str] = set()
                for entry in chain.from_iterable(self._read_file_entries(fd, end) for fd, end in snapshots):
                    if entry.op_id not in seen:
                        seen.add(entry.op_id)
                        entries.append(entry)
                        if len(entries) == limit:
                            break
                dirs.require_current(check_workspace=check_workspace)
                return entries
            except OSError as exc:
                logger.warning("Failed taking a panel activity journal snapshot: %s", exc)
                return []

    @asynccontextmanager
    async def ordered_writer(self) -> AsyncIterator[Callable[[ActivityEntry], Awaitable[None]]]:
        """Submit in completion order to one worker and drain accepted writes on exit."""
        executor: ThreadPoolExecutor | None = None
        accepting = True
        queued = 0
        warned = False
        loop = asyncio.get_running_loop()

        def persist(entry: ActivityEntry) -> None:
            try:
                self.append(entry)
            except Exception:
                logger.exception("Unexpected error persisting panel activity")

        def settled(_pending: asyncio.Future[None]) -> None:
            nonlocal queued, warned
            queued -= 1
            if not queued:
                warned = False

        async def submit(entry: ActivityEntry) -> None:
            nonlocal executor, queued, warned
            if not accepting:
                return
            if queued >= _MAX_PENDING_JOURNAL_WRITES:
                if not warned:
                    logger.warning("Activity journal backlog is full; dropping new journal entries until it drains")
                    warned = True
                return
            if executor is None:
                executor = ThreadPoolExecutor(max_workers=1, thread_name_prefix="panel-journal")
            pending = loop.run_in_executor(executor, persist, entry)
            queued += 1
            pending.add_done_callback(settled)
            task = asyncio.current_task()
            # Submit cancellation records too, but don't hold a closing transport on disk I/O.
            if task is not None and not task.cancelling():
                await asyncio.shield(pending)

        try:
            yield submit
        finally:
            accepting = False
            if executor is not None:
                shutdown_fut = loop.run_in_executor(None, executor.shutdown)
                deadline = loop.time() + _SHUTDOWN_DRAIN_TIMEOUT_SEC
                cancelled = False
                with CancelScope(shield=True):
                    while not shutdown_fut.done():
                        remaining = deadline - loop.time()
                        if remaining <= 0:
                            break
                        try:
                            await asyncio.wait((shutdown_fut,), timeout=remaining)
                        except asyncio.CancelledError:
                            cancelled = True
                if not shutdown_fut.done():
                    logger.warning(
                        "Panel activity journal writer did not drain within %.1fs; abandoning pending writes",
                        _SHUTDOWN_DRAIN_TIMEOUT_SEC,
                    )
                    executor.shutdown(wait=False, cancel_futures=True)
                elif not shutdown_fut.cancelled():
                    shutdown_fut.exception()
                if cancelled:
                    raise asyncio.CancelledError

    def append(self, entry: ActivityEntry) -> bool:
        """Append one completed activity record to the private journal."""
        line = (safe_json_dumps(entry.to_dict()) + "\n").encode("utf-8")
        if len(line) > min(_MAX_JOURNAL_LINE_BYTES, self._max_bytes):
            return False

        with _open_panel_dirs(self.workspace, create=True) as dirs:
            if dirs is None:
                return False
            try:
                _acquire_flock(dirs.panel_fd, fcntl.LOCK_EX)
                dirs.require_current()
                self._append_locked(dirs, line)
                dirs.require_current()
                return True
            except OSError as exc:
                logger.warning("Failed persisting panel activity journal entry: %s", exc)
                return False

    def _append_locked(self, dirs: _JournalDirs, line: bytes) -> None:
        dir_fd = dirs.panel_fd
        flags = os.O_RDWR | os.O_APPEND | os.O_CREAT | _FILE_FLAGS
        fd = os.open(JOURNAL_FILENAME, flags, 0o600, dir_fd=dir_fd)
        try:
            st = _journal_stat(fd)
            if stat.S_IMODE(st.st_mode) != 0o600:
                os.fchmod(fd, 0o600)
            size = st.st_size
            if size <= self._max_bytes:
                size = _complete_journal_size(fd, size)
            dirs.require_current()
            _require_journal_entry(dir_fd, JOURNAL_FILENAME, st, st.st_size)
            if size != st.st_size:
                os.ftruncate(fd, size)
            if size + len(line) <= self._max_bytes:
                _write_entry(fd, line, size)
                _require_journal_entry(dir_fd, JOURNAL_FILENAME, st, size + len(line))
            else:
                self._rotate_locked(dirs, flags, st, size, line)
        finally:
            os.close(fd)

    @staticmethod
    def _rotate_locked(dirs: _JournalDirs, flags: int, active: os.stat_result, size: int, line: bytes) -> None:
        dir_fd = dirs.panel_fd
        # Only one writer owns the directory lock. A leftover staging file was never published.
        with suppress(FileNotFoundError):
            os.unlink(_JOURNAL_NEXT_FILENAME, dir_fd=dir_fd)
        fd = os.open(_JOURNAL_NEXT_FILENAME, flags | os.O_EXCL, 0o600, dir_fd=dir_fd)
        try:
            staged = _journal_stat(fd)
            if stat.S_IMODE(staged.st_mode) != 0o600:
                os.fchmod(fd, 0o600)
            # A failed or short write must not displace either complete generation.
            _write_entry(fd, line, 0)
            dirs.require_current()
            _require_journal_entry(dir_fd, JOURNAL_FILENAME, active, size)
            _require_journal_entry(dir_fd, _JOURNAL_NEXT_FILENAME, staged, len(line))
            os.replace(JOURNAL_FILENAME, JOURNAL_ROTATED_FILENAME, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
            dirs.require_current()
            _require_journal_entry(dir_fd, JOURNAL_ROTATED_FILENAME, active, size)
            _require_journal_entry(dir_fd, _JOURNAL_NEXT_FILENAME, staged, len(line))
            os.replace(_JOURNAL_NEXT_FILENAME, JOURNAL_FILENAME, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
            _require_journal_entry(dir_fd, JOURNAL_FILENAME, staged, len(line))
        finally:
            try:
                with suppress(FileNotFoundError):
                    current = os.stat(_JOURNAL_NEXT_FILENAME, dir_fd=dir_fd, follow_symlinks=False)
                    if os.path.samestat(current, os.fstat(fd)):
                        os.unlink(_JOURNAL_NEXT_FILENAME, dir_fd=dir_fd)
            finally:
                os.close(fd)


_ReportActivity = tuple[datetime | None, ActivityEntry]
_UNKNOWN_TIME = datetime.min.replace(tzinfo=UTC)
_MD_ESCAPES = str.maketrans(
    {
        **{char: "\\" + char for char in "\\|`*_[]<>!&~"},
        **dict.fromkeys("\r\n\t\v\f\x85\u2028\u2029", " "),
        "\0": "\ufffd",
    }
)


def _utc_time(value: str) -> datetime | None:
    try:
        parsed = datetime.fromisoformat(value)
        return parsed.astimezone(UTC) if parsed.tzinfo is not None else parsed.replace(tzinfo=UTC)
    except (ValueError, OverflowError):
        return None


def select_report_activity(
    live: Iterable[ActivityEntry], persisted: Iterable[ActivityEntry], limit: int
) -> list[_ReportActivity]:
    """Select the newest distinct operations, preferring the live copy, then render oldest first."""
    unique: dict[str, ActivityEntry] = {}
    for entry in chain(live, persisted):
        unique.setdefault(entry.op_id, entry)
    ordered = [
        (_utc_time(entry.finished_at) or _utc_time(entry.started_at), entry)
        for entry in unique.values()
    ]
    ordered.sort(key=lambda item: item[0] or _UNKNOWN_TIME, reverse=True)
    del ordered[limit:]
    ordered.reverse()
    return ordered


def _md_value(value: Any, max_len: int = 120) -> str:
    text = str(value) if isinstance(value, (str, int, float)) else ""
    if len(text) > max_len:
        text = text[: max_len - 1] + "…"
    return text.translate(_MD_ESCAPES) or "—"


def build_markdown_report(
    *,
    status: dict[str, Any],
    artifacts_snapshot: dict[str, Any],
    audit_snapshot: dict[str, Any],
    activity: list[_ReportActivity],
) -> tuple[str, str, dict[str, int]]:
    """Render a standalone report from the selected activity and evidence snapshots."""
    now = datetime.now(UTC)
    now_iso = now.strftime("%Y-%m-%dT%H:%M:%SZ")
    filename = f"bench-session-report-{now:%Y%m%dT%H%M%SZ}.md"

    inv = status.get("inventory") if isinstance(status.get("inventory"), dict) else {}
    artifacts = artifacts_snapshot.get("artifacts") if isinstance(artifacts_snapshot.get("artifacts"), list) else []
    verified_backups = (
        artifacts_snapshot.get("verified_backups")
        if isinstance(artifacts_snapshot.get("verified_backups"), list)
        else []
    )
    transactions = audit_snapshot["transactions"]
    total_transactions = audit_snapshot["total_transactions"]
    audit_state = "LATCHED" if audit_snapshot["latched"] else "CLEAR"
    audit_unavailable = audit_snapshot["read_unavailable"]
    if audit_unavailable:
        audit_state += " (unreadable)"
        audit_count = "transaction count unavailable"
    else:
        audit_count = f"{total_transactions} transaction(s)"
    capabilities = inv.get("effective_write_capabilities")
    cap_list = ", ".join(cap for cap in capabilities if isinstance(cap, str)) if isinstance(capabilities, list) else ""

    headers_discovered: list[dict[str, Any]] = []
    ghidra_annotations: list[_ReportActivity] = []
    truncated_previews = 0
    for timestamp, item in activity:
        if item.arguments_truncated or item.result_truncated:
            truncated_previews += 1
        if not item.ok or not isinstance(item.result, dict):
            continue
        if item.tool == "inspect_binary_headers":
            headers_discovered.append(item.result)
        elif item.tool in (
            "re_annotate_function",
            "re_label_address",
            "re_define_struct",
            "re_retype_function",
            "re_define_function",
        ):
            ghidra_annotations.append((timestamp, item))

    lines: list[str] = [
        "# Hardware Bench Session Lab Report",
        "",
        f"- **Generated (UTC):** `{now_iso}`",
        f"- **Workspace:** {_md_value(status.get('workspace_dir'), 512)}",
        f"- **Panel Mode:** {_md_value(status.get('mode'))} (connected={bool(status.get('connected'))})",
        f"- **Write Policy:** `{'ARMED' if inv.get('effective_writes_enabled') is True else 'READ-ONLY'}`"
        + (f" — capabilities: {_md_value(cap_list or 'none')}" if inv else ""),
        f"- **Audit Ledger:** `{audit_state}` ({audit_count})",
        "",
    ]

    if truncated_previews:
        lines.append(
            f"> Note: {truncated_previews} timeline entries had bounded 16 KiB argument/result previews. "
            "Artifact SHA-256 digests and write-audit citations below are pulled directly from `.verified.json` "
            "sidecars and `.audit/write_audit.jsonl`."
        )
        lines.append("")

    # Section 1: Hardware Bench Inventory
    devices = inv.get("devices") if isinstance(inv.get("devices"), list) else []
    lines.append("## 1. Hardware Inventory")
    lines.append("")
    if devices:
        lines.append("| Alias | Class | USB IDs | Mode / Port | Status |")
        lines.append("|---|---|---|---|---|")
        for d in devices:
            if not isinstance(d, dict):
                continue
            usb = f"{d.get('vid', '—')}:{d.get('pid', '—')}"
            mode_port = " / ".join(
                part for part in (d.get("mode"), d.get("serial_port"), d.get("usb_location"))
                if isinstance(part, str) and part
            )
            lines.append(
                f"| {_md_value(d.get('alias'))} | {_md_value(d.get('device_class'))} | {_md_value(usb)} "
                f"| {_md_value(mode_port)} | {_md_value(d.get('status'))} |"
            )
    else:
        lines.append("_No live hardware inventory snapshot available._")
    lines.append("")

    # Section 2: Verified Backups & Workspace Artifacts
    lines.append("## 2. Verified Backups & Workspace Artifacts")
    lines.append("")
    if verified_backups:
        lines.append("### Verified Dual-Read Backups (`.verified.json`)")
        lines.append("")
        lines.append("| Path | Chip / Target | Size (B) | Recorded SHA-256 |")
        lines.append("|---|---|---|---|")
        for b in verified_backups:
            if not isinstance(b, dict):
                continue
            lines.append(
                f"| {_md_value(b.get('path'))} | {_md_value(b.get('chip_name') or b.get('vendor'))} "
                f"| {_md_value(b.get('size_bytes'))} | {_md_value(b.get('sha256'), 80)} |"
            )
        lines.append("")

    if artifacts:
        lines.append(f"### Workspace Artifacts ({len(artifacts)} listed)")
        lines.append("")
        lines.append("| Path | Kind | Size (B) | Modified (UTC) |")
        lines.append("|---|---|---|---|")
        for a in artifacts[:120]:
            if not isinstance(a, dict):
                continue
            lines.append(
                f"| {_md_value(a.get('path'))} | {_md_value(a.get('kind'))} | {_md_value(a.get('size_bytes'))} "
                f"| {_md_value(a.get('mtime'))} |"
            )
        if len(artifacts) > 120:
            lines.append(f"\n_… {len(artifacts) - 120} additional artifacts omitted._")
    else:
        lines.append("_No workspace artifacts found._")
    lines.append("")

    # Section 3: Discovered Firmware Headers
    lines.append("## 3. Discovered Firmware Headers & Signatures")
    lines.append("")
    if headers_discovered:
        for h in headers_discovered:
            lines.append(
                f"- **{_md_value(h.get('path'))}** — {_md_value(h.get('size_bytes'))} B, "
                f"SHA-256 {_md_value(h.get('sha256'), 80)}, entropy {_md_value(h.get('overall_entropy'))}"
            )
            if h.get("file_output"):
                lines.append(f"  - `file`: {_md_value(h.get('file_output'), 200)}")
            signatures = h.get("signatures")
            for sig in signatures[:12] if isinstance(signatures, list) else ():
                if isinstance(sig, dict):
                    lines.append(
                        f"  - {_md_value(sig.get('offset_hex'))} [{_md_value(sig.get('kind'))}]: "
                        f"{_md_value(sig.get('description'), 160)}"
                    )
    else:
        lines.append("_No `inspect_binary_headers` findings recorded in this session._")
    lines.append("")

    # Section 4: Ghidra Annotations
    lines.append("## 4. Ghidra Annotations & Type Definitions")
    lines.append("")
    if ghidra_annotations:
        lines.append("| Time (UTC) | Tool | Program | Address | Symbol / Type | Detail |")
        lines.append("|---|---|---|---|---|---|")
        for timestamp, entry in ghidra_annotations:
            result = entry.result
            name = result.get("name") or result.get("struct_name") or result.get("label")
            detail = result.get("signature") or result.get("comment") or result.get("data_type")
            lines.append(
                f"| {_md_value(timestamp.isoformat() if timestamp else None)} | {_md_value(entry.tool)} "
                f"| {_md_value(result.get('program_id'))} | {_md_value(result.get('address'))} "
                f"| {_md_value(name)} | {_md_value(detail)} |"
            )
    else:
        lines.append("_No Ghidra annotation mutations recorded in this session._")
    lines.append("")

    # Section 5: Authoritative Write-Audit Ledger
    lines.append("## 5. Authoritative Write-Audit Ledger (`.audit/write_audit.jsonl`)")
    lines.append("")
    if transactions:
        lines.append("| Audit ID | Tool | Capability | Status | Input SHA-256 | Updated (UTC) |")
        lines.append("|---|---|---|---|---|---|")
        for tx in transactions:
            raw_stamp = tx.get("updated_at") or tx.get("started_at")
            stamp = _utc_time(raw_stamp) if isinstance(raw_stamp, str) else None
            lines.append(
                f"| {_md_value(tx.get('audit_id'), 40)} | {_md_value(tx.get('tool'))} "
                f"| {_md_value(tx.get('capability'))} | {_md_value(tx.get('status'))} "
                f"| {_md_value(tx.get('input_sha256'), 80)} | {_md_value(stamp.isoformat() if stamp else None)} |"
            )
        if total_transactions > len(transactions):
            lines.append(f"\n_… {total_transactions - len(transactions)} additional audit transactions omitted._")
    elif audit_unavailable:
        lines.append("_Write-audit transactions unavailable._")
    else:
        lines.append("_No write-audit transactions recorded._")
    lines.append("")

    # Section 6: Mission Timeline
    lines.append(f"## 6. Mission Timeline ({len(activity)} operations)")
    lines.append("")
    if activity:
        lines.append("| Time (UTC) | Source | Tool | Duration | Status | Audit ID | Summary |")
        lines.append("|---|---|---|---|---|---|---|")
        for timestamp, item in activity:
            ok_str = "OK" if item.ok else f"ERR ({_md_value(item.error_code or 'error', 32)})"
            lines.append(
                f"| {_md_value(timestamp.isoformat() if timestamp else None)} "
                f"| {_md_value(item.source)} | {_md_value(item.tool)} "
                f"| {item.duration_ms} ms | {ok_str} "
                f"| {_md_value(item.audit_id, 40)} | {_md_value(item.summary, 100)} |"
            )
    else:
        lines.append("_No recorded operations._")
    lines.append("")

    stats = {
        "timeline_entries": len(activity),
        "artifacts": len(artifacts),
        "verified_backups": len(verified_backups),
        "audit_transactions": total_transactions,
        "headers_discovered": len(headers_discovered),
        "ghidra_annotations": len(ghidra_annotations),
    }
    return SURROGATE_RE.sub("\ufffd", "\n".join(lines)), filename, stats
