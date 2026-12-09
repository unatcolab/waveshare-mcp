"""Panel-owned persistent activity journal and 1-click Markdown lab report generator.

Stored under workspace/.panel/activity_journal.jsonl (0700 dir, 0600 file, O_NOFOLLOW) —
strictly separate from workspace/.audit/ (FastMCP write ledger) and workspace/analysis_cache/
(writable by bench-analysis-mcp) so untrusted analysis processes cannot tamper with panel history.
"""

from __future__ import annotations

import errno
import json
import logging
import os
import stat
import threading
from collections import deque
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from .events import ActivityEntry, safe_json_dumps

logger = logging.getLogger("bench_panel.session_journal")

PANEL_STATE_DIR_NAME = ".panel"
JOURNAL_FILENAME = "activity_journal.jsonl"
JOURNAL_ROTATED_FILENAME = "activity_journal.1.jsonl"
MAX_JOURNAL_BYTES = 8 * 1024 * 1024  # 8 MiB active + 1 rotated backup = 16 MiB cap
_MAX_JOURNAL_LINE_BYTES = 64 * 1024
_DIR_FLAGS = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)


def _open_or_create_panel_dir(workspace: Path, *, create: bool) -> int | None:
    try:
        ws_fd = os.open(os.fspath(workspace), _DIR_FLAGS)
    except OSError:
        return None
    try:
        try:
            dir_fd = os.open(PANEL_STATE_DIR_NAME, _DIR_FLAGS, dir_fd=ws_fd)
        except FileNotFoundError:
            if not create:
                return None
            try:
                os.mkdir(PANEL_STATE_DIR_NAME, 0o700, dir_fd=ws_fd)
            except FileExistsError:
                pass
            except OSError:
                return None
            try:
                dir_fd = os.open(PANEL_STATE_DIR_NAME, _DIR_FLAGS, dir_fd=ws_fd)
            except OSError:
                return None
        except OSError:
            return None

        st = os.fstat(dir_fd)
        if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.geteuid():
            os.close(dir_fd)
            return None
        return dir_fd
    finally:
        os.close(ws_fd)


def _entry_from_dict(raw: dict[str, Any]) -> ActivityEntry | None:
    op_id = raw.get("op_id")
    tool = raw.get("tool")
    source = raw.get("source")
    if not isinstance(op_id, str) or not isinstance(tool, str) or not isinstance(source, str):
        return None
    artifacts_raw = raw.get("artifact_paths")
    artifacts = [str(p) for p in artifacts_raw if isinstance(p, str)] if isinstance(artifacts_raw, list) else []
    dur = raw.get("duration_ms")
    return ActivityEntry(
        op_id=op_id,
        tool=tool,
        source=source,
        adapter_group=str(raw.get("adapter_group") or "none"),
        started_at=str(raw.get("started_at") or ""),
        finished_at=str(raw.get("finished_at") or ""),
        duration_ms=int(dur) if isinstance(dur, int) and dur >= 0 else 0,
        ok=bool(raw.get("ok", False)),
        error_code=str(raw["error_code"]) if isinstance(raw.get("error_code"), str) else None,
        error_message=str(raw["error_message"]) if isinstance(raw.get("error_message"), str) else None,
        audit_id=str(raw["audit_id"]) if isinstance(raw.get("audit_id"), str) else None,
        summary=str(raw.get("summary") or ""),
        arguments=raw.get("arguments"),
        arguments_truncated=bool(raw.get("arguments_truncated", False)),
        result=raw.get("result"),
        result_truncated=bool(raw.get("result_truncated", False)),
        artifact_paths=artifacts,
        session_id=str(raw["session_id"]) if isinstance(raw.get("session_id"), str) else None,
    )


class ActivityJournal:
    """Thread-safe append-only JSONL journal under workspace/.panel/ with bounded rotation."""

    def __init__(
        self,
        workspace: Path,
        *,
        can_write: Callable[[], bool] | None = None,
        max_bytes: int = MAX_JOURNAL_BYTES,
    ) -> None:
        self.workspace = workspace
        self._can_write = can_write or (lambda: True)
        self._max_bytes = max(4096, int(max_bytes))
        self._lock = threading.Lock()

    def _read_file_entries(self, dir_fd: int, filename: str, tail: deque[ActivityEntry]) -> None:
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
        try:
            fd = os.open(filename, flags, dir_fd=dir_fd)
        except OSError:
            return
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode) or st.st_uid != os.geteuid():
                return
            with os.fdopen(fd, "rb", closefd=False) as fh:
                while True:
                    line = fh.readline(_MAX_JOURNAL_LINE_BYTES + 1)
                    if not line:
                        break
                    if len(line) > _MAX_JOURNAL_LINE_BYTES:
                        while line and not line.endswith(b"\n"):
                            line = fh.readline(_MAX_JOURNAL_LINE_BYTES)
                        continue
                    if not line.endswith(b"\n"):
                        continue
                    try:
                        parsed = json.loads(line.decode("utf-8"))
                    except (ValueError, RecursionError):
                        continue
                    if isinstance(parsed, dict):
                        entry = _entry_from_dict(parsed)
                        if entry is not None:
                            tail.append(entry)
        except OSError:
            return
        finally:
            os.close(fd)

    def load_recent(self, limit: int = 120) -> list[ActivityEntry]:
        """Load the most recent persisted entries (newest-first, matching EventHub order).

        Does not acquire the writer lock so background report reads never stall live event appends:
        writes are atomic single-line O_APPEND records and rotation uses atomic os.replace().
        """
        limit = max(1, min(int(limit), 2000))
        tail: deque[ActivityEntry] = deque(maxlen=limit)
        dir_fd = _open_or_create_panel_dir(self.workspace, create=False)
        if dir_fd is None:
            return []
        try:
            self._read_file_entries(dir_fd, JOURNAL_ROTATED_FILENAME, tail)
            self._read_file_entries(dir_fd, JOURNAL_FILENAME, tail)
        finally:
            os.close(dir_fd)
        entries = list(tail)
        entries.reverse()
        return entries

    def append(self, entry: ActivityEntry) -> bool:
        """Append one completed ActivityEntry if writing is permitted (Bridge Mode only)."""
        if not self._can_write():
            return False
        line = (safe_json_dumps(entry.to_dict()) + "\n").encode("utf-8")
        if len(line) > _MAX_JOURNAL_LINE_BYTES:
            return False

        with self._lock:
            dir_fd = _open_or_create_panel_dir(self.workspace, create=True)
            if dir_fd is None:
                return False
            try:
                self._append_locked(dir_fd, line)
                return True
            except OSError as exc:
                logger.warning("Failed persisting panel activity journal entry: %s", exc)
                return False
            finally:
                os.close(dir_fd)

    def _append_locked(self, dir_fd: int, line: bytes) -> None:
        uid = os.geteuid()
        try:
            st = os.stat(JOURNAL_FILENAME, dir_fd=dir_fd, follow_symlinks=False)
        except FileNotFoundError:
            st = None
        if st is not None:
            if not stat.S_ISREG(st.st_mode) or st.st_uid != uid or st.st_nlink != 1:
                raise OSError(errno.EPERM, "journal entry is not a private regular file")
            if st.st_size + len(line) > self._max_bytes:
                try:
                    os.replace(JOURNAL_FILENAME, JOURNAL_ROTATED_FILENAME, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
                except OSError:
                    pass

        flags = os.O_WRONLY | os.O_APPEND | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(JOURNAL_FILENAME, flags, 0o600, dir_fd=dir_fd)
        try:
            f_st = os.fstat(fd)
            if not stat.S_ISREG(f_st.st_mode) or f_st.st_uid != uid or f_st.st_nlink != 1:
                raise OSError(errno.EPERM, "opened journal fd failed ownership/link check")
            os.fchmod(fd, 0o600)
            view = memoryview(line)
            while view:
                written = os.write(fd, view)
                if written <= 0:
                    raise OSError(errno.EIO, "short write to panel journal")
                view = view[written:]
        finally:
            os.close(fd)


def _md_cell(value: Any, max_len: int = 120) -> str:
    text = str(value if value is not None else "—").replace("\r", " ").replace("\n", " ")
    text = text.replace("|", "\\|").replace("`", "'")
    if len(text) > max_len:
        text = text[: max_len - 1] + "…"
    return text or "—"


def build_markdown_report(
    *,
    status: dict[str, Any],
    artifacts_snapshot: dict[str, Any],
    audit_snapshot: dict[str, Any],
    activity: list[dict[str, Any]],
) -> tuple[str, str, dict[str, int]]:
    """Render a self-contained Markdown lab report with authoritative SHA-256s and audit_ids."""
    now_iso = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    file_stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
    filename = f"bench-session-report-{file_stamp}.md"

    inv = status.get("inventory") if isinstance(status.get("inventory"), dict) else {}
    audit_summary = status.get("audit_summary") if isinstance(status.get("audit_summary"), dict) else {}
    artifacts = artifacts_snapshot.get("artifacts") if isinstance(artifacts_snapshot.get("artifacts"), list) else []
    verified_backups = (
        artifacts_snapshot.get("verified_backups")
        if isinstance(artifacts_snapshot.get("verified_backups"), list)
        else []
    )
    transactions = audit_snapshot.get("transactions") if isinstance(audit_snapshot.get("transactions"), list) else []

    # Chronological order (oldest -> newest) for narrative clarity in exported report
    ordered = list(reversed(activity))

    headers_discovered: list[dict[str, Any]] = []
    ghidra_annotations: list[dict[str, Any]] = []
    truncated_previews = 0

    for item in ordered:
        if item.get("arguments_truncated") or item.get("result_truncated"):
            truncated_previews += 1
        tool = str(item.get("tool") or "")
        res = item.get("result")
        if not item.get("ok") or not isinstance(res, dict):
            continue
        if tool == "inspect_binary_headers":
            headers_discovered.append(
                {
                    "path": res.get("path"),
                    "size_bytes": res.get("size_bytes"),
                    "sha256": res.get("sha256"),
                    "overall_entropy": res.get("overall_entropy"),
                    "file_output": res.get("file_output"),
                    "signatures": res.get("signatures") if isinstance(res.get("signatures"), list) else [],
                }
            )
        elif tool in (
            "re_annotate_function",
            "re_label_address",
            "re_define_struct",
            "re_retype_function",
            "re_define_function",
        ):
            ghidra_annotations.append(
                {
                    "ts": item.get("finished_at") or item.get("started_at"),
                    "tool": tool,
                    "program_id": res.get("program_id"),
                    "address": res.get("address"),
                    "name": res.get("name") or res.get("struct_name") or res.get("label"),
                    "detail": res.get("signature") or res.get("comment") or res.get("data_type") or "",
                }
            )

    lines: list[str] = [
        "# Hardware Bench Session Lab Report",
        "",
        f"- **Generated (UTC):** `{now_iso}`",
        f"- **Workspace:** `{status.get('workspace_dir', '—')}`",
        f"- **Panel Mode:** `{status.get('mode', 'unknown')}` (connected={bool(status.get('connected'))})",
        f"- **Write Policy:** `{'ARMED' if inv.get('effective_writes_enabled') else 'READ-ONLY'}`"
        + (
            f" — capabilities: `{', '.join(inv.get('effective_write_capabilities') or []) or 'none'}`"
            if inv
            else ""
        ),
        f"- **Audit Ledger:** `{'LATCHED' if audit_summary.get('latched') else 'CLEAR'}` "
        f"({audit_summary.get('total_transactions', len(transactions))} transaction(s))",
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
            mode_port = " / ".join(p for p in (d.get("mode"), d.get("serial_port"), d.get("usb_location")) if p)
            lines.append(
                f"| `{_md_cell(d.get('alias'))}` | {_md_cell(d.get('device_class'))} | `{_md_cell(usb)}` "
                f"| `{_md_cell(mode_port or '—')}` | {_md_cell(d.get('status'))} |"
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
        lines.append("| Path | Chip / Target | Size (B) | Authoritative SHA-256 |")
        lines.append("|---|---|---|---|")
        for b in verified_backups:
            if not isinstance(b, dict):
                continue
            lines.append(
                f"| `{_md_cell(b.get('path'))}` | {_md_cell(b.get('chip_name') or b.get('vendor') or '—')} "
                f"| {b.get('size_bytes', 0)} | `{_md_cell(b.get('sha256') or '—', 80)}` |"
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
                f"| `{_md_cell(a.get('path'))}` | {_md_cell(a.get('kind'))} | {a.get('size_bytes', 0)} "
                f"| `{_md_cell(a.get('mtime'))}` |"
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
                f"- **`{_md_cell(h.get('path'))}`** — {h.get('size_bytes', 0)} B, "
                f"SHA-256 `{_md_cell(h.get('sha256'), 80)}`, entropy `{h.get('overall_entropy', '—')}`"
            )
            if h.get("file_output"):
                lines.append(f"  - `file`: {_md_cell(h.get('file_output'), 200)}")
            sigs = h.get("signatures") or []
            for sig in sigs[:12]:
                if isinstance(sig, dict):
                    lines.append(
                        f"  - `{_md_cell(sig.get('offset_hex'))}` [{_md_cell(sig.get('kind'))}]: "
                        f"{_md_cell(sig.get('description'), 160)}"
                    )
    else:
        lines.append("_No `inspect_binary_headers` findings recorded in this session._")
    lines.append("")

    # Section 4: Ghidra Annotations
    lines.append("## 4. Ghidra Annotations & Type Definitions")
    lines.append("")
    if ghidra_annotations:
        lines.append("| Time (UTC) | Tool | Address | Symbol / Type | Detail |")
        lines.append("|---|---|---|---|---|")
        for g in ghidra_annotations:
            lines.append(
                f"| `{_md_cell(g.get('ts'))}` | `{_md_cell(g.get('tool'))}` | `{_md_cell(g.get('address'))}` "
                f"| `{_md_cell(g.get('name'))}` | {_md_cell(g.get('detail'), 120)} |"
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
        for tx in transactions[:200]:
            if not isinstance(tx, dict):
                continue
            ts_val = _md_cell(tx.get("updated_at") or tx.get("started_at"))
            lines.append(
                f"| `{_md_cell(tx.get('audit_id'), 40)}` | `{_md_cell(tx.get('tool'))}` "
                f"| `{_md_cell(tx.get('capability') or '—')}` | {_md_cell(tx.get('status'))} "
                f"| `{_md_cell(tx.get('input_sha256') or '—', 80)}` | `{ts_val}` |"
            )
    else:
        lines.append("_No write-audit transactions recorded._")
    lines.append("")

    # Section 6: Mission Timeline
    lines.append(f"## 6. Mission Timeline ({len(ordered)} operations)")
    lines.append("")
    if ordered:
        lines.append("| Time (UTC) | Source | Tool | Duration | Status | Audit ID | Summary |")
        lines.append("|---|---|---|---|---|---|---|")
        for item in ordered:
            ok_str = "OK" if item.get("ok") else f"ERR ({_md_cell(item.get('error_code') or 'error', 32)})"
            lines.append(
                f"| `{_md_cell(item.get('finished_at') or item.get('started_at'))}` "
                f"| {_md_cell(item.get('source'))} | `{_md_cell(item.get('tool'))}` "
                f"| {item.get('duration_ms', 0)} ms | {ok_str} "
                f"| `{_md_cell(item.get('audit_id') or '—', 40)}` | {_md_cell(item.get('summary'), 100)} |"
            )
    else:
        lines.append("_No recorded operations._")
    lines.append("")

    stats = {
        "timeline_entries": len(ordered),
        "artifacts": len(artifacts),
        "verified_backups": len(verified_backups),
        "audit_transactions": len(transactions),
        "headers_discovered": len(headers_discovered),
        "ghidra_annotations": len(ghidra_annotations),
    }
    return "\n".join(lines), filename, stats
