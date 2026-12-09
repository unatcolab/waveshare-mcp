"""Strictly read-only parser, incremental lifecycle grouper, and tailer for write_audit.jsonl.

Never acquires flock, never writes or truncates the ledger, and never creates
directories inside HWBENCH_WORKSPACE/.audit/.
"""

from __future__ import annotations

import errno
import os
import re
import stat
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, BinaryIO
from uuid import uuid4

from pydantic import TypeAdapter

from .wire_json import SURROGATE_RE, decode_wire_json

_LEDGER_NAME = "write_audit.jsonl"
_OUTSTANDING_PREFIX = ".write_audit.outstanding."
_TERMINAL_PHASES = frozenset({"completed", "failed"})
_VALID_PHASES = _TERMINAL_PHASES | {"started", "denied", "latched", "operator_cleared"}
_AUDIT_ID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}")
_MAX_LINE_BYTES = 1024 * 1024
_DISCARD_CHUNK_BYTES = 65536
_LEDGER_SAMPLE_BYTES = 256
# Avoid racy-stat caching when .audit/ changed within the kernel's coarse filesystem tick window.
_MARKER_STAMP_SETTLE_NS = 50_000_000
_MARKER_STAMP_TYPE = tuple[int, int, int, int, int]
_MAX_CACHED_HISTORY_BYTES = 2 * 1024 * 1024
_AUDIT_JSON = TypeAdapter(dict[str, Any])


def _parse_audit_record(raw: bytes | bytearray) -> dict[str, Any] | None:
    try:
        obj = decode_wire_json(raw)
    except (ValueError, RecursionError):
        return None
    if not isinstance(obj, dict):
        return None
    audit_id, phase = obj.get("audit_id"), obj.get("phase")
    if not isinstance(audit_id, str) or not _AUDIT_ID.fullmatch(audit_id):
        return None
    if not isinstance(phase, str) or phase not in _VALID_PHASES:
        return None
    return obj


@dataclass(slots=True)
class AuditTransaction:
    audit_id: str
    tool: str
    capability: str | None = None
    status: str = "started"
    started_at: str | None = None
    updated_at: str | None = None
    target: dict[str, Any] | str | None = None
    input_sha256: str | None = None
    invocations: list[dict[str, Any]] | None = None
    error: str | None = None
    note: str | None = None
    records: list[dict[str, Any]] = field(default_factory=list)

    def to_dict(self, *, outstanding_marker: bool = False) -> dict[str, Any]:
        return {
            "audit_id": self.audit_id,
            "tool": self.tool,
            "capability": self.capability,
            "status": self.status,
            "started_at": self.started_at,
            "updated_at": self.updated_at,
            "target": self.target,
            "input_sha256": self.input_sha256,
            "invocations": self.invocations or (),
            "error": self.error,
            "note": self.note,
            "phases": [record["phase"] for record in self.records],
            "records": self.records.copy(),
            "outstanding_marker": outstanding_marker,
        }


class _IncrementalAuditIndex:
    """Maintains grouped audit transactions incrementally in O(delta) per appended record."""

    def __init__(self) -> None:
        self._tx_map: dict[str, AuditTransaction] = {}
        self._unmatched: set[str] = set()
        self._latched_ids: set[str] = set()
        self._total_records: int = 0

    def reset(self) -> None:
        self._tx_map.clear()
        self._unmatched.clear()
        self._latched_ids.clear()
        self._total_records = 0

    def apply(self, rec: dict[str, Any]) -> bool:
        audit_id = rec["audit_id"]
        phase = rec["phase"]
        # Match writer replay: a latched ID and a pending start are independent.
        if phase == "started":
            if self._latched_ids or audit_id in self._unmatched:
                return False
            self._unmatched.add(audit_id)
        elif phase in _TERMINAL_PHASES:
            try:
                self._unmatched.remove(audit_id)
            except KeyError:
                return False
        elif phase == "latched":
            self._latched_ids.add(audit_id)
        elif phase == "operator_cleared":
            self._unmatched.discard(audit_id)
            self._latched_ids.discard(audit_id)

        self._total_records += 1
        ts = rec.get("ts")

        tx = self._tx_map.get(audit_id)
        if tx is None:
            tx = AuditTransaction(
                audit_id=audit_id,
                tool=str(rec.get("tool") or "unknown"),
                capability=rec.get("capability"),
                status=phase,
                started_at=ts if isinstance(ts, str) else None,
                updated_at=ts if isinstance(ts, str) else None,
                target=rec.get("target"),
                input_sha256=rec.get("input_sha256"),
            )
            self._tx_map[audit_id] = tx

        tx.records.append(rec)
        if isinstance(ts, str):
            if tx.started_at is None:
                tx.started_at = ts
            tx.updated_at = ts
        if rec.get("capability") and not tx.capability:
            tx.capability = rec.get("capability")
        if rec.get("target") is not None:
            tx.target = rec.get("target")
        if rec.get("input_sha256") and not tx.input_sha256:
            tx.input_sha256 = rec.get("input_sha256")
        invocations = rec.get("invocations")
        if isinstance(invocations, list) and invocations:
            tx.invocations = invocations
        if rec.get("error"):
            tx.error = str(rec["error"])
        if rec.get("note"):
            tx.note = str(rec["note"])
        tx.status = "latched" if audit_id in self._latched_ids else phase
        return True

    def summary(self, markers: set[str]) -> dict[str, Any]:
        unresolved = self._unmatched.union(self._latched_ids, markers)
        return {
            "total_transactions": len(self._tx_map),
            "total_records": self._total_records,
            "latched": bool(unresolved),
            "latched_ids": sorted(self._latched_ids),
            "unresolved_ids": sorted(unresolved),
            "outstanding_markers": sorted(markers),
        }

    def transactions(self, markers: set[str]) -> list[dict[str, Any]]:
        return [tx.to_dict(outstanding_marker=tx.audit_id in markers) for tx in reversed(self._tx_map.values())]


def _open_audit_dir_ro(workspace: Path) -> int | None:
    """Open workspace/.audit without following symlinks; only absence returns None."""
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    try:
        ws_fd = os.open(os.fspath(workspace), flags)
    except FileNotFoundError:
        return None
    try:
        return os.open(".audit", flags, dir_fd=ws_fd)
    except FileNotFoundError:
        return None
    finally:
        os.close(ws_fd)


def _scan_outstanding_markers(audit_fd: int) -> tuple[set[str], bool]:
    markers: set[str] = set()
    complete = True
    try:
        with os.scandir(audit_fd) as it:
            for entry in it:
                if not entry.name.startswith(_OUTSTANDING_PREFIX):
                    continue
                # Any entry using the reserved marker name blocks the writer, even if malformed.
                suffix = entry.name[len(_OUTSTANDING_PREFIX) :] or entry.name
                if SURROGATE_RE.search(suffix):
                    suffix = suffix.encode("utf-8", "backslashreplace").decode("utf-8")
                markers.add(suffix)
    except OSError:
        complete = False
    return markers, complete


def _marker_directory_stamp(audit_fd: int) -> _MARKER_STAMP_TYPE:
    st = os.fstat(audit_fd)
    return st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns


def _marker_stamp_settled(stamp: _MARKER_STAMP_TYPE) -> bool:
    newest_ns = max(stamp[3], stamp[4])
    return (time.time_ns() - newest_ns) >= _MARKER_STAMP_SETTLE_NS


def _read_audit_delta(
    fh: BinaryIO, remaining: int, pending: bytearray, discarding: bool
) -> tuple[list[dict[str, Any]], int, bool] | None:
    """Stage complete records without rereading partial lines or buffering oversized ones."""
    records: list[dict[str, Any]] = []
    malformed = 0
    while remaining:
        limit = min(_MAX_LINE_BYTES, _DISCARD_CHUNK_BYTES) if discarding else _MAX_LINE_BYTES - len(pending)
        raw = fh.readline(min(remaining, limit))
        if not raw:
            return None  # The open file was shortened; do not apply this delta.
        remaining -= len(raw)
        ended = raw.endswith(b"\n")
        if discarding:
            discarding = not ended
            continue
        if not ended and len(raw) == limit:
            pending.clear()
            discarding = True
            malformed += 1
            continue
        if not ended:
            pending.extend(raw)
            continue
        if pending:
            pending.extend(raw)
            line = pending
        else:
            line = raw
        if line.startswith(b"{") or line.strip(b" \t\r\n"):
            record = _parse_audit_record(line)
            if record is None:
                malformed += 1
            else:
                records.append(record)
        pending.clear()
    return records, malformed, discarding


def _ledger_stamp(st: os.stat_result) -> tuple[int, int]:
    return st.st_mtime_ns, st.st_ctime_ns


def _read_ledger_sample(fd: int, length: int, offset: int) -> bytes:
    if not length:
        return b""
    sample = os.pread(fd, length, offset)
    if len(sample) == length or not sample:
        return sample
    chunks = [sample]
    filled = len(sample)
    while filled < length:
        chunk = os.pread(fd, length - filled, offset + filled)
        if not chunk:
            break
        chunks.append(chunk)
        filled += len(chunk)
    return b"".join(chunks)


def _read_ledger_tail(fd: int, size: int) -> bytes:
    length = min(size, _LEDGER_SAMPLE_BYTES)
    return _read_ledger_sample(fd, length, size - length)


def _ledger_samples_match(fd: int, size: int, head: bytes, tail: bytes) -> bool:
    return _read_ledger_tail(fd, size) == tail and (
        size <= _LEDGER_SAMPLE_BYTES or _read_ledger_sample(fd, _LEDGER_SAMPLE_BYTES, 0) == head
    )


class ReadOnlyAuditTailer:
    """Thread-safe, incremental tailer for workspace/.audit/write_audit.jsonl without locking or writing."""

    def __init__(self, workspace: Path) -> None:
        self._workspace = workspace
        self._lock = threading.Lock()
        self._version: os.stat_result | None = None
        self._head = b""
        self._tail = b""
        self._pending = bytearray()
        self._discarding = False
        self._malformed_lines: int = 0
        self._index = _IncrementalAuditIndex()
        self._markers: set[str] = set()
        self._marker_stamp: _MARKER_STAMP_TYPE | None = None
        self._ledger_exists = False
        self._read_unavailable = False
        self._incomplete_trailing_line = False
        self._epoch = uuid4().hex
        self._revision = 0
        self._cached_summary: dict[str, Any] | None = None
        self._cached_history: bytes | None = None

    @property
    def ledger_path(self) -> Path:
        return self._workspace / ".audit" / _LEDGER_NAME

    def _reset_ledger(self) -> None:
        self._version = None
        self._head = b""
        self._tail = b""
        self._pending.clear()
        self._discarding = False
        self._malformed_lines = 0
        self._index.reset()

    def _poll_ledger(self, audit_fd: int) -> tuple[bool, bool]:
        """Return ledger presence and whether any visible state changed."""
        try:
            fd = os.open(_LEDGER_NAME, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=audit_fd)
        except FileNotFoundError:
            return False, False

        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                raise OSError(errno.EINVAL, "Audit ledger is not a regular file")
            previous = self._version
            reset = (
                previous is None
                or (st.st_dev, st.st_ino) != (previous.st_dev, previous.st_ino)
                or st.st_size < previous.st_size
                or (st.st_size == previous.st_size and _ledger_stamp(st) != _ledger_stamp(previous))
            )
            try:
                if not reset and previous is not None:
                    if st.st_size == previous.st_size:
                        return True, False
                    # Check both ends of the prefix: retained tail rows alone do not prove append-only growth.
                    reset = not _ledger_samples_match(fd, previous.st_size, self._head, self._tail)
                if reset or previous is None:
                    offset, pending, discarding = 0, bytearray(), False
                else:
                    offset, pending, discarding = previous.st_size, self._pending, self._discarding

                tail = _read_ledger_tail(fd, st.st_size)
                if len(tail) != min(st.st_size, _LEDGER_SAMPLE_BYTES):
                    raise BlockingIOError(errno.EAGAIN, "Audit ledger shortened during read")
                if st.st_size <= _LEDGER_SAMPLE_BYTES:
                    head = tail
                elif offset < _LEDGER_SAMPLE_BYTES:
                    head = _read_ledger_sample(fd, _LEDGER_SAMPLE_BYTES, 0)
                    if len(head) != _LEDGER_SAMPLE_BYTES:
                        raise BlockingIOError(errno.EAGAIN, "Audit ledger shortened during read")
                else:
                    head = self._head
                with os.fdopen(fd, "rb", closefd=False) as fh:
                    if offset:
                        fh.seek(offset)
                    delta = _read_audit_delta(fh, st.st_size - offset, pending, discarding)
                after = os.fstat(fd)
                if (
                    delta is None
                    or after.st_size < st.st_size
                    or (after.st_size == st.st_size and _ledger_stamp(after) != _ledger_stamp(st))
                    or (after.st_size > st.st_size and not _ledger_samples_match(fd, st.st_size, head, tail))
                ):
                    # Keep the last coherent view and retry from byte zero.
                    raise BlockingIOError(errno.EAGAIN, "Audit ledger changed during read")
            except OSError:
                self._version = None
                raise

            records, malformed, discarding = delta
            if reset:
                self._index.reset()
                self._malformed_lines = 0
            self._version = st
            self._head = head
            self._tail = tail
            self._pending = pending
            self._discarding = discarding
            for record in records:
                if not self._index.apply(record):
                    malformed += 1
            self._malformed_lines += malformed
            return True, reset or bool(records or malformed)
        finally:
            os.close(fd)

    def _poll_markers(self, audit_fd: int, before: _MARKER_STAMP_TYPE) -> tuple[set[str], bool]:
        stamp = _marker_directory_stamp(audit_fd)
        if stamp == before == self._marker_stamp and _marker_stamp_settled(stamp):
            return self._markers, True
        markers, complete = _scan_outstanding_markers(audit_fd)
        if complete and before == stamp == _marker_directory_stamp(audit_fd):
            self._marker_stamp = stamp if _marker_stamp_settled(stamp) else None
            return markers, True
        # Do not clear known markers against a ledger sampled before a directory change.
        markers.update(self._markers)
        self._marker_stamp = None
        return markers, False

    def _refresh_locked(self) -> None:
        exists, changed, markers = self._ledger_exists, False, self._markers
        incomplete = self._incomplete_trailing_line
        readable = True
        try:
            audit_fd = _open_audit_dir_ro(self._workspace)
            if audit_fd is None:
                exists, markers = False, set()
                incomplete = False
                self._marker_stamp = None
            else:
                try:
                    before = _marker_directory_stamp(audit_fd)
                    try:
                        exists, changed = self._poll_ledger(audit_fd)
                    except OSError:
                        readable = False
                    else:
                        incomplete = exists and bool(self._pending or self._discarding)
                    markers, markers_readable = self._poll_markers(audit_fd, before)
                    readable = readable and markers_readable
                finally:
                    os.close(audit_fd)
        except OSError:
            # An I/O failure cannot establish that the ledger or its markers are absent.
            readable = False
            self._marker_stamp = None

        if not exists and self._ledger_exists:
            self._reset_ledger()
        unavailable = not readable
        if (
            changed
            or exists != self._ledger_exists
            or unavailable != self._read_unavailable
            or incomplete != self._incomplete_trailing_line
            or (markers is not self._markers and markers != self._markers)
        ):
            self._revision += 1
            self._ledger_exists = exists
            self._read_unavailable = unavailable
            self._incomplete_trailing_line = incomplete
            self._markers = markers
            self._cached_summary = None
            self._cached_history = None

    def _summary_locked(self) -> dict[str, Any]:
        if self._cached_summary is None:
            summary = self._index.summary(self._markers)
            summary["epoch"] = self._epoch
            summary["revision"] = self._revision
            summary["ledger_exists"] = self._ledger_exists
            summary["malformed_lines"] = self._malformed_lines
            summary["read_unavailable"] = self._read_unavailable
            summary["incomplete_trailing_line"] = self._incomplete_trailing_line
            if self._read_unavailable or self._malformed_lines or self._incomplete_trailing_line:
                summary["latched"] = True
            self._cached_summary = summary
        return self._cached_summary

    def _copy_summary_locked(self) -> dict[str, Any]:
        # The cache contains only scalars and flat ID lists; callers own their copies.
        summary = self._summary_locked()
        return {key: value.copy() if isinstance(value, list) else value for key, value in summary.items()}

    def summary(self) -> tuple[int, dict[str, Any]]:
        """Refresh the ledger without materializing transaction history."""
        with self._lock:
            self._refresh_locked()
            return self._revision, self._copy_summary_locked()

    def summary_since(self, revision: int) -> tuple[int, dict[str, Any]] | None:
        """Refresh and materialize a summary only when the caller has not seen the revision."""
        with self._lock:
            self._refresh_locked()
            if revision == self._revision:
                return None
            return self._revision, self._copy_summary_locked()

    def snapshot_json(self) -> bytes:
        """Return immutable audit history, reusing a bounded encoding of the current revision."""
        with self._lock:
            self._refresh_locked()
            if self._cached_history is not None:
                return self._cached_history
            revision = self._revision
            snapshot = self._summary_locked().copy()
            snapshot["ledger_path"] = str(self.ledger_path)
            snapshot["transactions"] = self._index.transactions(self._markers)

        # Read-only record data and copied transaction lists outlive index changes.
        body = _AUDIT_JSON.dump_json(snapshot)
        if len(body) <= _MAX_CACHED_HISTORY_BYTES:
            with self._lock:
                if self._revision == revision:
                    self._cached_history = body
        return body
