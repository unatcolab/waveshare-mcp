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
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from hashlib import sha256
from itertools import islice
from pathlib import Path
from typing import Any, BinaryIO
from uuid import uuid4

from pydantic import TypeAdapter

from .wire_json import SURROGATE_RE, decode_wire_json
from .workspace import WorkspaceAccessError, WorkspaceRoot, open_workspace_root

_AUDIT_DIR = ".audit"
_LEDGER_NAME = "write_audit.jsonl"
_OUTSTANDING_PREFIX = ".write_audit.outstanding."
_TERMINAL_PHASES = frozenset({"completed", "failed"})
_VALID_PHASES = _TERMINAL_PHASES | {"started", "denied", "latched", "operator_cleared"}
_AUDIT_ID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}")
_MAX_LINE_BYTES = 1024 * 1024
_DISCARD_CHUNK_BYTES = 65536
_HASH_CHUNK_BYTES = 256 * 1024
# Full-prefix SHA-256 verifies every byte for typical ledgers (<= 1 MiB); larger ledgers
# switch to O(1) head/mid/tail boundary sampling so append growth stays bounded under _lock.
_FULL_PREFIX_VERIFY_MAX_BYTES = 1024 * 1024
_SAMPLE_WINDOW_BYTES = 4096
# Avoid racy-stat caching when .audit/ changed within the kernel's coarse filesystem tick window.
_MARKER_STAMP_SETTLE_NS = 50_000_000
_MARKER_STAMP_TYPE = tuple[int, int, int, int, int]
AUDIT_PAGE_SIZE = 50
AUDIT_PAGE_MAX = 100
_DETAIL_PHASES = 32
_MAX_CACHED_PAGE_BYTES = 2 * 1024 * 1024
_REPORT_RECENT_TRANSACTIONS = 200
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
    tx_revision: int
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

    def summary_dict(self) -> dict[str, Any]:
        return {
            "audit_id": self.audit_id,
            "tx_revision": self.tx_revision,
            "tool": self.tool,
            "capability": self.capability,
            "status": self.status,
            "started_at": self.started_at,
            "updated_at": self.updated_at,
            "input_sha256": self.input_sha256,
        }

    def preview(self, markers: set[str]) -> dict[str, Any]:
        return {
            "audit_id": self.audit_id,
            "tx_revision": self.tx_revision,
            "tool": self.tool[:128],
            "capability": self.capability[:128] if isinstance(self.capability, str) else None,
            "status": self.status,
            "started_at": self.started_at[:64] if self.started_at is not None else None,
            "updated_at": self.updated_at[:64] if self.updated_at is not None else None,
            "outstanding_marker": self.audit_id in markers,
        }

    def detail(self) -> dict[str, Any]:
        return {
            "tx_revision": self.tx_revision,
            "target": self.target,
            "input_sha256": self.input_sha256 if isinstance(self.input_sha256, str) else None,
            "invocations": self.invocations or (),
            "error": self.error,
            "note": self.note,
            "phases": [record["phase"] for record in self.records[-_DETAIL_PHASES:]],
            "total_records": len(self.records),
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

    def apply(self, rec: dict[str, Any], revision: int) -> bool:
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
                tx_revision=revision,
                capability=rec.get("capability"),
                status=phase,
                started_at=ts if isinstance(ts, str) else None,
                updated_at=ts if isinstance(ts, str) else None,
                target=rec.get("target"),
                input_sha256=rec.get("input_sha256"),
            )
            self._tx_map[audit_id] = tx
        else:
            tx.tx_revision = revision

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

    def transaction(self, audit_id: str) -> AuditTransaction | None:
        return self._tx_map.get(audit_id)

    def page(
        self, offset: int, limit: int, phase: str, query: str
    ) -> tuple[int, int, Iterable[AuditTransaction]]:
        if not phase and not query:
            total = len(self._tx_map)
            if offset >= total:
                offset = max(total - 1, 0) // limit * limit
            return offset, total, islice(reversed(self._tx_map.values()), offset, offset + limit)

        if _AUDIT_ID.fullmatch(query):
            match = self._tx_map.get(query)
            if match is not None and (not phase or match.status == phase):
                return 0, 1, (match,)
            return 0, 0, ()

        rows: list[AuditTransaction] = []
        last: list[AuditTransaction] = []
        matched = 0
        for tx in reversed(self._tx_map.values()):
            if phase and tx.status != phase:
                continue
            if query and query not in tx.audit_id and query not in tx.tool.casefold() and (
                tx.error is None or query not in tx.error.casefold()
            ):
                continue
            if matched % limit == 0:
                last.clear()
            last.append(tx)
            if offset <= matched < offset + limit:
                rows.append(tx)
            matched += 1
        if offset >= matched:
            return max(matched - 1, 0) // limit * limit, matched, last
        return offset, matched, rows

    def report_transactions(self, cited_ids: Iterable[str]) -> list[dict[str, Any]]:
        selected = {
            tx.audit_id: tx for tx in islice(reversed(self._tx_map.values()), _REPORT_RECENT_TRANSACTIONS)
        }
        for audit_id in cited_ids:
            if (tx := self._tx_map.get(audit_id)) is not None:
                selected.setdefault(audit_id, tx)
        return [tx.summary_dict() for tx in selected.values()]


def _open_audit_dir_ro(ws_fd: int) -> int | None:
    try:
        return os.open(_AUDIT_DIR, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=ws_fd)
    except FileNotFoundError:
        return None


def _entry_stat(name: str, parent_fd: int) -> os.stat_result | None:
    try:
        return os.stat(name, dir_fd=parent_fd, follow_symlinks=False)
    except FileNotFoundError:
        return None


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


def _marker_stamp(st: os.stat_result) -> _MARKER_STAMP_TYPE:
    return st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns


def _bound_marker_stamp(ws_fd: int, before: _MARKER_STAMP_TYPE) -> _MARKER_STAMP_TYPE:
    st = _entry_stat(_AUDIT_DIR, ws_fd)
    if st is None or st.st_dev != before[0] or st.st_ino != before[1]:
        raise BlockingIOError(errno.EAGAIN, "Audit directory was replaced during read")
    return _marker_stamp(st)


def _marker_stamp_settled(stamp: _MARKER_STAMP_TYPE) -> bool:
    newest_ns = max(stamp[3], stamp[4])
    return (time.time_ns() - newest_ns) >= _MARKER_STAMP_SETTLE_NS


def _read_audit_delta(
    fh: BinaryIO, remaining: int, pending: bytearray, discarding: bool, hash_bytes: Callable[[bytes], None]
) -> tuple[list[dict[str, Any]], int, bool] | None:
    """Stage complete records without rereading partial lines or buffering oversized ones."""
    records: list[dict[str, Any]] = []
    malformed = 0
    while remaining:
        limit = min(_MAX_LINE_BYTES, _DISCARD_CHUNK_BYTES) if discarding else _MAX_LINE_BYTES - len(pending)
        raw = fh.readline(min(remaining, limit))
        if not raw:
            return None  # The open file was shortened; do not apply this delta.
        hash_bytes(raw)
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


def _hash_ledger_prefix(fd: int, remaining: int, hash_bytes: Callable[[bytes], None]) -> None:
    """Hash exactly the pinned extent, including short reads, without buffering the prefix."""
    while remaining:
        block = os.read(fd, min(remaining, _HASH_CHUNK_BYTES))
        if not block:
            raise BlockingIOError(errno.EAGAIN, "Audit ledger shortened during read")
        hash_bytes(block)
        remaining -= len(block)


def _pread_exact_chunk(fd: int, length: int, offset: int) -> bytes:
    out = bytearray()
    while len(out) < length:
        chunk = os.pread(fd, length - len(out), offset + len(out))
        if not chunk:
            raise BlockingIOError(errno.EAGAIN, "Audit ledger shortened during read")
        out.extend(chunk)
    return bytes(out)


def _hash_ledger_sample(fd: int, size: int) -> bytes:
    """Compute an O(1) head/mid/tail boundary fingerprint for ledgers exceeding 1 MiB."""
    h = sha256()
    win = min(_SAMPLE_WINDOW_BYTES, size)
    mid = max(0, (size - win) // 2)
    tail = max(0, size - win)
    for off in (0, mid, tail):
        h.update(off.to_bytes(8, "big"))
        h.update(_pread_exact_chunk(fd, win, off))
    return h.digest()


@dataclass(slots=True)
class _LedgerUpdate:
    version: os.stat_result
    observed: os.stat_result  # Last verified file state, which can extend beyond version.
    digest: bytes
    digest_full: bool
    pending: bytearray
    discarding: bool
    records: list[dict[str, Any]]
    malformed: int
    reset: bool


_AuditSample = tuple[bool | None, _LedgerUpdate | None, set[str], bool]


class ReadOnlyAuditTailer:
    """Thread-safe, incremental tailer for workspace/.audit/write_audit.jsonl without locking or writing."""

    def __init__(self, workspace: Path) -> None:
        self._workspace = workspace
        self._lock = threading.Lock()
        self._version: os.stat_result | None = None
        self._digest = b""
        self._digest_full = True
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
        self._cached_page: bytes | None = None

    @property
    def ledger_path(self) -> Path:
        return self._workspace / _AUDIT_DIR / _LEDGER_NAME

    def _reset_ledger(self) -> None:
        self._version = None
        self._digest = b""
        self._digest_full = True
        self._pending.clear()
        self._discarding = False
        self._malformed_lines = 0
        self._index.reset()

    def _poll_ledger(self, fd: int, st: os.stat_result) -> _LedgerUpdate | None:
        """Stage a ledger delta without changing the last published cursor or index."""
        if not stat.S_ISREG(st.st_mode):
            raise OSError(errno.EINVAL, "Audit ledger is not a regular file")
        previous = self._version
        reset = (
            previous is None
            or not os.path.samestat(st, previous)
            or st.st_size < previous.st_size
            or (st.st_size == previous.st_size and _ledger_stamp(st) != _ledger_stamp(previous))
        )
        if not reset and previous is not None and st.st_size == previous.st_size:
            return None

        digest = sha256()
        offset = 0
        use_full = st.st_size <= _FULL_PREFIX_VERIFY_MAX_BYTES
        if not reset and previous is not None:
            if self._digest_full:
                # Verify every previously indexed byte when the prior extent was <= 1 MiB.
                _hash_ledger_prefix(fd, previous.st_size, digest.update)
                matched = digest.digest() == self._digest
            else:
                # For large ledgers (> 1 MiB), verify O(1) head/mid/tail boundary samples.
                matched = _hash_ledger_sample(fd, previous.st_size) == self._digest
                if matched:
                    os.lseek(fd, previous.st_size, os.SEEK_SET)
            if matched:
                offset = previous.st_size
            else:
                reset = True
                os.lseek(fd, 0, os.SEEK_SET)
                digest = sha256()

        pending = bytearray() if reset else self._pending.copy()
        discarding = False if reset else self._discarding
        hash_cb = digest.update if use_full else (lambda _chunk: None)
        with os.fdopen(fd, "rb", closefd=False) as fh:
            delta = _read_audit_delta(fh, st.st_size - offset, pending, discarding, hash_cb)
        fingerprint = digest.digest() if use_full else _hash_ledger_sample(fd, st.st_size)
        after = os.fstat(fd)
        if delta is None or after.st_size < st.st_size or (
            after.st_size == st.st_size and _ledger_stamp(after) != _ledger_stamp(st)
        ):
            raise BlockingIOError(errno.EAGAIN, "Audit ledger changed during read")
        if after.st_size > st.st_size:
            # A concurrent append is fine only if the staged extent still matches.
            if use_full:
                os.lseek(fd, 0, os.SEEK_SET)
                check = sha256()
                _hash_ledger_prefix(fd, st.st_size, check.update)
                verified_digest = check.digest()
            else:
                verified_digest = _hash_ledger_sample(fd, st.st_size)
            final = os.fstat(fd)
            if (
                verified_digest != fingerprint
                or final.st_size != after.st_size
                or _ledger_stamp(final) != _ledger_stamp(after)
            ):
                raise BlockingIOError(errno.EAGAIN, "Audit ledger changed during read")
            after = final
        records, malformed, discarding = delta
        return _LedgerUpdate(st, after, fingerprint, use_full, pending, discarding, records, malformed, reset)

    def _publish_ledger(self, update: _LedgerUpdate, revision: int) -> bool:
        if update.reset:
            self._index.reset()
            self._malformed_lines = 0
        self._version = update.version
        self._digest = update.digest
        self._digest_full = update.digest_full
        self._pending = update.pending
        self._discarding = update.discarding
        malformed = update.malformed
        for record in update.records:
            if not self._index.apply(record, revision):
                malformed += 1
        self._malformed_lines += malformed
        return update.reset or bool(update.records or malformed)

    def _sample_directory(self, ws_fd: int, audit_fd: int) -> _AuditSample:
        before = _marker_stamp(os.fstat(audit_fd))
        ledger_fd = ledger_stat = update = exists = None
        try:
            try:
                try:
                    ledger_fd = os.open(_LEDGER_NAME, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=audit_fd)
                except FileNotFoundError:
                    exists = False
                else:
                    ledger_stat = os.fstat(ledger_fd)
                    update = self._poll_ledger(ledger_fd, ledger_stat)
                    exists = True
            except OSError:
                # Still inspect the current directory for outstanding markers.
                pass
            cached_markers = before == self._marker_stamp
            if cached_markers:
                markers, complete = self._markers, True
            else:
                markers, complete = _scan_outstanding_markers(audit_fd)
            if exists is not None:
                current = _entry_stat(_LEDGER_NAME, audit_fd)
                if ledger_stat is None:
                    bound = current is None
                else:
                    observed = update.observed if update is not None else ledger_stat
                    bound = (
                        current is not None
                        and os.path.samestat(current, observed)
                        and current.st_size == observed.st_size
                        and _ledger_stamp(current) == _ledger_stamp(observed)
                    )
                if not bound:
                    raise BlockingIOError(errno.EAGAIN, "Audit ledger changed after sampling")
            after = _bound_marker_stamp(ws_fd, before)
            if not complete or after != before:
                # Do not clear known markers against a ledger sampled before a directory change.
                if not cached_markers:
                    markers.update(self._markers)
                self._marker_stamp = None
                complete = False
            elif not cached_markers:
                self._marker_stamp = before if _marker_stamp_settled(before) else None
            return exists, update, markers, complete and exists is not None
        finally:
            if ledger_fd is not None:
                os.close(ledger_fd)

    def _sample_workspace(self, root: WorkspaceRoot | None) -> _AuditSample:
        try:
            ws_fd = open_workspace_root(self._workspace, root)
        except FileNotFoundError:
            if root is None:
                try:
                    self._workspace.lstat()
                except FileNotFoundError:
                    pass
                else:
                    raise BlockingIOError(errno.EAGAIN, "Workspace appeared during audit read") from None
            self._marker_stamp = None
            return False, None, set(), True
        try:
            audit_fd = _open_audit_dir_ro(ws_fd)
            if audit_fd is None:
                if _entry_stat(_AUDIT_DIR, ws_fd) is not None:
                    raise BlockingIOError(errno.EAGAIN, "Audit directory appeared during read")
                self._marker_stamp = None
                sample = (False, None, set(), True)
            else:
                try:
                    sample = self._sample_directory(ws_fd, audit_fd)
                finally:
                    os.close(audit_fd)
            if root is None and not os.path.samestat(self._workspace.lstat(), os.fstat(ws_fd)):
                raise BlockingIOError(errno.EAGAIN, "Workspace changed during audit read")
            return sample
        finally:
            os.close(ws_fd)

    def _refresh_locked(self, root: WorkspaceRoot | None = None) -> None:
        exists, changed, markers = self._ledger_exists, False, self._markers
        incomplete = self._incomplete_trailing_line
        try:
            try:
                sampled_exists, update, markers, readable = self._sample_workspace(root)
            finally:
                if root is not None:
                    # Report reads share this cache but may hold an older workspace descriptor.
                    root.require_current()
        except WorkspaceAccessError:
            self._marker_stamp = None
            raise
        except OSError:
            # An unbound or unreadable snapshot cannot replace previously verified evidence.
            readable = False
            self._marker_stamp = None
        else:
            if sampled_exists is not None:
                exists = sampled_exists
                if not exists:
                    if self._ledger_exists:
                        self._reset_ledger()
                    incomplete = False
                if update is not None:
                    changed = self._publish_ledger(update, self._revision + 1)
                    incomplete = bool(update.pending or update.discarding)
        unavailable = not readable
        markers_changed = markers is not self._markers and markers != self._markers
        if (
            changed
            or exists != self._ledger_exists
            or unavailable != self._read_unavailable
            or incomplete != self._incomplete_trailing_line
            or markers_changed
        ):
            self._revision += 1
            if markers_changed:
                for audit_id in markers ^ self._markers:
                    if (tx := self._index.transaction(audit_id)) is not None:
                        tx.tx_revision = self._revision
            self._ledger_exists = exists
            self._read_unavailable = unavailable
            self._incomplete_trailing_line = incomplete
            self._markers = markers
            self._cached_summary = None
            self._cached_page = None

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

    def report_snapshot(self, cited_ids: Iterable[str], *, root: WorkspaceRoot) -> dict[str, Any]:
        """Read a report's latch and recent or cited rows from one revision, without record bodies."""
        with self._lock:
            root.require_current()
            self._refresh_locked(root)
            summary = self._summary_locked()
            if summary["read_unavailable"]:
                # The retained cache can describe a ledger that is not readable in this workspace.
                return {"latched": True, "read_unavailable": True, "total_transactions": 0, "transactions": []}
            return {
                "latched": summary["latched"],
                "read_unavailable": summary["read_unavailable"],
                "total_transactions": summary["total_transactions"],
                "transactions": self._index.report_transactions(cited_ids),
            }

    def snapshot_json(
        self, offset: int = 0, limit: int = AUDIT_PAGE_SIZE, phase: str = "", query: str = ""
    ) -> bytes:
        """Encode a bounded transaction page and its summary from the same revision."""
        query = query.strip().casefold()
        cacheable = offset == 0 and limit == AUDIT_PAGE_SIZE and not phase and not query
        with self._lock:
            self._refresh_locked()
            if cacheable and self._cached_page is not None:
                return self._cached_page
            revision = self._revision
            snapshot = self._summary_locked().copy()
            snapshot["ledger_path"] = str(self.ledger_path)
            offset, matched, rows = self._index.page(offset, limit, phase, query)
            snapshot["offset"] = offset
            snapshot["limit"] = limit
            snapshot["total_matched"] = matched
            snapshot["transactions"] = [tx.preview(self._markers) for tx in rows]

        body = _AUDIT_JSON.dump_json(snapshot)
        if cacheable and len(body) <= _MAX_CACHED_PAGE_BYTES:
            with self._lock:
                if self._revision == revision:
                    self._cached_page = body
        return body

    def transaction_json(self, audit_id: str, record: int | None = None) -> bytes | None:
        """Capture one transaction's detail or a single verbatim decoded phase record."""
        with self._lock:
            self._refresh_locked()
            tx = self._index.transaction(audit_id)
            if tx is None or (record is not None and record >= len(tx.records)):
                return None
            snapshot: dict[str, Any] = {"epoch": self._epoch, "revision": self._revision, "audit_id": audit_id}
            if record is None:
                snapshot.update(tx.detail())
            else:
                snapshot.update(record=tx.records[record], index=record, total_records=len(tx.records))
        return _AUDIT_JSON.dump_json(snapshot)
