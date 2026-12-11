"""Append-only, fsync-backed write audit log and transaction tracing.

A write attempt is only allowed after its ``started`` record and outstanding
marker are durable. The marker survives a failed terminal fsync even when the
terminal line is readable, and replay blocks writes until operator clearance.
Uncertain audit I/O poisons this log until process restart.
Ledger metadata checks detect ordinary out-of-band edits at audit boundaries;
they do not synchronize with a process that ignores the advisory lock.
"""

from __future__ import annotations

import fcntl
import hashlib
import json
import math
import os
import re
import stat
import threading
import time
import uuid
from collections.abc import Callable, Iterator, Sequence
from contextlib import ExitStack, contextmanager
from contextvars import ContextVar
from datetime import UTC, datetime
from itertools import islice
from pathlib import Path
from typing import Any, Literal, TypedDict, TypeVar

from .errors import IndeterminateAuditError, StartupError, WorkspaceViolation
from .safety import (
    JSON_INTEGER_DIGITS,
    JSON_MAX_DEPTH,
    PinnedDirectory,
    decode_strict_json,
    open_private_directory,
    open_private_state_file_fd,
)
from .settings import Settings

_TERMINAL_PHASES = frozenset({"completed", "failed"})
_VALID_PHASES = frozenset(
    {"started", "completed", "failed", "denied", "latched", "operator_cleared"}
)
_OUTSTANDING_PREFIX = ".write_audit.outstanding."
_AUDIT_ID_PATTERN = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}")
_LEDGER_NAME = "write_audit.jsonl"
_HISTORY_CHANGED = "Audit history changed on disk; writes are blocked."
_MARKER_CHANGED = "An outstanding audit marker changed on disk; writes are blocked."
_MarkerStamp = tuple[int, int, int, int]
_MarkerDirectoryStamp = tuple[int, int, int]
# Do not cache a listing sampled within a coarse filesystem timestamp tick.
_MARKER_DIRECTORY_SETTLE_NS = 50_000_000
# Includes the terminating LF. Use the same byte limit for replay and append.
_MAX_RECORD_BYTES = 1024 * 1024
_JSON_INTEGER_LIMIT = 10**JSON_INTEGER_DIGITS
_JSON_INTEGER_LOWER_BOUND = -_JSON_INTEGER_LIMIT
_JSON_INTEGER_LIMIT_BITS = _JSON_INTEGER_LIMIT.bit_length()
_ESCAPE_CHUNK_CHARS = 4096
_MAX_JSON_EXPANSION = 32
_SURROGATE_PAIR = re.compile(r"[\ud800-\udbff][\udc00-\udfff]")
_MAX_DIAGNOSTIC_CHARS = 4096
_TRUNCATION_MARKER = " [truncated]"
_MAX_ID_PREVIEW_COUNT = 8
_JSON_ENCODER = json.JSONEncoder(ensure_ascii=True, sort_keys=True, allow_nan=False)


class _ProcessInvocation(TypedDict):
    argv: list[str]
    exit_code: int | None
    timed_out: bool


class _SerialWrite(TypedDict):
    kind: Literal["serial_write"]
    operation: str
    requested_bytes: int
    sha256: str
    accepted_bytes: int | None
    error_type: str | None


class _SerialDrain(TypedDict):
    kind: Literal["serial_drain"]
    operation: str
    completed: bool
    error_type: str | None


_Invocation = _ProcessInvocation | _SerialWrite | _SerialDrain
_invocations: ContextVar[list[_Invocation] | None] = ContextVar("transaction_invocations", default=None)
_serial_write_observation: ContextVar[tuple[object, int | None] | None] = ContextVar(
    "serial_write_observation", default=None
)
_DrainResult = TypeVar("_DrainResult")


@contextmanager
def capture_invocations() -> Iterator[list[_Invocation]]:
    """Collect observed attempts in call order, including in AnyIO worker threads."""
    records: list[_Invocation] = []
    token = _invocations.set(records)
    try:
        yield records
    finally:
        _invocations.reset(token)


def begin_process_invocation(argv: Sequence[str]) -> _ProcessInvocation | None:
    records = _invocations.get()
    if records is None:
        return None
    # Record before spawning, including attempts that fail to exec.
    invocation: _ProcessInvocation = {"argv": list(argv), "exit_code": None, "timed_out": False}
    records.append(invocation)
    return invocation


def last_process_exit_code(records: Sequence[_Invocation]) -> int | None:
    for record in reversed(records):
        if "argv" in record:
            return record["exit_code"]
    return None


def observe_serial_write_count(ser: object, accepted_bytes: int) -> None:
    """Report the confirmed host-accepted prefix for the active write, if any."""
    observation = _serial_write_observation.get()
    if observation is not None and observation[0] is ser:
        _serial_write_observation.set((ser, accepted_bytes))


def record_serial_write(
    ser: object, payload: bytes, *, operation: str, deadline: float | None = None,
) -> Any:
    """Observe a host write, preserving any absolute deadline for its submission."""
    records = _invocations.get()
    if records is None:
        if deadline is None:
            return ser.write(payload)  # type: ignore[attr-defined]
        return ser.write(payload, deadline=deadline)  # type: ignore[attr-defined]
    event: _SerialWrite = {
        "kind": "serial_write",
        "operation": operation,
        "requested_bytes": len(payload),
        "sha256": hashlib.sha256(payload).hexdigest(),
        "accepted_bytes": None,
        "error_type": None,
    }
    records.append(event)
    token = _serial_write_observation.set((ser, None))
    try:
        if deadline is None:
            written = ser.write(payload)  # type: ignore[attr-defined]
        else:
            written = ser.write(payload, deadline=deadline)  # type: ignore[attr-defined]
    except BaseException as exc:
        event["error_type"] = type(exc).__name__
        observation = _serial_write_observation.get()
        if observation is not None:
            accepted = observation[1]
            if type(accepted) is int and 0 <= accepted <= event["requested_bytes"]:
                event["accepted_bytes"] = accepted
        raise
    finally:
        _serial_write_observation.reset(token)
    if type(written) is int and 0 <= written <= event["requested_bytes"]:
        event["accepted_bytes"] = written
    return written


def record_serial_drain(
    ser: object,
    deadline: float,
    *,
    operation: str,
    drain: Callable[[object, float], _DrainResult],
) -> _DrainResult:
    """Observe the host drain only; it cannot confirm delivery to the peer."""
    records = _invocations.get()
    if records is None:
        return drain(ser, deadline)
    event: _SerialDrain = {
        "kind": "serial_drain",
        "operation": operation,
        "completed": False,
        "error_type": None,
    }
    records.append(event)
    try:
        result = drain(ser, deadline)
    except BaseException as exc:
        event["error_type"] = type(exc).__name__
        raise
    event["completed"] = result is True
    return result


class AuditLog:
    def __init__(self, settings: Settings, *, open_now: bool = True) -> None:
        self.settings = settings
        self.directory = settings.audit_dir
        self.path = self.directory / _LEDGER_NAME
        self._lock = threading.RLock()
        self._workspace_fd: int | None = None
        self._fd: int | None = None
        self._expected_ledger_stamp: tuple[int, int, int] | None = None
        self._directory_fd: int | None = None
        self._blocked_reason: str | None = None
        self._audit_failure: str | None = None
        self._marker_changed = False
        self._outstanding: dict[str, _MarkerStamp] = {}
        self._verified_marker_directory: _MarkerDirectoryStamp | None = None
        self._latched: set[str] = set()
        self._startup_clearance = settings.resolve_indeterminate
        if open_now:
            self.open()

    @property
    def blocked(self) -> bool:
        return self._marker_changed or self._audit_failure is not None or self._blocked_reason is not None

    def admission_state(self) -> Literal["ready", "latched", "closed"]:
        """Check the live audit gate without exposing its refusal reason."""
        with self._lock:
            if self.blocked:
                return "latched"
            if self._fd is None or self._directory_fd is None:
                return "closed"
            try:
                self._require_admission_locked()
            except IndeterminateAuditError:
                return "latched"
            return "ready"

    def require_admission(self) -> None:
        """Refuse offline preparation early; ``started`` still governs hardware I/O."""
        with self._lock:
            self._require_admission_locked()

    @contextmanager
    def dispatch(self, audit_id: str) -> Iterator[None]:
        """Validate the ledger and marker, then guard only the in-memory dispatch commit."""
        with self._lock:
            self._require_admission_locked(audit_id)
            yield

    def _require_admission_locked(self, audit_id: str | None = None) -> None:
        if self._audit_failure is not None:
            raise IndeterminateAuditError(self._audit_failure)
        if self._marker_changed:
            raise IndeterminateAuditError(_MARKER_CHANGED)
        if self._blocked_reason is not None:
            raise IndeterminateAuditError(self._blocked_reason)
        self._require_current_ledger()
        self._require_current_markers(audit_id)

    def _require_current_ledger(self) -> None:
        """Refuse edited, detached or substituted audit history without following it."""
        if self._fd is None or self._directory_fd is None:
            raise StartupError("audit log is not open")
        try:
            directory = PinnedDirectory(self.directory, self._directory_fd, private_parent=True)
            directory.require_current()
            public = directory.stat_entry(_LEDGER_NAME)
            if not os.path.samestat(public, self._require_unchanged_ledger(self._fd)):
                raise WorkspaceViolation("audit ledger no longer matches the locked private file")
        except (OSError, WorkspaceViolation) as exc:
            self._audit_failure = _HISTORY_CHANGED
            raise IndeterminateAuditError(self._audit_failure) from exc

    def _require_unchanged_ledger(self, fd: int) -> os.stat_result:
        metadata = os.fstat(fd)
        if _ledger_stamp(metadata) != self._expected_ledger_stamp:
            raise WorkspaceViolation("audit ledger metadata no longer matches the verified history")
        return metadata

    def close(self) -> None:
        with self._lock, ExitStack() as descriptors:
            self._expected_ledger_stamp = None
            self._verified_marker_directory = None
            for fd in (self._workspace_fd, self._directory_fd, self._fd):
                if fd is not None:
                    descriptors.callback(os.close, fd)
            self._workspace_fd = self._directory_fd = self._fd = None

    def latched(self, audit_id: str, *, tool: str, capability: str, reason: str) -> None:
        """Durably latch an operation by UUIDv4; use ``latch()`` without an operation ID."""
        if not _is_audit_id(audit_id):
            raise ValueError("audit_id must be a canonical lowercase UUIDv4")
        with self._lock:
            # Keep the outstanding marker even if a terminal is later written,
            # so a failed latch append cannot clear an unresolved operation.
            self._blocked_reason = (
                f"Operation {audit_id} left hardware state unknown; writes are latched. "
                "Inspect the audit log before restarting."
            )
            self._latched.add(audit_id)
            self._append(
                self._base(
                    audit_id=audit_id,
                    phase="latched",
                    tool=tool,
                    capability=capability,
                    target=None,
                    invocations=[],
                    input_sha256=None,
                    error=reason,
                )
            )

    def latch(self, reason: str) -> None:
        """Durably block writes after a state-unknown hardware operation."""
        self.latched(str(uuid.uuid4()), tool="unknown", capability="unknown", reason=reason)

    def open(self) -> None:
        with self._lock:
            if self._fd is None:
                self._open()

    def _open(self) -> None:
        try:
            workspace_fd = self._workspace_fd = open_private_directory(self.settings.workspace, create=True)
            # Keep ownership on the workspace inode, even if the audit name is replaced.
            self._lock_owner(workspace_fd, "workspace lease")
            directory_fd = self._directory_fd = open_private_directory(
                self.directory.name, parent_fd=workspace_fd, create=True
            )
            try:
                fd = self._fd = open_private_state_file_fd(_LEDGER_NAME, dir_fd=directory_fd, append=True)
            except WorkspaceViolation as exc:
                raise StartupError(
                    f"audit log {self.path} must be a singly linked, server-owned regular file"
                ) from exc
            directory = PinnedDirectory(self.directory, directory_fd, private_parent=True)
            self._lock_owner(fd, "ledger lease")
            try:
                directory.require_current()
                metadata = directory.require_entry(_LEDGER_NAME, fd)
                if not _is_owned_regular_file(metadata):
                    raise WorkspaceViolation("audit ledger is no longer an owned, singly linked regular file")
            except (OSError, WorkspaceViolation) as exc:
                raise StartupError(f"audit history {self.path} changed before startup replay") from exc
            if stat.S_IMODE(metadata.st_mode) != 0o600:
                os.fchmod(fd, 0o600)
            os.fsync(directory_fd)
            os.fsync(workspace_fd)
            marker_directory = _marker_directory_stamp(directory_fd)
            cache_markers = _marker_directory_settled(marker_directory)
            try:
                stamp = _ledger_stamp(os.fstat(fd))
                unresolved, latched = self._replay(fd)
                self._outstanding = self._read_outstanding(directory_fd)
                self._expected_ledger_stamp = stamp
                self._require_current_ledger()
            except (WorkspaceViolation, IndeterminateAuditError) as exc:
                self._audit_failure = _HISTORY_CHANGED
                raise StartupError(f"audit history {self.path} changed during startup replay") from exc
            if _marker_directory_stamp(directory_fd) != marker_directory:
                self._marker_changed = True
                raise StartupError(f"audit marker directory {self.directory} changed during startup replay")
            if cache_markers:
                self._verified_marker_directory = marker_directory
            # Clearance is a startup acknowledgement, not a standing policy
            # for later transport lifespans. Consume it even for a clean replay.
            clear_at_startup, self._startup_clearance = self._startup_clearance, False
            self._latched = set(latched)
            self._blocked_reason = None
            if self.blocked or not (unresolved or latched or self._outstanding):
                return
            # Reuse the ordered starts, then add latches and sorted marker-only IDs.
            unresolved.update(latched)
            ledger_count = len(unresolved)
            for audit_id in sorted(key for key in self._outstanding if key not in unresolved):
                unresolved[audit_id] = None
            if clear_at_startup:
                # A single acknowledgement per ID in this replay, regardless
                # of whether it appears in the ledger, marker files or both.
                for audit_id in unresolved:
                    if audit_id in self._outstanding:
                        self._require_outstanding(audit_id)
                    self._append(
                        {
                            "ts": _now(),
                            "audit_id": audit_id,
                            "phase": "operator_cleared",
                            "tool": None,
                            "capability": None,
                            "target": None,
                            "invocations": [],
                            "note": "operator acknowledged an indeterminate or latched record",
                        }
                    )
                    self._require_current_ledger()
                    self._clear_synced_outstanding(audit_id, tool="unknown", capability="unknown")
                self._require_current_markers()
                self._latched.clear()
                return
            if latched:
                self._blocked_reason = (
                    f"writes are latched by {len(latched)} prior state-unknown record(s) "
                    f"({_audit_id_preview(latched)}). Unresolved IDs: {_audit_id_preview(unresolved)} "
                    f"({len(unresolved)} total). "
                    f"Inspect {self.path} and restart with "
                    "HWBENCH_RESOLVE_INDETERMINATE=1."
                )
            elif len(unresolved) > ledger_count:
                self._blocked_reason = (
                    f"audit log has {len(unresolved)} unresolved write record(s) "
                    f"({_audit_id_preview(unresolved)}), including outstanding marker(s). "
                    f"Hardware may have changed. Inspect {self.path} and restart with "
                    "HWBENCH_RESOLVE_INDETERMINATE=1."
                )
            else:
                self._blocked_reason = (
                    f"audit log has {len(unresolved)} unmatched 'started' record(s) "
                    f"({_audit_id_preview(unresolved)}). Hardware may have changed. Inspect "
                    f"{self.path} and restart with HWBENCH_RESOLVE_INDETERMINATE=1."
                )
        except OSError as exc:
            self.close()
            raise StartupError(f"cannot open audit log {self.path}: {exc}") from exc
        except BaseException:
            self.close()
            raise

    def _lock_owner(self, fd: int, lease: str) -> None:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            raise StartupError(
                f"another bench process holds the audit log {lease} for {self.path}; "
                "one writer is allowed per workspace"
            ) from exc

    def _read_outstanding(self, directory_fd: int) -> dict[str, _MarkerStamp]:
        outstanding = {}
        with os.scandir(directory_fd) as entries:
            for entry in entries:
                if not entry.name.startswith(_OUTSTANDING_PREFIX):
                    continue
                audit_id = entry.name.removeprefix(_OUTSTANDING_PREFIX)
                try:
                    if not _is_audit_id(audit_id):
                        raise WorkspaceViolation("outstanding audit marker has an invalid audit ID")
                    metadata = entry.stat(follow_symlinks=False)
                    outstanding[audit_id] = _marker_stamp(metadata)
                except WorkspaceViolation as exc:
                    raise StartupError(
                        f"audit directory {self.directory} has an invalid outstanding marker: {entry.name!r}"
                    ) from exc
        return outstanding

    @staticmethod
    def _corrupt(line_number: int, path: Path) -> StartupError:
        return StartupError(
            f"audit log {path} has a corrupted record at line {line_number}; "
            "refusing to start because write history is unverifiable"
        )

    def _replay(self, fd: int) -> tuple[dict[str, None], dict[str, None]]:
        unmatched: dict[str, None] = {}
        latched: dict[str, None] = {}
        try:
            # Read the same inode we locked and append to; do not reopen its path.
            with open(fd, "rb", closefd=False) as handle:
                lines = iter(lambda: handle.readline(_MAX_RECORD_BYTES + 1), b"")
                for line_number, line in enumerate(lines, 1):
                    if len(line) > _MAX_RECORD_BYTES or not line.endswith(b"\n"):
                        raise self._corrupt(line_number, self.path)
                    if not line.startswith(b"{") and not line.strip(b" \t\r\n"):
                        continue
                    try:
                        record = decode_strict_json(line)
                    except (ValueError, RecursionError) as exc:
                        raise self._corrupt(line_number, self.path) from exc
                    if not isinstance(record, dict):
                        raise self._corrupt(line_number, self.path)
                    audit_id = record.get("audit_id")
                    phase = record.get("phase")
                    if not _is_audit_id(audit_id) or not isinstance(phase, str) or phase not in _VALID_PHASES:
                        raise self._corrupt(line_number, self.path)
                    if phase == "started":
                        if latched or audit_id in unmatched:
                            raise self._corrupt(line_number, self.path)
                        unmatched[audit_id] = None
                    elif phase in _TERMINAL_PHASES:
                        try:
                            del unmatched[audit_id]
                        except KeyError:
                            raise self._corrupt(line_number, self.path) from None
                    elif phase == "latched":
                        latched[audit_id] = None
                    elif phase == "operator_cleared":
                        # A marker can outlive a visible clearance (or be the
                        # only record of an operation), so no start is required.
                        unmatched.pop(audit_id, None)
                        latched.pop(audit_id, None)
        except OSError as exc:
            raise StartupError(f"cannot read audit history {self.path}: {exc}") from exc
        return unmatched, latched

    def _require_directory_fd(self) -> int:
        if self._directory_fd is None:
            raise StartupError("audit log is not open")
        return self._directory_fd

    def _require_current_markers(self, audit_id: str | None = None) -> None:
        """Refuse new I/O when the marker set differs from replay and our own durable updates."""
        directory_fd = self._require_directory_fd()
        try:
            if audit_id is not None and audit_id not in self._outstanding:
                raise WorkspaceViolation("outstanding audit marker was not recorded")
            stamp = _marker_directory_stamp(directory_fd)
            if stamp == self._verified_marker_directory:
                # In-place edits do not affect directory metadata.
                for known_id in self._outstanding:
                    self._require_outstanding(known_id)
                if not self._outstanding:
                    return
                after = _marker_directory_stamp(directory_fd)
                if after == stamp:
                    return
                stamp = after
            cacheable = _marker_directory_settled(stamp)
            if self._read_outstanding(directory_fd) != self._outstanding or (
                _marker_directory_stamp(directory_fd) != stamp
            ):
                raise WorkspaceViolation("outstanding audit marker set differs from the verified set")
            self._verified_marker_directory = stamp if cacheable else None
        except (OSError, StartupError, WorkspaceViolation) as exc:
            self._marker_changed = True
            raise IndeterminateAuditError(_MARKER_CHANGED) from exc

    def _mark_outstanding(self, audit_id: str) -> None:
        directory_fd = self._require_directory_fd()
        marker = _OUTSTANDING_PREFIX + audit_id
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
        fd = os.open(marker, flags, 0o600, dir_fd=directory_fd)
        try:
            metadata = os.fstat(fd)
            if stat.S_IMODE(metadata.st_mode) != 0o600:
                os.fchmod(fd, 0o600)
                metadata = os.fstat(fd)
            stamp = _marker_stamp(metadata)
            os.fsync(fd)
        finally:
            os.close(fd)
        os.fsync(directory_fd)
        self._outstanding[audit_id] = stamp

    def _require_outstanding(self, audit_id: str) -> None:
        directory_fd = self._require_directory_fd()
        try:
            expected = self._outstanding[audit_id]
            metadata = os.stat(_OUTSTANDING_PREFIX + audit_id, dir_fd=directory_fd, follow_symlinks=False)
            if _marker_stamp(metadata) != expected:
                raise WorkspaceViolation("outstanding audit marker no longer matches its recorded generation")
        except (OSError, WorkspaceViolation, KeyError) as exc:
            # This marker is not trustworthy, but the pinned ledger may
            # still record evidence for other workers already doing I/O.
            self._marker_changed = True
            raise IndeterminateAuditError(_MARKER_CHANGED) from exc

    def _clear_outstanding(self, audit_id: str) -> None:
        if audit_id in self._outstanding:
            self._require_outstanding(audit_id)
            try:
                directory_fd = self._require_directory_fd()
                try:
                    os.unlink(_OUTSTANDING_PREFIX + audit_id, dir_fd=directory_fd)
                except FileNotFoundError as exc:
                    self._marker_changed = True
                    raise IndeterminateAuditError(_MARKER_CHANGED) from exc
                os.fsync(directory_fd)
                del self._outstanding[audit_id]
            except IndeterminateAuditError:
                raise
            except BaseException:
                self._audit_failure = "Clearing an outstanding audit marker failed; writes are blocked."
                raise

    def _clear_synced_outstanding(self, audit_id: str, *, tool: str, capability: str) -> None:
        try:
            self._clear_outstanding(audit_id)
        except IndeterminateAuditError as marker_error:
            # The resolving record is already durable. A missing or substituted
            # marker must not let replay reopen admission after this refusal.
            try:
                self.latched(audit_id, tool=tool, capability=capability, reason=str(marker_error))
            except Exception as append_error:
                marker_error.add_note(f"Could not retain the marker-loss latch: {append_error}")
            raise

    def _append(self, record: dict[str, Any]) -> None:
        with self._lock:
            if self._audit_failure is not None:
                raise IndeterminateAuditError(self._audit_failure)
            if self._fd is None:
                raise StartupError("audit log is not open")
            try:
                payload = _encode_record(record)
                # Check the pinned file, not its pathname: an unchanged ledger
                # may still record a terminal after its directory is detached.
                original = self._require_unchanged_ledger(self._fd)
                view = memoryview(payload)
                while view:
                    written = os.write(self._fd, view)
                    if written <= 0:
                        raise OSError("short audit write")
                    view = view[written:]
                written_metadata = os.fstat(self._fd)
                written_stamp = _ledger_stamp(written_metadata)
                if written_metadata.st_size != original.st_size + len(payload):
                    raise WorkspaceViolation("audit ledger size changed during append")
                # Do not adopt a stamp from an intervening edit during fsync.
                os.fsync(self._fd)
                if _ledger_stamp(os.fstat(self._fd)) != written_stamp:
                    raise WorkspaceViolation("audit ledger metadata changed during fsync")
                self._expected_ledger_stamp = written_stamp
            except WorkspaceViolation as exc:
                self._audit_failure = _HISTORY_CHANGED
                raise IndeterminateAuditError(self._audit_failure) from exc
            except BaseException:
                # Encoding must finish before the first write. I/O failures
                # may instead leave a prefix or a whole unsynced line visible.
                self._audit_failure = "Writing the audit log failed; writes are blocked."
                raise

    def _base(
        self,
        *,
        audit_id: str,
        phase: str,
        tool: str,
        capability: str | None,
        target: dict[str, Any] | None,
        invocations: list[Any],
        input_sha256: str | None,
        exit_code: int | None = None,
        error: str | None = None,
        note: str | None = None,
    ) -> dict[str, Any]:
        return {
            "ts": _now(),
            "audit_id": audit_id,
            "phase": phase,
            "tool": tool,
            "capability": capability,
            "target": target,
            "invocations": invocations,
            "input_sha256": input_sha256,
            "exit_code": exit_code,
            "error": _bounded_diagnostic(error),
            "note": _bounded_diagnostic(note),
        }

    def deny(self, *, tool: str, capability: str | None, reason: str) -> None:
        self._append(
            self._base(
                audit_id=str(uuid.uuid4()),
                phase="denied",
                tool=tool,
                capability=capability,
                target=None,
                invocations=[],
                input_sha256=None,
                error=reason,
            )
        )

    def started(
        self,
        *,
        tool: str,
        capability: str,
        target: dict[str, Any],
        invocations: list[Any],
        input_sha256: str | None,
    ) -> str:
        with self._lock:
            self._require_admission_locked()
            audit_id = str(uuid.uuid4())
            try:
                self._append(
                    self._base(
                        audit_id=audit_id,
                        phase="started",
                        tool=tool,
                        capability=capability,
                        target=target,
                        invocations=invocations,
                        input_sha256=input_sha256,
                    )
                )
                try:
                    self._mark_outstanding(audit_id)
                except BaseException:
                    self._audit_failure = "Creating an outstanding audit marker failed; writes are blocked."
                    raise
            except OSError as exc:
                raise StartupError(
                    f"audit append failed before hardware I/O; refusing write: {exc}"
                ) from exc
        return audit_id

    def completed(
        self,
        audit_id: str,
        *,
        tool: str,
        capability: str,
        target: dict[str, Any] | None = None,
        invocations: list[Any] | None = None,
        input_sha256: str | None = None,
        exit_code: int | None = None,
        note: str | None = None,
        outcome: dict[str, Any] | None = None,
    ) -> None:
        self._terminal(
            audit_id,
            phase="completed",
            tool=tool,
            capability=capability,
            target=target,
            invocations=invocations,
            input_sha256=input_sha256,
            exit_code=exit_code,
            note=note,
            outcome=outcome,
        )

    def failed(
        self,
        audit_id: str,
        *,
        tool: str,
        capability: str,
        error: str,
        target: dict[str, Any] | None = None,
        invocations: list[Any] | None = None,
        input_sha256: str | None = None,
        exit_code: int | None = None,
        notes: Sequence[str] = (),
        outcome: dict[str, Any] | None = None,
    ) -> None:
        self._terminal(
            audit_id,
            phase="failed",
            tool=tool,
            capability=capability,
            target=target,
            invocations=invocations,
            input_sha256=input_sha256,
            exit_code=exit_code,
            error=error,
            note=_join_failure_notes(notes),
            outcome=outcome,
        )

    def _terminal(
        self,
        audit_id: str,
        *,
        phase: str,
        tool: str,
        capability: str,
        target: dict[str, Any] | None,
        invocations: list[Any] | None,
        input_sha256: str | None,
        exit_code: int | None,
        error: str | None = None,
        note: str | None = None,
        outcome: dict[str, Any] | None = None,
    ) -> None:
        record = self._base(
            audit_id=audit_id,
            phase=phase,
            tool=tool,
            capability=capability,
            target=target,
            invocations=list(invocations or []),
            input_sha256=input_sha256,
            exit_code=exit_code,
            error=error,
            note=note,
        )
        if outcome is not None:
            record["outcome"] = outcome
        with self._lock:
            try:
                self._require_outstanding(audit_id)
            except IndeterminateAuditError as marker_error:
                # A terminal without a trustworthy marker could make replay
                # treat an unsynced record as final. Keep the observed evidence
                # without resolving the start or touching the marker.
                if audit_id in self._outstanding and record["invocations"]:
                    self._latched.add(audit_id)
                    record["phase"] = "latched"
                    record["observed_phase"] = phase
                    try:
                        self._append(record)
                    except Exception as append_error:
                        marker_error.add_note(f"Could not retain observed audit evidence: {append_error}")
                raise
            try:
                self._append(record)
            except OSError as exc:
                # Leave the pre-I/O marker in place when the terminal could
                # not be encoded or durably synced.
                reason = (
                    f"terminal audit append failed for {audit_id}: {exc}. "
                    "Operation state is indeterminate; writes are blocked."
                )
                raise IndeterminateAuditError(reason) from exc
            self._require_current_ledger()
            if audit_id not in self._latched:
                try:
                    self._clear_synced_outstanding(audit_id, tool=tool, capability=capability)
                except OSError as exc:
                    raise IndeterminateAuditError(
                        f"cannot clear outstanding audit marker for {audit_id}: {exc}"
                    ) from exc


def _record_too_large() -> OSError:
    return OSError(f"audit record exceeds {_MAX_RECORD_BYTES} bytes")


def _preflight_string(text: str, remaining: int) -> int:
    chars = len(text)
    size = chars + 2  # At least one byte per character, plus the quotes.
    if size > remaining:
        raise _record_too_large()

    ascii_only = text.isascii()
    if chars * (6 if ascii_only else 12) + 2 > remaining:
        # iterencode escapes a whole string before yielding it. Size uncertain
        # strings with the same escaper in bounded chunks, omitting extra quotes.
        size = 2
        for start in range(0, chars, _ESCAPE_CHUNK_CHARS):
            chunk = text[start:start + _ESCAPE_CHUNK_CHARS]
            size += len(json.encoder.encode_basestring_ascii(chunk)) - 2
            if size > remaining:
                raise _record_too_large()

    # Check the original string so a pair cannot straddle chunk boundaries.
    # JSON replay joins adjacent high and low surrogates into one astral scalar.
    if not ascii_only and _SURROGATE_PAIR.search(text) is not None:
        raise ValueError("adjacent surrogate code points do not round-trip through JSON")
    return remaining - size


def _preflight_value(value: Any, remaining: int, depth: int = 0) -> int:
    """Charge a wire-size lower bound while validating the tree from its parent's depth."""
    kind = type(value)
    if kind is str:
        return _preflight_string(value, remaining)
    if kind is dict or kind is list or kind is tuple:
        depth += 1
        if depth > JSON_MAX_DEPTH:
            raise ValueError(f"JSON container depth exceeds {JSON_MAX_DEPTH}")
        count = len(value)
        remaining -= 2 + max(0, count - 1)  # Container delimiters and commas.
        if kind is dict:
            remaining -= count  # Colons.
            if remaining < 3 * count:  # Two key quotes and at least one byte per value.
                raise _record_too_large()
            for key, item in value.items():
                if type(key) is not str:
                    raise TypeError("audit JSON object keys must be strings")
                remaining = _preflight_string(key, remaining)
                remaining = _preflight_value(item, remaining, depth)
        else:
            if remaining < count:
                raise _record_too_large()
            for item in value:
                remaining = _preflight_value(item, remaining, depth)
    elif value is None:
        remaining -= 4
    elif kind is bool:
        remaining -= 4 if value else 5
    elif issubclass(kind, int):
        bits = int.bit_length(value)
        if bits >= _JSON_INTEGER_LIMIT_BITS and (
            int.__ge__(value, _JSON_INTEGER_LIMIT) or int.__le__(value, _JSON_INTEGER_LOWER_BOUND)
        ):
            raise ValueError(f"JSON integer exceeds {JSON_INTEGER_DIGITS} digits")
        # Charge a lower bound on decimal digits without converting to text.
        remaining -= max(1, bits // 4)
    elif issubclass(kind, float):
        if not math.isfinite(value):
            raise ValueError("non-finite JSON number")
        remaining -= 1
    else:
        raise TypeError("unsupported audit JSON value")
    if remaining < 0:
        raise _record_too_large()
    return remaining


def _encode_record(record: dict[str, Any]) -> bytearray:
    """Buffer up to one record before making any change to the ledger."""
    encoder = _JSON_ENCODER
    try:
        budget = _MAX_RECORD_BYTES - 1  # Reserve LF in both paths.
        charged = budget - _preflight_value(record, budget)
        # Strings expand by at most 12x and punctuation by at most 2x.
        # Integers fit within 8x their charge, and the other scalars use at
        # most 32 bytes (including the longest finite binary64 repr).
        if charged * _MAX_JSON_EXPANSION <= budget:
            payload = bytearray(encoder.encode(record), "ascii")
        else:
            payload = bytearray()
            for fragment in encoder.iterencode(record):
                if len(payload) + len(fragment) > budget:
                    raise _record_too_large()
                payload.extend(fragment.encode("ascii"))
    except (TypeError, ValueError, RecursionError) as exc:
        raise OSError("audit record cannot be encoded as JSON") from exc
    if len(payload) > budget:
        raise _record_too_large()
    payload.append(0x0A)
    return payload


def _is_audit_id(value: object) -> bool:
    return isinstance(value, str) and _AUDIT_ID_PATTERN.fullmatch(value) is not None


def _audit_id_preview(ids: dict[str, None]) -> str:
    preview = list(islice(ids, _MAX_ID_PREVIEW_COUNT))
    omitted = len(ids) - len(preview)
    if omitted:
        preview.append(f"... (+{omitted} more)")
    return ", ".join(preview)


def _bounded_diagnostic(text: str | None) -> str | None:
    if text is None or len(text) <= _MAX_DIAGNOSTIC_CHARS:
        return text
    # Even a supplementary Unicode character uses at most 12 JSON bytes.
    return text[:_MAX_DIAGNOSTIC_CHARS - len(_TRUNCATION_MARKER)] + _TRUNCATION_MARKER


def _join_failure_notes(notes: Sequence[str]) -> str | None:
    if isinstance(notes, str):
        return notes
    # One extra character lets _bounded_diagnostic distinguish a full note from a truncated one.
    remaining = _MAX_DIAGNOSTIC_CHARS + 1
    parts: list[str] = []
    for note in notes:
        if not isinstance(note, str):
            continue
        if parts:
            remaining -= 1  # Newline separator.
        prefix = note[:remaining]
        parts.append(prefix)
        remaining -= len(prefix)
        if remaining == 0:
            break
    return "\n".join(parts) if parts else None


def _is_owned_regular_file(metadata: os.stat_result) -> bool:
    return stat.S_ISREG(metadata.st_mode) and metadata.st_uid == os.geteuid() and metadata.st_nlink == 1


def _marker_directory_stamp(fd: int) -> _MarkerDirectoryStamp:
    metadata = os.fstat(fd)
    return metadata.st_size, metadata.st_mtime_ns, metadata.st_ctime_ns


def _marker_directory_settled(stamp: _MarkerDirectoryStamp) -> bool:
    return time.time_ns() - max(stamp[1], stamp[2]) >= _MARKER_DIRECTORY_SETTLE_NS


def _marker_stamp(metadata: os.stat_result) -> _MarkerStamp:
    if (
        not _is_owned_regular_file(metadata)
        or stat.S_IMODE(metadata.st_mode) != 0o600
        or metadata.st_size != 0
    ):
        raise WorkspaceViolation("outstanding audit marker is not an empty private regular file")
    return metadata.st_dev, metadata.st_ino, metadata.st_mtime_ns, metadata.st_ctime_ns


def _ledger_stamp(metadata: os.stat_result) -> tuple[int, int, int]:
    if not _is_owned_regular_file(metadata) or stat.S_IMODE(metadata.st_mode) != 0o600:
        raise WorkspaceViolation("audit ledger is no longer a locked private file")
    return metadata.st_size, metadata.st_mtime_ns, metadata.st_ctime_ns


def _now() -> str:
    return datetime.now(UTC).isoformat()
