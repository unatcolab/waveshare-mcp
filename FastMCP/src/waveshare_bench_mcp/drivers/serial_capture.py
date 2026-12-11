"""Passive UART/RS232/RS485 capture and baud estimation."""

from __future__ import annotations

import hashlib
import os
import re
import re._constants as _re_const
import re._parser as _re_parser
import select
import time
from collections.abc import Callable, Iterable
from contextlib import ExitStack, closing
from dataclasses import dataclass
from math import ceil
from pathlib import Path

from serial.serialposix import Serial
from serial.serialutil import PortNotOpenError, SerialException, SerialTimeoutException, Timeout, to_bytes

from ..audit import observe_serial_write_count
from ..errors import AdapterIdentityError, ToolInputError, WorkspaceViolation
from ..models import BaudCandidate, BaudEstimateResult, SerialCaptureResult
from ..safety import (
    MAX_CAPTURE_SECONDS,
    PinnedArtifact,
    artifact_tag,
    bytes_sha256,
    pin_private_directory,
    preview_text,
    publish_artifact_files,
    require_bounded_seconds,
)
from .serial_endpoint import SerialEndpoint, tty_lease

_OS_CLOSE = os.close
MAX_CAPTURE_BYTES = 32 * 1024 * 1024
PREVIEW_LIMIT = 4096
BAUD_TOTAL_DEADLINE = 30.0
MAX_BAUD_SAMPLE_SECONDS = 3.0
MAX_BAUD_CANDIDATES = 8
MAX_BAUD_SAMPLE_BYTES = 4096
SERIAL_READ_TIMEOUT = 0.1
DEFAULT_SERIAL_WRITE_TIMEOUT = 2.0
MIN_IDLE_TIMEOUT_SECONDS = 0.05
MAX_IDLE_TIMEOUT_SECONDS = 10.0
MAX_STOP_REGEX_CHARS = 256
# Search up to 8 KiB across each read boundary, with one extra byte of
# context when earlier input has been discarded.
_STOP_REGEX_TAIL_BYTES = 4096
_REPEAT_OPS = frozenset({_re_const.MAX_REPEAT, _re_const.MIN_REPEAT})
_POSSESSIVE_OPS = frozenset(
    op
    for name in ("POSSESSIVE_REPEAT", "POSSESSIVE_REPEAT_ONE")
    if (op := getattr(_re_const, name, None)) is not None
)
_GROUPREF_OPS = frozenset(
    op
    for name in (
        "GROUPREF",
        "GROUPREF_IGNORE",
        "GROUPREF_EXISTS",
        "GROUPREF_LOC_IGNORE",
        "GROUPREF_UNI_IGNORE",
    )
    if (op := getattr(_re_const, name, None)) is not None
)
_ASSERT_OPS = frozenset(
    op
    for name in ("ASSERT", "ASSERT_NOT")
    if (op := getattr(_re_const, name, None)) is not None
)


def _is_broad_atom(subpattern: object) -> bool:
    for op, av in subpattern:  # type: ignore[attr-defined]
        if op in (_re_const.ANY, _re_const.ANY_ALL):
            return True
        if op == _re_const.IN:
            # Negated character classes ([^\x00]) or multi-category unions ([\s\S], [\w\W])
            # match almost every byte and behave like wildcards under backtracking.
            if any(sub_op == _re_const.NEGATE for sub_op, _ in av):
                return True
            if sum(1 for sub_op, _ in av if sub_op == _re_const.CATEGORY) >= 2:
                return True
        if op == _re_const.SUBPATTERN and _is_broad_atom(av[-1]):
            return True
    return False


def _validate_stop_regex_ast(
    subpattern: object,
    *,
    in_repeat: bool = False,
    budget: dict[str, int] | None = None,
) -> None:
    """Reject ReDoS constructs across the entire parsed byte AST upfront.

    Why: Python's _sre backtracking search holds the GIL in C across the 8 KiB tail window, so
    nested quantifiers, adjacent multi-repeats (e.g. a+a+a+b), repeated alternations, or grouped
    wildcard chains ((?:.*)(?:.*)...) would freeze the event loop and hardware locks past deadlines.
    """
    if budget is None:
        budget = {"multi": 0, "wildcards": 0}
    prev_was_multi = False
    for op, av in subpattern:  # type: ignore[attr-defined]
        if op in _GROUPREF_OPS:
            raise ToolInputError("stop_on_regex must not contain backreferences")
        if op in _REPEAT_OPS:
            _min_rep, max_rep, body = av
            if in_repeat:
                raise ToolInputError(
                    "stop_on_regex contains nested quantifiers risking catastrophic backtracking"
                )
            multi = max_rep is _re_const.MAXREPEAT or int(max_rep) > 1
            if multi:
                if prev_was_multi:
                    raise ToolInputError(
                        "stop_on_regex contains adjacent quantifiers risking catastrophic backtracking"
                    )
                budget["multi"] += 1
                if budget["multi"] > 2:
                    raise ToolInputError(
                        "stop_on_regex exceeds maximum of 2 non-possessive quantifiers"
                    )
                if _is_broad_atom(body):
                    budget["wildcards"] += 1
                    if budget["wildcards"] > 1:
                        raise ToolInputError(
                            "stop_on_regex contains multiple wildcard quantifiers risking catastrophic backtracking"
                        )
            _validate_stop_regex_ast(body, in_repeat=in_repeat or multi, budget=budget)
            prev_was_multi = multi
        elif op in _POSSESSIVE_OPS:
            _min_rep, _max_rep, body = av
            _validate_stop_regex_ast(body, in_repeat=False, budget=budget)
            prev_was_multi = False
        elif op == _re_const.SUBPATTERN:
            before_multi = budget["multi"]
            _validate_stop_regex_ast(av[-1], in_repeat=in_repeat, budget=budget)
            # Treat a single-atom group ending in a multi-repeat like a multi-repeat for adjacency checks.
            prev_was_multi = budget["multi"] > before_multi and len(av[-1]) == 1
        elif op == _re_const.ATOMIC_GROUP:
            _validate_stop_regex_ast(av, in_repeat=False, budget=budget)
            prev_was_multi = False
        elif op == _re_const.BRANCH:
            if in_repeat:
                raise ToolInputError(
                    "stop_on_regex contains alternation inside a repetition risking catastrophic backtracking"
                )
            for branch in av[1]:
                branch_budget = dict(budget)
                _validate_stop_regex_ast(branch, in_repeat=False, budget=branch_budget)
            prev_was_multi = False
        elif op in _ASSERT_OPS:
            if in_repeat:
                raise ToolInputError("stop_on_regex contains lookaround inside a repetition")
            _validate_stop_regex_ast(av[1], in_repeat=False, budget=budget)
            prev_was_multi = False
        else:
            prev_was_multi = False


def validate_idle_timeout(idle_timeout_sec: float | None) -> float | None:
    if idle_timeout_sec is None:
        return None
    require_bounded_seconds(idle_timeout_sec, "idle_timeout_sec", MAX_IDLE_TIMEOUT_SECONDS)
    if idle_timeout_sec < MIN_IDLE_TIMEOUT_SECONDS:
        raise ToolInputError(f"idle_timeout_sec must be at least {MIN_IDLE_TIMEOUT_SECONDS}")
    return float(idle_timeout_sec)


def compile_stop_regex(pattern: str | re.Pattern[bytes] | None) -> re.Pattern[bytes] | None:
    if pattern is None:
        return None
    if isinstance(pattern, re.Pattern):
        return pattern
    if not isinstance(pattern, str) or not pattern:
        raise ToolInputError("stop_on_regex must be a nonempty ASCII regex string")
    if len(pattern) > MAX_STOP_REGEX_CHARS:
        raise ToolInputError(f"stop_on_regex exceeds {MAX_STOP_REGEX_CHARS} characters")
    if not pattern.isascii():
        raise ToolInputError(
            "stop_on_regex must be ASCII (use \\xNN escapes to match raw non-ASCII bytes)"
        )
    try:
        raw_pattern = pattern.encode("ascii")
        # Parse the exact bytes pattern that re.compile executes so AST checks match 1:1.
        parsed = _re_parser.parse(raw_pattern)
        compiled = re.compile(raw_pattern)
    except (UnicodeEncodeError, re.error) as exc:
        raise ToolInputError(f"invalid stop_on_regex pattern: {exc}") from exc
    _validate_stop_regex_ast(parsed)
    return compiled


def _stop_regex_matches(pattern: re.Pattern[bytes], tail: bytearray, chunk: bytes) -> bool:
    window = 2 * _STOP_REGEX_TAIL_BYTES
    if len(chunk) > window:
        # An oversized read must not splice bytes across a dropped middle.
        tail[:] = memoryview(chunk)[-(window + 1) :]
        return pattern.search(tail, 1) is not None
    keep = min(_STOP_REGEX_TAIL_BYTES, window - len(chunk)) + 1
    start = 0
    if len(tail) > keep:
        del tail[:-keep]
        # Keep the real preceding byte for line and word boundaries, but
        # don't allow a match to start at the artificial start of the buffer.
        start = 1
    tail.extend(chunk)
    return pattern.search(tail, start) is not None

STANDARD_BAUDS = (
    300, 600, 1200, 2400, 4800, 9600, 14400, 19200, 38400, 57600, 115200, 230400,
    460800, 500000, 576000, 921600, 1000000, 1500000, 2000000, 3000000,
    4000000, 6000000, 7500000, 9000000,
)
_STANDARD_BAUDS_SET = frozenset(STANDARD_BAUDS)


def validate_baudrate(
    baudrate: int, max_baudrate: int | None = None, *, min_baudrate: int | None = None
) -> int:
    if type(baudrate) is not int or baudrate not in _STANDARD_BAUDS_SET:
        raise ToolInputError(
            f"baudrate {baudrate} is not a standard rate; choose one of {STANDARD_BAUDS}"
        )
    if min_baudrate is not None and baudrate < min_baudrate:
        raise ToolInputError(f"baudrate {baudrate} is below the adapter minimum {min_baudrate}")
    if max_baudrate is not None and baudrate > max_baudrate:
        raise ToolInputError(f"baudrate {baudrate} exceeds the adapter limit {max_baudrate}")
    return baudrate


BYTESIZE = {7: 7, 8: 8}
PARITY = {"N": "N", "E": "E", "O": "O"}
STOPBITS = {1: 1, 2: 2}


def validate_framing(bytesize: int, parity: str, stopbits: int) -> tuple[int, str, int]:
    if type(bytesize) is not int or bytesize not in BYTESIZE:
        raise ToolInputError(f"bytesize must be one of {tuple(BYTESIZE)}")
    if type(parity) is not str or parity not in PARITY:
        raise ToolInputError(f"parity must be one of {tuple(PARITY)}")
    if type(stopbits) is not int or stopbits not in STOPBITS:
        raise ToolInputError(f"stopbits must be one of {tuple(STOPBITS)}")
    return BYTESIZE[bytesize], PARITY[parity], STOPBITS[stopbits]


def _io_poller(fd: int, event: int, abort_fd: int) -> select.poll:
    poller = select.poll()
    poller.register(fd, event)
    poller.register(abort_fd, select.POLLIN)
    return poller


def _poll_ready(poller: select.poll, abort_fd: int, timeout: Timeout) -> bool | None:
    """Return True for readiness, False for timeout, or None for cancellation."""
    remaining = timeout.time_left()
    if remaining == 0 and not timeout.is_non_blocking:
        return False
    events = poller.poll(None if remaining is None else ceil(remaining * 1000))
    if not events:
        return False
    for fd, flags in events:
        if fd == abort_fd:
            if not flags & select.POLLIN:
                raise SerialException("serial cancellation pipe is unavailable")
            os.read(abort_fd, 1000)
            return None
    _dev_fd, dev_flags = events[0]
    if dev_flags & (select.POLLERR | select.POLLNVAL):
        raise SerialException("serial port reports a poll error (device disconnected or unavailable)")
    # Allow draining remaining kernel-buffered bytes on POLLIN | POLLHUP before reporting disconnect.
    if (dev_flags & select.POLLHUP) and not (dev_flags & select.POLLIN):
        raise SerialException("serial port reports a poll error (device disconnected or unavailable)")
    return True


def _write_expired(timeout: Timeout, deadline: float | None) -> bool:
    if timeout.is_non_blocking:
        return deadline is not None and Timeout.TIME() >= deadline
    return timeout.expired()


class _BoundSerial(Serial):
    """Keep pyserial's tty setup, but poll the pinned fd without FD_SETSIZE limits."""

    def __init__(self, endpoint: SerialEndpoint, baudrate: int, **kwargs) -> None:
        self._endpoint = endpoint
        self._resources = ExitStack()
        self._read_poller: select.poll | None = None
        self._write_poller: select.poll | None = None
        super().__init__(endpoint.port, baudrate, **kwargs)

    def open(self) -> None:
        if self.is_open:
            raise SerialException("port is already open")
        # Registrations belong to the tty and cancellation pipes of this open.
        self._read_poller = self._write_poller = None
        endpoint = self._endpoint
        if endpoint.snapshot is None:
            raise AdapterIdentityError(f"no kernel USB tty binding was observed for {endpoint.port}")
        with ExitStack() as resources:
            try:
                self._lease = resources.enter_context(tty_lease(endpoint.port))
            except (OSError, ValueError) as exc:
                raise AdapterIdentityError(f"cannot bind USB tty {endpoint.port}: {exc}") from exc
            if self._lease.snapshot != endpoint.snapshot or not endpoint.matches(self._lease.snapshot):
                raise AdapterIdentityError(f"USB tty {endpoint.port} changed since discovery")
            self.portstr = self._lease.open_path
            try:
                super().open()
            except BaseException:
                # pyserial allocates 4 abort-pipe FDs before _reconfigure_port and only closes self.fd
                # on failure; close() unconditionally detaches and closes any leaked abort pipes.
                try:
                    self.close()
                except Exception:
                    pass
                raise
            finally:
                self.portstr = endpoint.port
            self._resources = resources.pop_all()

    def _reconfigure_port(self, force_update=False) -> None:
        # pyserial calls this on its freshly opened fd before termios,
        # explicit modem-line setup, or flushing any data.
        self._lease.check(self.fd)
        super()._reconfigure_port(force_update=force_update)

    def write(self, data: bytes, *, deadline: float | None = None) -> int:
        written = 0
        try:
            if not self.is_open:
                raise PortNotOpenError()
            duration = self._write_timeout
            timeout = Timeout(float("inf") if deadline is not None and duration is None else duration)
            if deadline is not None and not timeout.is_non_blocking:
                # Poll and each short-write retry use the same absolute cap.
                timeout.target_time = min(timeout.target_time, deadline)
            fd = self.fd
            self._lease.check(fd)
            payload = memoryview(to_bytes(data))
            if not payload:
                return 0
            abort_fd = self.pipe_abort_write_r
            poller = self._write_poller
            if poller is None:
                self._write_poller = poller = _io_poller(fd, select.POLLOUT, abort_fd)
            while written < len(payload):
                try:
                    ready = _poll_ready(poller, abort_fd, timeout)
                    if ready is None:
                        break
                    if not ready:
                        if timeout.is_non_blocking:
                            break
                        raise SerialTimeoutException("Write timeout")
                    self._lease.check(fd)
                    if _write_expired(timeout, deadline):
                        raise SerialTimeoutException("Write timeout")
                    count = os.write(fd, payload[written:] if written else payload)
                except AdapterIdentityError as exc:
                    if not written:
                        raise
                    # Callers treat an identity error as proof that no bytes were sent.
                    raise SerialException(f"serial identity changed after accepting {written} bytes: {exc}") from exc
                except (BlockingIOError, InterruptedError):
                    if timeout.is_non_blocking:
                        break
                    continue
                except SerialException:
                    raise
                except OSError as exc:
                    raise SerialException(f"write failed: {exc}") from exc
                written += count
                if timeout.is_non_blocking:
                    break
                if not count:
                    raise SerialException("serial port reported write readiness but accepted no data")
            # Fail closed if kernel submission itself overran the write deadline, even when all
            # bytes were accepted: callers treat an over-budget write as indeterminate rather than
            # continuing silently into drain/readback.
            if written == len(payload) and _write_expired(timeout, deadline):
                raise SerialTimeoutException(f"Write timeout after accepting {written} bytes")
            return written
        finally:
            # Count only successful syscall returns, even when the write raises.
            observe_serial_write_count(self, written)

    def read(self, size: int = 1) -> bytes:
        if not self.is_open:
            raise PortNotOpenError()
        timeout = Timeout(self._timeout)
        fd = self.fd
        self._lease.check(fd)
        if size <= 0:
            return b""
        abort_fd = self.pipe_abort_read_r
        poller = self._read_poller
        if poller is None:
            self._read_poller = poller = _io_poller(fd, select.POLLIN, abort_fd)
        data: bytes | bytearray = b""
        while len(data) < size:
            try:
                if not _poll_ready(poller, abort_fd, timeout):
                    break
                self._lease.check(fd)
                if not timeout.is_non_blocking and timeout.expired():
                    break
                chunk = os.read(fd, size - len(data))
            except (BlockingIOError, InterruptedError):
                if timeout.is_non_blocking:
                    break
                continue
            except SerialException:
                raise
            except OSError as exc:
                raise SerialException(f"read failed: {exc}") from exc
            if not chunk:
                raise SerialException("serial port reported read readiness but returned no data (device disconnected?)")
            if not data:
                data = chunk
            else:
                if isinstance(data, bytes):
                    data = bytearray(data)
                data.extend(chunk)
            if timeout.is_non_blocking:
                break
        return data if isinstance(data, bytes) else bytes(data)

    def read_available(self, size: int = 1) -> bytes:
        """Poll once and return immediately available bytes instead of stalling to fill size bytes.

        Why: _BoundSerial.read(4096) follows pyserial semantics and loops up to SERIAL_READ_TIMEOUT
        (100ms) even after 10 bytes arrive, which adds 100ms latency per UDS frame and overshoots
        short idle_timeout_sec windows.
        """
        if not self.is_open:
            raise PortNotOpenError()
        timeout = Timeout(self._timeout)
        fd = self.fd
        self._lease.check(fd)
        if size <= 0:
            return b""
        abort_fd = self.pipe_abort_read_r
        poller = self._read_poller
        if poller is None:
            self._read_poller = poller = _io_poller(fd, select.POLLIN, abort_fd)
        while True:
            try:
                if not _poll_ready(poller, abort_fd, timeout):
                    return b""
                self._lease.check(fd)
                if not timeout.is_non_blocking and timeout.expired():
                    return b""
                chunk = os.read(fd, size)
            except (BlockingIOError, InterruptedError):
                if timeout.is_non_blocking:
                    return b""
                continue
            except SerialException:
                raise
            except OSError as exc:
                raise SerialException(f"read failed: {exc}") from exc
            if not chunk:
                raise SerialException("serial port reported read readiness but returned no data (device disconnected?)")
            return chunk

    @property
    def out_waiting(self) -> int:
        if not self.is_open:
            raise PortNotOpenError()
        fd = self.fd
        self._lease.check(fd)
        waiting = super().out_waiting
        if waiting == 0:
            # A disconnect can discard the queue during TIOCOUTQ. Don't
            # treat zero as a drain receipt for a tty generation now gone.
            self._lease.check(fd)
        return waiting

    def flush(self) -> None:
        if getattr(self, "_closing", False):
            return
        if self.is_open:
            self._lease.check(self.fd)
        super().flush()

    def reset_input_buffer(self) -> None:
        if self.is_open:
            self._lease.check(self.fd)
        super().reset_input_buffer()

    def close(self) -> None:
        # Detach self.fd and all 4 abort-pipe FDs atomically before closing each individually, and mark
        # RawIOBase.closed=True so a failed os.close(fd) on USB disconnect or failed open() cannot leak
        # abort pipes or let IOBase.__del__ double-close a recycled FD later allocated to another thread.
        self._read_poller = self._write_poller = None
        close_fd = getattr(os, "close", _OS_CLOSE)
        first_exc: OSError | None = None
        try:
            self.is_open = False
            for attr in (
                "fd",
                "pipe_abort_read_w",
                "pipe_abort_read_r",
                "pipe_abort_write_w",
                "pipe_abort_write_r",
            ):
                fd = getattr(self, attr, None)
                setattr(self, attr, None)
                if fd is not None:
                    try:
                        close_fd(fd)
                    except OSError as exc:
                        if first_exc is None:
                            first_exc = exc
            # RawIOBase.close() invokes self.flush() unconditionally before marking closed=True, which
            # would fail with PortNotOpenError after is_open=False or touch a disconnected TTY fd.
            self._closing = True
            try:
                super(Serial, self).close()
            finally:
                self._closing = False
        finally:
            self._resources.close()
        if first_exc is not None:
            raise first_exc


def open_port(
    endpoint: SerialEndpoint,
    baudrate: int,
    *,
    bytesize: int = 8,
    parity: str = "N",
    stopbits: int = 1,
    write_timeout: float = DEFAULT_SERIAL_WRITE_TIMEOUT,
) -> _BoundSerial:
    checked_bytesize, checked_parity, checked_stopbits = validate_framing(bytesize, parity, stopbits)
    try:
        return _BoundSerial(
            endpoint,
            baudrate,
            bytesize=checked_bytesize,
            parity=checked_parity,
            stopbits=checked_stopbits,
            timeout=SERIAL_READ_TIMEOUT,
            write_timeout=write_timeout,
            rtscts=False,
            dsrdtr=False,
            xonxoff=False,
        )
    except AdapterIdentityError:
        raise
    except Exception as exc:  # pyserial raises SerialException and OSError variants
        raise ToolInputError(f"cannot open serial port {endpoint.port}: {exc}") from exc


def _read_within(ser: _BoundSerial, size: int, time_left: float) -> bytes:
    # The polling loop uses _timeout; the public setter would also
    # reconfigure the tty. Clamp at 0.0 so a tiny clock overrun never hands
    # pyserial.Timeout a negative infinite-wait interval.
    ser._timeout = min(SERIAL_READ_TIMEOUT, max(0.0, time_left))
    read_avail = getattr(ser, "read_available", None)
    return read_avail(size) if callable(read_avail) else ser.read(size)


def _receive_uart(
    ser: _BoundSerial,
    duration: float,
    idle_timeout: float | None,
    stop_pattern: re.Pattern[bytes] | None,
    *,
    limit: int,
    retain: Callable[[bytes], None],
    probe_overflow: bool = False,
) -> tuple[int, str]:
    """Retain whole reads up to the cap and report the actual stop condition."""
    deadline = time.monotonic() + duration
    stop_at = deadline
    reason = "timeout"
    remaining = limit
    tail = bytearray() if stop_pattern is not None else None
    while (wait_budget := stop_at - time.monotonic()) > 0:
        data = _read_within(ser, min(4096, remaining + probe_overflow), wait_budget)
        if not data:
            # Use the earlier deadline even if the poll or scheduler wakes
            # after both have expired. The overall window wins an exact tie.
            pause = min(0.005, stop_at - time.monotonic())
            if pause > 0:
                time.sleep(pause)
            continue
        size = len(data)
        if size > remaining:
            if remaining:
                retain(data[:remaining])
            return limit, "byte_limit"
        retain(data)
        remaining -= size
        if not remaining and not probe_overflow:
            return limit, "byte_limit"
        if idle_timeout is not None:
            idle_at = time.monotonic() + idle_timeout
            if idle_at < deadline:
                stop_at, reason = idle_at, "idle_timeout"
            else:
                stop_at, reason = deadline, "timeout"
        if stop_pattern is not None and tail is not None and _stop_regex_matches(stop_pattern, tail, data):
            return limit - remaining, "regex_match"
    return limit - remaining, reason


def capture(
    *,
    endpoint: SerialEndpoint,
    baudrate: int,
    duration_sec: float,
    workspace: Path,
    bytesize: int = 8,
    parity: str = "N",
    stopbits: int = 1,
    encoding_preview: str = "utf8",
    idle_timeout_sec: float | None = None,
    stop_on_regex: str | re.Pattern[bytes] | None = None,
) -> SerialCaptureResult:
    require_bounded_seconds(duration_sec, "duration_sec", MAX_CAPTURE_SECONDS)
    idle_timeout = validate_idle_timeout(idle_timeout_sec)
    stop_pattern = compile_stop_regex(stop_on_regex)
    validate_baudrate(baudrate)
    if encoding_preview not in ("utf8", "hex"):
        raise ToolInputError("encoding_preview must be 'utf8' or 'hex'")
    port = endpoint.port
    ser = open_port(
        endpoint,
        baudrate,
        bytesize=bytesize,
        parity=parity,
        stopbits=stopbits,
    )
    chunks: list[bytes] = []
    try:
        with closing(ser):
            bytes_captured, stop_reason = _receive_uart(
                ser, duration_sec, idle_timeout, stop_pattern, limit=MAX_CAPTURE_BYTES, retain=chunks.append,
            )
    except AdapterIdentityError:
        raise
    except Exception as exc:
        raise ToolInputError(f"serial capture failed on {port}: {exc}") from exc

    base = f"serial_{artifact_tag()}"
    raw_name = f"{base}.bin"
    log_name = f"{base}.log"
    # Include enough bytes to detect text beyond the limit in either encoding.
    preview_remaining = (PREVIEW_LIMIT + 1) // 3 + 1 if encoding_preview == "hex" else 4 * PREVIEW_LIMIT + 1
    prefix = bytearray()
    for chunk in chunks:
        size = len(chunk)
        if size > preview_remaining:
            prefix.extend(memoryview(chunk)[:preview_remaining])
            break
        prefix.extend(chunk)
        preview_remaining -= size
        if not preview_remaining:
            break
    try:
        with (
            pin_private_directory(workspace) as directory,
            PinnedArtifact(directory, "serial_raw", publishable=True) as raw,
        ):
            digest = hashlib.sha256()
            with os.fdopen(raw.fd, "wb", closefd=False) as raw_file:
                for chunk in chunks:
                    raw_file.write(chunk)
                    digest.update(chunk)
            chunks.clear()
            raw_sha, raw_stat = raw.sha256(bytes_captured)
            if raw_sha != digest.hexdigest():
                raise WorkspaceViolation("staged UART raw file does not match the captured bytes")
            raw_receipt = publish_artifact_files(directory, (raw_name, raw, raw_stat))

            # A preview failure must not roll back the committed raw evidence.
            preview, preview_truncated = preview_text(prefix, encoding_preview, PREVIEW_LIMIT)
            rendered = (preview + "\n").encode("utf-8")
            with PinnedArtifact(directory, "serial_preview", publishable=True) as log:
                with os.fdopen(log.fd, "wb", closefd=False) as handle:
                    handle.write(rendered)
                log_sha, log_stat = log.sha256(len(rendered))
                if log_sha != bytes_sha256(rendered):
                    raise WorkspaceViolation("staged UART preview does not match the rendered bytes")
                publish_artifact_files(raw_receipt, (log_name, log, log_stat))
    except (OSError, WorkspaceViolation) as exc:
        raise WorkspaceViolation(f"cannot save serial capture {base} in {workspace}: {exc}") from exc
    return SerialCaptureResult(
        port=port,
        baudrate=baudrate,
        bytes_captured=bytes_captured,
        raw_path=str(directory.path / raw_name),
        workspace_rel_path=raw_name,
        preview_log_path=str(directory.path / log_name),
        sha256=raw_sha,
        preview=preview,
        capture_truncated=stop_reason == "byte_limit",
        preview_truncated=preview_truncated,
        stop_reason=stop_reason,
    )


_ASCII_NOISE = bytes(code for code in range(0x20) if code not in b"\t\r\n") + b"\x7f"
_ASCII_ALNUM = frozenset(b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz")


def _baud_evidence(data: bytes | bytearray) -> tuple[float, bool]:
    """Estimate text cleanliness from bytes, not UART framing-error telemetry."""
    if not data:
        return 0.0, False
    if data.isascii():
        size = len(data)
        ratio = len(data.translate(None, _ASCII_NOISE)) / size
        # A few printable bytes or a repeated printable fill byte are weak evidence.
        confident = size >= 64 and ratio > 0.95 and len(_ASCII_ALNUM.intersection(data)) >= 8
        return ratio, confident

    # Surrogate escapes retain invalid UTF-8 as non-printable code points.
    # NUL, other unexpected controls, and replacement characters also count as noise.
    text = data.decode("utf-8", errors="surrogateescape")
    printable = sum(char in "\t\r\n" or (char.isprintable() and char != "\ufffd") for char in text)
    ratio = printable / len(text)
    confident = (
        len(data) >= 64 and len(text) >= 32 and ratio > 0.95
        and len({char for char in text if char.isalnum()}) >= 8
    )
    return ratio, confident


@dataclass(frozen=True)
class BaudSamplePlan:
    accepted_bauds: tuple[int, ...]
    rejected_bauds: tuple[int, ...]


def plan_baud_samples(
    candidate_bauds: Iterable[int],
    *,
    max_baudrate: int | None,
    min_baudrate: int | None = None,
) -> BaudSamplePlan:
    """Classify candidates without acquiring a device or opening a port."""
    accepted: list[int] = []
    rejected: list[int] = []
    for baud in candidate_bauds:
        try:
            validate_baudrate(baud, max_baudrate, min_baudrate=min_baudrate)
        except ToolInputError:
            rejected.append(baud)
        else:
            if len(accepted) < MAX_BAUD_CANDIDATES and baud not in accepted:
                accepted.append(baud)
    return BaudSamplePlan(tuple(accepted), tuple(rejected))


def estimate_baud(
    *,
    endpoint: SerialEndpoint,
    sample_sec_per_rate: float,
    plan: BaudSamplePlan,
) -> BaudEstimateResult:
    require_bounded_seconds(sample_sec_per_rate, "sample_sec_per_rate", MAX_BAUD_SAMPLE_SECONDS)
    # Hardware access is only for prevalidated rates; the caller owns the endpoint lock.
    overall_deadline = time.monotonic() + BAUD_TOTAL_DEADLINE
    samples: list[tuple[bool, float, BaudCandidate]] = []
    for baud in plan.accepted_bauds:
        if time.monotonic() >= overall_deadline:
            break
        ser = open_port(endpoint, baud)
        deadline = min(time.monotonic() + sample_sec_per_rate, overall_deadline)
        sample = bytearray()
        try:
            with closing(ser):
                while len(sample) < MAX_BAUD_SAMPLE_BYTES and (time_left := deadline - time.monotonic()) > 0:
                    remaining = MAX_BAUD_SAMPLE_BYTES - len(sample)
                    data = _read_within(ser, remaining, time_left)
                    if data:
                        sample.extend(data[:remaining])
                    elif (time_left := deadline - time.monotonic()) > 0:
                        time.sleep(min(0.005, time_left))
        except AdapterIdentityError:
            raise
        except Exception as exc:
            raise ToolInputError(f"serial sampling failed at {baud} baud: {exc}") from exc
        ratio, confident = _baud_evidence(sample)
        sample_size = len(sample)
        candidate = BaudCandidate(
            baud=baud,
            bytes_seen=sample_size,
            printable_ratio=round(ratio, 4),
            sample_preview=preview_text(sample, "utf8", 120)[0],
        )
        score = ratio * min(sample_size, 512) / 512
        samples.append((confident, score, candidate))
        if confident:
            break

    samples.sort(key=lambda sample: (sample[0], sample[1]), reverse=True)
    candidates = [sample[2] for sample in samples]
    best = candidates[0].baud if samples and samples[0][0] else None
    return BaudEstimateResult(best_baud=best, candidates=candidates, rejected_bauds=list(plan.rejected_bauds))
