"""UART/RS485 transmit with a bounded, non-tcdrain drain phase."""

from __future__ import annotations

import re
import time
from pathlib import Path
from typing import NamedTuple

from ..audit import record_serial_drain, record_serial_write
from ..errors import (
    AdapterIdentityError,
    IndeterminateHardwareError,
    PostTransmitError,
    ToolInputError,
    WorkspaceViolation,
)
from ..safety import artifact_tag, publish_workspace_file, require_bounded_seconds
from ..settings import WritePolicy
from .serial_capture import (
    DEFAULT_SERIAL_WRITE_TIMEOUT,
    _receive_uart,
    compile_stop_regex,
    open_port,
    validate_baudrate,
    validate_framing,
    validate_idle_timeout,
)
from .serial_endpoint import SerialEndpoint

MAX_PAYLOAD = 4096
MAX_PAYLOAD_TEXT_CHARS = 3 * MAX_PAYLOAD  # Room for a hex pair and separator per byte.
# Interactive 9600-baud consoles (Cisco IOS, U-Boot, embedded Linux) routinely stream
# 10-64 KiB per command over 15-45s. Allowing up to 256 KiB / 60s in a single port open
# avoids closing/reopening the tty mid-output (which drops bytes and injects NUL glitches).
READBACK_LIMIT = 256 * 1024
MAX_READBACK_SECONDS = 60.0
MAX_DRAIN_OVERRIDE_SECONDS = 10.0
_DEFAULT_DRAIN_SLACK = 10.0
_HEX_SEPARATORS = str.maketrans("", "", " \n")
_HEX_DIGITS = re.compile(r"[0-9a-fA-F]*+")


class SerialWriteOutput(NamedTuple):
    written: int
    readback: bytes
    log_path: Path | None
    sha256: str | None
    truncated: bool
    stop_reason: str | None


def encode_payload(payload: str, encoding: str, append_newline: bool) -> bytes:
    if len(payload) > MAX_PAYLOAD_TEXT_CHARS:
        raise ToolInputError(f"payload text exceeds {MAX_PAYLOAD_TEXT_CHARS} characters")
    if encoding == "hex":
        cleaned = payload.translate(_HEX_SEPARATORS)
        if len(cleaned) % 2 or _HEX_DIGITS.fullmatch(cleaned) is None:
            raise ToolInputError("hex payload must contain an even number of hex digits")
        data = bytes.fromhex(cleaned)
    elif encoding == "utf8":
        try:
            data = payload.encode("utf-8")
        except UnicodeEncodeError as exc:
            raise ToolInputError("payload is not valid UTF-8 text") from exc
        if append_newline:
            data += b"\r\n"
    else:
        raise ToolInputError("encoding must be 'utf8' or 'hex'")
    if not data:
        raise ToolInputError("payload is empty; nothing would be transmitted")
    if len(data) > MAX_PAYLOAD:
        raise ToolInputError(f"payload is {len(data)} bytes; maximum is {MAX_PAYLOAD}")
    return data


def drain(ser: object, deadline: float) -> bool:
    """Poll TIOCOUTQ rather than calling tcdrain/flush (unbounded)."""
    while time.monotonic() < deadline:
        waiting = ser.out_waiting  # type: ignore[attr-defined]
        if type(waiting) is not int or waiting < 0:
            raise OSError(f"invalid transmit queue size: {waiting!r}")
        remaining = deadline - time.monotonic()
        if waiting == 0:
            return remaining > 0
        if remaining <= 0:
            break
        time.sleep(min(0.005, remaining))
    return False


def write(
    *,
    endpoint: SerialEndpoint,
    baudrate: int,
    payload: bytes,
    workspace: Path,
    policy: WritePolicy,
    bytesize: int = 8,
    parity: str = "N",
    stopbits: int = 1,
    read_back_sec: float = 0.0,
    drain_timeout: float | None = None,
    idle_timeout_sec: float | None = None,
    stop_on_regex: str | re.Pattern[bytes] | None = None,
) -> SerialWriteOutput:
    """Submit once and inspect the host queue, with an optional explicit drain timeout."""
    policy.require("serial_tx")
    require_bounded_seconds(read_back_sec, "read_back_sec", MAX_READBACK_SECONDS)
    if drain_timeout is not None:
        require_bounded_seconds(drain_timeout, "drain_timeout", MAX_DRAIN_OVERRIDE_SECONDS)
    idle_timeout = validate_idle_timeout(idle_timeout_sec)
    stop_pattern = compile_stop_regex(stop_on_regex)
    if read_back_sec <= 0 and (idle_timeout is not None or stop_pattern is not None):
        raise ToolInputError("read_back_sec must be > 0 when idle_timeout_sec or stop_on_regex is provided")
    if not 0 < len(payload) <= MAX_PAYLOAD:
        raise ToolInputError(f"payload must contain 1..{MAX_PAYLOAD} bytes")
    validate_baudrate(baudrate)
    bytesize, parity, stopbits = validate_framing(bytesize, parity, stopbits)
    # Budget the full payload's wire time once across both phases, with
    # separate USB/scheduler slack for pyserial submission and host drain.
    frame_bits = 1 + bytesize + (parity != "N") + stopbits
    submission_timeout = DEFAULT_SERIAL_WRITE_TIMEOUT + len(payload) * frame_bits / baudrate
    port = endpoint.port
    ser = open_port(
        endpoint,
        baudrate,
        bytesize=bytesize,
        parity=parity,
        stopbits=stopbits,
        write_timeout=submission_timeout,
    )
    readback = bytearray()
    failure: Exception | None = None
    close_error: Exception | None = None
    drained = False
    written = 0
    stop_reason: str | None = None
    try:
        started = time.monotonic()
        written = record_serial_write(ser, payload, operation="uart_payload")
        if type(written) is not int or written != len(payload):
            raise OSError(f"serial write accepted {written}/{len(payload)} bytes")
        try:
            deadline = (
                started + submission_timeout + _DEFAULT_DRAIN_SLACK
                if drain_timeout is None
                else time.monotonic() + drain_timeout
            )
            queue_drained = record_serial_drain(ser, deadline, operation="uart_payload", drain=drain)
        except Exception as exc:
            raise OSError(f"could not inspect the serial transmit queue: {exc}") from exc
        if not queue_drained:
            raise TimeoutError("serial transmit buffer did not drain before the deadline")
        drained = True
        if read_back_sec > 0:
            _, stop_reason = _receive_uart(
                ser, read_back_sec, idle_timeout, stop_pattern,
                limit=READBACK_LIMIT, retain=readback.extend, probe_overflow=True,
            )
    except Exception as exc:
        failure = exc
    finally:
        try:
            ser.close()  # type: ignore[attr-defined]
        except Exception as exc:
            close_error = exc

    if failure is not None or close_error is not None:
        if isinstance(failure, AdapterIdentityError) and written == 0:
            # The fd guard failed before pyserial attempted any payload.
            raise failure
        details = []
        if failure is not None:
            details.append(f"serial readback failed: {failure}" if drained else str(failure))
        if close_error is not None:
            details.append(f"closing serial port failed: {close_error}")
        error = "; ".join(details)
        if not drained:
            raise IndeterminateHardwareError(
                f"serial transmission on {port} is unconfirmed ({error}); bytes may have reached "
                "the target. Do not retry until investigated."
            ) from (failure or close_error)
        raise _post_transmit_error(port, written, error) from (failure or close_error)

    truncated = stop_reason == "byte_limit"
    log_path: Path | None = None
    readback_sha: str | None = None
    if read_back_sec > 0:
        try:
            # Store raw bytes in .bin (matching capture_serial) rather than space-separated hex:
            # avoids 3x disk bloat and lets analysis-mcp tools read TX captures directly.
            name = f"serial_tx_{artifact_tag()}.bin"
            log_path = workspace.absolute() / name
            published_sha = publish_workspace_file(workspace, name, (readback,))
            if readback:
                readback_sha = published_sha
        except (OSError, WorkspaceViolation) as exc:
            location = f" {log_path}" if log_path is not None else ""
            raise _post_transmit_error(port, written, f"writing readback log{location} failed: {exc}") from exc
    return SerialWriteOutput(written, bytes(readback), log_path, readback_sha, truncated, stop_reason)


def _post_transmit_error(port: str, written: int, reason: str) -> PostTransmitError:
    return PostTransmitError(
        f"{written} bytes accepted on {port} and the host transmit queue drained, but {reason}. "
        "Do not repeat this transmission.",
        outcome={
            "bytes_written": written,
            "host_submission_complete": True,
            "remote_delivery_confirmed": False,
        },
    )
