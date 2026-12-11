"""USB-CAN-A session: configuration, capture, and bounded transmit."""

from __future__ import annotations

import hashlib
import json
import math
import os
import re
import sys
import time
from collections import deque
from collections.abc import Iterable, Iterator
from contextlib import closing
from dataclasses import dataclass
from pathlib import Path
from typing import cast

from cantools import database
from cantools.database.errors import UnsupportedDatabaseFormatError

from ..audit import record_serial_drain, record_serial_write
from ..errors import (
    AdapterIdentityError,
    BenchError,
    CanConfigurationUnconfirmedError,
    CanProtocolError,
    CanRestoreFailedError,
    IndeterminateHardwareError,
    PostTransmitError,
    ToolInputError,
    WorkspaceViolation,
)
from ..models import (
    CanCaptureResult,
    CanFramePreview,
    CanFrameSpec,
    CanIdSummary,
    CanWriteResult,
    UdsDidSweepEntry,
    UdsDidSweepResult,
    UdsRequestResult,
)
from ..safety import (
    MAX_CAPTURE_SECONDS,
    PinnedArtifact,
    artifact_tag,
    open_workspace_input,
    pin_private_directory,
    publish_artifact_files,
    publish_workspace_file,
    require_bounded_seconds,
)
from ..settings import Settings
from .serial_capture import _read_within, open_port
from .serial_endpoint import SerialEndpoint
from .serial_writer import drain
from .waveshare_can_a import (
    MODE_NORMAL,
    CanFrame,
    Fixed20Parser,
    VariableParser,
    build_config,
    encode_frame,
    validate_frame,
)

MAX_CAPTURE_FRAMES = 200_000
MAX_PREVIEW_FRAMES = 200
MAX_UNIQUE_IDS = 512
MAX_SEND_FRAMES = 16
MIN_INTER_FRAME_GAP_MS = 1
MAX_INTER_FRAME_GAP_MS = 1000
MAX_DBC_BYTES = 1024 * 1024
_MAX_SAFE_JSON_INTEGER = (1 << 53) - 1
MAX_UDS_PAYLOAD_BYTES = 4095
MIN_UDS_TIMEOUT_SECONDS = 0.1
MAX_UDS_TIMEOUT_SECONDS = 10.0
MAX_UDS_RESPONSE_PENDING = 20
MAX_UDS_SWEEP_DIDS = 32
MIN_UDS_SWEEP_GAP_MS = 10
MAX_UDS_SWEEP_GAP_MS = 1000
MAX_UDS_SWEEP_TIMEOUT_SECONDS = 5.0
_UDS_SWEEP_ABORT_NRCS = frozenset({0x21, 0x36, 0x37})
_ASCII_PREVIEW_TRANS = bytes(b if 0x20 <= b <= 0x7E else ord(".") for b in range(256))
_MAX_ISOTP_FC_WAITS = 5
_MAX_UDS_TRANSCRIPT_FRAMES = 4096
_MAX_UDS_IGNORED_RX_FRAMES = 50_000

UDS_NRC_NAMES: dict[int, str] = {
    0x10: "generalReject",
    0x11: "serviceNotSupported",
    0x12: "subFunctionNotSupported",
    0x13: "incorrectMessageLengthOrInvalidFormat",
    0x14: "responseTooLong",
    0x21: "busyRepeatRequest",
    0x22: "conditionsNotCorrect",
    0x24: "requestSequenceError",
    0x25: "noResponseFromSubnetComponent",
    0x26: "failurePreventsExecutionOfRequestedAction",
    0x31: "requestOutOfRange",
    0x33: "securityAccessDenied",
    0x35: "invalidKey",
    0x36: "exceededNumberOfAttempts",
    0x37: "requiredTimeDelayNotExpired",
    0x70: "uploadDownloadNotAccepted",
    0x71: "transferDataSuspended",
    0x72: "generalProgrammingFailure",
    0x73: "wrongBlockSequenceCounter",
    0x78: "requestCorrectlyReceived-ResponsePending",
    0x7E: "subFunctionNotSupportedInActiveSession",
    0x7F: "serviceNotSupportedInActiveSession",
}

_CAN_ID_HEX = re.compile(r"(?:0[xX])?[0-9A-Fa-f]+")
_HEX_DIGITS = re.compile(r"[0-9A-Fa-f]*+")


@dataclass(slots=True)
class _IdStats:
    arbitration_id: str
    extended: bool
    count: int
    first_ts: float
    last_ts: float
    dlc_mask: int
    sample_data: bytes
    has_data_baseline: bool
    baseline_data: bytes
    baseline_len: int = 0
    baseline_int: int = 0
    max_len: int = 0
    diff_int: int = 0

    def __post_init__(self) -> None:
        if self.has_data_baseline:
            self.baseline_len = len(self.baseline_data)
            self.max_len = self.baseline_len
            self.baseline_int = int.from_bytes(self.baseline_data, "little")

    def update(self, ts: float, frame: CanFrame) -> None:
        self.count += 1
        self.last_ts = ts
        self.dlc_mask |= 1 << frame.dlc
        if frame.rtr:
            return
        cur = frame.data
        if not self.has_data_baseline:
            self.has_data_baseline = True
            self.baseline_data = cur
            self.sample_data = cur
            self.baseline_len = len(cur)
            self.max_len = self.baseline_len
            self.baseline_int = int.from_bytes(cur, "little")
            self.diff_int = 0
            return
        if cur == self.baseline_data:
            return
        cur_len = len(cur)
        if cur_len == self.baseline_len and cur_len == self.max_len:
            self.diff_int |= self.baseline_int ^ int.from_bytes(cur, "little")
            return
        # Variable-DLC slow path: mark absent/extra byte positions as 0xFF.
        if cur_len > self.max_len:
            for idx in range(self.max_len, cur_len):
                self.diff_int |= 0xFF << (idx * 8)
            self.max_len = cur_len
        common = min(self.baseline_len, cur_len)
        if common:
            common_mask = (1 << (common * 8)) - 1
            self.diff_int |= (self.baseline_int ^ int.from_bytes(cur[:common], "little")) & common_mask
        if cur_len < self.max_len:
            for idx in range(cur_len, self.max_len):
                self.diff_int |= 0xFF << (idx * 8)

    def to_summary(self) -> CanIdSummary:
        avg_period_ms: float | None = None
        frequency_hz: float | None = None
        if self.count >= 2:
            span = self.last_ts - self.first_ts
            if span > 0:
                avg_period_ms = round((span / (self.count - 1)) * 1000.0, 3)
                frequency_hz = round((self.count - 1) / span, 3)
        mask_hex = self.diff_int.to_bytes(self.max_len, "little").hex(" ").upper() if self.max_len else ""
        return CanIdSummary(
            arbitration_id=self.arbitration_id,
            extended=self.extended,
            count=self.count,
            first_ts=self.first_ts,
            last_ts=self.last_ts,
            avg_period_ms=avg_period_ms,
            frequency_hz=frequency_hz,
            dlc_values=[d for d in range(9) if self.dlc_mask & (1 << d)],
            sample_data_hex=self.sample_data.hex(" ").upper(),
            changing_byte_mask=mask_hex,
        )


def require_silent_mode_code(value: object) -> int:
    if not isinstance(value, int) or isinstance(value, bool) or value not in (1, 2):
        raise CanConfigurationUnconfirmedError(
            "set silent_mode_code to the integer 1 or 2 verified by the operator "
            "for this adapter's firmware in devices.yaml; there is no default"
        )
    return value


def _parser(frame_mode: str) -> VariableParser | Fixed20Parser:
    if frame_mode == "fixed20":
        return Fixed20Parser()
    if frame_mode == "variable":
        return VariableParser()
    raise ToolInputError("frame_mode must be 'variable' or 'fixed20'")


def _write_config(ser: object, command: bytes, *, operation: str | None = None) -> None:
    try:
        if operation is None:
            written = ser.write(command)  # type: ignore[attr-defined]
        else:
            written = record_serial_write(ser, command, operation=operation)
    except AdapterIdentityError:
        raise
    except Exception as exc:
        raise CanProtocolError(f"failed to write CAN configuration: {exc}") from exc
    if type(written) is not int:
        raise CanProtocolError("CAN configuration write did not report an integer byte count")
    if written != len(command):
        raise CanProtocolError(f"CAN configuration wrote {written}/{len(command)} bytes")


def _drain_config(ser: object, *, operation: str | None = None) -> bool:
    try:
        deadline = time.monotonic() + 2.0
        if operation is None:
            return drain(ser, deadline)
        return record_serial_drain(ser, deadline, operation=operation, drain=drain)
    except AdapterIdentityError:
        raise
    except Exception as exc:
        raise CanProtocolError(f"failed to inspect the CAN configuration queue: {exc}") from exc


def _configure(ser: object, command: bytes, *, operation: str | None = None) -> bool:
    _write_config(ser, command, operation=operation)
    return _drain_config(ser, operation=operation)


def load_dbc(workspace: Path, dbc_path: str | Path) -> database.Database:
    """Read and validate a workspace DBC without accessing the adapter."""
    if Path(dbc_path).suffix.lower() != ".dbc":
        raise ToolInputError("dbc_path must name a .dbc file")
    try:
        with open_workspace_input(workspace, dbc_path) as handle:
            fd = handle.fileno()
            before = os.fstat(fd)
            if before.st_size > MAX_DBC_BYTES:
                raise ToolInputError(f"DBC file exceeds {MAX_DBC_BYTES} bytes")
            # Probe one byte past the observed size, even at the maximum.
            source = handle.read(before.st_size + 1)
            after = os.fstat(fd)
    except OSError as exc:
        raise WorkspaceViolation(f"cannot read DBC file {dbc_path!r}: {exc}") from exc
    if len(source) > MAX_DBC_BYTES:
        raise ToolInputError(f"DBC file exceeds {MAX_DBC_BYTES} bytes")
    if (
        len(source) != before.st_size
        or after.st_size != before.st_size
        or after.st_mtime_ns != before.st_mtime_ns
        or after.st_ctime_ns != before.st_ctime_ns
    ):
        raise ToolInputError(f"DBC file {dbc_path!r} changed while being read")
    try:
        text = source.decode("cp1252", errors="replace")
        dbc = cast(database.Database, database.load_string(text, database_format="dbc"))
    except (UnsupportedDatabaseFormatError, database.errors.Error, ValueError, KeyError) as exc:
        raise ToolInputError(f"invalid DBC file {dbc_path!r}: {exc}") from exc

    # Even in strict mode, cantools overwrites duplicate IDs in its lookup index.
    seen: set[tuple[bool, int]] = set()
    for message in dbc.messages:
        key = (message.is_extended_frame, message.frame_id)
        if key in seen:
            frame_type = "extended" if message.is_extended_frame else "standard"
            raise ToolInputError(f"duplicate {frame_type} CAN frame ID {message.frame_id:#x} in DBC file {dbc_path!r}")
        seen.add(key)
    return dbc


def _decode_with_dbc(dbc: database.Database | None, frame: CanFrame) -> dict[str, int | float | str | None] | None:
    if dbc is None or frame.rtr:
        return None
    try:
        message = dbc.get_message_by_frame_id(frame.arbitration_id, force_extended_id=frame.extended)
    except KeyError:
        return None
    # The adapter receives classic CAN only; also avoid decoding a truncated or padded payload.
    if message.is_fd or len(frame.data) != message.length:
        return None
    try:
        decoded = cast("dict[str, int | float | str | None]", message.decode_simple(frame.data, decode_choices=False))
    except (database.DecodeError, OverflowError, ValueError):
        # Scaling or converting a multiplex selector can fail on numeric input.
        return None
    # Normalize the new decode in place before any JSON consumer can round it.
    for key, value in decoded.items():
        if type(value) is int and not -_MAX_SAFE_JSON_INTEGER <= value <= _MAX_SAFE_JSON_INTEGER:
            decoded[key] = str(value) if -sys.float_info.max <= value <= sys.float_info.max else None
        elif type(value) is float and not math.isfinite(value):
            decoded[key] = None
    return decoded


def capture(
    *,
    endpoint: SerialEndpoint,
    host_baudrate: int,
    bitrate: int,
    frame_mode: str,
    silent_mode_code: int | None,
    duration_sec: float,
    workspace: Path,
    max_preview_frames: int,
    dbc: database.Database | None = None,
) -> CanCaptureResult:
    require_bounded_seconds(duration_sec, "duration_sec", MAX_CAPTURE_SECONDS)
    if type(max_preview_frames) is not int:
        raise ToolInputError("max_preview_frames must be an integer")
    max_preview_frames = min(max(max_preview_frames, 1), MAX_PREVIEW_FRAMES)
    mode = require_silent_mode_code(silent_mode_code)
    command = build_config(bitrate=bitrate, frame_mode=frame_mode, mode=mode)
    parser = _parser(frame_mode)
    ser = open_port(endpoint, host_baudrate)
    batches: deque[tuple[float, list[CanFrame]]] = deque()
    total_frames = 0
    capture_truncated = False
    try:
        with closing(ser):
            if not _configure(ser, command):
                raise CanProtocolError(
                    "silent-mode configuration did not drain; refusing to capture because "
                    "the adapter may still be in normal mode"
                )
            started_at = time.monotonic()
            epoch_at_start = time.time()
            deadline = started_at + duration_sec
            while (time_left := deadline - time.monotonic()) > 0:
                data = _read_within(ser, 4096, time_left)
                if not data:
                    if (time_left := deadline - time.monotonic()) > 0:
                        time.sleep(min(0.002, time_left))
                    continue
                # Keep Unix timestamps without importing wall-clock steps into
                # elapsed times. A read supplies one timestamp for its batch.
                now = epoch_at_start + (time.monotonic() - started_at)
                batch = parser.feed(data)
                if not batch:
                    continue
                remaining = MAX_CAPTURE_FRAMES - total_frames
                if len(batch) >= remaining:
                    del batch[remaining:]
                    capture_truncated = True
                batches.append((now, batch))
                total_frames += len(batch)
                if capture_truncated:
                    break
    except (AdapterIdentityError, CanProtocolError):
        raise
    except Exception as exc:
        raise CanProtocolError(f"CAN capture failed: {exc}") from exc

    name = f"can_{artifact_tag()}_{bitrate}.jsonl"
    log_path = workspace.absolute() / name
    digest = hashlib.sha256()
    id_cache: dict[int, str] = {}
    id_stats: dict[int, _IdStats] = {}
    ids_truncated = False
    preview_entries: list[tuple[float, CanFrame, str]] = []
    try:
        with (
            pin_private_directory(workspace) as directory,
            PinnedArtifact(directory, "can_capture", publishable=True) as staged,
        ):
            with os.fdopen(staged.fd, "wb", closefd=False) as handle:
                while batches:
                    ts, batch = batches.popleft()
                    timestamp = json.dumps(ts, allow_nan=False)
                    prefix = f'{{"ts": {timestamp}, "id": "'
                    lines: list[str] = []
                    append = lines.append
                    # Write JSON directly; the string fields are ASCII hex.
                    for frame in batch:
                        # Arbitration IDs use at most 29 bits; tag extended IDs above them.
                        key = frame.arbitration_id | 0x20000000 if frame.extended else frame.arbitration_id
                        frame_id = id_cache.get(key)
                        if frame_id is None:
                            frame_id = frame.id_hex
                            if not ids_truncated:
                                if len(id_cache) < MAX_UNIQUE_IDS:
                                    id_cache[key] = frame_id
                                    has_data = not frame.rtr
                                    id_stats[key] = _IdStats(
                                        arbitration_id=frame_id,
                                        extended=frame.extended,
                                        count=1,
                                        first_ts=ts,
                                        last_ts=ts,
                                        dlc_mask=1 << frame.dlc,
                                        sample_data=frame.data if has_data else b"",
                                        has_data_baseline=has_data,
                                        baseline_data=frame.data if has_data else b"",
                                    )
                                else:
                                    ids_truncated = True
                        else:
                            id_stats[key].update(ts, frame)
                        append(
                            f'{prefix}{frame_id}", '
                            f'"extended": {"true" if frame.extended else "false"}, '
                            f'"rtr": {"true" if frame.rtr else "false"}, '
                            f'"dlc": {frame.dlc}, "data": "{frame.data.hex()}"}}\n'
                        )
                        if len(preview_entries) < max_preview_frames:
                            preview_entries.append((ts, frame, frame_id))
                    block = "".join(lines).encode("ascii")
                    handle.write(block)
                    digest.update(block)
                log_size = handle.tell()
            # At most one cache entry per bounded preview frame, including failed decodes.
            decode_cache: dict[CanFrame, dict | None] | None = {} if dbc is not None else None
            preview = []
            for ts, frame, frame_id in preview_entries:
                decoded = None
                if decode_cache is not None:
                    try:
                        decoded = decode_cache[frame]
                    except KeyError:
                        decoded = _decode_with_dbc(dbc, frame)
                        decode_cache[frame] = decoded
                preview.append(
                    CanFramePreview(
                        timestamp=ts,
                        arbitration_id=frame_id,
                        extended=frame.extended,
                        rtr=frame.rtr,
                        dlc=frame.dlc,
                        data_hex=frame.data.hex(" ").upper(),
                        decoded=decoded.copy() if decoded is not None else None,
                    )
                )
            log_sha256, verified = staged.sha256(log_size)
            if log_sha256 != digest.hexdigest():
                raise WorkspaceViolation("staged CAN log does not match the captured bytes")
            publish_artifact_files(directory, (name, staged, verified))
    except (OSError, WorkspaceViolation) as exc:
        raise WorkspaceViolation(f"cannot save CAN capture {log_path}: {exc}") from exc

    return CanCaptureResult(
        bitrate=bitrate,
        host_serial_baud=host_baudrate,
        device_mode=f"silent (code {mode}; unconfirmed: firmware has no ACK)",
        total_frames=total_frames,
        unique_arbitration_ids=list(id_cache.values()),
        ids_truncated=ids_truncated,
        id_summaries=[stats.to_summary() for stats in id_stats.values()],
        log_path=str(log_path),
        log_sha256=log_sha256,
        decoded_preview=preview,
        capture_truncated=capture_truncated,
        trailing_candidate_bytes=parser.pending_bytes,
        preview_truncated=total_frames > max_preview_frames,
    )


def _validate_batch_size(count: int) -> None:
    if not 1 <= count <= MAX_SEND_FRAMES:
        raise ToolInputError(f"frame batch must contain 1..{MAX_SEND_FRAMES} frames")


def require_tx_permission(settings: Settings) -> None:
    settings.policy.require("can_tx")
    if not settings.allow_unconfirmed_can_tx:
        raise CanConfigurationUnconfirmedError(
            "the USB-CAN-A protocol has no mode acknowledgement. An operator "
            "must start the server with HWBENCH_ALLOW_UNCONFIRMED_CAN_TX=1 "
            "to permit transmit; the tool cannot set this itself."
        )


def _publish_can_jsonl(workspace: Path, name: str, records: Iterable[dict[str, object]]) -> None:
    publish_workspace_file(workspace, name, ((json.dumps(record) + "\n").encode("ascii") for record in records))


def _uds_records(transcript: Iterable[tuple[float, str, CanFrame]]) -> Iterator[dict[str, object]]:
    for ts, direction, frame in transcript:
        yield {
            "ts": ts, "dir": direction, "id": frame.id_hex,
            "extended": frame.extended, "dlc": frame.dlc, "data": frame.data.hex(),
        }


def send(
    *,
    endpoint: SerialEndpoint,
    host_baudrate: int,
    bitrate: int,
    frame_mode: str,
    silent_mode_code: int | None,
    frames: list[CanFrame],
    inter_frame_gap_ms: int,
    settings: Settings,
    audit_id: str,
) -> CanWriteResult:
    require_tx_permission(settings)
    mode = require_silent_mode_code(silent_mode_code)
    _validate_batch_size(len(frames))
    if (
        type(inter_frame_gap_ms) is not int
        or not MIN_INTER_FRAME_GAP_MS <= inter_frame_gap_ms <= MAX_INTER_FRAME_GAP_MS
    ):
        raise ToolInputError(
            f"inter_frame_gap_ms must be an integer from {MIN_INTER_FRAME_GAP_MS} to {MAX_INTER_FRAME_GAP_MS}"
        )
    encoded = [encode_frame(frame, frame_mode) for frame in frames]
    arm_command = build_config(bitrate=bitrate, frame_mode=frame_mode, mode=MODE_NORMAL)
    silent_command = build_config(bitrate=bitrate, frame_mode=frame_mode, mode=mode)
    attempted = 0
    submitted = 0
    restore_error: Exception | None = None
    close_error: Exception | None = None
    failure: Exception | None = None
    name = f"can_tx_{artifact_tag()}_{bitrate}.jsonl"
    log_path = settings.workspace / name
    ser = open_port(endpoint, host_baudrate)
    restore_needed = True
    try:
        try:
            _write_config(ser, arm_command, operation="can_arm")
        except AdapterIdentityError:
            # The bound write reports this type only if it accepted no bytes.
            # A drain refusal, short write, or other exception cannot prove that.
            restore_needed = False
            raise
        if not _drain_config(ser, operation="can_arm"):
            raise CanProtocolError(
                "normal-mode configuration did not drain; refusing to transmit any frame"
            )
        for payload in encoded:
            attempted += 1
            try:
                written = record_serial_write(ser, payload, operation="can_frame")
            except Exception as exc:
                raise OSError(f"CAN frame {attempted} write failed: {exc}") from exc
            if type(written) is not int or written != len(payload):
                raise OSError(f"CAN frame wrote {written}/{len(payload)} bytes")
            submitted += 1
            if submitted < len(encoded):
                time.sleep(inter_frame_gap_ms / 1000.0)
        try:
            queue_drained = record_serial_drain(ser, time.monotonic() + 2.0, operation="can_frame", drain=drain)
        except Exception as exc:
            raise OSError(f"failed to inspect the CAN transmit queue: {exc}") from exc
        if not queue_drained:
            raise TimeoutError("CAN transmit queue did not drain")
    except Exception as exc:
        failure = exc
    finally:
        try:
            if restore_needed and not _configure(ser, silent_command, operation="can_restore"):
                raise CanProtocolError("silent-mode configuration did not drain")
        except Exception as exc:
            restore_error = exc
        finally:
            try:
                ser.close()  # type: ignore[attr-defined]
            except Exception as exc:
                close_error = exc

    log_error: OSError | WorkspaceViolation | None = None
    try:
        _publish_can_jsonl(settings.workspace, name, (
            {
                "id": frame.id_hex,
                "extended": frame.extended,
                "rtr": frame.rtr,
                "data": frame.data.hex(),
                "submitted": index < submitted,
                "submission_indeterminate": submitted <= index < attempted,
            }
            for index, frame in enumerate(frames)
        ))
    except (OSError, WorkspaceViolation) as exc:
        log_error = exc

    followup = ""
    if close_error is not None:
        followup += f"; closing CAN serial port failed: {close_error}"
    if log_error is not None:
        followup += f"; writing the transmit log {log_path} failed: {log_error}"
    if failure is None and restore_error is None and not followup:
        return CanWriteResult(
            bitrate=bitrate,
            frames_submitted=submitted,
            frames_acked_by_adapter=None,
            log_path=str(log_path),
            adapter_restored_silent=True,
            mode_confirmed=False,
            audit_id=audit_id,
        )

    submission = f"{submitted}/{len(frames)} CAN frame(s) accepted in full by the host serial link"

    outcome: dict[str, object] = {
        "frames_submitted": submitted,
        "host_submission_complete": failure is None,
        "remote_delivery_confirmed": False,
        "adapter_restored_silent": restore_needed and restore_error is None,
    }
    if log_error is None:
        outcome["log_path"] = str(log_path)
    if restore_error is not None:
        message = (
            f"CAN transmit failed ({failure}) and silent-mode restore also failed ({restore_error})"
            if failure is not None
            else f"silent-mode restore failed ({restore_error})"
        )
        raise CanRestoreFailedError(
            f"{message}; the adapter may be in normal mode; {submission}{followup}. "
            "Do not retry until investigated.",
            outcome=outcome,
        ) from (failure or restore_error)
    if failure is not None:
        if attempted:
            raise IndeterminateHardwareError(
                f"CAN transmission is unconfirmed ({failure}); {submission}; one or more frames may have "
                f"reached the bus{followup}. Do not retry until investigated.",
                outcome=outcome,
            ) from failure
        if isinstance(failure, BenchError):
            failure.outcome = outcome
        if followup:
            if not restore_needed and isinstance(failure, AdapterIdentityError):
                failure.message += followup
                raise failure
            raise CanProtocolError(
                f"CAN transmit failed before submitting any frame ({failure}){followup}", outcome=outcome
            ) from failure
        raise failure
    raise PostTransmitError(
        f"{submission} and the host transmit queue drained; bus delivery is unconfirmed{followup}. "
        "Do not repeat this transmission.",
        outcome=outcome,
    ) from (log_error or close_error)


def parse_frame_specs(specs: list[CanFrameSpec]) -> list[CanFrame]:
    _validate_batch_size(len(specs))
    frames: list[CanFrame] = []
    for index, spec in enumerate(specs):
        try:
            if _CAN_ID_HEX.fullmatch(spec.id) is None:
                raise ValueError("id must be one or more ASCII hex digits with an optional 0x or 0X prefix")
            identifier = int(spec.id, 16)
            data_hex = spec.data_hex.replace(" ", "")
            if len(data_hex) % 2 or _HEX_DIGITS.fullmatch(data_hex) is None:
                raise ValueError("data_hex must be an even number of hex digits")
            frame = CanFrame(
                arbitration_id=identifier, extended=spec.extended, rtr=spec.rtr, data=bytes.fromhex(data_hex)
            )
            validate_frame(frame)
        except ValueError as exc:
            raise ToolInputError(f"frame {index}: {exc}") from exc
        except ToolInputError as exc:
            raise ToolInputError(f"frame {index}: {exc.message}") from exc
        frames.append(frame)
    return frames


def parse_can_id(value: str | int, *, extended: bool, field: str = "can_id") -> int:
    if type(value) is int:
        identifier = value
    elif isinstance(value, str):
        cleaned = value.strip()
        if not cleaned or len(cleaned) > 10 or _CAN_ID_HEX.fullmatch(cleaned) is None:
            raise ToolInputError(
                f"{field} must be one or more ASCII hex digits with an optional 0x or 0X prefix"
            )
        identifier = int(cleaned, 16)
    else:
        raise ToolInputError(f"{field} must be a hex string or integer")
    limit = 0x1FFFFFFF if extended else 0x7FF
    if not 0 <= identifier <= limit:
        bits = 29 if extended else 11
        raise ToolInputError(f"{field} 0x{identifier:X} exceeds {bits}-bit CAN ID range")
    return identifier


def parse_uds_service_id(value: str | int) -> int:
    if type(value) is int:
        sid = value
    elif isinstance(value, str):
        cleaned = value.strip()
        if not cleaned or len(cleaned) > 4 or _CAN_ID_HEX.fullmatch(cleaned) is None:
            raise ToolInputError("service_id must be a 1-byte hex string (e.g. '0x22') or integer 0..255")
        sid = int(cleaned, 16)
    else:
        raise ToolInputError("service_id must be a hex string or integer 0..255")
    if not 0 <= sid <= 0xFF:
        raise ToolInputError(f"service_id 0x{sid:X} must be in 0x00..0xFF")
    return sid


def parse_uds_payload(data_hex: str) -> bytes:
    if not isinstance(data_hex, str):
        raise ToolInputError("data_hex must be a string of hex bytes")
    compact = data_hex.replace(" ", "").replace("\t", "").replace("\n", "")
    if len(compact) > 2 * (MAX_UDS_PAYLOAD_BYTES - 1):
        raise ToolInputError(f"UDS payload exceeds {MAX_UDS_PAYLOAD_BYTES - 1} bytes")
    if len(compact) % 2 or _HEX_DIGITS.fullmatch(compact) is None:
        raise ToolInputError("data_hex must contain an even number of ASCII hex digits")
    return bytes.fromhex(compact)


def resolve_uds_rx_ids(tx_id: int, rx_id: str | int | None, *, extended: bool) -> tuple[int, ...]:
    if rx_id is not None:
        return (parse_can_id(rx_id, extended=extended, field="rx_id"),)
    if not extended:
        if 0x7E0 <= tx_id <= 0x7E7:
            return (tx_id + 8,)
        if tx_id == 0x7DF:
            return tuple(range(0x7E8, 0x7F0))
    raise ToolInputError(
        "rx_id is required unless tx_id is a standard 11-bit UDS address (0x7DF or 0x7E0..0x7E7)"
    )


def _format_can_id(arbitration_id: int, extended: bool) -> str:
    return f"0x{arbitration_id:08X}" if extended else f"0x{arbitration_id:03X}"


def _stmin_seconds(st_min: int) -> float:
    if st_min <= 0x7F:
        return st_min / 1000.0
    if 0xF1 <= st_min <= 0xF9:
        return (st_min - 0xF0) / 10_000.0
    return 0.127


def _pad_isotp(data: bytes, padding_byte: int | None) -> bytes:
    if padding_byte is None or len(data) >= 8:
        return data
    return data + bytes([padding_byte]) * (8 - len(data))


def require_uds_addressing(tx_id: int, rx_count: int, *, extended: bool, pdu_len: int) -> None:
    # Restricting RX to one responder does not make the 0x7DF broadcast address physical.
    if pdu_len > 7 and (rx_count > 1 or (not extended and tx_id == 0x7DF)):
        raise ToolInputError("ISO-TP functional addressing supports Single-Frame (<= 7-byte) UDS requests only")


def uds_exchange(
    *,
    endpoint: SerialEndpoint,
    host_baudrate: int,
    bitrate: int,
    frame_mode: str,
    silent_mode_code: int | None,
    tx_id: int,
    rx_ids: tuple[int, ...],
    service_id: int,
    payload: bytes,
    extended: bool,
    timeout_sec: float,
    padding_byte: int | None,
    max_response_pending: int,
    settings: Settings,
    audit_id: str,
) -> UdsRequestResult:
    """Execute one bounded UDS/ISO-TP request-response exchange with mandatory silent restore."""
    require_tx_permission(settings)
    mode = require_silent_mode_code(silent_mode_code)
    require_bounded_seconds(timeout_sec, "timeout_sec", MAX_UDS_TIMEOUT_SECONDS)
    if timeout_sec < MIN_UDS_TIMEOUT_SECONDS:
        raise ToolInputError(f"timeout_sec must be at least {MIN_UDS_TIMEOUT_SECONDS}")
    if type(extended) is not bool:
        raise ToolInputError("extended must be a boolean")
    parse_can_id(tx_id, extended=extended, field="tx_id")
    if not rx_ids:
        raise ToolInputError("at least one rx_id is required")
    for candidate_rx in rx_ids:
        parse_can_id(candidate_rx, extended=extended, field="rx_id")
    if type(service_id) is not int or not 0 <= service_id <= 0xFF:
        raise ToolInputError("service_id must be an integer in 0..255")
    if type(max_response_pending) is not int or not 0 <= max_response_pending <= MAX_UDS_RESPONSE_PENDING:
        raise ToolInputError(f"max_response_pending must be an integer in 0..{MAX_UDS_RESPONSE_PENDING}")
    if padding_byte is not None and (type(padding_byte) is not int or not 0 <= padding_byte <= 0xFF):
        raise ToolInputError("padding_byte must be None or an integer in 0..255")
    pdu_len = 1 + len(payload)
    if pdu_len > MAX_UDS_PAYLOAD_BYTES:
        raise ToolInputError(f"UDS PDU exceeds ISO-TP maximum of {MAX_UDS_PAYLOAD_BYTES} bytes")
    require_uds_addressing(tx_id, len(rx_ids), extended=extended, pdu_len=pdu_len)
    pdu = bytes([service_id]) + payload

    parser = _parser(frame_mode)
    arm_command = build_config(bitrate=bitrate, frame_mode=frame_mode, mode=MODE_NORMAL)
    silent_command = build_config(bitrate=bitrate, frame_mode=frame_mode, mode=mode)
    rx_id_set = frozenset(rx_ids)

    name = f"uds_{artifact_tag()}_{bitrate}.jsonl"
    log_path = settings.workspace.absolute() / name
    transcript: list[tuple[float, str, CanFrame]] = []
    frames_tx = 0
    frames_rx = 0
    tx_indeterminate = False
    host_submission_complete = False
    restore_needed = True
    restore_error: Exception | None = None
    close_error: Exception | None = None
    failure: Exception | None = None

    positive_response = False
    nrc_code: str | None = None
    nrc_name: str | None = None
    response_payload = b""
    actual_rx_id = rx_ids[0]

    pending_frames: Iterator[CanFrame] = iter(())
    pending_ts = 0.0
    ser = open_port(endpoint, host_baudrate)

    def _append_transcript(direction: str, frame: CanFrame, *, ts: float | None = None) -> None:
        if len(transcript) < _MAX_UDS_TRANSCRIPT_FRAMES:
            transcript.append((time.time() if ts is None else ts, direction, frame))

    def _send_can_frame(arb_id: int, data: bytes, *, operation: str, overall_deadline: float) -> None:
        nonlocal frames_tx, tx_indeterminate
        frame = CanFrame(arbitration_id=arb_id, extended=extended, rtr=False, data=data)
        encoded = encode_frame(frame, frame_mode)
        if time.monotonic() >= overall_deadline:
            raise CanProtocolError("UDS exchange deadline elapsed before CAN frame transmission")
        tx_indeterminate = True
        try:
            written = record_serial_write(ser, encoded, operation=operation, deadline=overall_deadline)
        except AdapterIdentityError:
            # The bound serial write only raises this type before accepting bytes.
            tx_indeterminate = False
            raise
        except Exception as exc:
            raise OSError(f"UDS CAN frame write failed: {exc}") from exc
        if type(written) is not int or written != len(encoded):
            raise OSError(f"UDS CAN frame wrote {written}/{len(encoded)} bytes")
        try:
            queue_drained = record_serial_drain(
                ser, min(time.monotonic() + 2.0, overall_deadline), operation=operation, drain=drain
            )
        except Exception as exc:
            raise OSError(f"failed to inspect UDS CAN transmit queue: {exc}") from exc
        if not queue_drained:
            raise TimeoutError("UDS CAN transmit queue did not drain")
        tx_indeterminate = False
        frames_tx += 1
        _append_transcript("tx", frame)

    ignored_rx = 0

    def _next_rx_frame(deadline: float, allowed_ids: frozenset[int]) -> CanFrame | None:
        nonlocal frames_rx, ignored_rx, pending_frames, pending_ts
        while True:
            for frame in pending_frames:
                if frame.extended != extended or frame.rtr or frame.arbitration_id not in allowed_ids:
                    ignored_rx += 1
                    if ignored_rx > _MAX_UDS_IGNORED_RX_FRAMES:
                        raise CanProtocolError(
                            f"exceeded {_MAX_UDS_IGNORED_RX_FRAMES} unrelated CAN frames while waiting for UDS"
                        )
                    continue
                if time.monotonic() >= deadline:
                    return None
                frames_rx += 1
                _append_transcript("rx", frame, ts=pending_ts)
                return frame
            time_left = deadline - time.monotonic()
            if time_left <= 0:
                return None
            chunk = _read_within(ser, 4096, time_left)
            if not chunk:
                time_left = deadline - time.monotonic()
                if time_left > 0:
                    time.sleep(min(0.002, time_left))
                continue
            pending_ts = time.time()
            pending_frames = iter(parser.feed(chunk))

    def _wait_flow_control(
        overall_deadline: float, allowed_ids: frozenset[int]
    ) -> tuple[int, int, int] | tuple[int, bytes]:
        waits = 0
        fc_deadline = min(time.monotonic() + timeout_sec, overall_deadline)
        while True:
            fc = _next_rx_frame(fc_deadline, allowed_ids)
            if fc is None:
                raise CanProtocolError("timed out waiting for ISO-TP FlowControl frame from target")
            # A terminal NRC can reject an ISO-TP request before all request frames drain.
            # ResponsePending is not terminal and cannot replace required flow control.
            data = fc.data
            if len(data) >= 3 and 2 <= data[0] <= 7 and data[1] == 0x7F and data[2] == service_id:
                if data[0] != 3 or len(data) < 4:
                    raise CanProtocolError("malformed UDS negative response while waiting for ISO-TP FlowControl")
                if data[3] != 0x78:
                    return fc.arbitration_id, data[1:4]
            if len(fc.data) < 3 or (fc.data[0] & 0xF0) != 0x30:
                continue
            fs = fc.data[0] & 0x0F
            if fs == 0x00:
                return fc.arbitration_id, fc.data[1], fc.data[2]
            if fs == 0x01:
                waits += 1
                if waits > _MAX_ISOTP_FC_WAITS:
                    raise CanProtocolError("target exceeded ISO-TP FlowControl WAIT limit")
                # ISO 15765-2: FC(WAIT) refreshes N_Bs, clamped to overall_deadline.
                fc_deadline = min(time.monotonic() + timeout_sec, overall_deadline)
                continue
            if fs == 0x02:
                raise CanProtocolError("target reported ISO-TP FlowControl OVERFLOW")
            raise CanProtocolError(f"invalid ISO-TP FlowControl status 0x{fs:X}")

    def _receive_isotp_pdu(deadline: float, overall_deadline: float) -> tuple[int, bytes]:
        while True:
            frame = _next_rx_frame(deadline, rx_id_set)
            if frame is None:
                raise CanProtocolError(
                    f"timed out after {timeout_sec:.2f}s waiting for UDS response on "
                    f"{', '.join(_format_can_id(i, extended) for i in rx_ids)}"
                )
            if not frame.data:
                continue
            pci_type = (frame.data[0] & 0xF0) >> 4
            if pci_type == 0x0:
                sf_len = frame.data[0] & 0x0F
                if sf_len == 0 or sf_len > 7 or len(frame.data) < 1 + sf_len:
                    raise CanProtocolError(f"malformed ISO-TP Single Frame (len={sf_len}, dlc={len(frame.data)})")
                return frame.arbitration_id, frame.data[1 : 1 + sf_len]
            if pci_type == 0x1:
                if len(frame.data) < 8:
                    raise CanProtocolError(f"malformed ISO-TP First Frame (dlc={len(frame.data)})")
                total_len = ((frame.data[0] & 0x0F) << 8) | frame.data[1]
                if total_len < 8 or total_len > MAX_UDS_PAYLOAD_BYTES:
                    raise CanProtocolError(f"invalid ISO-TP First Frame length {total_len}")
                sid = frame.data[2]
                if sid == 0x7F:
                    raise CanProtocolError("malformed UDS negative response PDU (expected a Single Frame)")
                if sid != expected_pos_sid:
                    raise CanProtocolError(
                        f"unexpected UDS response SID 0x{sid:02X} for request SID 0x{service_id:02X}"
                    )
                responder_id = frame.arbitration_id
                assembled = bytearray(frame.data[2:8])
                # For functional 0x7DF requests, reply FC to the responder's physical request ID.
                fc_tx_id = (
                    responder_id - 8
                    if not extended and tx_id == 0x7DF and 0x7E8 <= responder_id <= 0x7EF
                    else tx_id
                )
                fc_payload = _pad_isotp(bytes([0x30, 0x00, 0x00]), padding_byte)
                _send_can_frame(fc_tx_id, fc_payload, operation="uds_fc", overall_deadline=overall_deadline)
                expected_sn = 1
                responder_set = frozenset({responder_id})
                while len(assembled) < total_len:
                    # ISO 15765-2: reset N_Cr per Consecutive Frame (clamped to overall_deadline).
                    cf_deadline = min(time.monotonic() + timeout_sec, overall_deadline)
                    cf = _next_rx_frame(cf_deadline, responder_set)
                    if cf is None:
                        raise CanProtocolError(
                            f"timed out receiving ISO-TP Consecutive Frame "
                            f"({len(assembled)}/{total_len} bytes received)"
                        )
                    if not cf.data or (cf.data[0] & 0xF0) != 0x20:
                        continue
                    sn = cf.data[0] & 0x0F
                    if sn != expected_sn:
                        raise CanProtocolError(
                            f"ISO-TP sequence mismatch: expected SN {expected_sn}, got {sn}"
                        )
                    need = min(7, total_len - len(assembled))
                    if len(cf.data) < 1 + need:
                        raise CanProtocolError(
                            f"malformed ISO-TP Consecutive Frame (expected >= {1 + need} bytes, got {len(cf.data)})"
                        )
                    assembled.extend(cf.data[1 : 1 + need])
                    expected_sn = (expected_sn + 1) & 0x0F
                return responder_id, bytes(assembled)
            # Ignore stray FC/CF frames while waiting for a fresh UDS response.

    expected_pos_sid = (service_id + 0x40) & 0xFF

    try:
        try:
            _write_config(ser, arm_command, operation="can_arm")
        except AdapterIdentityError:
            restore_needed = False
            raise
        if not _drain_config(ser, operation="can_arm"):
            raise CanProtocolError(
                "normal-mode configuration did not drain; refusing to transmit UDS request"
            )
        # Discard stale RX frames buffered while switching adapter modes.
        reset_in = getattr(ser, "reset_input_buffer", None)
        if callable(reset_in):
            reset_in()

        overall_deadline = time.monotonic() + min(
            timeout_sec * (max_response_pending + 2),
            MAX_CAPTURE_SECONDS,
        )

        # Transmit UDS request over ISO-TP
        early_response: tuple[int, bytes] | None = None
        if pdu_len <= 7:
            sf = _pad_isotp(bytes([pdu_len]) + pdu, padding_byte)
            _send_can_frame(tx_id, sf, operation="uds_tx", overall_deadline=overall_deadline)
            host_submission_complete = True
        else:
            ff = bytes([0x10 | (pdu_len >> 8), pdu_len & 0xFF]) + pdu[:6]
            _send_can_frame(tx_id, ff, operation="uds_tx", overall_deadline=overall_deadline)
            fc_res = _wait_flow_control(overall_deadline, rx_id_set)
            if len(fc_res) == 2:
                early_response = fc_res
            else:
                responder_id, block_size, st_min = fc_res
                responder_set = frozenset({responder_id})
                offset = 6
                sn = 1
                sent_in_block = 0
                st_delay = _stmin_seconds(st_min)
                while offset < pdu_len:
                    # ISO 15765-2: STmin applies between Consecutive Frames, not before CF #1.
                    if sent_in_block > 0 and st_delay > 0:
                        if st_delay > overall_deadline - time.monotonic():
                            raise CanProtocolError("ISO-TP STmin delay exceeds overall UDS exchange deadline")
                        time.sleep(st_delay)
                    chunk = pdu[offset : offset + 7]
                    cf = _pad_isotp(bytes([0x20 | (sn & 0x0F)]) + chunk, padding_byte)
                    _send_can_frame(tx_id, cf, operation="uds_tx", overall_deadline=overall_deadline)
                    offset += len(chunk)
                    sn = (sn + 1) & 0x0F
                    sent_in_block += 1
                    if offset < pdu_len and block_size > 0 and sent_in_block >= block_size:
                        fc_res = _wait_flow_control(overall_deadline, responder_set)
                        if len(fc_res) == 2:
                            early_response = fc_res
                            break
                        _, block_size, st_min = fc_res
                        st_delay = _stmin_seconds(st_min)
                        sent_in_block = 0
                host_submission_complete = offset == pdu_len

        # Receive UDS response (handling bounded 0x78 ResponsePending)
        pending_count = 0
        step_deadline = min(time.monotonic() + timeout_sec, overall_deadline)
        while True:
            if early_response is not None:
                actual_rx_id, rx_pdu = early_response
                early_response = None
            else:
                actual_rx_id, rx_pdu = _receive_isotp_pdu(step_deadline, overall_deadline)
            if not rx_pdu:
                raise CanProtocolError("received empty UDS response PDU")
            # Check 0x7F Negative Response BEFORE expected_pos_sid so service_id == 0x3F
            # (where (0x3F + 0x40) == 0x7F) never misclassifies an NRC as a positive response.
            if rx_pdu[0] == 0x7F:
                if len(rx_pdu) != 3:
                    raise CanProtocolError(
                        f"malformed UDS negative response PDU (expected 3 bytes, got {len(rx_pdu)})"
                    )
                if rx_pdu[1] != service_id:
                    continue
                nrc = rx_pdu[2]
                if nrc == 0x78:
                    if pending_count >= max_response_pending:
                        raise CanProtocolError(
                            f"target exceeded the UDS ResponsePending limit ({max_response_pending})"
                        )
                    pending_count += 1
                    step_deadline = min(time.monotonic() + timeout_sec, overall_deadline)
                    continue
                positive_response = False
                nrc_code = f"0x{nrc:02X}"
                nrc_name = UDS_NRC_NAMES.get(nrc, "unknownNRC")
                response_payload = rx_pdu
                break
            if rx_pdu[0] == expected_pos_sid:
                positive_response = True
                response_payload = rx_pdu[1:]
                break
            raise CanProtocolError(
                f"unexpected UDS response SID 0x{rx_pdu[0]:02X} for request SID 0x{service_id:02X}"
            )
    except Exception as exc:
        failure = exc
    finally:
        try:
            if restore_needed and not _configure(ser, silent_command, operation="can_restore"):
                raise CanProtocolError("silent-mode configuration did not drain")
        except Exception as exc:
            restore_error = exc
        finally:
            try:
                ser.close()  # type: ignore[attr-defined]
            except Exception as exc:
                close_error = exc

    log_error: OSError | WorkspaceViolation | None = None
    try:
        _publish_can_jsonl(settings.workspace, name, _uds_records(transcript))
    except (OSError, WorkspaceViolation) as exc:
        log_error = exc

    followup = ""
    if close_error is not None:
        followup += f"; closing CAN serial port failed: {close_error}"
    if log_error is not None:
        followup += f"; writing UDS log {log_path} failed: {log_error}"

    transcript_truncated = len(transcript) < frames_tx + frames_rx
    if failure is None and restore_error is None and not followup:
        return UdsRequestResult(
            tx_id=_format_can_id(tx_id, extended),
            rx_id=_format_can_id(actual_rx_id, extended),
            service_id=f"0x{service_id:02X}",
            positive_response=positive_response,
            nrc_code=nrc_code,
            nrc_name=nrc_name,
            payload_hex=response_payload.hex(" ").upper(),
            frames_tx=frames_tx,
            frames_rx=frames_rx,
            host_submission_complete=host_submission_complete,
            adapter_restored_silent=True,
            log_path=str(log_path),
            transcript_truncated=transcript_truncated,
            audit_id=audit_id,
        )

    outcome: dict[str, object] = {
        "host_submission_complete": host_submission_complete,
        "remote_delivery_confirmed": host_submission_complete and failure is None,
        "frames_tx": frames_tx,
        "frames_rx": frames_rx,
        "adapter_restored_silent": restore_needed and restore_error is None,
        "transcript_truncated": transcript_truncated,
    }
    if tx_indeterminate:
        outcome["frame_submission_indeterminate"] = True
    if log_error is None:
        outcome["log_path"] = str(log_path)
    if failure is None:
        outcome.update(positive_response=positive_response, nrc_code=nrc_code)

    if restore_error is not None:
        message = (
            f"UDS exchange failed ({failure}) and silent-mode restore also failed ({restore_error})"
            if failure is not None
            else f"silent-mode restore failed ({restore_error}) after a final UDS response arrived"
        )
        raise CanRestoreFailedError(
            f"{message}; the adapter may be in normal mode; "
            f"{frames_tx} TX / {frames_rx} RX frame(s); audit_id={audit_id}{followup}. "
            "Do not retry until investigated.",
            outcome=outcome,
        ) from (failure or restore_error)

    if failure is not None:
        if tx_indeterminate:
            request_note = " The full request had already drained at the host." if host_submission_complete else ""
            raise IndeterminateHardwareError(
                f"UDS CAN transmission is unconfirmed ({failure}); {frames_tx} frame(s) drained at the host; "
                f"audit_id={audit_id}.{request_note} One or more frames may have reached the bus{followup}. "
                "Do not retry until investigated.",
                outcome=outcome,
            ) from failure
        if host_submission_complete:
            detail = failure.message if isinstance(failure, BenchError) else str(failure)
            raise PostTransmitError(
                f"UDS request submitted to adapter ({frames_tx} TX / {frames_rx} RX; audit_id={audit_id}) "
                f"and the silent-mode restore drained, but collecting the response failed ({detail}){followup}. "
                "Remote outcome is unknown; do not repeat this transmission until investigated.",
                outcome=outcome,
            ) from failure
        tx_note = (
            f"; only part of the request drained at the host ({frames_tx} TX / {frames_rx} RX; audit_id={audit_id})"
            f"{followup}. Do not repeat this transmission until investigated."
            if frames_tx
            else followup
        )
        if not restore_needed and isinstance(failure, AdapterIdentityError):
            if followup:
                failure.message += followup
            failure.outcome = outcome
            raise failure
        if isinstance(failure, CanProtocolError):
            raise CanProtocolError(f"{failure.message}{tx_note}", outcome=outcome) from failure
        if isinstance(failure, BenchError) and not tx_note:
            failure.outcome = outcome
            raise failure
        raise CanProtocolError(f"UDS exchange failed ({failure}){tx_note}", outcome=outcome) from failure

    response = (
        "A final UDS response arrived"
        if host_submission_complete
        else "The target rejected the partial UDS request"
    )
    raise PostTransmitError(
        f"{response} ({frames_tx} TX / {frames_rx} RX; audit_id={audit_id}) "
        f"and the silent-mode restore drained{followup}. Do not repeat this transmission.",
        outcome=outcome,
    ) from (log_error or close_error)


def _parse_single_did(value: str | int) -> int:
    if type(value) is int:
        did = value
    elif isinstance(value, str):
        cleaned = value.strip()
        if not cleaned or len(cleaned) > 6 or _CAN_ID_HEX.fullmatch(cleaned) is None:
            raise ToolInputError(f"DID {value!r} must be a 16-bit hex string (e.g. '0xF190') or int 0..65535")
        did = int(cleaned, 16)
    else:
        raise ToolInputError("DID must be a hex string or integer 0..65535")
    if not 0 <= did <= 0xFFFF:
        raise ToolInputError(f"DID 0x{did:X} must be in 0x0000..0xFFFF")
    return did


def parse_uds_dids(
    dids: list[str] | None = None,
    start_did: str | None = None,
    end_did: str | None = None,
) -> tuple[int, ...]:
    """Resolve an explicit DID list or bounded inclusive hex range (1..32 unique 16-bit DIDs)."""
    if dids is not None and (start_did is not None or end_did is not None):
        raise ToolInputError("provide either 'dids' OR 'start_did'+'end_did', not both")
    if dids is not None:
        if not isinstance(dids, list) or not 1 <= len(dids) <= MAX_UDS_SWEEP_DIDS:
            raise ToolInputError(f"dids must contain 1..{MAX_UDS_SWEEP_DIDS} entries")
        ordered: list[int] = []
        seen: set[int] = set()
        for raw in dids:
            val = _parse_single_did(raw)
            if val not in seen:
                seen.add(val)
                ordered.append(val)
        return tuple(ordered)
    if start_did is None or end_did is None:
        raise ToolInputError("provide either 'dids' or both 'start_did' and 'end_did'")
    lo = _parse_single_did(start_did)
    hi = _parse_single_did(end_did)
    if hi < lo:
        raise ToolInputError("end_did must be >= start_did")
    count = hi - lo + 1
    if count > MAX_UDS_SWEEP_DIDS:
        raise ToolInputError(f"DID range contains {count} entries; maximum allowed per sweep is {MAX_UDS_SWEEP_DIDS}")
    return tuple(range(lo, hi + 1))


def uds_sweep_dids(
    *,
    endpoint: SerialEndpoint,
    host_baudrate: int,
    bitrate: int,
    frame_mode: str,
    silent_mode_code: int | None,
    tx_id: int,
    rx_ids: tuple[int, ...],
    dids: tuple[int, ...],
    extended: bool,
    timeout_sec: float,
    inter_request_gap_ms: int,
    padding_byte: int | None,
    max_response_pending: int,
    settings: Settings,
    audit_id: str,
) -> UdsDidSweepResult:
    """Execute a bounded, paced UDS 0x22 ReadDataByIdentifier DID sweep in one normal-mode session."""
    require_tx_permission(settings)
    mode = require_silent_mode_code(silent_mode_code)
    require_bounded_seconds(timeout_sec, "timeout_sec", MAX_UDS_SWEEP_TIMEOUT_SECONDS)
    if timeout_sec < MIN_UDS_TIMEOUT_SECONDS:
        raise ToolInputError(f"timeout_sec must be at least {MIN_UDS_TIMEOUT_SECONDS}")
    if (
        type(inter_request_gap_ms) is not int
        or not MIN_UDS_SWEEP_GAP_MS <= inter_request_gap_ms <= MAX_UDS_SWEEP_GAP_MS
    ):
        raise ToolInputError(
            f"inter_request_gap_ms must be an integer in {MIN_UDS_SWEEP_GAP_MS}..{MAX_UDS_SWEEP_GAP_MS}"
        )
    if type(extended) is not bool:
        raise ToolInputError("extended must be a boolean")
    parse_can_id(tx_id, extended=extended, field="tx_id")
    if not rx_ids:
        raise ToolInputError("at least one rx_id is required")
    for candidate_rx in rx_ids:
        parse_can_id(candidate_rx, extended=extended, field="rx_id")
    if not 1 <= len(dids) <= MAX_UDS_SWEEP_DIDS:
        raise ToolInputError(f"sweep must request 1..{MAX_UDS_SWEEP_DIDS} DIDs")
    if type(max_response_pending) is not int or not 0 <= max_response_pending <= MAX_UDS_RESPONSE_PENDING:
        raise ToolInputError(f"max_response_pending must be an integer in 0..{MAX_UDS_RESPONSE_PENDING}")
    if padding_byte is not None and (type(padding_byte) is not int or not 0 <= padding_byte <= 0xFF):
        raise ToolInputError("padding_byte must be None or an integer in 0..255")

    parser = _parser(frame_mode)
    arm_command = build_config(bitrate=bitrate, frame_mode=frame_mode, mode=MODE_NORMAL)
    silent_command = build_config(bitrate=bitrate, frame_mode=frame_mode, mode=mode)
    rx_id_set = frozenset(rx_ids)

    name = f"uds_sweep_{artifact_tag()}_{bitrate}.jsonl"
    log_path = settings.workspace.absolute() / name
    transcript: list[tuple[float, str, CanFrame]] = []
    entries: list[UdsDidSweepEntry] = []
    dids_attempted = 0
    frames_tx = 0
    frames_rx = 0
    ignored_rx = 0
    tx_indeterminate = False
    aborted_early = False
    abort_reason: str | None = None
    restore_needed = True
    restore_error: Exception | None = None
    close_error: Exception | None = None
    failure: Exception | None = None

    pending_frames: Iterator[CanFrame] = iter(())
    pending_ts = 0.0
    ser = open_port(endpoint, host_baudrate)

    def _append_transcript(direction: str, frame: CanFrame, *, ts: float | None = None) -> None:
        if len(transcript) < _MAX_UDS_TRANSCRIPT_FRAMES:
            transcript.append((time.time() if ts is None else ts, direction, frame))

    def _send_can_frame(arb_id: int, data: bytes, *, operation: str, overall_deadline: float) -> None:
        nonlocal dids_attempted, frames_tx, tx_indeterminate
        frame = CanFrame(arbitration_id=arb_id, extended=extended, rtr=False, data=data)
        encoded = encode_frame(frame, frame_mode)
        if time.monotonic() >= overall_deadline:
            raise CanProtocolError("UDS sweep wall-clock budget elapsed before CAN frame transmission")
        # Count requests that may have reached the adapter, even without a
        # response or a drain receipt. Flow-control frames aren't DID requests.
        is_did_request = operation == "uds_sweep_tx"
        dids_attempted += is_did_request
        tx_indeterminate = True
        try:
            written = record_serial_write(ser, encoded, operation=operation, deadline=overall_deadline)
        except AdapterIdentityError:
            dids_attempted -= is_did_request
            tx_indeterminate = False
            raise
        except Exception as exc:
            raise OSError(f"UDS sweep CAN frame write failed: {exc}") from exc
        if type(written) is not int or written != len(encoded):
            raise OSError(f"UDS sweep CAN frame wrote {written}/{len(encoded)} bytes")
        try:
            queue_drained = record_serial_drain(
                ser, min(time.monotonic() + 2.0, overall_deadline), operation=operation, drain=drain
            )
        except Exception as exc:
            raise OSError(f"failed to inspect UDS sweep CAN transmit queue: {exc}") from exc
        if not queue_drained:
            raise TimeoutError("UDS sweep CAN transmit queue did not drain")
        tx_indeterminate = False
        frames_tx += 1
        _append_transcript("tx", frame)

    def _next_rx_frame(deadline: float, allowed_ids: frozenset[int]) -> CanFrame | None:
        nonlocal frames_rx, ignored_rx, pending_frames, pending_ts
        while True:
            for frame in pending_frames:
                if frame.extended != extended or frame.rtr or frame.arbitration_id not in allowed_ids:
                    ignored_rx += 1
                    if ignored_rx > _MAX_UDS_IGNORED_RX_FRAMES:
                        raise CanProtocolError(
                            f"exceeded {_MAX_UDS_IGNORED_RX_FRAMES} unrelated CAN frames during UDS DID sweep"
                        )
                    continue
                if time.monotonic() >= deadline:
                    return None
                frames_rx += 1
                _append_transcript("rx", frame, ts=pending_ts)
                return frame
            time_left = deadline - time.monotonic()
            if time_left <= 0:
                return None
            chunk = _read_within(ser, 4096, time_left)
            if not chunk:
                time_left = deadline - time.monotonic()
                if time_left > 0:
                    time.sleep(min(0.002, time_left))
                continue
            pending_ts = time.time()
            pending_frames = iter(parser.feed(chunk))

    def _receive_did_pdu(deadline: float, overall_deadline: float, expected_did: bytes) -> tuple[int, bytes] | None:
        while True:
            frame = _next_rx_frame(deadline, rx_id_set)
            if frame is None:
                return None
            if not frame.data:
                continue
            pci_type = (frame.data[0] & 0xF0) >> 4
            if pci_type == 0x0:
                sf_len = frame.data[0] & 0x0F
                if 1 <= sf_len <= 7 and len(frame.data) >= 1 + sf_len:
                    return frame.arbitration_id, frame.data[1 : 1 + sf_len]
                continue
            if pci_type == 0x1 and len(frame.data) >= 8:
                total_len = ((frame.data[0] & 0x0F) << 8) | frame.data[1]
                if (
                    not 8 <= total_len <= MAX_UDS_PAYLOAD_BYTES
                    or frame.data[2] != 0x62
                    or frame.data[3:5] != expected_did
                ):
                    continue
                responder_id = frame.arbitration_id
                assembled = bytearray(frame.data[2:8])
                fc_tx_id = (
                    responder_id - 8
                    if not extended and tx_id == 0x7DF and 0x7E8 <= responder_id <= 0x7EF
                    else tx_id
                )
                fc_payload = _pad_isotp(bytes([0x30, 0x00, 0x00]), padding_byte)
                _send_can_frame(fc_tx_id, fc_payload, operation="uds_fc", overall_deadline=overall_deadline)
                expected_sn = 1
                responder_set = frozenset({responder_id})
                while len(assembled) < total_len:
                    cf_deadline = min(time.monotonic() + timeout_sec, overall_deadline)
                    cf = _next_rx_frame(cf_deadline, responder_set)
                    if cf is None:
                        return None
                    if not cf.data or (cf.data[0] & 0xF0) != 0x20:
                        continue
                    sn = cf.data[0] & 0x0F
                    if sn != expected_sn:
                        return None
                    need = min(7, total_len - len(assembled))
                    if len(cf.data) < 1 + need:
                        return None
                    assembled.extend(cf.data[1 : 1 + need])
                    expected_sn = (expected_sn + 1) & 0x0F
                return responder_id, bytes(assembled)

    try:
        try:
            _write_config(ser, arm_command, operation="can_arm")
        except AdapterIdentityError:
            restore_needed = False
            raise
        if not _drain_config(ser, operation="can_arm"):
            raise CanProtocolError("normal-mode configuration did not drain; refusing to start UDS DID sweep")
        reset_in = getattr(ser, "reset_input_buffer", None)
        if callable(reset_in):
            reset_in()

        overall_deadline = time.monotonic() + MAX_CAPTURE_SECONDS
        for idx, did in enumerate(dids):
            if time.monotonic() >= overall_deadline:
                aborted_early = True
                abort_reason = f"Reached {MAX_CAPTURE_SECONDS:g}s wall-clock sweep budget"
                break
            if idx > 0:
                gap = inter_request_gap_ms / 1000.0
                if time.monotonic() + gap >= overall_deadline:
                    aborted_early = True
                    abort_reason = f"Reached {MAX_CAPTURE_SECONDS:g}s wall-clock sweep budget"
                    break
                time.sleep(gap)
                # Discard queued frames and partial candidates along with the serial RX buffer.
                parser = _parser(frame_mode)
                pending_frames = iter(())
                if callable(reset_in):
                    reset_in()

            did_bytes = bytes([(did >> 8) & 0xFF, did & 0xFF])
            sf = _pad_isotp(bytes([3, 0x22]) + did_bytes, padding_byte)
            _send_can_frame(tx_id, sf, operation="uds_sweep_tx", overall_deadline=overall_deadline)

            pending_count = 0
            step_deadline = min(time.monotonic() + timeout_sec, overall_deadline)
            lockout_nrc: int | None = None
            while True:
                rx = _receive_did_pdu(step_deadline, overall_deadline, did_bytes)
                if rx is None:
                    entry = UdsDidSweepEntry(did=f"0x{did:04X}", status="timeout")
                    break
                responder_id, rx_pdu = rx
                if not rx_pdu:
                    continue
                if rx_pdu[0] == 0x7F and len(rx_pdu) == 3 and rx_pdu[1] == 0x22:
                    nrc = rx_pdu[2]
                    if nrc == 0x78 and pending_count < max_response_pending:
                        pending_count += 1
                        step_deadline = min(time.monotonic() + timeout_sec, overall_deadline)
                        continue
                    entry = UdsDidSweepEntry(
                        did=f"0x{did:04X}",
                        rx_id=_format_can_id(responder_id, extended),
                        status="nrc",
                        nrc_code=f"0x{nrc:02X}",
                        nrc_name=UDS_NRC_NAMES.get(nrc, "unknownNRC"),
                    )
                    if nrc in _UDS_SWEEP_ABORT_NRCS:
                        lockout_nrc = nrc
                    break
                if rx_pdu[0] == 0x62 and len(rx_pdu) >= 3 and rx_pdu[1:3] == did_bytes:
                    val = rx_pdu[3:]
                    entry = UdsDidSweepEntry(
                        did=f"0x{did:04X}",
                        rx_id=_format_can_id(responder_id, extended),
                        status="positive",
                        payload_hex=val.hex(" ").upper(),
                        ascii_preview=val[:128].translate(_ASCII_PREVIEW_TRANS).decode("ascii"),
                    )
                    break

            entries.append(entry)
            if lockout_nrc is not None:
                aborted_early = True
                abort_reason = (
                    f"Aborted sweep on ECU throttle/lockout NRC 0x{lockout_nrc:02X} "
                    f"({UDS_NRC_NAMES.get(lockout_nrc, 'unknownNRC')}) at DID 0x{did:04X}"
                )
                break
    except Exception as exc:
        failure = exc
        aborted_early = True
        abort_reason = "DID sweep interrupted before all requests had a result"
    finally:
        try:
            if restore_needed and not _configure(ser, silent_command, operation="can_restore"):
                raise CanProtocolError("silent-mode configuration did not drain")
        except Exception as exc:
            restore_error = exc
        finally:
            try:
                ser.close()  # type: ignore[attr-defined]
            except Exception as exc:
                close_error = exc

    log_error: OSError | WorkspaceViolation | None = None
    try:
        _publish_can_jsonl(settings.workspace, name, _uds_records(transcript))
    except (OSError, WorkspaceViolation) as exc:
        log_error = exc

    followup = ""
    if close_error is not None:
        followup += f"; closing CAN serial port failed: {close_error}"
    if log_error is not None:
        followup += f"; writing UDS sweep log {log_path} failed: {log_error}"

    transcript_truncated = len(transcript) < frames_tx + frames_rx
    positive_count = sum(e.status == "positive" for e in entries)
    nrc_count = sum(e.status == "nrc" for e in entries)
    timeout_count = sum(e.status == "timeout" for e in entries)
    if failure is None and restore_error is None and not followup:
        return UdsDidSweepResult(
            tx_id=_format_can_id(tx_id, extended),
            rx_ids=[_format_can_id(i, extended) for i in rx_ids],
            dids_requested=len(dids),
            dids_attempted=dids_attempted,
            positive_count=positive_count,
            nrc_count=nrc_count,
            timeout_count=timeout_count,
            aborted_early=aborted_early,
            abort_reason=abort_reason,
            entries=entries,
            frames_tx=frames_tx,
            frames_rx=frames_rx,
            adapter_restored_silent=True,
            log_path=str(log_path),
            transcript_truncated=transcript_truncated,
            audit_id=audit_id,
        )

    outcome: dict[str, object] = {
        "dids_attempted": dids_attempted,
        "positive_count": positive_count,
        "nrc_count": nrc_count,
        "timeout_count": timeout_count,
        "aborted_early": aborted_early,
        "abort_reason": abort_reason,
        "frames_tx": frames_tx,
        "frames_rx": frames_rx,
        "adapter_restored_silent": restore_needed and restore_error is None,
        "transcript_truncated": transcript_truncated,
    }
    if tx_indeterminate:
        outcome["frame_submission_indeterminate"] = True
    if log_error is None:
        outcome["log_path"] = str(log_path)

    if restore_error is not None:
        message = (
            f"UDS sweep failed ({failure}) and silent-mode restore also failed ({restore_error})"
            if failure is not None
            else f"silent-mode restore failed ({restore_error}) after UDS sweep"
        )
        raise CanRestoreFailedError(
            f"{message}; the adapter may be in normal mode; {frames_tx} TX / {frames_rx} RX; "
            f"audit_id={audit_id}{followup}. Do not retry until investigated.",
            outcome=outcome,
        ) from (failure or restore_error)

    if failure is not None:
        if tx_indeterminate:
            raise IndeterminateHardwareError(
                f"UDS sweep CAN transmission is unconfirmed ({failure}); {frames_tx} frame(s) drained; "
                f"audit_id={audit_id}{followup}. Do not retry until investigated.",
                outcome=outcome,
            ) from failure
        if frames_tx > 0:
            detail = failure.message if isinstance(failure, BenchError) else str(failure)
            raise PostTransmitError(
                f"UDS sweep transmitted {frames_tx} frame(s) ({frames_rx} RX; audit_id={audit_id}) and "
                f"silent-mode restore drained, but the sweep failed ({detail}){followup}.",
                outcome=outcome,
            ) from failure
        if not restore_needed and isinstance(failure, AdapterIdentityError):
            if followup:
                failure.message += followup
            failure.outcome = outcome
            raise failure
        raise CanProtocolError(f"UDS sweep failed before transmit ({failure}){followup}", outcome=outcome) from failure

    raise PostTransmitError(
        f"UDS sweep completed ({frames_tx} TX / {frames_rx} RX; audit_id={audit_id}) and silent-mode restore "
        f"drained{followup}. Do not repeat this transmission.",
        outcome=outcome,
    ) from (log_error or close_error)

