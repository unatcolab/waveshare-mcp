from __future__ import annotations

import asyncio
import json
import os
from contextlib import contextmanager
from dataclasses import replace
from pathlib import Path
from struct import pack
from threading import Event
from types import SimpleNamespace

import anyio
import pytest
from cantools import database
from mcp.server.fastmcp.exceptions import ToolError

from waveshare_bench_mcp import safety
from waveshare_bench_mcp.drivers import can_adapter
from waveshare_bench_mcp.drivers.discovery import DetectedDevices, load_devices
from waveshare_bench_mcp.drivers.serial_capture import SERIAL_READ_TIMEOUT
from waveshare_bench_mcp.drivers.serial_endpoint import SerialEndpoint
from waveshare_bench_mcp.drivers.waveshare_can_a import CanFrame, build_config, encode_frame
from waveshare_bench_mcp.errors import (
    AdapterBusyError,
    AdapterIdentityError,
    AdapterNotFoundError,
    AmbiguousAdapterError,
    CanConfigurationUnconfirmedError,
    CanProtocolError,
    CanRestoreFailedError,
    DeviceClassError,
    IndeterminateHardwareError,
    PostTransmitError,
    StartupError,
    ToolInputError,
    WorkspaceViolation,
)
from waveshare_bench_mcp.safety import bytes_sha256
from waveshare_bench_mcp.server import _can_device, build_server
from waveshare_bench_mcp.settings import Settings, WritePolicy

from .conftest import DEVICES, can


class FakeCanSerial:
    out_waiting = 0

    def __init__(self, short_write_at: int | None = None) -> None:
        self.writes: list[bytes] = []
        self.short_write_at = short_write_at
        self.closed = False

    def write(self, data: bytes) -> int:
        self.writes.append(data)
        return len(data) - int(len(self.writes) == self.short_write_at)

    def close(self) -> None:
        self.closed = True


def can_tx_args(workspace, silent_mode_code, *, allow_unconfirmed_can_tx=True):
    return {
        "endpoint": SerialEndpoint.from_device(can()),
        "host_baudrate": 2_000_000,
        "bitrate": 500_000,
        "frame_mode": "variable",
        "silent_mode_code": silent_mode_code,
        "frames": [CanFrame(arbitration_id=0x123, extended=False, rtr=False, data=b"\x01")],
        "inter_frame_gap_ms": 1,
        "settings": Settings(
            workspace=workspace,
            devices_path=DEVICES,
            policy=WritePolicy(enabled=True, capabilities=frozenset({"can_tx"})),
            allow_unconfirmed_can_tx=allow_unconfirmed_can_tx,
        ),
        "audit_id": "test-audit-id",
    }


def test_shipped_can_entry_has_no_silent_mode_default() -> None:
    spec = next(spec for spec in load_devices(DEVICES) if spec.alias == "waveshare_can_a")
    assert spec.silent_mode_code is None
    assert spec.serial_number is None and spec.usb_location is None


@pytest.mark.parametrize("selector", ["/dev/ttyUSB1", "waveshare_can_a#0", "absent_can"])
def test_can_selector_scans_only_when_no_census_is_supplied(read_only_context, monkeypatch, selector) -> None:
    adapter = replace(can(), port_index=0)
    read_only_context.specs = [adapter.spec]
    scans = []

    def census():
        scans.append(True)
        return [adapter]

    monkeypatch.setattr(read_only_context, "detected", census)
    if selector == "absent_can":
        with pytest.raises(AdapterNotFoundError):
            _can_device(read_only_context, selector)
    else:
        assert _can_device(read_only_context, selector) is adapter

    with pytest.raises(AdapterNotFoundError):
        _can_device(read_only_context, selector, detected=[])
    assert len(scans) == 1


def test_loads_independently_verified_codes_per_device(tmp_path) -> None:
    path = tmp_path / "devices.yaml"
    path.write_text(
        "devices:\n"
        "  - alias: can_one\n"
        "    device_class: can\n"
        "    serial_number: 'can-board-1'\n"
        "    silent_mode_code: 1\n"
        "  - alias: can_two\n"
        "    device_class: can\n"
        "    usb_location: '1-4'\n"
        "    silent_mode_code: 2\n",
        encoding="utf-8",
    )
    assert {spec.alias: spec.silent_mode_code for spec in load_devices(path)} == {"can_one": 1, "can_two": 2}


@pytest.mark.parametrize("code", [None, "null", "0", "3", "true", "1.0", "'2'"])
def test_load_rejects_missing_or_invalid_selected_can_code(tmp_path, code) -> None:
    path = tmp_path / "devices.yaml"
    code_line = f"    silent_mode_code: {code}\n" if code is not None else ""
    path.write_text(
        "devices:\n"
        "  - alias: bench_can\n"
        "    device_class: can\n"
        "    usb_location: '1-4'\n"
        f"{code_line}",
        encoding="utf-8",
    )
    with pytest.raises(StartupError, match="bench_can.*silent_mode_code"):
        load_devices(path)


def test_load_rejects_invalid_code_even_without_selector(tmp_path) -> None:
    path = tmp_path / "devices.yaml"
    path.write_text(
        "devices:\n  - alias: bench_can\n    device_class: can\n    silent_mode_code: false\n",
        encoding="utf-8",
    )
    with pytest.raises(StartupError, match="bench_can.*silent_mode_code"):
        load_devices(path)


@pytest.mark.parametrize("code", [None, 0, 3, True, 1.0, "2"])
def test_bad_silent_mode_code_rejects_capture_and_tx_before_open(tmp_path, monkeypatch, code) -> None:
    def unexpected_open(*args, **kwargs):
        pytest.fail("invalid silent mode code must not open a serial port")

    monkeypatch.setattr(can_adapter, "open_port", unexpected_open)
    with pytest.raises(CanConfigurationUnconfirmedError, match="silent_mode_code"):
        can_adapter.capture(
            endpoint=SerialEndpoint.from_device(can()),
            host_baudrate=2_000_000,
            bitrate=500_000,
            frame_mode="variable",
            silent_mode_code=code,
            duration_sec=0,
            workspace=tmp_path,
            max_preview_frames=1,
        )
    with pytest.raises(CanConfigurationUnconfirmedError, match="silent_mode_code"):
        can_adapter.send(**can_tx_args(tmp_path, code))


def test_direct_can_tx_requires_unconfirmed_tx_opt_in_before_open(tmp_path, monkeypatch) -> None:
    def unexpected_open(*args, **kwargs):
        pytest.fail("CAN transmit must not open a serial port without the operator opt-in")

    monkeypatch.setattr(can_adapter, "open_port", unexpected_open)
    with pytest.raises(CanConfigurationUnconfirmedError, match="HWBENCH_ALLOW_UNCONFIRMED_CAN_TX=1"):
        can_adapter.send(**can_tx_args(tmp_path, 2, allow_unconfirmed_can_tx=False))
    assert not list(tmp_path.iterdir())


@pytest.mark.parametrize("gap", [None, False, True, 1.0, "1", float("nan"), -1, 0, 1001])
def test_direct_can_tx_rejects_invalid_gap_before_open(tmp_path, monkeypatch, gap) -> None:
    def unexpected_open(*args, **kwargs):
        pytest.fail("invalid CAN transmit timing must not open a serial port")

    monkeypatch.setattr(can_adapter, "open_port", unexpected_open)
    args = can_tx_args(tmp_path, 2)
    args["inter_frame_gap_ms"] = gap
    with pytest.raises(ToolInputError, match="inter_frame_gap_ms must be an integer from 1 to 1000"):
        can_adapter.send(**args)
    assert not list(tmp_path.iterdir())


@pytest.mark.parametrize("frame_mode", ["variable", "fixed20"])
def test_direct_can_tx_rejects_nonzero_remote_dlc_before_open(tmp_path, monkeypatch, frame_mode) -> None:
    def unexpected_open(*args, **kwargs):
        pytest.fail("capture-only CAN remote DLC must not open a serial port for transmit")

    monkeypatch.setattr(can_adapter, "open_port", unexpected_open)
    args = can_tx_args(tmp_path, 2)
    args["frame_mode"] = frame_mode
    args["frames"] = [CanFrame(0x123, False, True, b"", remote_dlc=8)]
    with pytest.raises(ToolInputError, match="nonzero remote DLC is capture-only"):
        can_adapter.send(**args)
    assert not list(tmp_path.iterdir())


@pytest.mark.parametrize("code", [1, 2])
def test_capture_writes_only_the_verified_mode(tmp_path, monkeypatch, code) -> None:
    port = FakeCanSerial()
    monkeypatch.setattr(can_adapter, "open_port", lambda *args, **kwargs: port)
    result = can_adapter.capture(
        endpoint=SerialEndpoint.from_device(can()),
        host_baudrate=2_000_000,
        bitrate=500_000,
        frame_mode="variable",
        silent_mode_code=code,
        duration_sec=0,
        workspace=tmp_path,
        max_preview_frames=1,
    )
    assert port.closed
    assert port.writes == [build_config(bitrate=500_000, frame_mode="variable", mode=code)]
    assert port.writes[0][14] == 0x01
    assert f"silent (code {code}; unconfirmed" in result.device_mode


@pytest.mark.parametrize("frame_count", [1, 3])
def test_tx_sleeps_only_between_frames_and_drains_before_silent_restore(tmp_path, monkeypatch, frame_count) -> None:
    events = []

    class RecordingPort(FakeCanSerial):
        def write(self, data: bytes) -> int:
            events.append(("write", data))
            return super().write(data)

        @property
        def out_waiting(self) -> int:
            events.append("drain")
            return 0

        def close(self) -> None:
            events.append("close")
            super().close()

    port = RecordingPort()
    monkeypatch.setattr(can_adapter, "open_port", lambda *args, **kwargs: port)
    clock = SimpleNamespace(
        monotonic=can_adapter.time.monotonic, sleep=lambda seconds: events.append(("sleep", seconds)),
    )
    monkeypatch.setattr(can_adapter, "time", clock)
    args = can_tx_args(tmp_path, 2)
    frames = [
        CanFrame(arbitration_id=0x123 + index, extended=False, rtr=False, data=b"\x01")
        for index in range(frame_count)
    ]
    args.update(frames=frames, inter_frame_gap_ms=25)

    result = can_adapter.send(**args)

    arm = build_config(bitrate=500_000, frame_mode="variable", mode=0)
    restore = build_config(bitrate=500_000, frame_mode="variable", mode=2)
    expected = [("write", arm), "drain"]
    for index, frame in enumerate(frames):
        if index:
            expected.append(("sleep", 0.025))
        expected.append(("write", encode_frame(frame)))
    expected.extend(["drain", ("write", restore), "drain", "close"])
    assert events == expected
    assert result.frames_submitted == frame_count
    assert result.adapter_restored_silent


@pytest.mark.parametrize("failure", ["short", "error", "interrupted"])
def test_tx_restores_after_any_potentially_accepted_arm_write(tmp_path, monkeypatch, failure) -> None:
    class ArmInterrupted(BaseException):
        pass

    arm_error = {"error": OSError("arm write failed"), "interrupted": ArmInterrupted()}.get(failure)

    class Port(FakeCanSerial):
        def write(self, data):
            written = super().write(data)
            if len(self.writes) == 1 and arm_error is not None:
                raise arm_error
            return written

    port = Port(short_write_at=1 if failure == "short" else None)
    monkeypatch.setattr(can_adapter, "open_port", lambda *_: port)
    if failure == "interrupted":
        with pytest.raises(ArmInterrupted) as caught:
            can_adapter.send(**can_tx_args(tmp_path, 2))
        assert caught.value is arm_error
    else:
        with pytest.raises(CanProtocolError) as caught:
            can_adapter.send(**can_tx_args(tmp_path, 2))
        assert type(caught.value) is CanProtocolError
        assert caught.value.__cause__ is arm_error

    assert port.closed
    assert port.writes == [
        build_config(bitrate=500_000, frame_mode="variable", mode=0),
        build_config(bitrate=500_000, frame_mode="variable", mode=2),
    ]


@pytest.mark.parametrize("frame_mode", ["variable", "fixed20"])
def test_tx_reports_only_whole_frame_submissions_when_write_is_short(tmp_path, monkeypatch, frame_mode) -> None:
    port = FakeCanSerial(short_write_at=3)
    monkeypatch.setattr(can_adapter, "open_port", lambda *args, **kwargs: port)
    args = can_tx_args(tmp_path, 2)
    args["frame_mode"] = frame_mode
    frame = args["frames"][0]
    args["frames"] = [frame, frame, frame]
    with pytest.raises(IndeterminateHardwareError, match=r"CAN frame wrote.*1/3.*Do not retry"):
        can_adapter.send(**args)
    assert port.closed
    assert port.writes == [
        build_config(bitrate=500_000, frame_mode=frame_mode, mode=0),
        encode_frame(frame, frame_mode),
        encode_frame(frame, frame_mode),
        build_config(bitrate=500_000, frame_mode=frame_mode, mode=2),
    ]
    assert port.writes[0][14] == port.writes[-1][14] == 0x01
    (log_path,) = tmp_path.glob("can_tx_*.jsonl")
    records = [json.loads(line) for line in log_path.read_text(encoding="utf-8").splitlines()]
    assert [record["submitted"] for record in records] == [True, False, False]
    assert [record["submission_indeterminate"] for record in records] == [False, True, False]


@pytest.mark.parametrize("failure", ["log", "restore_and_log", "partial_and_log"])
def test_tx_does_not_return_success_or_hide_log_failure(tmp_path, monkeypatch, failure) -> None:
    port = FakeCanSerial(short_write_at={"restore_and_log": 3, "partial_and_log": 2}.get(failure))
    monkeypatch.setattr(can_adapter, "open_port", lambda *args, **kwargs: port)
    args = can_tx_args(tmp_path / "no-log-directory", 2)
    if failure == "restore_and_log":
        with pytest.raises(
            CanRestoreFailedError, match=r"silent-mode restore failed.*1/1.*writing the transmit log.*Do not retry"
        ):
            can_adapter.send(**args)
    elif failure == "partial_and_log":
        with pytest.raises(
            IndeterminateHardwareError, match=r"CAN frame wrote.*0/1.*writing the transmit log.*Do not retry"
        ):
            can_adapter.send(**args)
    else:
        with pytest.raises(
            PostTransmitError, match=r"1/1.*host transmit queue drained.*writing the transmit log.*Do not repeat"
        ):
            can_adapter.send(**args)
    assert port.closed
    assert port.writes[-1] == build_config(bitrate=500_000, frame_mode="variable", mode=2)


def test_tx_timeout_after_frame_submission_is_indeterminate(tmp_path, monkeypatch) -> None:
    port = FakeCanSerial()
    monkeypatch.setattr(can_adapter, "open_port", lambda *args, **kwargs: port)
    queue_drained = iter([True, False, True])
    monkeypatch.setattr(can_adapter, "drain", lambda *args, **kwargs: next(queue_drained))
    with pytest.raises(IndeterminateHardwareError, match=r"queue did not drain.*1/1.*Do not retry"):
        can_adapter.send(**can_tx_args(tmp_path, 2))
    assert port.closed
    assert port.writes[-1] == build_config(bitrate=500_000, frame_mode="variable", mode=2)
    (log_path,) = tmp_path.glob("can_tx_*.jsonl")
    assert json.loads(log_path.read_text(encoding="utf-8"))["submitted"] is True


def test_tx_log_symlink_is_not_followed(tmp_path, monkeypatch) -> None:
    workspace = tmp_path / "workspace"
    workspace.mkdir(mode=0o700)
    victim = tmp_path / "outside"
    victim.write_bytes(b"keep")
    log = workspace / "can_tx_fixed_500000.jsonl"
    log.symlink_to(victim)
    monkeypatch.setattr(can_adapter, "artifact_tag", lambda: "fixed")
    port = FakeCanSerial()
    monkeypatch.setattr(can_adapter, "open_port", lambda *args, **kwargs: port)

    with pytest.raises(PostTransmitError, match=r"1/1.*writing the transmit log.*Do not repeat"):
        can_adapter.send(**can_tx_args(workspace, 2))
    assert port.closed
    assert log.is_symlink()
    assert victim.read_bytes() == b"keep"


def test_capture_names_are_unique_at_fixed_time_and_collisions_do_not_overwrite(tmp_path, monkeypatch) -> None:
    frame = CanFrame(arbitration_id=0x123, extended=False, rtr=False, data=b"\x01")

    class CapturePort(FakeCanSerial):
        def read(self, size):
            return encode_frame(frame)

    monkeypatch.setattr(safety.time, "time_ns", lambda: 1_234_567_890)
    monkeypatch.setattr(can_adapter, "MAX_CAPTURE_FRAMES", 1)
    monkeypatch.setattr(can_adapter, "open_port", lambda *args, **kwargs: CapturePort())
    args = {
        "endpoint": SerialEndpoint.from_device(can()),
        "host_baudrate": 2_000_000,
        "bitrate": 500_000,
        "frame_mode": "variable",
        "silent_mode_code": 2,
        "duration_sec": 1,
        "workspace": tmp_path,
        "max_preview_frames": 1,
    }
    result = can_adapter.capture(**args)
    log = Path(result.log_path)
    assert log.match("can_19700101T000001_234567_*_500000.jsonl")
    contents = log.read_bytes()
    assert result.total_frames == 1
    assert result.log_sha256 == bytes_sha256(contents)
    assert json.loads(contents)["id"] == frame.id_hex

    second_result = can_adapter.capture(**args)
    second_log = Path(second_result.log_path)
    assert second_log.match("can_19700101T000001_234567_*_500000.jsonl")
    assert second_log != log
    assert second_result.log_sha256 == bytes_sha256(second_log.read_bytes())

    first_tag = log.stem.removeprefix("can_").removesuffix("_500000")
    monkeypatch.setattr(can_adapter, "artifact_tag", lambda: first_tag)
    with pytest.raises(WorkspaceViolation, match="cannot save CAN capture"):
        can_adapter.capture(**args)
    assert log.read_bytes() == contents
    assert set(tmp_path.iterdir()) == {log, second_log}


@pytest.mark.parametrize(
    ("capture_limit", "preview_limit", "capture_truncated", "preview_truncated"),
    [(3, 2, False, False), (2, 2, True, False), (3, 1, False, True), (2, 1, True, True)],
)
def test_capture_reports_frame_and_preview_limits_independently(
    tmp_path, monkeypatch, capture_limit, preview_limit, capture_truncated, preview_truncated,
) -> None:
    frames = [
        CanFrame(arbitration_id=0x123, extended=False, rtr=False, data=b"\x01"),
        CanFrame(arbitration_id=0x456, extended=False, rtr=False, data=b"\x02"),
    ]
    chunks = iter((b"".join(encode_frame(frame) for frame in frames) + b"\xaa\xc8", b""))
    elapsed = 0.0

    class CapturePort(FakeCanSerial):
        def read(self, size: int) -> bytes:
            return next(chunks)

    def sleep(seconds: float) -> None:
        nonlocal elapsed
        elapsed += seconds

    port = CapturePort()
    monkeypatch.setattr(can_adapter, "time", SimpleNamespace(monotonic=lambda: elapsed, time=lambda: 1.0, sleep=sleep))
    monkeypatch.setattr(can_adapter, "MAX_CAPTURE_FRAMES", capture_limit)
    monkeypatch.setattr(can_adapter, "open_port", lambda *args, **kwargs: port)
    monkeypatch.setattr(can_adapter, "drain", lambda _port, _deadline: True)

    result = can_adapter.capture(
        endpoint=SerialEndpoint.from_device(can()),
        host_baudrate=2_000_000,
        bitrate=500_000,
        frame_mode="variable",
        silent_mode_code=2,
        duration_sec=0.002,
        workspace=tmp_path,
        max_preview_frames=preview_limit,
    )

    assert result.capture_truncated is capture_truncated
    assert result.preview_truncated is preview_truncated
    assert result.trailing_candidate_bytes == 2
    assert elapsed == pytest.approx(0.0 if capture_truncated else 0.002)
    assert result.total_frames == len(frames)
    contents = Path(result.log_path).read_bytes()
    assert result.log_sha256 == bytes_sha256(contents)
    records = [json.loads(line) for line in contents.splitlines()]
    assert [(record["id"], record["data"]) for record in records] == [
        (frame.id_hex, frame.data.hex()) for frame in frames
    ]
    expected_preview = [frame.id_hex for frame in frames[:preview_limit]]
    assert [item.arbitration_id for item in result.decoded_preview] == expected_preview


@pytest.mark.parametrize(("preview_limit", "expected_count"), [(0, 1), (201, 200)])
def test_direct_can_capture_clamps_preview_without_clipping_log(
    tmp_path, monkeypatch, preview_limit, expected_count,
) -> None:
    frames = [CanFrame(value, False, False, bytes([value])) for value in range(201)]
    wire = b"".join(encode_frame(frame) for frame in frames)
    (tmp_path / "limits.dbc").write_text(
        'VERSION ""\nNS_ :\nBS_:\nBU_: ECU\n'
        + "".join(
            f'BO_ {frame.arbitration_id} Message_{frame.arbitration_id}: 1 ECU\n'
            ' SG_ value : 0|8@1+ (1,0) [0|255] "" ECU\n\n'
            for frame in frames
        ),
        encoding="ascii",
    )
    elapsed = 0.0

    class CapturePort(FakeCanSerial):
        def read(self, size: int) -> bytes:
            nonlocal elapsed
            elapsed = 1.0
            return wire

    port = CapturePort()
    decoded = []
    decode_frame = can_adapter._decode_with_dbc

    def decode(dbc, frame):
        if not decoded:
            assert port.closed
            assert not list(tmp_path.glob("can_*.jsonl"))
            (stage,) = tmp_path.glob(".can_capture_*.tmp")
            assert len(stage.read_bytes().splitlines()) == len(frames)
        decoded.append(frame)
        return decode_frame(dbc, frame)

    monkeypatch.setattr(can_adapter, "time", SimpleNamespace(monotonic=lambda: elapsed, time=lambda: 1.0))
    monkeypatch.setattr(can_adapter, "open_port", lambda *_: port)
    monkeypatch.setattr(can_adapter, "drain", lambda *_: True)
    monkeypatch.setattr(can_adapter, "_decode_with_dbc", decode)
    result = can_adapter.capture(
        endpoint=SerialEndpoint.from_device(can()),
        host_baudrate=2_000_000,
        bitrate=500_000,
        frame_mode="variable",
        silent_mode_code=2,
        duration_sec=1.0,
        workspace=tmp_path,
        max_preview_frames=preview_limit,
        dbc=can_adapter.load_dbc(tmp_path, "limits.dbc"),
    )

    assert result.total_frames == len(frames)
    assert result.preview_truncated and not result.capture_truncated
    assert decoded == frames[:expected_count]
    assert [entry.decoded for entry in result.decoded_preview] == [
        {"value": frame.data[0]} for frame in decoded
    ]
    contents = Path(result.log_path).read_bytes()
    assert result.log_sha256 == bytes_sha256(contents)
    records = [json.loads(line) for line in contents.splitlines()]
    assert [(record["id"], record["data"]) for record in records] == [
        (frame.id_hex, frame.data.hex()) for frame in frames
    ]
    assert not list(tmp_path.glob(".can_capture_*.tmp"))


@pytest.mark.parametrize("wait_until_timeout", [False, True])
def test_capture_bounds_serial_reads_and_idle_sleep_to_deadline(tmp_path, monkeypatch, wait_until_timeout) -> None:
    duration = SERIAL_READ_TIMEOUT + 0.001
    elapsed = 0.0
    timeouts = []
    sleeps = []
    wire = encode_frame(CanFrame(0x123, False, False, b"\x01"))

    class CapturePort(FakeCanSerial):
        _timeout = SERIAL_READ_TIMEOUT

        def read(self, size):
            nonlocal elapsed
            timeouts.append(self._timeout)
            if len(timeouts) == 1:
                elapsed += self._timeout
                return wire
            if wait_until_timeout:
                elapsed += self._timeout
            return b""

    def sleep(seconds):
        nonlocal elapsed
        sleeps.append(seconds)
        elapsed += seconds

    port = CapturePort()
    monkeypatch.setattr(can_adapter, "time", SimpleNamespace(monotonic=lambda: elapsed, time=lambda: 1.0, sleep=sleep))
    monkeypatch.setattr(can_adapter, "open_port", lambda *args: port)
    monkeypatch.setattr(can_adapter, "drain", lambda *_: True)

    result = can_adapter.capture(
        endpoint=SerialEndpoint.from_device(can()),
        host_baudrate=2_000_000,
        bitrate=500_000,
        frame_mode="variable",
        silent_mode_code=2,
        duration_sec=duration,
        workspace=tmp_path,
        max_preview_frames=1,
    )

    assert timeouts == pytest.approx([SERIAL_READ_TIMEOUT, 0.001])
    assert sleeps == pytest.approx([] if wait_until_timeout else [0.001])
    assert elapsed == pytest.approx(duration)
    assert result.total_frames == 1
    assert port.closed


@pytest.mark.parametrize("failure", ["read", "close"])
def test_capture_does_not_publish_frames_if_serial_fails(tmp_path, monkeypatch, failure) -> None:
    wire = encode_frame(CanFrame(0x123, False, False, b"\x01"))
    reads = 0

    class CapturePort(FakeCanSerial):
        def read(self, size):
            nonlocal reads
            reads += 1
            if reads == 1:
                return wire
            raise OSError("read failed")

        def close(self):
            super().close()
            if failure == "close":
                raise OSError("close failed")

    port = CapturePort()
    monkeypatch.setattr(can_adapter, "time", SimpleNamespace(monotonic=lambda: 0.0, time=lambda: 1.0))
    monkeypatch.setattr(can_adapter, "MAX_CAPTURE_FRAMES", 1 if failure == "close" else 2)
    monkeypatch.setattr(can_adapter, "open_port", lambda *args: port)
    monkeypatch.setattr(can_adapter, "drain", lambda *_: True)

    with pytest.raises(CanProtocolError, match=f"CAN capture failed: {failure} failed"):
        can_adapter.capture(
            endpoint=SerialEndpoint.from_device(can()),
            host_baudrate=2_000_000,
            bitrate=500_000,
            frame_mode="variable",
            silent_mode_code=2,
            duration_sec=1,
            workspace=tmp_path,
            max_preview_frames=1,
        )

    assert port.closed
    assert not list(tmp_path.iterdir())


@pytest.mark.parametrize(
    ("unique_limit", "formatted_indices"),
    [(1, [0, 1, 2, 4, 5]), (2, [0, 1, 2, 5]), (3, [0, 1, 2])],
)
def test_capture_reuses_cached_ids_and_keeps_log_and_preview_past_unique_limit(
    tmp_path, monkeypatch, unique_limit, formatted_indices,
) -> None:
    standard = CanFrame(0x123, False, False, b"\x01")
    extended = CanFrame(0x123, True, False, b"\x00\xaf")
    remote = CanFrame(0x456, False, True, b"")
    dropped = CanFrame(0x789, False, False, b"\x03")
    frames = [standard, extended, remote, standard, extended, remote]
    ids = [frame.id_hex for frame in frames]
    formatted = []
    id_hex = CanFrame.id_hex.fget

    def format_id(frame):
        formatted.append(frame)
        return id_hex(frame)

    chunks = iter((
        (1.25e-7, encode_frame(standard) + encode_frame(extended)),
        (2.5, b"".join(encode_frame(frame) for frame in [*frames[2:], dropped])),
    ))
    elapsed = 0.0

    class CapturePort(FakeCanSerial):
        def read(self, size):
            nonlocal elapsed
            elapsed, data = next(chunks)
            return data

    monkeypatch.setattr(CanFrame, "id_hex", property(format_id))
    monkeypatch.setattr(can_adapter, "time", SimpleNamespace(monotonic=lambda: elapsed, time=lambda: 0.0))
    monkeypatch.setattr(can_adapter, "MAX_CAPTURE_FRAMES", len(frames))
    monkeypatch.setattr(can_adapter, "MAX_UNIQUE_IDS", unique_limit)
    monkeypatch.setattr(can_adapter, "open_port", lambda *args: CapturePort())
    monkeypatch.setattr(can_adapter, "drain", lambda *_: True)

    result = can_adapter.capture(
        endpoint=SerialEndpoint.from_device(can()),
        host_baudrate=2_000_000,
        bitrate=500_000,
        frame_mode="variable",
        silent_mode_code=2,
        duration_sec=3.0,
        workspace=tmp_path,
        max_preview_frames=len(frames),
    )

    assert formatted == [frames[index] for index in formatted_indices]
    assert result.capture_truncated and not result.preview_truncated
    assert result.unique_arbitration_ids == ids[:unique_limit]
    assert result.ids_truncated is (unique_limit < 3)
    assert [frame.arbitration_id for frame in result.decoded_preview] == ids
    expected_records = (
        {"ts": 1.25e-7, "id": "0x123", "extended": False, "rtr": False, "dlc": 1, "data": "01"},
        {"ts": 1.25e-7, "id": "0x00000123", "extended": True, "rtr": False, "dlc": 2, "data": "00af"},
        {"ts": 2.5, "id": "0x456", "extended": False, "rtr": True, "dlc": 0, "data": ""},
        {"ts": 2.5, "id": "0x123", "extended": False, "rtr": False, "dlc": 1, "data": "01"},
        {"ts": 2.5, "id": "0x00000123", "extended": True, "rtr": False, "dlc": 2, "data": "00af"},
        {"ts": 2.5, "id": "0x456", "extended": False, "rtr": True, "dlc": 0, "data": ""},
    )
    expected_log = b"".join(json.dumps(record).encode("utf-8") + b"\n" for record in expected_records)
    assert Path(result.log_path).read_bytes() == expected_log
    assert result.log_sha256 == bytes_sha256(expected_log)
    assert [frame.timestamp for frame in result.decoded_preview] == [1.25e-7, 1.25e-7, 2.5, 2.5, 2.5, 2.5]


@pytest.mark.parametrize("frame_mode", ["variable", "fixed20"])
@pytest.mark.parametrize("complete_split", [False, True])
async def test_mcp_can_reports_only_the_candidate_pending_at_deadline(
    read_only_context, monkeypatch, frame_mode, complete_split,
) -> None:
    first = CanFrame(0xA7, False, False, b"")
    following = CanFrame(0x123, False, False, bytes.fromhex("AA C2 03 01 11 22 55 00"))
    wire = encode_frame(following, frame_mode)
    # The variable prefix already contains a complete-looking inner frame.
    split = 11 if frame_mode == "variable" else 9
    chunks = [encode_frame(first, frame_mode) + b"\x00\xaa\x00" + wire[:split]]
    if complete_split:
        chunks.append(wire[split:])
    reads = iter(chunks)
    elapsed = 0.0

    class CapturePort(FakeCanSerial):
        _timeout = SERIAL_READ_TIMEOUT

        def read(self, size: int) -> bytes:
            nonlocal elapsed
            elapsed += self._timeout
            return next(reads, b"")

    def sleep(seconds: float) -> None:
        nonlocal elapsed
        elapsed += seconds

    port = CapturePort()
    monkeypatch.setattr(
        can_adapter, "time", SimpleNamespace(monotonic=lambda: elapsed, time=lambda: elapsed, sleep=sleep),
    )
    monkeypatch.setattr(can_adapter, "open_port", lambda *_: port)
    monkeypatch.setattr(can_adapter, "drain", lambda *_: True)

    _, result = await build_server(context=read_only_context).call_tool(
        "listen_can", {"frame_mode": frame_mode, "duration_sec": 1.0},
    )

    assert elapsed == pytest.approx(1.0)
    assert port.closed
    assert port.writes == [build_config(bitrate=500_000, frame_mode=frame_mode, mode=1)]
    assert result["trailing_candidate_bytes"] == (0 if complete_split else split)
    assert result["capture_truncated"] is False
    assert result["preview_truncated"] is False
    expected = [first, following] if complete_split else [first]
    assert result["total_frames"] == len(expected)
    contents = Path(result["log_path"]).read_bytes()
    assert result["log_sha256"] == bytes_sha256(contents)
    records = [json.loads(line) for line in contents.splitlines()]
    assert [(record["id"], record["data"]) for record in records] == [
        (frame.id_hex, frame.data.hex()) for frame in expected
    ]
    assert [frame["arbitration_id"] for frame in result["decoded_preview"]] == [frame.id_hex for frame in expected]
    assert [record["ts"] for record in records] == [frame["timestamp"] for frame in result["decoded_preview"]]
    assert [record["ts"] for record in records] == pytest.approx(
        [SERIAL_READ_TIMEOUT * index for index in range(1, len(expected) + 1)]
    )


@pytest.mark.parametrize(
    ("frame_mode", "remote_wire"),
    [
        ("variable", "AA D1 23 01 55 AA D8 23 01 55"),
        (
            "fixed20",
            "AA 55 01 01 02 23 01 00 00 01 00 00 00 00 00 00 00 00 00 29 "
            "AA 55 01 01 02 23 01 00 00 08 00 00 00 00 00 00 00 00 00 30",
        ),
    ],
)
async def test_mcp_can_preview_decodes_standard_and_extended_low_ids_once(
    read_only_context, monkeypatch, frame_mode, remote_wire,
) -> None:
    workspace = read_only_context.settings.workspace
    (workspace / "dbc").mkdir()
    source = workspace / "dbc" / "bus.DBC"
    source.write_text(
        'VERSION ""\n\nNS_ :\n\nBS_:\n\nBU_: ECU\n\n'
        "BO_ 291 Standard: 1 ECU\n"
        ' SG_ standard_signal : 0|8@1+ (1,0) [0|255] "" ECU\n\n'
        "BO_ 2147483939 Extended: 1 ECU\n"
        ' SG_ extended_signal : 0|8@1+ (1,0) [0|255] "" ECU\n',
        encoding="cp1252",
    )
    prefix_frames = [
        CanFrame(0x123, False, False, b"\x12"),
        CanFrame(0x123, True, False, b"\x34"),
        CanFrame(0x123, False, False, b""),
        CanFrame(0x123, True, False, b""),
        CanFrame(0x123, False, False, b"\x12\xab"),
        CanFrame(0x123, True, False, b"\x34\xcd"),
        CanFrame(0x123, False, True, b""),
    ]
    unmapped = CanFrame(0x456, False, False, b"\x56")
    frames = [
        *prefix_frames,
        CanFrame(0x123, False, True, b"", remote_dlc=1),
        CanFrame(0x123, False, True, b"", remote_dlc=8),
        unmapped,
    ]
    wire = (
        b"".join(encode_frame(frame, frame_mode) for frame in prefix_frames)
        + bytes.fromhex(remote_wire)
        + encode_frame(unmapped, frame_mode)
    )
    parsed_formats: list[str] = []
    real_load = database.load_string

    def count_parse(text, *, database_format):
        parsed_formats.append(database_format)
        return real_load(text, database_format=database_format)

    class CapturePort(FakeCanSerial):
        def read(self, size):
            return wire

    def open_test_serial(*args, **kwargs):
        # A path change during capture cannot affect this capture's preview.
        (workspace / "replacement.DBC").write_text("not a DBC", encoding="ascii")
        (workspace / "replacement.DBC").replace(source)
        return CapturePort()

    monkeypatch.setattr(database, "load_string", count_parse)
    monkeypatch.setattr(can_adapter, "open_port", open_test_serial)
    monkeypatch.setattr(can_adapter, "MAX_CAPTURE_FRAMES", len(frames))
    _, result = await build_server(context=read_only_context).call_tool(
        "listen_can", {"dbc_path": "dbc/bus.DBC", "frame_mode": frame_mode},
    )
    assert parsed_formats == ["dbc"]
    assert result["total_frames"] == len(frames)
    preview = result["decoded_preview"]
    assert [frame["dlc"] for frame in preview] == [1, 1, 0, 0, 2, 2, 0, 1, 8, 1]
    assert [frame["data_hex"] for frame in preview] == [frame.data.hex(" ").upper() for frame in frames]
    assert [frame["decoded"] for frame in preview] == [
        {"standard_signal": 0x12},
        {"extended_signal": 0x34},
        None,
        None,
        None,
        None,
        None,
        None,
        None,
        None,
    ]
    contents = Path(result["log_path"]).read_bytes()
    assert result["log_sha256"] == bytes_sha256(contents)
    records = [json.loads(line) for line in contents.splitlines()]
    assert [
        (record["id"], record["extended"], record["rtr"], record["dlc"], record["data"])
        for record in records
    ] == [(frame.id_hex, frame.extended, frame.rtr, frame.dlc, frame.data.hex()) for frame in frames]


async def test_mcp_can_preview_reuses_decodes_without_merging_rows(read_only_context, monkeypatch) -> None:
    workspace = read_only_context.settings.workspace
    (workspace / "bus.dbc").write_text(
        'VERSION ""\n\nNS_ :\n\nBS_:\n\nBU_: ECU\n\n'
        "BO_ 291 Standard: 1 ECU\n"
        ' SG_ standard_signal : 0|8@1+ (1,0) [0|255] "" ECU\n\n'
        "BO_ 2147483939 Extended: 1 ECU\n"
        ' SG_ extended_signal : 0|8@1+ (1,0) [0|255] "" ECU\n',
        encoding="ascii",
    )
    standard_a = CanFrame(0x123, False, False, b"\x12")
    extended_a = CanFrame(0x123, True, False, b"\x12")
    standard_b = CanFrame(0x123, False, False, b"\x34")
    short = CanFrame(0x123, False, False, b"")
    remote = CanFrame(0x123, False, True, b"")
    unmapped = CanFrame(0x456, False, False, b"\x12")
    expected = [
        (standard_a, {"standard_signal": 0x12}),
        (extended_a, {"extended_signal": 0x12}),
        (standard_a, {"standard_signal": 0x12}),
        (short, None),
        (standard_b, {"standard_signal": 0x34}),
        (unmapped, None),
        (remote, None),
        (standard_b, {"standard_signal": 0x34}),
        (short, None),
        (extended_a, {"extended_signal": 0x12}),
        (remote, None),
        (unmapped, None),
    ]
    timestamps = [1.0 + i / 8 for i in range(1, len(expected) + 1)]
    clock = iter(timestamps)
    elapsed = 0.0
    chunks = iter(encode_frame(frame) for frame, _ in expected)

    class CapturePort(FakeCanSerial):
        def read(self, size: int) -> bytes:
            nonlocal elapsed
            elapsed = next(clock) - 1.0
            return next(chunks)

    calls: list[CanFrame] = []
    real_decode = can_adapter._decode_with_dbc

    def decode(dbc, frame):
        calls.append(frame)
        return real_decode(dbc, frame)

    monkeypatch.setattr(can_adapter, "time", SimpleNamespace(monotonic=lambda: elapsed, time=lambda: 1.0))
    monkeypatch.setattr(can_adapter, "open_port", lambda *_: CapturePort())
    monkeypatch.setattr(can_adapter, "drain", lambda *_: True)
    monkeypatch.setattr(can_adapter, "MAX_CAPTURE_FRAMES", len(expected))
    monkeypatch.setattr(can_adapter, "_decode_with_dbc", decode)
    _, result = await build_server(context=read_only_context).call_tool("listen_can", {"dbc_path": "bus.dbc"})

    assert calls == [standard_a, extended_a, short, standard_b, unmapped, remote]
    assert result["total_frames"] == len(expected)
    assert result["decoded_preview"] == [
        {
            "timestamp": ts, "arbitration_id": frame.id_hex, "extended": frame.extended,
            "rtr": frame.rtr, "dlc": frame.dlc, "data_hex": frame.data.hex(" ").upper(), "decoded": decoded,
        }
        for ts, (frame, decoded) in zip(timestamps, expected, strict=True)
    ]
    contents = Path(result["log_path"]).read_bytes()
    assert result["log_sha256"] == bytes_sha256(contents)
    assert [json.loads(line) for line in contents.splitlines()] == [
        {
            "ts": ts, "id": frame.id_hex, "extended": frame.extended,
            "rtr": frame.rtr, "dlc": frame.dlc, "data": frame.data.hex(),
        }
        for ts, (frame, _) in zip(timestamps, expected, strict=True)
    ]


@pytest.mark.parametrize("frame_mode", ["variable", "fixed20"])
async def test_mcp_can_preview_skips_fd_definitions_in_mixed_dbc(
    read_only_context, monkeypatch, frame_mode,
) -> None:
    workspace = read_only_context.settings.workspace
    dbc_text = (
        'VERSION ""\n\nNS_ :\n\nBS_:\n\nBU_: ECU\n\n'
        "BO_ 291 Fd: 1 ECU\n"
        ' SG_ fd_signal : 0|8@1+ (1,0) [0|255] "" ECU\n\n'
        "BO_ 292 Classic: 1 ECU\n"
        ' SG_ classic_signal : 0|8@1+ (1,0) [0|255] "" ECU\n\n'
        'BA_DEF_ BO_ "VFrameFormat" ENUM "StandardCAN","ExtendedCAN","reserved","J1939PG",'
        '"reserved","reserved","reserved","reserved","reserved","reserved","reserved","reserved",'
        '"reserved","reserved","StandardCAN_FD","ExtendedCAN_FD";\n'
        'BA_ "VFrameFormat" BO_ 291 14;\n'
        'BA_ "VFrameFormat" BO_ 292 0;\n'
    )
    (workspace / "mixed.dbc").write_text(dbc_text, encoding="ascii")
    dbc = database.load_string(dbc_text, database_format="dbc")
    assert dbc.get_message_by_frame_id(0x123).is_fd
    assert not dbc.get_message_by_frame_id(0x124).is_fd

    frames = [CanFrame(0x123, False, False, b"\xab"), CanFrame(0x124, False, False, b"\xcd")]
    wire = b"".join(encode_frame(frame, frame_mode) for frame in frames)

    class CapturePort(FakeCanSerial):
        def read(self, size):
            return wire

    monkeypatch.setattr(can_adapter, "open_port", lambda *args, **kwargs: CapturePort())
    monkeypatch.setattr(can_adapter, "MAX_CAPTURE_FRAMES", len(frames))
    _, result = await build_server(context=read_only_context).call_tool(
        "listen_can", {"dbc_path": "mixed.dbc", "frame_mode": frame_mode},
    )

    assert result["total_frames"] == len(frames)
    preview = result["decoded_preview"]
    assert [(entry["arbitration_id"], entry["data_hex"], entry["decoded"]) for entry in preview] == [
        (frames[0].id_hex, "AB", None),
        (frames[1].id_hex, "CD", {"classic_signal": 0xCD}),
    ]
    contents = Path(result["log_path"]).read_bytes()
    assert result["log_sha256"] == bytes_sha256(contents)
    assert [json.loads(line) for line in contents.splitlines()] == [
        {
            "ts": entry["timestamp"], "id": frame.id_hex, "extended": False, "rtr": False,
            "dlc": 1, "data": frame.data.hex(),
        }
        for entry, frame in zip(preview, frames, strict=True)
    ]


async def test_mcp_can_preview_preserves_finite_signals_and_raw_log(read_only_context, monkeypatch) -> None:
    workspace = read_only_context.settings.workspace
    (workspace / "float.dbc").write_text(
        'VERSION ""\n\nNS_ :\n\nBS_:\n\nBU_: ECU\n\n'
        "BO_ 291 Scaled: 5 ECU\n"
        ' SG_ floating : 0|32@1+ (1e300,0) [0|0] "" ECU\n'
        ' SG_ neighbor : 32|8@1+ (1,0) [0|255] "" ECU\n\n'
        "BO_ 292 Multiplexed: 5 ECU\n"
        ' SG_ selector M : 0|32@1+ (1e300,0) [0|0] "" ECU\n'
        ' SG_ selected m0 : 32|8@1+ (1,0) [0|255] "" ECU\n\n'
        "SIG_VALTYPE_ 291 floating : 1;\n"
        "SIG_VALTYPE_ 292 selector : 1;\n",
        encoding="ascii",
    )
    frames = [
        CanFrame(0x123, False, False, pack("<fB", float("nan"), 1)),
        CanFrame(0x123, False, False, pack("<fB", float("inf"), 2)),
        CanFrame(0x123, False, False, pack("<fB", -float("inf"), 3)),
        CanFrame(0x123, False, False, pack("<fB", 1e20, 4)),
        CanFrame(0x124, False, False, pack("<fB", 1e20, 5)),  # int(inf) in mux selection
        CanFrame(0x124, False, False, pack("<fB", float("nan"), 6)),  # int(nan)
        CanFrame(0x124, False, False, pack("<fB", 0.0, 7)),
        CanFrame(0x123, False, False, pack("<fB", 2.0, 8)),
    ]
    wire = iter([b"".join(encode_frame(frame) for frame in frames)])

    class CapturePort(FakeCanSerial):
        def read(self, size):
            return next(wire)

    monkeypatch.setattr(can_adapter, "open_port", lambda *args, **kwargs: CapturePort())
    monkeypatch.setattr(can_adapter, "MAX_CAPTURE_FRAMES", len(frames))
    _, result = await build_server(context=read_only_context).call_tool("listen_can", {"dbc_path": "float.dbc"})

    result = json.loads(json.dumps(result, allow_nan=False))
    assert result["total_frames"] == len(frames)
    assert [entry["decoded"] for entry in result["decoded_preview"]] == [
        {"floating": None, "neighbor": 1},
        {"floating": None, "neighbor": 2},
        {"floating": None, "neighbor": 3},
        {"floating": None, "neighbor": 4},
        None,
        None,
        {"selector": 0.0, "selected": 7},
        {"floating": 2e300, "neighbor": 8},
    ]
    assert [entry["data_hex"] for entry in result["decoded_preview"]] == [
        frame.data.hex(" ").upper() for frame in frames
    ]
    contents = Path(result["log_path"]).read_bytes()
    assert result["log_sha256"] == bytes_sha256(contents)
    records = [json.loads(line) for line in contents.splitlines()]
    assert [(record["id"], record["data"]) for record in records] == [
        (frame.id_hex, frame.data.hex()) for frame in frames
    ]


async def test_mcp_can_preview_preserves_integer_precision_and_raw_log(read_only_context, monkeypatch) -> None:
    workspace = read_only_context.settings.workspace
    # Exceed the finite binary64 range without depending on Python's integer digit limit.
    factor = "9" * 400
    (workspace / "integer.dbc").write_text(
        'VERSION ""\n\nNS_ :\n\nBS_:\n\nBU_: ECU\n\n'
        "BO_ 291 Scaled: 8 ECU\n"
        f' SG_ scaled : 0|63@1- ({factor},0) [0|0] "" ECU\n'
        ' SG_ neighbor : 63|1@1+ (1,0) [0|1] "" ECU\n\n'
        "BO_ 292 Unsigned: 8 ECU\n"
        ' SG_ unsigned_value : 0|64@1+ (1,0) [0|0] "" ECU\n\n'
        "BO_ 293 Signed: 8 ECU\n"
        ' SG_ signed_value : 0|64@1- (1,0) [0|0] "" ECU\n',
        encoding="ascii",
    )
    unsigned_value = (1 << 64) - 1
    signed_value = -(1 << 63) + 1
    max_safe_integer = (1 << 53) - 1
    frames = [
        CanFrame(0x123, False, False, pack("<Q", (1 << 63) | ((1 << 62) - 1))),
        CanFrame(0x123, False, False, pack("<Q", 1 << 62)),
        CanFrame(0x124, False, False, pack("<Q", unsigned_value)),
        CanFrame(0x125, False, False, pack("<q", signed_value)),
        CanFrame(0x124, False, False, pack("<Q", max_safe_integer)),
        CanFrame(0x125, False, False, pack("<q", -max_safe_integer)),
        CanFrame(0x124, False, False, pack("<Q", max_safe_integer + 1)),
        CanFrame(0x125, False, False, pack("<q", -max_safe_integer - 1)),
    ]
    wire = b"".join(encode_frame(frame) for frame in frames)

    class CapturePort(FakeCanSerial):
        def read(self, size):
            return wire

    monkeypatch.setattr(can_adapter, "open_port", lambda *args, **kwargs: CapturePort())
    monkeypatch.setattr(can_adapter, "MAX_CAPTURE_FRAMES", len(frames))
    content, structured = await build_server(context=read_only_context).call_tool(
        "listen_can", {"dbc_path": "integer.dbc"},
    )

    result = json.loads(content[0].text)
    assert result == structured
    assert result["total_frames"] == len(frames)
    preview = result["decoded_preview"]
    assert [entry["decoded"] for entry in preview] == [
        {"scaled": None, "neighbor": 1},
        {"scaled": None, "neighbor": 0},
        {"unsigned_value": str(unsigned_value)},
        {"signed_value": str(signed_value)},
        {"unsigned_value": max_safe_integer},
        {"signed_value": -max_safe_integer},
        {"unsigned_value": str(max_safe_integer + 1)},
        {"signed_value": str(-max_safe_integer - 1)},
    ]
    assert [entry["data_hex"] for entry in preview] == [frame.data.hex(" ").upper() for frame in frames]
    contents = Path(result["log_path"]).read_bytes()
    assert result["log_sha256"] == bytes_sha256(contents)
    assert [json.loads(line) for line in contents.splitlines()] == [
        {
            "ts": entry["timestamp"], "id": frame.id_hex, "extended": False, "rtr": False,
            "dlc": 8, "data": frame.data.hex(),
        }
        for entry, frame in zip(preview, frames, strict=True)
    ]


@pytest.mark.parametrize(
    ("kind", "error"),
    [
        ("suffix", r"\.dbc file"),
        ("malformed", "invalid DBC file"),
        ("duplicate", "duplicate standard CAN frame ID 0x123"),
        ("symlink", "workspace_violation"),
        ("oversized", "DBC file exceeds"),
    ],
)
async def test_mcp_can_rejects_invalid_dbc_without_opening_port(read_only_context, monkeypatch, kind, error) -> None:
    workspace = read_only_context.settings.workspace
    source = workspace / ("bus.txt" if kind == "suffix" else "bus.dbc")
    if kind == "symlink":
        target = workspace / "target.dbc"
        target.touch()
        source.symlink_to(target)
    elif kind == "duplicate":
        source.write_text(
            'VERSION ""\n\nNS_ :\n\nBS_:\n\nBU_: ECU\n\n'
            "BO_ 291 First: 1 ECU\n"
            ' SG_ first : 0|8@1+ (1,0) [0|255] "" ECU\n\n'
            "BO_ 291 Second: 1 ECU\n"
            ' SG_ second : 0|8@1+ (1,0) [0|255] "" ECU\n',
            encoding="ascii",
        )
    elif kind == "oversized":
        with source.open("wb") as handle:
            handle.truncate(can_adapter.MAX_DBC_BYTES + 1)
    else:
        source.write_bytes(b"not a DBC")

    def unexpected_open(*args, **kwargs):
        pytest.fail("invalid DBC input must not open a serial port")

    monkeypatch.setattr(can_adapter, "open_port", unexpected_open)
    with pytest.raises(ToolError, match=error):
        await build_server(context=read_only_context).call_tool("listen_can", {"dbc_path": str(source)})


def test_load_dbc_accepts_exact_byte_limit(read_only_context) -> None:
    workspace = read_only_context.settings.workspace
    contents = (
        b'VERSION ""\nNS_ :\nBS_:\nBU_: ECU\n'
        b'BO_ 291 Original: 1 ECU\n SG_ value : 0|8@1+ (1,0) [0|255] "" ECU\n'
    )
    (workspace / "bus.dbc").write_bytes(contents.ljust(can_adapter.MAX_DBC_BYTES))

    dbc = can_adapter.load_dbc(workspace, "bus.dbc")

    assert dbc.get_message_by_frame_id(0x123).name == "Original"


@pytest.mark.parametrize("interruption", ["native", "anyio", "replacement"])
async def test_mcp_can_dbc_preflight_does_not_hold_adapter_lock(
    read_only_context, tmp_path, monkeypatch, interruption,
) -> None:
    ctx = read_only_context
    adapter = next(item for item in ctx.detected() if item.alias == "waveshare_can_a")
    lock_parent = tmp_path / "lock-parent"
    lock_parent.mkdir(mode=0o700)
    monkeypatch.setattr(safety, "_DEVICE_LOCK_PARENT", lock_parent)
    workspace = ctx.settings.workspace
    (workspace / "bus.dbc").write_text(
        'VERSION ""\nNS_ :\nBS_:\nBU_: ECU\n'
        'BO_ 291 Message: 1 ECU\n SG_ value : 0|8@1+ (1,0) [0|255] "" ECU\n',
        encoding="ascii",
    )
    loop = asyncio.get_running_loop()
    reached = asyncio.Event()
    resume = Event()
    parsed = []
    real_load = database.load_string

    def pause_parse(*args, **kwargs):
        loop.call_soon_threadsafe(reached.set)
        assert resume.wait(timeout=10), "test did not release the DBC parser"
        result = real_load(*args, **kwargs)
        parsed.append([message.name for message in result.messages])
        return result

    class CapturePort(FakeCanSerial):
        def read(self, size):
            return encode_frame(CanFrame(0x123, False, False, b"\x01"))

    opened = []
    port = CapturePort()

    def open_port(*args, **kwargs):
        opened.append(port)
        return port

    monkeypatch.setattr(database, "load_string", pause_parse)
    monkeypatch.setattr(can_adapter, "open_port", open_port)
    monkeypatch.setattr(can_adapter, "MAX_CAPTURE_FRAMES", 1)
    app = build_server(context=ctx)

    async def request(*, task_status):
        with anyio.CancelScope() as scope:
            task_status.started((asyncio.current_task(), scope))
            expected = (
                pytest.raises(ToolError, match=f"adapter {adapter.identity} is no longer attached while locked")
                if interruption == "replacement" else pytest.raises(asyncio.CancelledError)
            )
            with expected:
                await app.call_tool("listen_can", {"dbc_path": "bus.dbc"})

    def detect_replacement():
        with pytest.raises(AdapterBusyError), safety.device_lock(adapter.lock_id):
            pytest.fail("CAN revalidation did not hold the original adapter lock")
        return [replace(adapter, spec=replace(adapter.spec, usb_location="1-5"), usb_location="1-5")]

    async with anyio.create_task_group() as group:
        task, scope = await group.start(request)
        try:
            with anyio.fail_after(5):
                await reached.wait()
                if interruption == "native":
                    task.cancel()
                elif interruption == "anyio":
                    scope.cancel()
                else:
                    monkeypatch.setattr(ctx, "detected", detect_replacement)
                await anyio.wait_all_tasks_blocked()
                # The real same-adapter flock remains available throughout offline parsing.
                with safety.device_lock(adapter.lock_id):
                    assert not parsed
        finally:
            resume.set()

    assert parsed == [["Message"]]
    assert not opened and not port.writes
    assert not list(workspace.glob("can_*.jsonl"))


@pytest.mark.parametrize("grow_past_limit", [False, True], ids=["rewrite", "grow-past-limit"])
async def test_mcp_can_rejects_dbc_edited_during_read(read_only_context, monkeypatch, grow_past_limit) -> None:
    source = read_only_context.settings.workspace / "bus.dbc"
    contents = b'VERSION ""\n\nNS_ :\n\nBS_:\n\nBU_: ECU\n\nBO_ 291 Original: 1 ECU\n'
    if grow_past_limit:
        contents = contents.ljust(can_adapter.MAX_DBC_BYTES)
    source.write_bytes(contents)

    @contextmanager
    def open_editing_input(workspace, path):
        with safety.open_workspace_input(workspace, path) as handle:
            def read_and_edit(size):
                assert size == len(contents) + 1
                if grow_past_limit:
                    with source.open("ab") as editor:
                        editor.write(b"\n")
                    return handle.read(size)
                data = handle.read(size)
                before = source.stat()
                with source.open("r+b") as editor:
                    editor.write(contents.replace(b"Original", b"Modified"))
                os.utime(source, ns=(before.st_atime_ns, before.st_mtime_ns - 1_000_000_000))
                return data

            yield SimpleNamespace(fileno=handle.fileno, read=read_and_edit)

    def unexpected_parse_or_open(*args, **kwargs):
        pytest.fail("a changed DBC must not be parsed or open a serial port")

    monkeypatch.setattr(can_adapter, "open_workspace_input", open_editing_input)
    monkeypatch.setattr(database, "load_string", unexpected_parse_or_open)
    monkeypatch.setattr(can_adapter, "open_port", unexpected_parse_or_open)
    error = "DBC file exceeds" if grow_past_limit else "DBC file .* changed while being read"
    with pytest.raises(ToolError, match=error):
        await build_server(context=read_only_context).call_tool("listen_can", {"dbc_path": str(source)})


@pytest.mark.parametrize(
    ("alias", "error_type", "reason"),
    [
        ("isolated_multibus", DeviceClassError, "isolated_multibus is uart-class; use its dedicated tool"),
        ("waveshare_can_a", AdapterIdentityError, "CAN adapter 'waveshare_can_a' has no physical selector"),
        ("waveshare_can_a", AmbiguousAdapterError, "multiple device map entries use alias 'waveshare_can_a'"),
    ],
)
async def test_mcp_can_refuses_known_invalid_alias_without_discovery(
    read_only_context, monkeypatch, alias, error_type, reason,
) -> None:
    ctx = read_only_context
    ctx.specs = load_devices(DEVICES)
    if error_type is AmbiguousAdapterError:
        # Normal map loading prevents duplicates; exercise the in-memory guard.
        ctx.specs.append(next(spec for spec in ctx.specs if spec.alias == alias))

    def unexpected_discovery():
        pytest.fail("a device map refusal must not run a hardware census")

    monkeypatch.setattr(ctx, "detected", unexpected_discovery)
    with pytest.raises(ToolError, match=rf"{error_type.code}:.*{reason}") as caught:
        await build_server(context=ctx).call_tool("listen_can", {"device_alias_or_port": alias})
    assert type(caught.value.__cause__) is error_type
    denial, = map(json.loads, ctx.audit.path.read_text(encoding="utf-8").splitlines())
    assert (denial["phase"], denial["tool"], denial["capability"]) == ("denied", "listen_can", None)
    assert denial["error"] == str(caught.value.__cause__)
    assert denial["invocations"] == []


@pytest.mark.parametrize("selector", ["waveshare_can_a", "/dev/ttyUSB1"])
@pytest.mark.parametrize("fails_under_lock", [False, True])
async def test_mcp_can_refuses_incomplete_tty_census(
    read_only_context, monkeypatch, selector, fails_under_lock,
) -> None:
    adapter = can()
    ctx = read_only_context
    ctx.specs = [adapter.spec]
    incomplete = DetectedDevices([adapter], spi_pids=(), serial_complete=False)
    scans = iter(([adapter], incomplete) if fails_under_lock else (incomplete,))
    monkeypatch.setattr(ctx, "detected", lambda: next(scans))

    def unexpected_capture(*args, **kwargs):
        pytest.fail("an incomplete tty census must not arm the CAN adapter")

    monkeypatch.setattr(can_adapter, "capture", unexpected_capture)
    with pytest.raises(ToolError, match="adapter_identity:.*USB tty census is incomplete"):
        await build_server(context=ctx).call_tool("listen_can", {"device_alias_or_port": selector})
    denial, = map(json.loads, ctx.audit.path.read_text(encoding="utf-8").splitlines())
    assert (denial["phase"], denial["tool"]) == ("denied", "listen_can")
    assert not denial["invocations"]


async def test_mcp_can_tx_cannot_enable_opt_in_by_replacing_context_settings(write_context, monkeypatch) -> None:
    app = build_server(context=write_context)
    write_context.settings = replace(write_context.settings, allow_unconfirmed_can_tx=True)

    def unexpected_discovery():
        pytest.fail("CAN transmit without the startup opt-in must not reach device discovery")

    monkeypatch.setattr(write_context, "detected", unexpected_discovery)
    with pytest.raises(ToolError, match="can_configuration_unconfirmed:.*HWBENCH_ALLOW_UNCONFIRMED_CAN_TX=1"):
        await app.call_tool("send_can_frames", {"can_bitrate": 500_000, "frames": [{"id": "123"}]})
    denial, = map(json.loads, write_context.audit.path.read_text(encoding="utf-8").splitlines())
    assert (denial["phase"], denial["tool"], denial["capability"]) == ("denied", "send_can_frames", "can_tx")
    assert "HWBENCH_ALLOW_UNCONFIRMED_CAN_TX=1" in denial["error"]
    assert not denial["invocations"]
    assert not write_context.audit.blocked


@pytest.mark.parametrize(
    ("frames", "error"),
    [
        ([], "too_short"),
        ([{"id": "1"}] * 17, "too_long"),
        ([{"id": "1", "data_hex": "00 " * 8}], "string_too_long"),
        ([{"id": "1", "data_hex": "00" * 9}], "cannot exceed 8 bytes"),
        ([{"id": "1", "rtr": True, "data_hex": "FF"}], "remote frames cannot carry data"),
        ([{"id": "0x800"}], "exceeds 11 bits"),
    ],
)
async def test_mcp_can_rejects_invalid_batch_before_preflight(write_context, monkeypatch, frames, error) -> None:
    write_context.settings = replace(write_context.settings, allow_unconfirmed_can_tx=True)

    def unexpected_discovery():
        pytest.fail("invalid CAN frames must not reach device discovery or audit")

    monkeypatch.setattr(write_context, "detected", unexpected_discovery)
    with pytest.raises(ToolError, match=error):
        await build_server(context=write_context).call_tool(
            "send_can_frames", {"can_bitrate": 500_000, "frames": frames},
        )
    assert not write_context.audit.path.read_bytes()


@pytest.mark.parametrize(("gap_ms", "sleep_seconds"), [(0, 0.001), (1001, 1.0)])
async def test_mcp_can_accepts_sixteen_maximum_size_frames(write_context, monkeypatch, gap_ms, sleep_seconds) -> None:
    write_context.settings = replace(write_context.settings, allow_unconfirmed_can_tx=True)
    port = FakeCanSerial()
    monkeypatch.setattr(can_adapter, "open_port", lambda *args, **kwargs: port)
    sleeps: list[float] = []
    monkeypatch.setattr(can_adapter, "time", SimpleNamespace(monotonic=can_adapter.time.monotonic, sleep=sleeps.append))
    _, result = await build_server(context=write_context).call_tool(
        "send_can_frames",
        {
            "can_bitrate": 500_000,
            "frames": [{"id": "0x1fffffff", "extended": True, "data_hex": "11 22 33 44 55 66 77 88"}] * 16,
            "inter_frame_gap_ms": gap_ms,
        },
    )
    assert len(port.writes) == 18
    assert sleeps == [sleep_seconds] * 15
    assert port.writes[0][14] == port.writes[-1][14] == 0x01
    assert result["frames_submitted"] == 16
    assert result["frames_acked_by_adapter"] is None
    assert result["mode_confirmed"] is False


@pytest.mark.parametrize(("overrides", "reason"), [
    ({"duration_sec": float("nan")}, "duration_sec must be finite"),
    ({"duration_sec": float("inf")}, "duration_sec must be finite"),
    ({"duration_sec": -float("inf")}, "duration_sec must be finite"),
    ({"duration_sec": -1.0}, "duration_sec must be between"),
    ({"duration_sec": 61.0}, "duration_sec must be between"),
    ({"max_preview_frames": 1.5}, "max_preview_frames must be an integer"),
])
def test_capture_rejects_invalid_limits_before_opening_serial(tmp_path, monkeypatch, overrides, reason) -> None:
    def unexpected_open(*args, **kwargs):
        pytest.fail("invalid capture limits must not open a serial port")

    monkeypatch.setattr(can_adapter, "open_port", unexpected_open)
    limits = {"duration_sec": 1.0, "max_preview_frames": 1} | overrides
    with pytest.raises(ToolInputError, match=reason):
        can_adapter.capture(
            endpoint=SerialEndpoint.from_device(can()),
            host_baudrate=2_000_000,
            bitrate=500_000,
            frame_mode="variable",
            silent_mode_code=1,
            workspace=tmp_path,
            **limits,
        )
    assert not list(tmp_path.iterdir())
