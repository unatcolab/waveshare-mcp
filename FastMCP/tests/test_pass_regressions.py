"""Regression tests for bug fixes, FD safety, boundary validation, and JSON depth checks."""

from __future__ import annotations

import json
import os
from pathlib import Path

import pytest
from serial.serialutil import PortNotOpenError

from waveshare_bench_mcp import audit, runner
from waveshare_bench_mcp.drivers import discovery, flashrom_writer, openocd_reader, openocd_writer, serial_capture
from waveshare_bench_mcp.drivers.discovery import DetectedDevice, DetectedDevices, DeviceSpec, _serial_location
from waveshare_bench_mcp.drivers.serial_capture import _BoundSerial, validate_baudrate
from waveshare_bench_mcp.drivers.serial_endpoint import SerialEndpoint
from waveshare_bench_mcp.errors import (
    AdapterIdentityError,
    DependencyMissingError,
    ToolInputError,
    VerificationError,
    WorkspaceViolation,
)
from waveshare_bench_mcp.safety import (
    JSON_MAX_DEPTH,
    PinnedArtifact,
    bytes_sha256,
    canonical_workspace_path,
    decode_strict_json,
    ensure_workspace,
    open_dump_directory,
    open_workspace_directory,
    pin_private_directory,
    require_binary_image,
    require_bounded_seconds,
)
from waveshare_bench_mcp.server import BenchContext, _ch347_adapter
from waveshare_bench_mcp.settings import Settings, WritePolicy


def _settings(workspace: Path, *, allow_writes: bool = False, ram_range: tuple[int, int] | None = None) -> Settings:
    caps = frozenset({"spi_program", "jtag_program"}) if allow_writes else frozenset()
    return Settings(
        workspace=workspace,
        devices_path=Path(__file__).resolve().parents[1] / "src/waveshare_bench_mcp/devices.yaml",
        policy=WritePolicy(enabled=allow_writes, capabilities=caps),
        ram_range=ram_range,
    )


def test_closed_pinned_artifact_invalidates_fd_and_refuses_operations(tmp_path) -> None:
    settings = _settings(tmp_path / "ws", allow_writes=True)
    ensure_workspace(settings)
    with open_dump_directory(settings) as dumps:
        artifact = PinnedArtifact(dumps, "closed_test", publishable=True)
        os.write(artifact.fd, b"hello")
        stat_before = os.fstat(artifact.fd)
        artifact.close()
        assert artifact.fd == -1

        with pytest.raises(WorkspaceViolation, match="closed"):
            _ = artifact.backend_path
        with pytest.raises(WorkspaceViolation, match="closed"):
            artifact.freeze()
        with pytest.raises(WorkspaceViolation, match="closed"):
            artifact.sha256(5)
        with pytest.raises(WorkspaceViolation, match="closed"):
            artifact.publish(dumps, "out.bin", stat_before)
        with pytest.raises(WorkspaceViolation, match="closed"):
            require_binary_image(artifact)

        spec = DeviceSpec(
            alias="ch347_spi", description="spi", device_class="ch347", transport="usb", vid=0x1A86, pid=0x55DB
        )
        census = DetectedDevices(
            [DetectedDevice(spec=spec, serial_number="SER1", pid=0x55DB, mode="M1")],
            spi_pids=(0x55DB,),
        )
        with pytest.raises(WorkspaceViolation, match="closed"):
            flashrom_writer.write_verified(
                settings=settings,
                detected=census,
                guard=lambda: None,
                staged_path=artifact,
                source_label="in.bin",
                image_sha256=bytes_sha256(b"hello"),
                chip_name=None,
                spispeed="937.5K",
            )


def test_pinned_directory_invalidates_fd_on_exit(tmp_path) -> None:
    settings = _settings(tmp_path / "ws")
    ensure_workspace(settings)

    with open_workspace_directory(settings) as ws_dir:
        assert ws_dir.fd >= 0
    assert ws_dir.fd == -1

    with open_dump_directory(settings) as dump_dir:
        assert dump_dir.fd >= 0
    assert dump_dir.fd == -1

    with pin_private_directory(settings.workspace) as pinned:
        assert pinned.fd >= 0
    assert pinned.fd == -1


def test_workspace_nul_and_overlong_paths_fail_with_workspace_violation(tmp_path) -> None:
    nul_path = tmp_path / "bad\x00name" / "ws"
    assert canonical_workspace_path(nul_path) == nul_path.absolute()
    settings = _settings(nul_path)
    with pytest.raises(WorkspaceViolation, match="NUL"):
        ensure_workspace(settings)

    overlong = tmp_path / ("a" * 300) / "ws"
    assert canonical_workspace_path(overlong) == overlong.absolute()
    settings_long = _settings(overlong)
    with pytest.raises(WorkspaceViolation):
        ensure_workspace(settings_long)


def test_openocd_scripts_dir_rejects_bad_override_and_resolves_symlinked_scripts(tmp_path, monkeypatch) -> None:
    # A symlink loop in OPENOCD_SCRIPTS must raise DependencyMissingError, not OSError.
    loop_a = tmp_path / "loop_a"
    loop_b = tmp_path / "loop_b"
    loop_a.symlink_to(loop_b)
    loop_b.symlink_to(loop_a)
    monkeypatch.setenv("OPENOCD_SCRIPTS", str(loop_a))
    with pytest.raises(DependencyMissingError, match="OPENOCD_SCRIPTS"):
        discovery.openocd_scripts_dir()

    # Even if an embedded caller patches os.environ with a NUL byte, fail with DependencyMissingError.
    monkeypatch.setattr(discovery.os, "environ", {"OPENOCD_SCRIPTS": f"{tmp_path}/bad\x00dir"})
    with pytest.raises(DependencyMissingError, match="OPENOCD_SCRIPTS"):
        discovery.openocd_scripts_dir()

    real_scripts = tmp_path / "real_scripts"
    (real_scripts / "target").mkdir(parents=True)
    cfg = real_scripts / "target" / "nrf52.cfg"
    cfg.write_text("# test\n", encoding="utf-8")
    link_scripts = tmp_path / "link_scripts"
    link_scripts.symlink_to(real_scripts)

    assert discovery.target_cfg_path("target/nrf52.cfg", scripts=link_scripts) == cfg.resolve()
    text = openocd_reader.config_text(
        pid=0x55DD,
        speed_khz=1000,
        transport="swd",
        target_cfg="target/nrf52.cfg",
        serial_number="SER1",
        scripts=link_scripts,
        nrf_flash=True,
    )
    assert str(cfg.resolve()) in text


def test_serial_capture_clamps_oversized_chunk_and_validates_inputs(tmp_path, monkeypatch) -> None:
    settings = _settings(tmp_path / "ws")
    ensure_workspace(settings)
    endpoint = SerialEndpoint("/dev/ttyUSB0", 0x0403, 0x6001, "SER1", "1-2:1.0", None)

    with pytest.raises(ToolInputError, match="standard rate"):
        validate_baudrate(115200.0)  # type: ignore[arg-type]
    with pytest.raises(ToolInputError, match="standard rate"):
        validate_baudrate(True)  # type: ignore[arg-type]
    with pytest.raises(ToolInputError, match="standard rate"):
        serial_capture.capture(endpoint=endpoint, baudrate=12345, duration_sec=0.1, workspace=settings.workspace)
    with pytest.raises(ToolInputError, match="encoding_preview"):
        serial_capture.capture(
            endpoint=endpoint,
            baudrate=115200,
            duration_sec=0.1,
            workspace=settings.workspace,
            encoding_preview="latin1",
        )

    class OversizedSerial:
        def __init__(self) -> None:
            self._timeout = 0.1
            self.closed = False

        def read(self, _size: int) -> bytes:
            return b"A" * 50

        def close(self) -> None:
            self.closed = True

    monkeypatch.setattr(serial_capture, "MAX_CAPTURE_BYTES", 20)
    monkeypatch.setattr(serial_capture, "open_port", lambda *a, **kw: OversizedSerial())
    result = serial_capture.capture(endpoint=endpoint, baudrate=115200, duration_sec=0.5, workspace=settings.workspace)
    assert result.bytes_captured == 20
    assert result.capture_truncated is True
    assert result.sha256 == bytes_sha256(b"A" * 20)


def test_bound_serial_out_waiting_raises_port_not_open_when_closed() -> None:
    from contextlib import ExitStack

    ser = object.__new__(_BoundSerial)
    ser.is_open = False
    ser.fd = None
    ser._resources = ExitStack()
    ser._read_poller = None
    ser._write_poller = None
    ser.portstr = "/dev/ttyUSB0"
    with pytest.raises(PortNotOpenError):
        _ = ser.out_waiting


def test_boolean_durations_and_timeouts_are_rejected() -> None:
    for value in (True, False):
        with pytest.raises(ToolInputError):
            require_bounded_seconds(value, "duration_sec", 60.0)
        with pytest.raises(ValueError, match="timeout"):
            runner.run(["true"], timeout=value)


def test_blank_serial_rejected_in_endpoint_matches_and_ch347_adapter(tmp_path) -> None:
    spec = DeviceSpec(
        alias="ch347_spi", description="spi", device_class="ch347", transport="usb", vid=0x1A86, pid=0x55DB
    )
    blank = DetectedDevice(spec=spec, serial_number="   ", usb_location=None, pid=0x55DB, mode="M1")
    assert not blank.endpoint_matches(blank)

    settings = _settings(tmp_path / "ws")
    ensure_workspace(settings)
    ctx = BenchContext(
        settings=settings,
        specs=[spec],
        audit=audit.AuditLog(settings, open_now=False),
        detected_override=DetectedDevices([blank], spi_pids=(0x55DB,)),
    )
    with pytest.raises(AdapterIdentityError, match="no USB attachment identity"):
        _ch347_adapter(ctx, require="spi")

    class PaddedPort:
        location = " 1-2.3:1.0 "

    assert _serial_location(PaddedPort()) == "1-2.3:1.0"


def test_nix_runtime_libraries_handles_store_root() -> None:
    assert openocd_reader._nix_runtime_libraries(Path("/nix/store")) == []


def test_openocd_write_image_rejects_oversized_ram_image_directly(tmp_path) -> None:
    settings = _settings(tmp_path / "ws", allow_writes=True, ram_range=(0x2000_0000, 0x2200_0000))
    ensure_workspace(settings)
    oversize = openocd_reader.OPENOCD_DUMP_MAX_BYTES + 1
    with open_workspace_directory(settings) as ws, PinnedArtifact(ws, "big_ram") as staged:
        os.ftruncate(staged.fd, oversize)
        # Compute digest of zero-filled file via sha256 before freezing.
        digest, _ = staged.sha256(oversize)
        staged.freeze(image_sha256=digest, expected_size=oversize)
        with pytest.raises(VerificationError, match="expected 1..16777216 bytes"):
            openocd_writer.write_image(
                settings,
                pid=0x55DD,
                speed_khz=1000,
                transport="swd",
                target_cfg="target/stm32f4x.cfg",
                staged_image=staged,
                image_sha256=digest,
                start_address="0x20000000",
                target_mode="ram_download",
                serial_number="SER1",
            )


def test_decode_strict_json_depth_and_escape_edge_cases() -> None:
    # Exact max depth passes.
    at_limit = b"[" * JSON_MAX_DEPTH + b"1" + b"]" * JSON_MAX_DEPTH
    assert decode_strict_json(at_limit) is not None

    # One past max depth fails.
    over_limit = b"[" * (JSON_MAX_DEPTH + 1) + b"1" + b"]" * (JSON_MAX_DEPTH + 1)
    with pytest.raises(ValueError, match="depth exceeds"):
        decode_strict_json(over_limit)

    # Strings with escaped quotes and brackets do not count toward depth.
    tricky = json.dumps({"a": '\\"' + "[" * 100 + "\\\\"}).encode("utf-8")
    assert decode_strict_json(tricky)["a"].startswith('\\"')

    # Escaped backslash immediately before closing quote closes the string.
    after_bs = b'{"a": "\\\\",' + b'"b": ' + b"[" * JSON_MAX_DEPTH + b"1" + b"]" * JSON_MAX_DEPTH + b"}"
    with pytest.raises(ValueError, match="depth exceeds"):
        decode_strict_json(after_bs)


def test_audit_encode_record_rejects_nonfinite_float_and_oversized_bools() -> None:
    with pytest.raises(OSError, match="cannot be encoded as JSON"):
        audit._encode_record({"v": float("nan")})
    with pytest.raises(OSError, match="cannot be encoded as JSON"):
        audit._encode_record({"v": float("inf")})
    with pytest.raises(OSError, match="exceeds"):
        audit._encode_record({"v": [False] * 200_000})


async def test_reserved_verified_json_filename_rejected_before_discovery_or_audit(tmp_path) -> None:
    from mcp.server.fastmcp.exceptions import ToolError

    from waveshare_bench_mcp.server import build_server

    settings = Settings(
        workspace=tmp_path / "ws",
        devices_path=Path(__file__).resolve().parents[1] / "src/waveshare_bench_mcp/devices.yaml",
        policy=WritePolicy(enabled=True, capabilities=frozenset({"spi_acquire", "jtag_control"})),
    )
    ensure_workspace(settings)
    ledger = audit.AuditLog(settings)
    try:
        ctx = BenchContext(settings=settings, specs=[], audit=ledger, detected_override=[])
        app = build_server(context=ctx)
        with pytest.raises(ToolError, match="reserved for dump metadata"):
            await app.call_tool("dump_spi_flash_verified", {"output_filename": "flash.bin.verified.json"})
        with pytest.raises(ToolError, match="reserved for dump metadata"):
            await app.call_tool(
                "jtag_probe_and_dump",
                {
                    "mode": "dump_memory",
                    "target_cfg": "target/stm32f4x.cfg",
                    "start_address": "0x20000000",
                    "length_bytes": 16,
                    "output_filename": "ram.bin.verified.json",
                },
            )
        assert ledger.path.read_text(encoding="utf-8") == ""
    finally:
        ledger.close()


def test_serial_framing_validation_rejects_booleans_and_bad_types(tmp_path) -> None:
    from waveshare_bench_mcp.drivers import serial_writer

    settings = _settings(tmp_path / "ws")
    ensure_workspace(settings)
    endpoint = SerialEndpoint("/dev/ttyUSB0", 0x0403, 0x6001, "SER1", "1-2:1.0", None)
    policy = WritePolicy(enabled=True, capabilities=frozenset({"serial_tx"}))

    for kwargs in (
        {"bytesize": True},
        {"bytesize": "8"},
        {"bytesize": 8.0},
        {"parity": "X"},
        {"stopbits": True},
        {"stopbits": 1.5},
    ):
        with pytest.raises(ToolInputError):
            serial_capture.validate_framing(
                kwargs.get("bytesize", 8),  # type: ignore[arg-type]
                kwargs.get("parity", "N"),  # type: ignore[arg-type]
                kwargs.get("stopbits", 1),  # type: ignore[arg-type]
            )
        with pytest.raises(ToolInputError):
            serial_writer.write(
                endpoint=endpoint,
                baudrate=115200,
                payload=b"x",
                workspace=settings.workspace,
                policy=policy,
                **kwargs,  # type: ignore[arg-type]
            )


def test_openocd_speed_and_runner_empty_argv_and_surrogate_lock_id(tmp_path, monkeypatch) -> None:
    from waveshare_bench_mcp import safety

    for bad_speed in (True, False, 1000.5, float("nan")):
        with pytest.raises(VerificationError, match="integer"):
            openocd_reader.config_text(
                pid=0x55DD, speed_khz=bad_speed, transport="swd", target_cfg=None, serial_number="SER1"  # type: ignore[arg-type]
            )

    with pytest.raises(ValueError, match="empty"):
        runner.run([], timeout=1.0)

    monkeypatch.setattr(safety, "_DEVICE_LOCK_PARENT", tmp_path)
    with safety.device_lock("tty:/dev/ttyUSB\udc80"):
        pass


def test_can_capture_preview_does_not_alias_cached_decoded_dicts(tmp_path, monkeypatch) -> None:
    from waveshare_bench_mcp.drivers import can_adapter
    from waveshare_bench_mcp.drivers.waveshare_can_a import CanFrame, encode_variable

    settings = _settings(tmp_path / "ws")
    ensure_workspace(settings)
    dbc_file = settings.workspace / "bus.dbc"
    dbc_file.write_text(
        'VERSION ""\nNS_ :\nBS_:\nBU_:\n'
        'BO_ 256 TEST_MSG: 1 Vector__XXX\n'
        ' SG_ VAL : 0|8@1+ (1,0) [0|255] "" Vector__XXX\n',
        encoding="utf-8",
    )
    dbc = can_adapter.load_dbc(settings.workspace, "bus.dbc")
    wire = encode_variable(CanFrame(0x100, False, False, b"\x2a")) * 2

    class TwoFrameSerial:
        def __init__(self) -> None:
            self._timeout = 0.1
            self._chunks = [wire]
            self.out_waiting = 0

        def write(self, data: bytes) -> int:
            return len(data)

        def read(self, _size: int) -> bytes:
            return self._chunks.pop(0) if self._chunks else b""

        def close(self) -> None:
            pass

    monkeypatch.setattr(can_adapter, "open_port", lambda *a, **kw: TwoFrameSerial())
    endpoint = SerialEndpoint("/dev/ttyUSB0", 0x1A86, 0x7523, "CAN1", "1-2:1.0", None)
    result = can_adapter.capture(
        endpoint=endpoint,
        host_baudrate=2_000_000,
        bitrate=500_000,
        frame_mode="variable",
        silent_mode_code=1,
        duration_sec=0.05,
        workspace=settings.workspace,
        max_preview_frames=10,
        dbc=dbc,
    )
    assert len(result.decoded_preview) == 2
    assert result.decoded_preview[0].decoded == {"VAL": 42}
    assert result.decoded_preview[1].decoded == {"VAL": 42}
    assert result.decoded_preview[0].decoded is not result.decoded_preview[1].decoded


def test_ch347_devices_rejects_unknown_mode_requirement() -> None:
    with pytest.raises(ValueError, match="unsupported CH347 mode requirement"):
        discovery.ch347_devices([], require="i2c")


def test_flashrom_lists_ch347_matches_first_valid_section_only() -> None:
    assert discovery._flashrom_lists_ch347("Supported programmers:\nft2232_spi, ch347_spi\n")
    assert not discovery._flashrom_lists_ch347(
        "Supported programmers:\nft2232_spi\nSupported programmers:\nch347_spi\n"
    )
    assert not discovery._flashrom_lists_ch347("note: Supported programmers: ch347_spi\n")
    assert discovery._flashrom_lists_ch347(
        "note: Supported programmers: fake\nSupported programmers:\r\n  dummy, ch347_spi\r\n"
    )
    assert not discovery._flashrom_lists_ch347("Supported programmers:\nch347_spi2\n")


def test_closed_pinned_directory_raises_workspace_violation(tmp_path) -> None:
    settings = _settings(tmp_path / "ws")
    ensure_workspace(settings)
    with open_workspace_directory(settings) as directory:
        pass
    assert directory.fd == -1
    with pytest.raises(WorkspaceViolation, match="closed"):
        PinnedArtifact(directory, "closed")
    with pytest.raises(WorkspaceViolation, match="closed"):
        directory.require_current()
    with pytest.raises(WorkspaceViolation, match="closed"):
        directory.stat_entry("a.log")
    with pytest.raises(WorkspaceViolation, match="closed"):
        directory.sync()


