import hashlib
import json
import os
import sys
from dataclasses import replace
from pathlib import Path

import pytest
from mcp.server.fastmcp.exceptions import ToolError

from waveshare_bench_mcp import runner, safety
from waveshare_bench_mcp.audit import AuditLog, capture_invocations, observe_serial_write_count
from waveshare_bench_mcp.drivers import can_adapter, flashrom_writer, serial_writer
from waveshare_bench_mcp.drivers.discovery import DetectedDevices, load_devices
from waveshare_bench_mcp.drivers.serial_endpoint import SerialEndpoint
from waveshare_bench_mcp.drivers.waveshare_can_a import MODE_NORMAL, CanFrame, build_config, encode_frame
from waveshare_bench_mcp.errors import AdapterIdentityError, IndeterminateHardwareError, StartupError
from waveshare_bench_mcp.server import build_server
from waveshare_bench_mcp.settings import WritePolicy


def ledger(ctx):
    return [json.loads(line) for line in ctx.audit.path.read_text().splitlines()]


_CAN_TEST_DATA = "1465d8e763aa51be"


def _write_event(operation, data, *, accepted_bytes, error_type=None):
    return {
        "kind": "serial_write",
        "operation": operation,
        "requested_bytes": len(data),
        "sha256": hashlib.sha256(data).hexdigest(),
        "accepted_bytes": accepted_bytes,
        "error_type": error_type,
    }


def _drain_event(operation, *, completed=True, error_type=None):
    return {"kind": "serial_drain", "operation": operation, "completed": completed, "error_type": error_type}


async def test_can_submission_returns_same_receipt_as_ledger(write_context, monkeypatch):
    ctx = write_context
    ctx.settings = replace(ctx.settings, allow_unconfirmed_can_tx=True)
    device = next(d for d in ctx.detected_override if d.spec.device_class == 'can')
    device.spec = replace(device.spec, silent_mode_code=2)
    device.serial_number = 'bench-can'
    writes = []

    class Port:
        out_waiting = 0

        def write(self, data):
            writes.append(data)
            return len(data)

        def close(self):
            pass

    def open_bound_port(endpoint, baudrate):
        assert endpoint == SerialEndpoint.from_device(device)
        assert baudrate == device.spec.host_baudrate
        return Port()

    monkeypatch.setattr(can_adapter, "open_port", open_bound_port)
    result = await build_server(context=ctx).call_tool(
        'send_can_frames', {'can_bitrate': 500000, 'frames': [{'id': '123', 'data_hex': _CAN_TEST_DATA}]},
    )
    receipt = result[1]
    assert len(writes) == 3 and writes[-1][13] == 2
    started, completed = ledger(ctx)
    assert completed['phase'] == 'completed'
    assert completed['outcome']['frames_submitted'] == receipt['frames_submitted'] == 1
    assert completed["outcome"]["log_path"] == receipt["log_path"]
    assert receipt['audit_id'] == started['audit_id'] == completed['audit_id']
    assert started['target']['serial_number'] == 'bench-can'
    assert completed['target']['usb_location'] == device.usb_location
    assert completed["exit_code"] is None
    assert started["invocations"][0]["can_frames"] == 1
    assert completed["invocations"] == [
        _write_event("can_arm", writes[0], accepted_bytes=len(writes[0])),
        _drain_event("can_arm"),
        _write_event("can_frame", writes[1], accepted_bytes=len(writes[1])),
        _drain_event("can_frame"),
        _write_event("can_restore", writes[2], accepted_bytes=len(writes[2])),
        _drain_event("can_restore"),
    ]
    assert _CAN_TEST_DATA not in ctx.audit.path.read_text()


@pytest.mark.parametrize(
    ("failure", "error", "expected_phases"),
    [
        ("arm_drain", "can_protocol_error", ["started", "failed"]),
        ("short_frame", "indeterminate_hardware", ["started", "latched", "failed"]),
        ("restore_drain", "can_restore_failed", ["started", "latched", "failed"]),
    ],
)
async def test_can_failure_audits_only_observed_io(write_context, monkeypatch, failure, error, expected_phases):
    ctx = write_context
    ctx.settings = replace(ctx.settings, allow_unconfirmed_can_tx=True)
    writes = []
    drains = []

    class Port:
        def write(self, data):
            writes.append(data)
            if failure == "short_frame" and len(writes) == 2:
                return len(data) - 1
            return len(data)

        def close(self):
            pass

    port = Port()

    def drain(ser, deadline):
        assert ser is port
        drains.append(len(writes))
        if failure == "arm_drain" and len(writes) == 1:
            return False
        if failure == "restore_drain" and len(writes) == 3:
            raise OSError("restore host queue unavailable")
        return True

    monkeypatch.setattr(can_adapter, "open_port", lambda *_: port)
    monkeypatch.setattr(can_adapter, "drain", drain)
    with pytest.raises(ToolError, match=error):
        await build_server(context=ctx).call_tool(
            "send_can_frames",
            {"can_bitrate": 500000, "frames": [{"id": "123", "data_hex": _CAN_TEST_DATA}]},
        )

    records = ledger(ctx)
    assert [record["phase"] for record in records] == expected_phases
    assert all(record["audit_id"] == records[0]["audit_id"] for record in records)
    assert ctx.audit.blocked is ("latched" in expected_phases)
    assert records[-1]["exit_code"] is None
    (artifact,) = ctx.settings.workspace.glob("can_tx_*.jsonl")
    assert records[-1]["outcome"]["log_path"] == str(artifact)
    expected = [
        _write_event("can_arm", writes[0], accepted_bytes=len(writes[0])),
        _drain_event("can_arm", completed=failure != "arm_drain"),
    ]
    if failure == "arm_drain":
        assert len(writes) == 2 and drains == [1, 2]
    else:
        assert len(writes) == 3
        frame_size = len(writes[1])
        accepted = frame_size - 1 if failure == "short_frame" else frame_size
        expected.append(_write_event("can_frame", writes[1], accepted_bytes=accepted))
        if failure == "short_frame":
            assert drains == [1, 3]
        else:
            assert drains == [1, 2, 3]
            expected.append(_drain_event("can_frame"))
    expected.extend(
        [
            _write_event("can_restore", writes[-1], accepted_bytes=len(writes[-1])),
            _drain_event(
                "can_restore",
                completed=failure != "restore_drain",
                error_type="OSError" if failure == "restore_drain" else None,
            ),
        ],
    )
    assert records[-1]["invocations"] == expected
    assert _CAN_TEST_DATA not in ctx.audit.path.read_text()


@pytest.mark.parametrize(("refusal_step", "cleanup_fails"), [("write", False), ("write", True), ("drain", False)])
async def test_can_identity_refusal_only_restores_after_arm_submission(
    write_context, monkeypatch, refusal_step, cleanup_fails,
):
    ctx = write_context
    ctx.settings = replace(ctx.settings, allow_unconfirmed_can_tx=True)
    arm = build_config(bitrate=500_000, frame_mode="variable", mode=MODE_NORMAL)
    restore = build_config(bitrate=500_000, frame_mode="variable", mode=1)
    refusal = AdapterIdentityError(f"tty generation changed during arm {refusal_step}")
    events = []

    class Port:
        def write(self, data):
            events.append(("write", data))
            if data == arm and refusal_step == "drain":
                return len(data)
            # Model the bound serial guard refusing before a successful syscall.
            observe_serial_write_count(self, 0)
            if data == arm:
                raise refusal
            assert data == restore
            raise AdapterIdentityError("tty generation changed before restore write")

        @property
        def out_waiting(self):
            events.append("drain")
            raise refusal

        def close(self):
            events.append("close")
            if cleanup_fails:
                raise OSError("port cleanup failed")

    monkeypatch.setattr(can_adapter, "open_port", lambda *_: Port())
    if cleanup_fails:
        def fail_log(*args, **kwargs):
            events.append("log")
            raise OSError("log unavailable")

        monkeypatch.setattr(can_adapter, "publish_workspace_file", fail_log)

    armed = refusal_step == "drain"
    error = rf"can_restore_failed:.*{refusal}" if armed else str(refusal)
    with pytest.raises(ToolError, match=error) as caught:
        await build_server(context=ctx).call_tool(
            "send_can_frames",
            {"can_bitrate": 500_000, "frames": [{"id": "123", "data_hex": _CAN_TEST_DATA}]},
        )

    records = ledger(ctx)
    assert ctx.audit.blocked is armed
    assert [record["phase"] for record in records] == (
        ["started", "latched", "failed"] if armed else ["started", "failed"]
    )
    assert all(record["audit_id"] == records[0]["audit_id"] for record in records)
    if armed:
        assert events == [("write", arm), "drain", ("write", restore), "close"]
        assert records[-1]["error"].startswith("CanRestoreFailedError: can_restore_failed:")
        assert records[-1]["invocations"] == [
            _write_event("can_arm", arm, accepted_bytes=len(arm)),
            _drain_event("can_arm", completed=False, error_type="AdapterIdentityError"),
            _write_event("can_restore", restore, accepted_bytes=0, error_type="AdapterIdentityError"),
        ]
    else:
        assert events == [("write", arm), "close"] + (["log"] if cleanup_fails else [])
        assert records[-1]["error"].startswith(f"AdapterIdentityError: {refusal}")
        assert records[-1]["invocations"] == [
            _write_event("can_arm", arm, accepted_bytes=0, error_type="AdapterIdentityError"),
        ]
        if cleanup_fails:
            assert "closing CAN serial port failed: port cleanup failed" in str(caught.value)
            assert "writing the transmit log" in str(caught.value)

    if not cleanup_fails:
        (path,) = ctx.settings.workspace.glob("can_tx_*.jsonl")
        entry = json.loads(path.read_text())
        assert entry["submitted"] is entry["submission_indeterminate"] is False


async def test_passive_can_silent_configuration_does_not_enter_write_trace(read_only_context, monkeypatch):
    writes = []

    class Port:
        out_waiting = 0

        def write(self, data):
            writes.append(data)
            return len(data)

        def read(self, size):
            return encode_frame(CanFrame(0x123, False, False, b"\x01"), "variable")

        def close(self):
            pass

    monkeypatch.setattr(can_adapter, "open_port", lambda *_: Port())
    monkeypatch.setattr(can_adapter, "MAX_CAPTURE_FRAMES", 1)
    with capture_invocations() as trace:
        _, result = await build_server(context=read_only_context).call_tool("listen_can", {})
    assert result["total_frames"] == 1
    assert len(writes) == 1
    assert trace == []
    assert ledger(read_only_context) == []


@pytest.mark.parametrize("failure", ["replace-stage", "truncate", "rewrite", "collision", "directory-sync"])
async def test_can_capture_publication_keeps_only_owned_complete_artifacts(read_only_context, monkeypatch, failure):
    workspace = read_only_context.settings.workspace
    frame = CanFrame(0x123, False, False, b"\x01")
    log = workspace / "can_fixed_500000.jsonl"
    detached = workspace / "detached.jsonl"
    decodes = []
    (workspace / "preview.dbc").write_text(
        'VERSION ""\nNS_ :\nBS_:\nBU_: ECU\n'
        'BO_ 291 Message: 1 ECU\n SG_ value : 0|8@1+ (1,0) [0|255] "" ECU\n',
        encoding="ascii",
    )

    class Port:
        out_waiting = 0

        def write(self, data):
            return len(data)

        def read(self, size):
            return encode_frame(frame)

        def close(self):
            pass

    def act_during_preview(_dbc, item):
        decodes.append(item)
        assert not log.exists()
        (stage,) = workspace.glob(".can_capture_*.tmp")
        if failure == "replace-stage":
            stage.rename(detached)
            stage.write_bytes(b"replacement")
        elif failure == "truncate":
            stage.write_bytes(b"")
        elif failure == "rewrite":
            stage.write_bytes(stage.read_bytes().replace(b'"data": "01"', b'"data": "02"'))
        elif failure == "collision":
            log.write_bytes(b"preexisting")

    if failure == "directory-sync":
        sync = safety.PinnedDirectory.sync

        def fail_after_link(directory):
            if log.exists():
                assert json.loads(log.read_bytes())["data"] == "01"
                raise OSError("CAN publication directory sync failed")
            sync(directory)

        monkeypatch.setattr(safety.PinnedDirectory, "sync", fail_after_link)

    monkeypatch.setattr(can_adapter, "artifact_tag", lambda: "fixed")
    monkeypatch.setattr(can_adapter, "open_port", lambda *_: Port())
    monkeypatch.setattr(can_adapter, "MAX_CAPTURE_FRAMES", 1)
    monkeypatch.setattr(can_adapter, "_decode_with_dbc", act_during_preview)

    with pytest.raises(ToolError, match=r"workspace_violation:.*CAN capture"):
        await build_server(context=read_only_context).call_tool("listen_can", {"dbc_path": "preview.dbc"})

    assert decodes == [frame]
    stages = list(workspace.glob(".can_capture_*.tmp"))
    if failure == "replace-stage":
        (replacement,) = stages
        assert replacement.read_bytes() == b"replacement"
        assert json.loads(detached.read_bytes())["data"] == "01"
    else:
        assert not stages
    if failure == "collision":
        assert log.read_bytes() == b"preexisting"
    else:
        assert not log.exists()
    assert ledger(read_only_context) == []


@pytest.mark.parametrize(
    ("operation", "restore_error", "error", "phases"),
    [
        ("uart", False, "post_transmit_error", ["started", "completed"]),
        ("can", False, "post_transmit_error", ["started", "completed"]),
        ("can", True, "can_restore_failed", ["started", "latched", "failed"]),
    ],
)
async def test_transmit_log_replacement_preserves_hardware_outcome(
    write_context, monkeypatch, operation, restore_error, error, phases,
):
    ctx = write_context
    ctx.settings = replace(ctx.settings, allow_unconfirmed_can_tx=True)
    sentinel = b"untouched replacement"
    replacements = []
    writes = []
    closed = []

    class Port:
        out_waiting = 0

        def write(self, data):
            writes.append(data)
            return len(data) - int(restore_error and len(writes) == 3)

        def read(self, size):
            return b""

        def close(self):
            closed.append(True)

    link = os.link

    def replace_log(source, name, **kwargs):
        link(source, name, **kwargs)
        if name.startswith(("serial_tx_", "can_tx_")):
            assert closed == [True]
            actual = ctx.settings.workspace / name
            actual.rename(actual.with_name("detached.log"))
            actual.write_bytes(sentinel)
            replacements.append(actual)

    monkeypatch.setattr(os, "link", replace_log)
    if operation == "uart":
        monkeypatch.setattr(serial_writer, "open_port", lambda *args, **kwargs: Port())
        tool = "write_serial"
        args = {
            "device_alias_or_port": "isolated_multibus", "baudrate": 115200, "payload": "ping", "read_back_sec": 0.01,
        }
    else:
        device = next(d for d in ctx.detected_override if d.spec.device_class == "can")
        device.spec = replace(device.spec, silent_mode_code=2)
        monkeypatch.setattr(can_adapter, "open_port", lambda *_: Port())
        tool = "send_can_frames"
        args = {"can_bitrate": 500000, "frames": [{"id": "123", "data_hex": _CAN_TEST_DATA}]}

    with pytest.raises(ToolError, match=rf"{error}:.*writing .*log.*changed.*Do not re"):
        await build_server(context=ctx).call_tool(tool, args)

    assert closed == [True]
    if operation == "uart":
        assert writes == [b"ping"]
    else:
        assert len(writes) == 3 and writes[-1][13] == 2
    (replacement,) = replacements
    assert replacement.read_bytes() == sentinel
    assert not list(ctx.settings.workspace.glob(".wire_log_*.tmp"))
    records = ledger(ctx)
    assert [record["phase"] for record in records] == phases
    assert ctx.audit.blocked is restore_error
    terminal = records[-1]
    assert "log_path" not in terminal["outcome"]
    if restore_error:
        assert "writing the transmit log" in terminal["error"]
        assert terminal["outcome"]["host_submission_complete"] is True
        assert terminal["outcome"]["adapter_restored_silent"] is False
    else:
        assert terminal["outcome"]["host_submission_complete"] is True
        assert terminal["outcome"]["remote_delivery_confirmed"] is False
        if operation == "can":
            assert terminal["outcome"]["frames_submitted"] == 1
            assert terminal["outcome"]["adapter_restored_silent"] is True
        assert "writing " in terminal["note"]


async def test_flash_timeout_blocks_second_mcp_write(write_context, monkeypatch):
    attempts = []

    def timeout(**kw):
        attempts.append(kw['chip_name'])
        runner.run([sys.executable, "-V"], timeout=5)  # benign backend stand-in
        raise IndeterminateHardwareError('timed out during chip erase')

    monkeypatch.setattr(flashrom_writer, 'erase_verified', timeout)
    server = build_server(context=write_context)
    args = {'chip_name': 'W25Q128.V', 'pre_erase_dump_sha256': 'a' * 64}
    with pytest.raises(ToolError, match='indeterminate_hardware'):
        await server.call_tool('erase_spi_flash_chip', args)
    with pytest.raises(ToolError, match='indeterminate_audit'):
        await server.call_tool('erase_spi_flash_chip', args)
    assert attempts == ['W25Q128.V']
    assert [r['phase'] for r in ledger(write_context)] == ['started', 'latched', 'failed']
    invocation, = ledger(write_context)[-1]["invocations"]
    assert invocation["argv"] == [sys.executable, "-V"]
    assert invocation["exit_code"] == 0


SPI_CHIP = "SST26VF064B(A)"
SPI_IMAGE = b"\xa5" * (8192 * 1024)
SPI_PROBE_REPORT = f'Found SST flash chip "{SPI_CHIP}" (8192 kB, SPI) on ch347_spi.'


async def test_default_spi_probe_only_invokes_flash_name(read_only_context, monkeypatch):
    calls = []

    def backend(argv, **kwargs):
        calls.append(argv)
        return runner.RunResult(tuple(argv), 0, SPI_PROBE_REPORT, "", False, 0.01)

    monkeypatch.setattr(runner, "run", backend)
    result = await build_server(context=read_only_context).call_tool("probe_spi_flash", {})
    assert result[1]["detected_chips"][0]["model"] == SPI_CHIP
    assert calls == [["flashrom", "-p", "ch347_spi:spispeed=1.875M", "--flash-name"]]


@pytest.mark.parametrize(
    ("failure", "expected_phases", "error", "expected_read_attempts"),
    [
        (None, ["started", "completed"], None, 2),
        ("first_exec", ["started", "failed"], "could not exec", 1),
        ("second_exec", ["started", "latched", "failed"], "indeterminate_hardware", 2),
        ("raw_before_read", ["started", "failed"], r"ambiguous_adapter.*physical CH347", 0),
        ("raw_after_read", ["started", "latched", "failed"], r"indeterminate_hardware.*physical CH347", 1),
        ("supervision", ["started", "latched", "failed"], "indeterminate_hardware", 1),
        ("lost_exit", ["started", "latched", "failed"], "indeterminate_hardware", 2),
        ("mismatch", ["started", "latched", "failed"], "indeterminate_hardware", 2),
    ],
)
async def test_spi_acquisition_audits_stateful_reads_and_returns_receipt(
    write_context, monkeypatch, failure, expected_phases, error, expected_read_attempts
):
    ctx = write_context
    ctx.settings = replace(
        ctx.settings, policy=WritePolicy(enabled=True, capabilities=frozenset({"spi_acquire"}))
    )
    tool = "dump_spi_flash_verified"
    filename = "a" * 237 + ".bin"  # A 241-byte basename leaves exactly enough room for the sidecar.
    output = ctx.settings.dumps_dir / filename
    attempted = []
    detected = ctx.detected_override
    read_attempts = 0

    class Process:
        stdout = stderr = None
        pid = os.getpid()

        def __init__(self, argv, **kwargs):
            nonlocal read_attempts
            self.argv = argv
            self.returncode = None
            started, = ledger(ctx)
            assert started["phase"] == "started"
            assert started["tool"] == tool and started["capability"] == "spi_acquire"
            marker = ctx.settings.audit_dir / f'.write_audit.outstanding.{started["audit_id"]}'
            assert marker.is_file()
            attempted.append(list(argv))
            for flag in ("-r", "-w"):
                if flag in argv:
                    path = Path(argv[argv.index(flag) + 1])
                    assert path.parent == Path("/proc/self/fd")
                    assert int(path.name) in kwargs["pass_fds"]
            if "-r" in argv:
                read_attempts += 1
                if (failure, read_attempts) in {("first_exec", 1), ("second_exec", 2)}:
                    raise FileNotFoundError("could not exec flashrom")

        def drain_output(self, output, deadline, pidfd):
            assert self.returncode is None
            if "--flash-name" in self.argv:
                if failure == "raw_before_read":
                    ctx.detected_override = DetectedDevices(detected, spi_pids=(0x55DB, 0x55DB))
                output.stdout.extend(SPI_PROBE_REPORT.encode("utf-8"))
                self.exit_observed = True
                return True
            assert tuple(self.argv[3:6]) == ("-c", SPI_CHIP, "-r")
            if failure == "supervision":
                raise OSError("lost read process output")
            data = b"\x5a" * len(SPI_IMAGE) if failure == "mismatch" and read_attempts == 2 else SPI_IMAGE
            Path(self.argv[6]).write_bytes(data)
            if failure == "raw_after_read":
                ctx.detected_override = DetectedDevices(detected, spi_pids=(0x55DB, 0x55DB))
            self.exit_observed = True
            return True

        def reap(self, *, pidfd, timeout=0):
            assert self.exit_observed and pidfd is not None and timeout == 0
            if failure == "lost_exit" and read_attempts == 2:
                raise runner._BackendGroupOwnershipLost("backend exit status was consumed")
            self.returncode = 0

        def kill_group(self, *, pidfd, output=None):
            self.returncode = -9

    monkeypatch.setattr(runner, "which", lambda _: "/test/flashrom")
    monkeypatch.setattr(runner, "_kill_group", Process.kill_group)
    monkeypatch.setattr(runner, "_drain_output", Process.drain_output)
    monkeypatch.setattr(runner, "_reap_backend", Process.reap)
    monkeypatch.setattr(runner.subprocess, "Popen", Process)
    server = build_server(context=ctx)
    try:
        if error:
            with pytest.raises(ToolError, match=error):
                await server.call_tool(tool, {"output_filename": filename})
            assert not list(ctx.settings.dumps_dir.iterdir())
        else:
            result = await server.call_tool(tool, {"output_filename": filename})
            receipt = result[1]
            assert receipt["verified"]
            assert receipt["output_path"] == str(output)
            assert receipt["size_bytes"] == len(SPI_IMAGE)
            assert receipt["sha256"] == hashlib.sha256(SPI_IMAGE).hexdigest()
            assert output.read_bytes() == SPI_IMAGE
            sidecar = json.loads(output.with_suffix(".bin.verified.json").read_text())
            assert sidecar["sha256"] == receipt["sha256"]

        phases = ledger(ctx)
        assert [phase["phase"] for phase in phases] == expected_phases
        assert read_attempts == expected_read_attempts
        assert attempted[0] == ["/test/flashrom", "-p", "ch347_spi:spispeed=1.875M", "--flash-name"]
        assert len(attempted) == 1 + read_attempts
        exits = [0] * len(attempted)
        if failure in {"first_exec", "second_exec", "lost_exit"}:
            exits[-1] = None
        elif failure == "supervision":
            exits[-1] = -9
        assert phases[-1]["invocations"] == [
            {"argv": argv, "exit_code": code, "timed_out": False}
            for argv, code in zip(attempted, exits, strict=True)
        ]
        if error is None:
            assert phases[0]["audit_id"] == phases[-1]["audit_id"] == receipt["audit_id"]
            assert phases[-1]["outcome"]["sha256"] == receipt["sha256"]
            assert phases[-1]["outcome"]["write_protection_verified"] is False
        elif "latched" in expected_phases:
            assert "Write-protection state is unknown" in phases[-1]["error"]
    finally:
        ctx.audit.close()

    reopened = AuditLog(ctx.settings)
    try:
        assert reopened.blocked is ("latched" in expected_phases)
    finally:
        reopened.close()


async def test_spi_acquisition_refuses_backend_if_admission_is_not_durable(write_context, monkeypatch):
    def fail_outstanding(audit_id):
        raise OSError("outstanding marker fsync failed")

    def unexpected_backend(*args, **kwargs):
        pytest.fail("SPI acquisition launched without a durable audit start")

    monkeypatch.setattr(write_context.audit, "_mark_outstanding", fail_outstanding)
    monkeypatch.setattr(runner, "run", unexpected_backend)
    with pytest.raises(ToolError, match="audit append failed before hardware I/O"):
        await build_server(context=write_context).call_tool(
            "dump_spi_flash_verified", {"output_filename": "acquired.bin"}
        )
    assert [record["phase"] for record in ledger(write_context)] == ["started"]


_MUTATION_CHIP = "SST25VF016B"
_MUTATION_SIZE = 2048 * 1024


def _simulate_spi_chip(ctx, monkeypatch, image):
    calls = []
    transfers = []

    class Process:
        stdout = stderr = None
        pid = os.getpid()
        returncode = None

        def __init__(self, argv, *, pass_fds, **kwargs):
            nonlocal image
            admitted = ledger(ctx)[-1]
            assert admitted["phase"] == "started"
            marker = ctx.settings.audit_dir / f'.write_audit.outstanding.{admitted["audit_id"]}'
            assert marker.is_file()
            calls.append({"argv": list(argv), "exit_code": 0, "timed_out": False})
            assert tuple(argv[:3]) == ("/test/flashrom", "-p", "ch347_spi:spispeed=937.5K")
            args = tuple(argv[3:])
            self.report = ""
            if args == ("--flash-name",):
                self.report = f'Found SST flash chip "{_MUTATION_CHIP}" (2048 kB, SPI) on ch347_spi.'
                transfers.append(("--flash-name", None))
                return
            select, chip, action, *paths = args
            assert (select, chip) == ("-c", _MUTATION_CHIP)
            if action == "-E":
                assert not paths
                assert admitted["capability"] == "spi_erase"
                image = b"\xff" * len(image)
                transfers.append((action, None))
                return
            name, = paths
            path = Path(name)
            assert path.parent == Path("/proc/self/fd")
            assert int(path.name) in pass_fds
            if action == "-r":
                path.write_bytes(image)
            else:
                assert action == "-w"
                assert admitted["capability"] == "spi_program"
                image = path.read_bytes()
            transfers.append((action, image))

        def drain_output(self, output, deadline, pidfd):
            output.stdout.extend(self.report.encode("utf-8"))
            assert self.returncode is None
            self.exit_observed = True
            return True

        def reap(self, *, pidfd, timeout=0):
            assert self.exit_observed and pidfd is not None and timeout == 0
            self.returncode = 0

    monkeypatch.setattr(runner, "which", lambda _: "/test/flashrom")
    monkeypatch.setattr(runner, "_drain_output", Process.drain_output)
    monkeypatch.setattr(runner, "_reap_backend", Process.reap)
    monkeypatch.setattr(runner.subprocess, "Popen", Process)
    return calls, transfers


def _assert_spi_mutation_audit(records, receipt, calls, *, tool, capability, digest):
    started, completed = records
    assert [started["phase"], completed["phase"]] == ["started", "completed"]
    assert started["audit_id"] == completed["audit_id"] == receipt["audit_id"]
    assert started["tool"] == completed["tool"] == tool
    assert started["capability"] == completed["capability"] == capability
    assert started["input_sha256"] == completed["input_sha256"] == digest
    assert started["target"] == completed["target"]
    assert completed["invocations"] == calls
    assert completed["exit_code"] == 0
    return completed["outcome"]


async def test_spi_program_returns_verified_backup_and_padded_readback(write_context, monkeypatch):
    ctx = write_context
    original = b"\xa6" * _MUTATION_SIZE
    image = b"\x00\xff\x37\x21\x80"
    full_image = image + b"\xff" * (_MUTATION_SIZE - len(image))
    source = ctx.settings.workspace / "firmware.bin"
    source.write_bytes(image)
    calls, transfers = _simulate_spi_chip(ctx, monkeypatch, original)

    tool = "write_spi_flash_verified"
    _, receipt = await build_server(context=ctx).call_tool(tool, {"image_path": source.name})

    assert transfers == [
        ("--flash-name", None), ("-r", original), ("-r", original), ("-w", full_image), ("-r", full_image),
    ]
    assert source.read_bytes() == image
    assert receipt["verified"] is True
    assert receipt["image_path"] == source.name
    assert receipt["image_sha256"] == hashlib.sha256(image).hexdigest()
    assert receipt["readback_sha256"] == hashlib.sha256(full_image).hexdigest()
    assert receipt["backup_sha256"] == hashlib.sha256(original).hexdigest()
    backup = Path(receipt["backup_path"])
    assert backup.parent == ctx.settings.dumps_dir
    assert backup.read_bytes() == original
    sidecar = json.loads(backup.with_suffix(".bin.verified.json").read_text())
    assert sidecar["sha256"] == receipt["backup_sha256"]
    assert sidecar["size_bytes"] == len(original)
    assert sidecar["chip_name"] == _MUTATION_CHIP
    assert sidecar["path"] == str(backup)
    outcome = _assert_spi_mutation_audit(
        ledger(ctx), receipt, calls, tool=tool, capability="spi_program", digest=receipt["image_sha256"],
    )
    assert outcome == {
        "verified": True,
        "backup_path": receipt["backup_path"],
        "backup_sha256": receipt["backup_sha256"],
        "readback_sha256": receipt["readback_sha256"],
        "write_protection_verified": False,
    }


async def test_spi_erase_checks_current_bytes_and_returns_verified_blank_receipt(write_context, monkeypatch):
    ctx = write_context
    original = b"\xd7" * _MUTATION_SIZE
    calls, transfers = _simulate_spi_chip(ctx, monkeypatch, original)
    app = build_server(context=ctx)
    _, acquisition = await app.call_tool(
        "dump_spi_flash_verified", {"output_filename": "pre-erase.bin", "spispeed": "937.5K"},
    )
    backup = ctx.settings.dumps_dir / "pre-erase.bin"
    assert acquisition["verified"] is True
    assert acquisition["output_path"] == str(backup)
    assert acquisition["sha256"] == hashlib.sha256(original).hexdigest()
    assert backup.read_bytes() == original
    prior_records = ledger(ctx)
    calls.clear()
    transfers.clear()

    tool = "erase_spi_flash_chip"
    _, receipt = await app.call_tool(
        tool, {"chip_name": _MUTATION_CHIP, "pre_erase_dump_sha256": acquisition["sha256"]},
    )

    blank = b"\xff" * _MUTATION_SIZE
    assert transfers == [("--flash-name", None), ("-r", original), ("-E", None), ("-r", blank)]
    assert receipt["erased"] is True
    assert receipt["blank_verified"] is True
    assert receipt["backup_path"] == str(backup)
    assert backup.read_bytes() == original
    records = ledger(ctx)
    assert records[:len(prior_records)] == prior_records
    outcome = _assert_spi_mutation_audit(
        records[len(prior_records):], receipt, calls,
        tool=tool, capability="spi_erase", digest=acquisition["sha256"],
    )
    assert outcome == {"erased": True, "blank_verified": True, "write_protection_verified": False}


@pytest.mark.parametrize(
    ("after_program", "failure", "expected_reads"),
    [(False, "backend", 1), (True, "backend", 3), (False, "raw_duplicate", 2), (True, "raw_duplicate", 2)],
    ids=["backup-timeout", "readback-timeout", "pre-program-census", "readback-census"],
)
async def test_spi_failure_has_phase_specific_recovery(
    write_context, monkeypatch, after_program, failure, expected_reads
):
    ctx = write_context
    server = build_server(context=ctx)
    detected = ctx.detected_override
    args = {"image_path": "firmware.bin"}
    chip = bytes(1024)
    (ctx.settings.workspace / args["image_path"]).write_bytes(chip)
    programs = 0
    reads = 0
    detail = "contents are indeterminate" if after_program else "Write-protection state is unknown"

    def backend(argv, **kwargs):
        nonlocal programs, reads
        stdout = ""
        if "--flash-name" in argv:
            stdout = 'Found Test flash chip "Unit" (1 kB, SPI).'
        elif "-r" in argv:
            reads += 1
            if failure == "backend" and bool(programs) == after_program:
                return runner.RunResult(tuple(argv), -9, "", "read timed out", True, 120)
            Path(argv[argv.index("-r") + 1]).write_bytes(chip)
        else:
            assert "-w" in argv
            programs += 1
        if failure == "raw_duplicate" and (programs == 1 if after_program else reads == 2):
            ctx.detected_override = DetectedDevices(detected, spi_pids=(0x55DB, 0x55DB))
        return runner.RunResult(tuple(argv), 0, stdout, "", False, 0.01)

    monkeypatch.setattr(runner, "run", backend)
    with pytest.raises(ToolError, match=f"indeterminate_hardware.*{detail}") as exc:
        await server.call_tool("write_spi_flash_verified", args)
    if failure == "raw_duplicate":
        assert "physical CH347" in str(exc.value)
    assert programs == int(after_program)
    assert reads == expected_reads
    ctx.detected_override = detected
    ctx.audit.close()
    ctx.audit = AuditLog(ctx.settings)
    try:
        restarted = build_server(context=ctx)
        with pytest.raises(ToolError, match="indeterminate_audit"):
            await restarted.call_tool("write_spi_flash_verified", args)
        assert programs == int(after_program)
    finally:
        ctx.audit.close()


@pytest.mark.parametrize("baud", [0, 9599, 2000001])
def test_can_config_refuses_unsupported_host_speed(tmp_path, baud):
    config = tmp_path / "devices.yaml"
    config.write_text(f"devices:\n  - alias: bench_can\n    device_class: can\n    host_baudrate: {baud}\n")
    with pytest.raises(StartupError, match="host_baudrate"):
        load_devices(config)
