from __future__ import annotations

import json
from contextlib import contextmanager
from dataclasses import replace

import pytest
from mcp.server.fastmcp.exceptions import ToolError

from waveshare_bench_mcp import server as server_module
from waveshare_bench_mcp.drivers import openocd_reader, openocd_writer
from waveshare_bench_mcp.drivers.discovery import DetectedDevices
from waveshare_bench_mcp.errors import VerificationError
from waveshare_bench_mcp.models import JtagControlResult, JtagResult, JtagWriteResult

from .conftest import ch347, jtag_census, uart

_TARGET_CFG = "target/stm32f4x.cfg"
_TARGET = {"target_cfg": _TARGET_CFG}
_DUMP = _TARGET | {"mode": "dump_memory", "start_address": "0x20000000", "length_bytes": 16}
_RAM = _TARGET | {"image_path": "image.bin", "start_address": "0x20000000", "target_mode": "ram_download"}
_CONTROL = _TARGET | {"action": "halt"}


def _records(ctx):
    return [json.loads(line) for line in ctx.audit.path.read_text().splitlines()]


def _unexpected(*args, **kwargs):
    pytest.fail("work began before the corresponding guard allowed it")


@pytest.fixture
def jtag_context(write_context, request):
    write_context.settings = replace(write_context.settings, ram_range=(0x20000000, 0x20000100))
    write_context.detected_override = jtag_census()
    request.addfinalizer(write_context.audit.close)
    return write_context


@pytest.fixture
def stub_openocd_qualification(tmp_path):
    executable = tmp_path / "openocd"
    executable.touch()

    def qualify(**params):
        return openocd_reader.QualifiedOpenOcd(
            executable=str(executable), config_text="exact config",
            request=openocd_reader.OpenOcdRequest(**params), executable_stat=executable.stat(),
        )

    return qualify


@pytest.mark.parametrize(
    ("tool", "args", "capability"),
    [
        ("jtag_probe_and_dump", _TARGET, "jtag_control"),
        ("jtag_probe_and_dump", _DUMP, "jtag_control"),
        ("jtag_write_image", _RAM, "jtag_program"),
        ("control_jtag_target", _CONTROL, "jtag_control"),
    ],
    ids=["target-probe", "memory-dump", "ram-download", "target-control"],
)
async def test_non_flash_qualification_refusal_never_starts_or_latches(
    jtag_context, monkeypatch, tool, args, capability,
) -> None:
    def fail_qualification(**params):
        assert params["target_cfg"] == _TARGET_CFG and not params.get("nrf_flash", False)
        assert params["serial_number"] == "CH347-1"
        assert _records(jtag_context) == []
        raise VerificationError("incompatible OpenOCD target profile")

    monkeypatch.setattr(openocd_reader, "qualify_target", fail_qualification)
    monkeypatch.setattr(server_module, "device_lock", _unexpected)
    monkeypatch.setattr(server_module, "stage_file", _unexpected)
    monkeypatch.setattr(openocd_reader, "probe", _unexpected)
    monkeypatch.setattr(openocd_reader, "dump_memory", _unexpected)
    monkeypatch.setattr(openocd_writer, "write_image", _unexpected)
    monkeypatch.setattr(openocd_writer, "control", _unexpected)
    app = server_module.build_server(context=jtag_context)

    with pytest.raises(ToolError, match="verification_failed: incompatible OpenOCD target profile"):
        await app.call_tool(tool, args)

    entry, = _records(jtag_context)
    assert (entry["phase"], entry["tool"], entry["capability"]) == ("denied", tool, capability)
    assert entry["invocations"] == []
    assert jtag_context.audit.admission_state() == "ready"


async def test_preflight_reports_original_refusal_if_audit_closes_during_validation(jtag_context, monkeypatch):
    ctx = jtag_context

    def refuse_qualification(**params):
        ctx.audit.close()
        raise VerificationError("incompatible OpenOCD target profile")

    monkeypatch.setattr(openocd_reader, "qualify_target", refuse_qualification)
    monkeypatch.setattr(server_module, "device_lock", _unexpected)
    monkeypatch.setattr(server_module, "stage_file", _unexpected)
    app = server_module.build_server(context=ctx)

    with pytest.raises(
        ToolError, match=r"verification_failed: incompatible OpenOCD target profile.*audit log is unavailable",
    ):
        await app.call_tool("jtag_write_image", _RAM)
    assert _records(ctx) == []


async def test_jtag_revalidates_if_adapter_disconnects_before_request_grant(
    jtag_context, monkeypatch, stub_openocd_qualification,
):
    ctx = jtag_context
    grant = server_module._WriteGate.grant

    def disconnect_before_grant(gate):
        ctx.detected_override = DetectedDevices([], spi_pids=(), jtag_pids=())
        grant(gate)

    monkeypatch.setattr(openocd_reader, "qualify_target", stub_openocd_qualification)
    monkeypatch.setattr(server_module._WriteGate, "grant", disconnect_before_grant)
    monkeypatch.setattr(openocd_reader, "run_openocd", _unexpected)
    app = server_module.build_server(context=ctx)

    refusal = r"adapter_not_found: .*no longer attached while locked"
    with pytest.raises(ToolError, match=refusal):
        await app.call_tool("control_jtag_target", _CONTROL)

    started, failed = _records(ctx)
    assert (started["phase"], failed["phase"]) == ("started", "failed")
    assert started["audit_id"] == failed["audit_id"]
    assert "no longer attached while locked" in failed["error"]
    assert failed["invocations"] == []
    assert ctx.audit.admission_state() == "ready"


async def test_jtag_refuses_if_workspace_latches_after_durable_start(
    jtag_context, monkeypatch, stub_openocd_qualification,
):
    ctx = jtag_context
    grant = server_module._WriteGate.grant

    def latch_before_grant(gate):
        ctx.audit.latch("indeterminate write on another adapter")
        grant(gate)

    monkeypatch.setattr(openocd_reader, "qualify_target", stub_openocd_qualification)
    monkeypatch.setattr(server_module._WriteGate, "grant", latch_before_grant)
    monkeypatch.setattr(openocd_reader, "run_openocd", _unexpected)
    app = server_module.build_server(context=ctx)

    with pytest.raises(ToolError, match=r"indeterminate_audit:.*writes are latched"):
        await app.call_tool("control_jtag_target", _CONTROL)

    started, latch, failed = _records(ctx)
    assert (started["phase"], latch["phase"], failed["phase"]) == ("started", "latched", "failed")
    assert started["audit_id"] == failed["audit_id"] != latch["audit_id"]
    assert failed["invocations"] == []
    assert ctx.audit.admission_state() == "latched"


async def test_uart_revalidates_if_alias_becomes_ambiguous_before_request_grant(write_context, monkeypatch, request):
    request.addfinalizer(write_context.audit.close)
    original = uart()
    contender = replace(uart(port="/dev/ttyUSB2"), usb_location="1-5")
    write_context.detected_override = [original]
    grant = server_module._WriteGate.grant

    def attach_before_grant(gate):
        write_context.detected_override = [original, contender]
        grant(gate)

    monkeypatch.setattr(server_module._WriteGate, "grant", attach_before_grant)
    monkeypatch.setattr(server_module, "serial_write", _unexpected)
    app = server_module.build_server(context=write_context)
    args = {"device_alias_or_port": original.alias, "baudrate": 115200, "payload": "ping"}

    with pytest.raises(ToolError, match=r"ambiguous_adapter: .*matches multiple UART endpoints"):
        await app.call_tool("write_serial", args)

    started, failed = _records(write_context)
    assert (started["phase"], failed["phase"]) == ("started", "failed")
    assert failed["invocations"] == []
    assert write_context.audit.admission_state() == "ready"


@pytest.mark.parametrize(
    ("tool", "args", "backend"),
    [
        ("jtag_probe_and_dump", _TARGET, "probe"),
        ("jtag_probe_and_dump", _DUMP | {"length_bytes": 1}, "dump_memory"),
        ("jtag_probe_and_dump", _DUMP | {"length_bytes": 16_777_216}, "dump_memory"),
        ("jtag_write_image", _RAM, "write_image"),
        ("control_jtag_target", _CONTROL, "control"),
    ],
    ids=["target-probe", "minimum-dump", "maximum-dump", "ram-download", "target-control"],
)
async def test_live_jtag_operations_reuse_exact_qualified_config(
    jtag_context, monkeypatch, stub_openocd_qualification, tool, args, backend,
) -> None:
    ctx = jtag_context
    qualification = None
    monkeypatch.setattr(server_module, "artifact_tag", lambda: "20261202T060708_001234")
    trace = []
    lock, stage_file = server_module.device_lock, server_module.stage_file

    def qualify(**params):
        nonlocal qualification
        assert not params.get("nrf_flash", False)
        assert _records(ctx) == []
        trace.append("qualified")
        qualification = stub_openocd_qualification(**params)
        return qualification

    def stage(*a, **kw):
        assert trace == ["qualified"]
        assert _records(ctx) == []
        trace.append("staged")
        return stage_file(*a, **kw)

    @contextmanager
    def lock_adapter(lock_id):
        assert trace[-1] == ("staged" if backend == "write_image" else "qualified")
        trace.append("locked")
        with lock(lock_id):
            yield

    def run(_settings, *, qualified, guard, **params):
        assert trace[-1] == "locked"
        guard()
        assert qualified is qualification
        assert params["target_cfg"] == _TARGET_CFG
        started, = _records(ctx)
        assert started["phase"] == "started"
        trace.append("ran")
        if backend == "write_image":
            return JtagWriteResult(
                verified=True, target_mode="ram_download", image_sha256=params["image_sha256"],
                start_address=params["start_address"], implies_erase=False, reset_performed=False,
                openocd_log_tail="", audit_id="",
            )
        if backend == "control":
            return JtagControlResult(action=params["action"], ok=True, openocd_log_tail="", audit_id="")
        if backend == "dump_memory":
            assert params["length_bytes"] == args["length_bytes"]
            assert params["output"] == ctx.settings.dumps_dir / "jtag_dump_20261202T060708_001234.bin"
        return JtagResult(mode=args.get("mode", "probe_only"))

    if backend == "write_image":
        (ctx.settings.workspace / args["image_path"]).write_bytes(b"data")
    monkeypatch.setattr(openocd_reader, "qualify_target", qualify)
    monkeypatch.setattr(server_module, "stage_file", stage)
    monkeypatch.setattr(server_module, "device_lock", lock_adapter)
    module = openocd_reader if backend in {"probe", "dump_memory"} else openocd_writer
    monkeypatch.setattr(module, backend, run)
    app = server_module.build_server(context=ctx)
    _, result = await app.call_tool(tool, args)

    started, completed = _records(ctx)
    assert [started["phase"], completed["phase"]] == ["started", "completed"]
    assert started["audit_id"] == result["audit_id"] == completed["audit_id"]
    assert trace == ["qualified", *(["staged"] if backend == "write_image" else []), "locked", "ran"]


@pytest.mark.parametrize("length", [-1, 0, 16_777_217, True, False, 1.5, 1.0, "16", "true", None])
async def test_mcp_rejects_invalid_dump_length_without_discovery(jtag_context, monkeypatch, length) -> None:
    monkeypatch.setattr(jtag_context, "detected", _unexpected)
    monkeypatch.setattr(openocd_reader, "qualify_target", _unexpected)
    monkeypatch.setattr(openocd_reader, "dump_memory", _unexpected)
    monkeypatch.setattr(server_module, "device_lock", _unexpected)
    monkeypatch.setattr(server_module, "artifact_tag", _unexpected)
    app = server_module.build_server(context=jtag_context)

    with pytest.raises(ToolError, match="length_bytes"):
        await app.call_tool("jtag_probe_and_dump", _DUMP | {"length_bytes": length})

    assert _records(jtag_context) == []


@pytest.mark.parametrize(("tool", "arguments", "message"), [
    ("jtag_probe_and_dump", _DUMP | {"start_address": "0xffffffff"}, "32-bit address space"),
    ("jtag_probe_and_dump", _DUMP | {"output_filename": ""}, "bare filename"),
    ("jtag_write_image", _RAM | {"start_address": "0x100000000"}, "32-bit address space"),
])
async def test_jtag_refuses_invalid_request_before_toolchain_qualification(
    jtag_context, monkeypatch, tool, arguments, message,
) -> None:
    monkeypatch.setattr(jtag_context, "detected", _unexpected)
    monkeypatch.setattr(openocd_reader, "qualify_target", _unexpected)
    monkeypatch.setattr(server_module, "stage_file", _unexpected)
    app = server_module.build_server(context=jtag_context)

    with pytest.raises(ToolError, match=message):
        await app.call_tool(tool, arguments)

    assert _records(jtag_context) == []


@pytest.mark.parametrize(("tool", "arguments", "message"), [
    pytest.param(
        "erase_spi_flash_chip", {"chip_name": "SST25VF016B", "pre_erase_dump_sha256": "not-a-sha"},
        "64 lowercase hex", id="malformed-digest",
    ),
    pytest.param(
        "erase_spi_flash_chip", {"chip_name": "SST25VF016B", "pre_erase_dump_sha256": "a" * (1024 * 1024 + 1)},
        "64 lowercase hex", id="oversized-digest",
    ),
    pytest.param(
        "erase_spi_flash_chip", {"chip_name": "SST25VF016B", "pre_erase_dump_sha256": "\ud800\udc00"},
        "64 lowercase hex", id="surrogate-digest",
    ),
    pytest.param(
        "erase_spi_flash_chip", {"chip_name": "C" * 129, "pre_erase_dump_sha256": "a" * 64},
        "128", id="oversized-erase-chip",
    ),
    pytest.param(
        "dump_spi_flash_verified", {"chip_name": "C" * (1024 * 1024 + 1), "output_filename": "dump.bin"},
        "128", id="oversized-dump-chip",
    ),
    pytest.param(
        "write_spi_flash_verified", {"chip_name": "C" * 129, "image_path": "image.bin"},
        "128", id="oversized-program-chip",
    ),
    pytest.param(
        "dump_spi_flash_verified", {"output_filename": "d" * (1024 * 1024 + 1)},
        "241", id="oversized-spi-output",
    ),
    pytest.param(
        "jtag_probe_and_dump", _DUMP | {"output_filename": "d" * 242},
        "241", id="oversized-jtag-output",
    ),
    pytest.param(
        "write_spi_flash_verified", {"image_path": "./" * 2048 + "image.bin"},
        "image_path", id="oversized-image-label",
    ),
    pytest.param(
        "jtag_probe_and_dump", _DUMP | {"target_cfg": "target/" + "./" * 2048 + "stm32f4x.cfg"},
        "target_cfg", id="oversized-profile-label",
    ),
])
async def test_invalid_artifact_input_does_not_start_or_latch(write_context, monkeypatch, tool, arguments, message):
    monkeypatch.setattr(write_context, "detected", _unexpected)
    monkeypatch.setattr(server_module, "device_lock", _unexpected)
    monkeypatch.setattr(server_module, "stage_file", _unexpected)
    monkeypatch.setattr(openocd_reader, "qualify_target", _unexpected)
    app = server_module.build_server(context=write_context)

    with pytest.raises(ToolError, match=message) as refusal:
        await app.call_tool(tool, arguments)

    assert len(str(refusal.value)) < 512
    assert _records(write_context) == []
    assert write_context.audit.admission_state() == "ready"


@pytest.mark.parametrize(("mode", "address", "ram_range", "message"), [
    ("ram_download", "0x20000000", None, "operator-configured range"),
    ("ram_download", "0x1fffffff", (0x20000000, 0x20000100), "outside the configured RAM range"),
    ("ram_download", "0x20000100", (0x20000000, 0x20000100), "outside the configured RAM range"),
    ("flash_program", "0x80000", None, "outside the qualified nRF52832 main flash"),
    ("flash_program", "0x2", None, "4-byte aligned"),
])
async def test_jtag_invalid_write_start_skips_work(jtag_context, monkeypatch, mode, address, ram_range, message):
    jtag_context.settings = replace(jtag_context.settings, ram_range=ram_range)
    monkeypatch.setattr(jtag_context, "detected", _unexpected)
    monkeypatch.setattr(server_module, "device_lock", _unexpected)
    monkeypatch.setattr(server_module, "stage_file", _unexpected)
    monkeypatch.setattr(openocd_reader, "qualify_target", _unexpected)
    app = server_module.build_server(context=jtag_context)

    with pytest.raises(ToolError, match=message):
        await app.call_tool("jtag_write_image", _RAM | {
            "target_cfg": _TARGET_CFG if mode == "ram_download" else "target/nrf52.cfg",
            "target_mode": mode, "start_address": address,
        })

    assert _records(jtag_context) == []
    assert jtag_context.audit.admission_state() == "ready"


@pytest.mark.parametrize(("mode", "address", "message"), [
    ("ram_download", "0x200000fc", "outside the configured RAM range"),
    ("flash_program", "0x0", "4-byte aligned"),
])
async def test_jtag_refuses_invalid_image_extent_before_transaction(
    jtag_context, monkeypatch, stub_openocd_qualification, mode, address, message,
):
    (jtag_context.settings.workspace / _RAM["image_path"]).write_bytes(b"12345")
    monkeypatch.setattr(openocd_reader, "qualify_target", stub_openocd_qualification)
    monkeypatch.setattr(server_module, "device_lock", _unexpected)
    monkeypatch.setattr(openocd_writer, "write_image", _unexpected)
    app = server_module.build_server(context=jtag_context)

    with pytest.raises(ToolError, match=message):
        await app.call_tool("jtag_write_image", _RAM | {
            "target_cfg": _TARGET_CFG if mode == "ram_download" else "target/nrf52.cfg",
            "target_mode": mode, "start_address": address,
        })

    assert _records(jtag_context) == []
    assert jtag_context.audit.admission_state() == "ready"


async def test_spi_wrong_mode_precedes_staging(jtag_context, monkeypatch) -> None:
    monkeypatch.setattr(server_module, "stage_file", _unexpected)
    monkeypatch.setattr(server_module, "device_lock", _unexpected)
    monkeypatch.setattr(server_module.flashrom_writer, "write_verified", _unexpected)
    app = server_module.build_server(context=jtag_context)

    with pytest.raises(ToolError, match="wrong_adapter_mode:"):
        await app.call_tool("write_spi_flash_verified", {"image_path": "image.bin"})

    entry, = _records(jtag_context)
    assert (entry["phase"], entry["capability"]) == ("denied", "spi_program")
    assert jtag_context.audit.admission_state() == "ready"


@pytest.mark.parametrize(("tool", "args"), [
    ("dump_spi_flash_verified", {"output_filename": "dump.bin"}),
    ("write_spi_flash_verified", {"image_path": "image.bin"}),
    ("erase_spi_flash_chip", {"chip_name": "SST25VF016B", "pre_erase_dump_sha256": "a" * 64}),
])
async def test_stateful_spi_requires_stable_identity_before_work(write_context, monkeypatch, tool, args) -> None:
    adapter = ch347()
    adapter.serial_number = None
    adapter.usb_location_reliable = False
    write_context.detected_override = DetectedDevices([adapter], spi_pids=(0x55DB,))
    monkeypatch.setattr(server_module, "stage_file", _unexpected)
    monkeypatch.setattr(server_module, "device_lock", _unexpected)
    app = server_module.build_server(context=write_context)

    with pytest.raises(ToolError, match="adapter_identity:"):
        await app.call_tool(tool, args)

    entry, = _records(write_context)
    assert entry["phase"] == "denied"
    assert write_context.audit.admission_state() == "ready"


@pytest.mark.parametrize("audit_closed", [False, True])
async def test_jtag_startup_policy_precedes_audit_admission(read_only_context, monkeypatch, audit_closed) -> None:
    ctx = read_only_context
    app = server_module.build_server(context=ctx)
    ctx.audit.latch("previous operation")
    if audit_closed:
        ctx.audit.close()
    monkeypatch.setattr(ctx.audit, "require_admission", _unexpected)
    monkeypatch.setattr(ctx, "detected", _unexpected)
    monkeypatch.setattr(openocd_reader, "qualify_target", _unexpected)
    try:
        with pytest.raises(ToolError, match="write_not_permitted:") as error:
            await app.call_tool("jtag_probe_and_dump", _DUMP)
        entries = _records(ctx)
        if audit_closed:
            assert "audit log is unavailable" in str(error.value)
            assert [entry["phase"] for entry in entries] == ["latched"]
        else:
            assert [entry["phase"] for entry in entries] == ["latched", "denied"]
            assert entries[-1]["capability"] == "jtag_control"
    finally:
        ctx.audit.close()


async def test_passive_jtag_probe_needs_neither_admission_nor_qualification(jtag_context, monkeypatch) -> None:
    def probe(_settings, *, target_cfg, guard, **params):
        assert target_cfg is None and "qualified" not in params
        guard()
        return JtagResult(mode="probe_only")

    jtag_context.audit.latch("previous operation")
    monkeypatch.setattr(jtag_context.audit, "require_admission", _unexpected)
    monkeypatch.setattr(openocd_reader, "qualify_target", _unexpected)
    monkeypatch.setattr(openocd_reader, "probe", probe)
    app = server_module.build_server(context=jtag_context)

    _, result = await app.call_tool("jtag_probe_and_dump", {})

    assert result["mode"] == "probe_only" and result["audit_id"] is None
    assert [entry["phase"] for entry in _records(jtag_context)] == ["latched"]
