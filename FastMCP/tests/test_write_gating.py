from __future__ import annotations

import asyncio
from dataclasses import replace

import pytest
from mcp.server.fastmcp.exceptions import ToolError

from waveshare_bench_mcp.drivers import can_adapter, flashrom_writer, openocd_reader, openocd_writer
from waveshare_bench_mcp.drivers.flashrom_reader import dump_verified
from waveshare_bench_mcp.drivers.serial_endpoint import SerialEndpoint
from waveshare_bench_mcp.drivers.serial_writer import write as serial_write
from waveshare_bench_mcp.errors import StartupError, WriteNotPermittedError
from waveshare_bench_mcp.server import build_server
from waveshare_bench_mcp.settings import CAPABILITIES, WritePolicy, load_settings

from .conftest import all_caps_policy, can, ch347, make_settings, uart

READ_TOOLS = {
    "list_hardware",
    "capture_serial",
    "estimate_uart_baud",
    "listen_can",
    "probe_spi_flash",
    "jtag_probe_and_dump",
}
WRITE_TOOLS = {
    "write_serial",
    "modbus_rtu_poll",
    "send_can_frames",
    "uds_request",
    "uds_sweep_dids",
    "dump_spi_flash_verified",
    "write_spi_flash_verified",
    "erase_spi_flash_chip",
    "jtag_write_image",
    "control_jtag_target",
}


def tool_names(settings):
    server = build_server(settings)
    return {tool.name for tool in asyncio.run(server.list_tools())}


def test_default_process_exposes_six_read_tools(tmp_path) -> None:
    assert tool_names(make_settings(tmp_path)) == READ_TOOLS


def test_all_capabilities_exposes_thirteen(tmp_path) -> None:
    assert tool_names(make_settings(tmp_path, all_caps_policy())) == READ_TOOLS | WRITE_TOOLS


def test_writes_enabled_without_capabilities_exposes_six(tmp_path) -> None:
    settings = load_settings(
        argv=["--workspace", str(tmp_path)],
        env={"HWBENCH_ALLOW_WRITES": "1"},
    )
    assert tool_names(settings) == READ_TOOLS


async def test_replace_context_settings_cannot_enable_default_jtag_tool_target_control(
    read_only_context, monkeypatch,
) -> None:
    app = build_server(context=read_only_context)
    read_only_context.settings = replace(read_only_context.settings, policy=all_caps_policy())

    def unexpected_discovery():
        pytest.fail("target control must remain denied before discovery")

    monkeypatch.setattr(read_only_context, "detected", unexpected_discovery)
    assert {tool.name for tool in await app.list_tools()} == READ_TOOLS
    with pytest.raises(ToolError, match="write_not_permitted:"):
        await app.call_tool("jtag_probe_and_dump", {"target_cfg": "target/nrf52.cfg"})


@pytest.mark.parametrize(
    ("capability", "tools"),
    [
        ("serial_tx", {"write_serial", "modbus_rtu_poll"}),
        ("can_tx", {"send_can_frames", "uds_request", "uds_sweep_dids"}),
        ("spi_acquire", {"dump_spi_flash_verified"}),
        ("spi_program", {"write_spi_flash_verified"}),
        ("spi_erase", {"erase_spi_flash_chip"}),
    ],
)
def test_single_capability_registers_only_its_tool(tmp_path, capability, tools) -> None:
    settings = load_settings(
        argv=["--workspace", str(tmp_path)],
        env={"HWBENCH_ALLOW_WRITES": "1", "HWBENCH_WRITE_CAPABILITIES": capability},
    )
    assert tool_names(settings) == READ_TOOLS | tools


def test_invalid_boolean_fails_startup() -> None:
    with pytest.raises(StartupError):
        load_settings(argv=[], env={"HWBENCH_ALLOW_WRITES": "maybe"})


@pytest.mark.parametrize("flag", ["--allow-write", "--resolve-indeterminat"])
def test_abbreviated_safety_switches_fail_startup(flag, capsys) -> None:
    with pytest.raises(SystemExit) as error:
        load_settings(argv=[flag], env={"HWBENCH_WRITE_CAPABILITIES": "serial_tx"})
    assert error.value.code == 2
    assert f"unrecognized arguments: {flag}" in capsys.readouterr().err


@pytest.mark.parametrize(
    ("enabled", "capabilities", "error"),
    [
        ("false", frozenset({"jtag_control"}), "requires a boolean"),
        (True, {"jtag_control"}, "immutable capability set"),
        (True, frozenset({"jtag_unknown"}), "unknown capability"),
    ],
)
def test_programmatic_write_policy_refuses_ambiguous_inputs(enabled, capabilities, error):
    with pytest.raises(StartupError, match=error):
        WritePolicy(enabled=enabled, capabilities=capabilities)


@pytest.mark.parametrize(
    ("field", "value", "message"),
    [
        ("policy", {"enabled": False}, "policy must be a validated WritePolicy"),
        ("resolve_indeterminate", "false", "resolve_indeterminate must be a boolean"),
        ("allow_unconfirmed_can_tx", "0", "allow_unconfirmed_can_tx must be a boolean"),
    ],
)
def test_programmatic_settings_reject_ambiguous_operator_switches(tmp_path, field, value, message) -> None:
    with pytest.raises(StartupError, match=message):
        replace(make_settings(tmp_path), **{field: value})


def test_unknown_capability_fails_startup() -> None:
    with pytest.raises(StartupError):
        load_settings(
            argv=[],
            env={"HWBENCH_ALLOW_WRITES": "1", "HWBENCH_WRITE_CAPABILITIES": "spi_program,erase_all"},
        )


def test_capabilities_ignored_when_writes_disabled() -> None:
    settings = load_settings(
        argv=[],
        env={"HWBENCH_ALLOW_WRITES": "0", "HWBENCH_WRITE_CAPABILITIES": "nonsense"},
    )
    assert not settings.policy.enabled
    assert settings.policy.capabilities == frozenset()


def test_explicit_all_capability_spelling() -> None:
    settings = load_settings(
        argv=[], env={"HWBENCH_ALLOW_WRITES": "1", "HWBENCH_WRITE_CAPABILITIES": "all"}
    )
    assert settings.policy.capabilities == frozenset(CAPABILITIES)


def test_ram_range_is_unset_by_default() -> None:
    assert load_settings(argv=[], env={}).ram_range is None


@pytest.mark.parametrize(
    ("start", "end", "expected"),
    [
        ("0", "0x100000000", (0, 0x1_0000_0000)),
        ("0xffffffff", "4294967296", (0xFFFF_FFFF, 0x1_0000_0000)),
    ],
)
def test_ram_range_accepts_32_bit_boundaries(start, end, expected) -> None:
    settings = load_settings(argv=[], env={"HWBENCH_RAM_START": start, "HWBENCH_RAM_END": end})
    assert settings.ram_range == expected


@pytest.mark.parametrize(
    ("start", "end", "message"),
    [
        (None, "1", "set both"),
        ("0", None, "set both"),
        ("", "", "must be integers"),
        ("", "1", "must be integers"),
        ("0", " ", "must be integers"),
        ("garbage", "1", "must be integers"),
        ("0", "0x", "must be integers"),
        ("-1", "1", "0 <= start < end <= 0x100000000"),
        ("0", "-1", "0 <= start < end <= 0x100000000"),
        ("1", "1", "0 <= start < end <= 0x100000000"),
        ("2", "1", "0 <= start < end <= 0x100000000"),
        ("0", "0x100000001", "0 <= start < end <= 0x100000000"),
    ],
)
def test_invalid_ram_range_fails_startup(start, end, message) -> None:
    env = {
        name: value
        for name, value in (("HWBENCH_RAM_START", start), ("HWBENCH_RAM_END", end))
        if value is not None
    }
    with pytest.raises(StartupError, match=message):
        load_settings(argv=[], env=env)


@pytest.mark.parametrize("ram_range", [(-1, 1), (0, 0x1_0000_0001), (False, 1)])
def test_invalid_programmatic_ram_range_is_rejected(tmp_path, ram_range) -> None:
    with pytest.raises(StartupError, match="0 <= start < end <= 0x100000000"):
        replace(make_settings(tmp_path), ram_range=ram_range)


@pytest.mark.parametrize(
    "policy",
    [
        WritePolicy(enabled=False, capabilities=frozenset({"spi_acquire"})),
        WritePolicy(enabled=True, capabilities=frozenset({"spi_program", "spi_erase"})),
    ],
)
def test_direct_spi_acquisition_requires_its_own_capability(tmp_path, policy) -> None:
    settings = make_settings(tmp_path, policy)
    with pytest.raises(WriteNotPermittedError):
        dump_verified(
            settings=settings,
            audit_id="test-audit-id",
            output=settings.dumps_dir / "x.bin",
            detected=[],
            guard=lambda: pytest.fail("SPI acquisition reached adapter check without authorization"),
            spispeed="937.5K",
        )


def test_direct_driver_calls_are_blocked_without_capability(tmp_path) -> None:
    settings = make_settings(tmp_path)
    with pytest.raises(WriteNotPermittedError):
        serial_write(
            endpoint=SerialEndpoint.from_device(uart()),
            baudrate=115200,
            payload=b"x",
            workspace=settings.workspace,
            policy=settings.policy,
        )
    with pytest.raises(WriteNotPermittedError):
        can_adapter.send(
            endpoint=SerialEndpoint.from_device(can()),
            host_baudrate=2_000_000,
            bitrate=500_000,
            frame_mode="variable",
            silent_mode_code=1,
            frames=[],
            inter_frame_gap_ms=10,
            settings=settings,
            audit_id="test-audit-id",
        )
    with pytest.raises(WriteNotPermittedError):
        flashrom_writer.write_verified(
            settings=settings,
            detected=[ch347()],
            guard=lambda: pytest.fail("SPI program reached adapter check without authorization"),
            staged_path=settings.workspace / "x.bin",
            source_label="x.bin",
            image_sha256="0" * 64,
            chip_name="W25Q128.V",
            spispeed="937.5K",
        )
    with pytest.raises(WriteNotPermittedError):
        openocd_writer.control(
            settings,
            pid=0x55DD,
            speed_khz=1000,
            transport="swd",
            target_cfg="target/stm32f4x.cfg",
            action="halt",
        )
    with pytest.raises(WriteNotPermittedError):
        flashrom_writer.erase_verified(
            settings=settings,
            detected=[ch347()],
            guard=lambda: pytest.fail("SPI erase reached adapter check without authorization"),
            chip_name="W25Q128.V",
            pre_erase_dump_sha256="0" * 64,
            spispeed="937.5K",
        )
    with pytest.raises(WriteNotPermittedError):
        openocd_writer.write_image(
            settings,
            pid=0x55DD,
            speed_khz=1000,
            transport="swd",
            target_cfg="target/stm32f4x.cfg",
            staged_image=settings.workspace / "x.bin",
            image_sha256="0" * 64,
            start_address="0x08000000",
            target_mode="flash_program",
        )
    with pytest.raises(WriteNotPermittedError):
        openocd_reader.probe(
            settings,
            pid=0x55DD,
            speed_khz=1000,
            transport="swd",
            target_cfg="target/stm32f4x.cfg",
        )
    with pytest.raises(WriteNotPermittedError):
        openocd_reader.dump_memory(
            settings,
            pid=0x55DD,
            speed_khz=1000,
            transport="swd",
            target_cfg="target/stm32f4x.cfg",
            start_address="0x08000000",
            length_bytes=16,
            output=settings.workspace / "x.bin",
        )


def test_read_capture_is_identical_in_both_policies(
    read_only_context, write_context, monkeypatch
) -> None:
    from waveshare_bench_mcp import server as server_module
    from waveshare_bench_mcp.models import SerialCaptureResult

    calls = []

    def fake_capture(**kwargs):
        calls.append(kwargs)
        return SerialCaptureResult(
            port=kwargs["endpoint"].port,
            baudrate=kwargs["baudrate"],
            bytes_captured=0,
            raw_path="capture.bin",
            preview_log_path="capture.log",
            sha256="0" * 64,
            preview="",
            capture_truncated=False,
            preview_truncated=False,
        )

    monkeypatch.setattr(server_module, "capture", fake_capture)
    args = {"device_alias_or_port": "isolated_multibus", "duration_sec": 0.5}
    for context in (read_only_context, write_context):
        server = build_server(context=context)
        result = asyncio.run(server.call_tool("capture_serial", args))
        assert result[1]["bytes_captured"] == 0
    assert {k: v for k, v in calls[0].items() if k != "workspace"} == {
        k: v for k, v in calls[1].items() if k != "workspace"
    }
