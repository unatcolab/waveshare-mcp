from __future__ import annotations

import hashlib
import json
import shutil
import subprocess
from contextlib import ExitStack
from dataclasses import replace
from pathlib import Path

import pytest
from mcp.server.fastmcp.exceptions import ToolError

from waveshare_bench_mcp import runner
from waveshare_bench_mcp.audit import AuditLog
from waveshare_bench_mcp.drivers import discovery, flashrom_reader, flashrom_writer, openocd_reader, openocd_writer
from waveshare_bench_mcp.drivers.discovery import (
    DetectedDevices,
    DeviceSpec,
    enumerate_devices,
    load_devices,
    to_hardware_models,
)
from waveshare_bench_mcp.drivers.flashrom_reader import probe
from waveshare_bench_mcp.drivers.serial_capture import validate_baudrate
from waveshare_bench_mcp.drivers.serial_writer import encode_payload
from waveshare_bench_mcp.errors import (
    AdapterIdentityError,
    AdapterNotFoundError,
    AmbiguousAdapterError,
    DependencyMissingError,
    DeviceClassError,
    MissingVerifiedBackupError,
    StartupError,
    ToolInputError,
    VerificationError,
    WorkspaceViolation,
)
from waveshare_bench_mcp.runner import RunResult
from waveshare_bench_mcp.safety import (
    JSON_MAX_DEPTH,
    ensure_workspace,
    open_dump_directory,
    require_chip_name,
    require_tcl_safe_path,
    stage_file,
)
from waveshare_bench_mcp.server import build_server

from .conftest import DEVICES, all_caps_policy, ch347, make_settings

CHIP_SIZE = 16 * 1024
ERASE_CHIP = "SST25VF016B"


class FakeUsb:
    def __init__(self, vid: int, pid: int):
        self.idVendor = vid
        self.idProduct = pid
        self.bus = 1
        self.address = 2
        self.serial_number = "SN"


class FakePort:
    def __init__(self, vid: int, pid: int, device: str, product: str = "USB Serial"):
        self.vid = vid
        self.pid = pid
        self.device = device
        self.location = "1-2"
        self.serial_number = "SN"
        self.product = product


def test_erase_accepts_dump_from_dump_tool(tmp_path, monkeypatch) -> None:
    settings = make_settings(tmp_path, all_caps_policy())
    ensure_workspace(settings)
    erased = False
    backup_data = b"\x00" * (2048 * 1024)
    erased_data = b"\xFF" * len(backup_data)

    def fake_run(argv, **kwargs):
        nonlocal erased
        if "--flash-name" in argv:
            return RunResult(
                tuple(argv), 0, f'Found SST flash chip "{ERASE_CHIP}" (2048 kB, SPI) on ch347_spi.',
                "", False, 0.01,
            )
        if "-r" in argv:
            Path(argv[argv.index("-r") + 1]).write_bytes(erased_data if erased else backup_data)
        elif "-E" in argv:
            erased = True
        return RunResult(tuple(argv), 0, "", "", False, 0.01)

    monkeypatch.setattr("waveshare_bench_mcp.runner.run", fake_run)
    dump = flashrom_reader.dump_verified(
        settings=settings, audit_id="test-audit-id",
        output=settings.dumps_dir / "backup.bin",
        detected=DetectedDevices([ch347()], spi_pids=(0x55DB,)), guard=lambda: None, spispeed="937.5K",
    )
    result = flashrom_writer.erase_verified(
        settings=settings,
        detected=DetectedDevices([ch347()], spi_pids=(0x55DB,)),
        guard=lambda: None,
        chip_name=ERASE_CHIP,
        pre_erase_dump_sha256=dump.sha256,
        spispeed="937.5K",
    )
    assert result.erased and result.blank_verified
    assert result.backup_path == dump.output_path


def test_chip_names_with_parentheses_are_valid() -> None:
    assert require_chip_name("GD25Q64(B)") == "GD25Q64(B)"
    assert require_chip_name("W25Q128.V") == "W25Q128.V"
    with pytest.raises(ToolInputError):
        require_chip_name("../W25Q128.V")


def test_can_enumeration_has_no_usb_duplicate() -> None:
    spec = DeviceSpec(
        alias="waveshare_can_a",
        description="can",
        device_class="can",
        transport="serial",
        vid=0x1A86,
        pid=0x7523,
        usb_location="1-2",
        silent_mode_code=1,
    )
    detected = enumerate_devices(
        [spec],
        usb_enumerator=lambda: [FakeUsb(0x1A86, 0x7523)],
        serial_enumerator=lambda: [FakePort(0x1A86, 0x7523, "/dev/ttyUSB1")],
    )
    assert len(detected) == 1
    assert detected[0].serial_port == "/dev/ttyUSB1"
    assert to_hardware_models(detected)[0].pid == "0x7523"


def test_ch347_m0_product_string_fallback() -> None:
    spec = DeviceSpec(
        alias="ch347_uart",
        description="uart",
        device_class="uart",
        transport="ch347",
        vid=0x1A86,
        max_baudrate=9_000_000,
    )
    detected = enumerate_devices(
        [spec],
        usb_enumerator=lambda: [],
        serial_enumerator=lambda: [
            FakePort(0x1A86, 0x55E8, "/dev/ttyUSB2", product="WCH CH347 M0")
        ],
    )
    assert [item.serial_port for item in detected] == ["/dev/ttyUSB2"]
    assert to_hardware_models(detected)[0].pid == "0x55e8"


def test_can_without_selector_is_not_claimed() -> None:
    spec = DeviceSpec(
        alias="waveshare_can_a",
        description="can",
        device_class="can",
        transport="serial",
        vid=0x1A86,
        pid=0x7523,
        silent_mode_code=2,
    )
    detected = enumerate_devices(
        [spec],
        usb_enumerator=lambda: [],
        serial_enumerator=lambda: [FakePort(0x1A86, 0x7523, "/dev/ttyUSB1")],
    )
    assert [item.status for item in detected] == ["unconfigured"]
    assert detected[0].serial_port is None


def test_ch347_other_pid_is_configured() -> None:
    aliases = {spec.alias for spec in load_devices(DEVICES)}
    assert "ch347_other" in aliases


def test_openocd_inventory_never_uses_interface_config_or_ambient_environment(tmp_path, monkeypatch) -> None:
    (tmp_path / "openocd.cfg").write_text("error {unexpected startup script}", encoding="utf-8")
    monkeypatch.chdir(tmp_path)
    for var in ("OPENOCD_SCRIPTS", "HOME", "XDG_CONFIG_HOME", "TCLLIBPATH"):
        monkeypatch.setenv(var, str(tmp_path))
    monkeypatch.setattr(shutil, "which", lambda binary: "local/openocd" if binary == "openocd" else None)
    calls = []

    def run_openocd(argv, *, cwd, env, timeout, pass_fds, executable_fd):
        assert not list(Path(cwd).iterdir())
        assert Path(cwd) != tmp_path
        assert set(env) == {"LC_ALL", "PATH"}
        assert not pass_fds
        assert executable_fd is None
        assert argv[0] == str(tmp_path / "local" / "openocd")
        calls.append(argv[1:])
        stdout = "v0.12-test" if argv[-1] == "--version" else "HWBENCH_CH347_DRIVER_AVAILABLE"
        return RunResult(tuple(argv), 0, stdout, "", False, 0.01)

    monkeypatch.setattr(runner, "run", run_openocd)
    available, detail = discovery.tool_inventory()
    assert available.openocd and detail.openocd_ch347 and detail.openocd_version == "v0.12-test"
    assert detail.openocd_installed and not detail.flashrom_installed
    version, probe = calls
    assert version == ["--version"]
    flag, config = probe
    assert flag == "-c"
    commands = config.splitlines()
    assert commands[0] == "noinit"
    assert "adapter driver ch347" in commands
    assert "adapter usb vid_pid 0x1a86 0x55dd" in commands
    assert "command mode adapter usb vid_pid" in config
    assert "source " not in config and "init" not in commands


def test_openocd_scripts_falls_back_only_when_override_is_absent(tmp_path, monkeypatch) -> None:
    scripts = tmp_path / "scripts"
    scripts.mkdir()
    default = "/usr/share/openocd/scripts"
    default_probes = []

    def path(value: str) -> Path:
        if value == default:
            default_probes.append(value)
            return scripts
        return Path(value)

    monkeypatch.setattr(discovery, "Path", path)
    monkeypatch.delenv("OPENOCD_SCRIPTS", raising=False)
    assert discovery.openocd_scripts_dir() == scripts.resolve()
    assert default_probes == [default]

    monkeypatch.setenv("OPENOCD_SCRIPTS", "")
    with pytest.raises(DependencyMissingError, match="OPENOCD_SCRIPTS must name an absolute scripts directory"):
        discovery.openocd_scripts_dir()
    assert default_probes == [default]


def test_openocd_target_lookup_rejects_relative_root_and_escaping_symlink(tmp_path, monkeypatch) -> None:
    monkeypatch.chdir(tmp_path)
    scripts = tmp_path / "scripts"
    target = scripts / "target"
    target.mkdir(parents=True)
    cfg = target / "nrf52.cfg"
    elsewhere = tmp_path / "outside.cfg"
    elsewhere.touch()
    cfg.symlink_to(elsewhere)
    monkeypatch.setenv("OPENOCD_SCRIPTS", "scripts")
    with pytest.raises(DependencyMissingError, match="absolute scripts directory"):
        discovery.target_cfg_path("target/nrf52.cfg")
    monkeypatch.setenv("OPENOCD_SCRIPTS", str(scripts))
    with pytest.raises(DeviceClassError, match="not an installed OpenOCD target script"):
        discovery.target_cfg_path("target/nrf52.cfg")
    cfg.unlink()
    cfg.touch()
    assert discovery.target_cfg_path("target/nrf52.cfg") == cfg


@pytest.mark.parametrize("statement", [
    "source [find dep.tcl]", "script dep.tcl", "source dep.tcl", "source [ocd_find dep.tcl]",
])
def test_openocd_dependency_resolution_stays_in_selected_tree(tmp_path, statement) -> None:
    tclsh = shutil.which("tclsh")
    if tclsh is None:
        pytest.skip("tclsh is needed to exercise generated OpenOCD script lookup")
    scripts = tmp_path / "scripts"
    target = scripts / "target"
    target.mkdir(parents=True)
    profile = target / "nrf52.cfg"
    profile.write_text(f"{statement}\nputs loaded\n", encoding="utf-8")
    (tmp_path / "dep.tcl").write_text("puts {wrong tree}\n", encoding="utf-8")
    config = openocd_reader.config_text(
        scripts=scripts, pid=0x55DD, speed_khz=1000, transport="swd", target_cfg="target/nrf52.cfg",
    )
    prelude = """
set ::hwbench_config_rejected refused
proc noinit {} {}
proc command {sub args} {expr {$args eq "ch347 vid_pid" ? "unknown" : "config"}}
proc adapter {op args} {
    if {$op eq "name"} {return ch347}
    if {$op eq "speed"} {return {adapter speed: 1000 kHz}}
}
foreach name {gdb telnet tcl} {proc $name args {return disabled}}
proc target args {return {}}
proc transport args {return swd}
proc echo {s} {puts stderr $s}
proc ocd_find {name} {return [file join [pwd] $name]}
proc find {name} {return [ocd_find $name]}
proc script {name} {uplevel #0 [list source [find $name]]}
"""
    backend = tmp_path / "openocd.tcl"
    backend.write_text(prelude + config, encoding="utf-8")
    command = [tclsh, str(backend)]
    missing = subprocess.run(command, cwd=tmp_path, capture_output=True, text=True, timeout=5, check=False)
    assert missing.returncode != 0
    assert "wrong tree" not in missing.stdout
    (scripts / "dep.tcl").write_text("puts {selected tree}\n", encoding="utf-8")
    correct = subprocess.run(command, cwd=tmp_path, capture_output=True, text=True, timeout=5, check=True)
    assert correct.stdout.splitlines() == ["selected tree", "loaded"]


def test_openocd_config_pins_serial() -> None:
    text = openocd_reader.config_text(
        pid=0x55DD,
        speed_khz=1000,
        transport="swd",
        target_cfg=None,
        serial_number="CH347-1",
    )
    assert "adapter serial {CH347-1}" in text


@pytest.mark.parametrize("address", ["0x20000000\n", "0x20000000; shutdown", "0x100000000", "-1"])
def test_openocd_dump_driver_rejects_invalid_address_before_hardware(tmp_path, monkeypatch, address) -> None:
    monkeypatch.setattr(openocd_reader, "execute", lambda *a, **kw: pytest.fail("unexpected hardware call"))
    with pytest.raises(VerificationError, match="address"):
        openocd_reader.dump_memory(
            make_settings(tmp_path, all_caps_policy()), pid=0x55DD, speed_khz=1000,
            transport="swd", target_cfg="target/nrf52.cfg", usb_location="1-2",
            start_address=address, length_bytes=4, output=tmp_path / "output.bin",
        )


def test_stage_file_enforces_max_bytes(tmp_path) -> None:
    settings = make_settings(tmp_path)
    ensure_workspace(settings)
    source = settings.workspace / "big.bin"
    source.write_bytes(b"12345")
    with pytest.raises(ToolInputError):
        stage_file(settings, "big.bin", max_bytes=4)


def test_serial_payload_and_baud_validation() -> None:
    with pytest.raises(ToolInputError):
        encode_payload("", "hex", False)
    with pytest.raises(ToolInputError):
        validate_baudrate(3_000_000, 921600)
    with pytest.raises(ToolInputError):
        validate_baudrate(12345, 921600)


async def test_serial_rejects_oversized_hex_text_before_discovery(write_context, monkeypatch) -> None:
    # The byte payload is tiny; the encoded input itself is too large.
    payload = "aa" + " " * 12_288
    with pytest.raises(ToolInputError, match="payload text exceeds"):
        encode_payload(payload, "hex", False)

    def unexpected_discovery():
        pytest.fail("oversized payloads must not reach device discovery")

    monkeypatch.setattr(write_context, "detected", unexpected_discovery)
    with pytest.raises(ToolError, match="string_too_long"):
        await build_server(context=write_context).call_tool(
            "write_serial",
            {"device_alias_or_port": "isolated_multibus", "baudrate": 115200, "encoding": "hex", "payload": payload},
        )


@pytest.mark.parametrize("latched", [False, True])
async def test_serial_validates_payload_after_audit_admission_but_before_discovery(
    write_context, monkeypatch, latched,
) -> None:
    def unexpected_discovery():
        pytest.fail("malformed payload must not reach device discovery")

    monkeypatch.setattr(write_context, "detected", unexpected_discovery)
    if latched:
        write_context.audit.latch("test admission refusal")
    expected_error = "indeterminate_audit:" if latched else "tool_input_error: hex payload"

    with pytest.raises(ToolError, match=expected_error):
        await build_server(context=write_context).call_tool(
            "write_serial",
            {"device_alias_or_port": "isolated_multibus", "baudrate": 115200, "encoding": "hex", "payload": "0g"},
        )


def test_tcl_metacharacters_are_rejected() -> None:
    with pytest.raises(ToolInputError):
        require_tcl_safe_path("/tmp/a{b}.bin")
    with pytest.raises(ToolInputError):
        require_tcl_safe_path("/tmp/a$b.bin")


def test_timed_out_probe_never_succeeds(tmp_path, monkeypatch) -> None:
    monkeypatch.setattr(
        "waveshare_bench_mcp.runner.run",
        lambda argv, **kw: RunResult(
            tuple(argv), 0, 'Found Winbond flash chip "W25Q128.V" (16384 kB, SPI)', "", True, 30
        ),
    )
    with pytest.raises(VerificationError, match="timed out"):
        probe(spispeed="1.875M", detected=DetectedDevices([ch347()], spi_pids=(0x55DB,)), guard=lambda: None)


def test_corrupt_audit_record_fails_closed(tmp_path) -> None:
    settings = make_settings(tmp_path)
    audit = AuditLog(settings)
    audit.started(
        tool="write_serial",
        capability="serial_tx",
        target={},
        invocations=[],
        input_sha256=None,
    )
    audit.close()
    path = settings.audit_dir / "write_audit.jsonl"
    with path.open("a", encoding="utf-8") as handle:
        handle.write("{not json}\n")
    with pytest.raises(StartupError, match="corrupted"):
        AuditLog(settings)


def test_jtag_dump_in_read_only_is_gated_before_adapter(read_only_context) -> None:
    from mcp.server.fastmcp.exceptions import ToolError

    server = build_server(context=read_only_context)
    with pytest.raises(ToolError, match="write_not_permitted"):
        import asyncio

        asyncio.run(
            server.call_tool(
                "jtag_probe_and_dump",
                {
                    "mode": "dump_memory",
                    "target_cfg": "target/stm32f4x.cfg",
                    "start_address": "0x08000000",
                    "length_bytes": 16,
                    "output_filename": "dump.bin",
                },
            )
        )


def test_can_parser_rejects_impossible_ids_and_discriminants() -> None:
    from waveshare_bench_mcp.drivers.waveshare_can_a import (
        Fixed20Parser,
        VariableParser,
        checksum,
    )

    frames = VariableParser().feed(bytes.fromhex("AA C2 AA C0 01 00 55"))
    assert [frame.arbitration_id for frame in frames] == [0x0001]

    packet = bytearray.fromhex("AA 55 01 03 01 23 01 00 00 00 00 00 00 00 00 00 00 00 00 00")
    packet[19] = checksum(bytes(packet[:19]))
    assert Fixed20Parser().feed(bytes(packet)) == []


def test_audit_replay_rejects_valid_json_without_ids(tmp_path) -> None:
    settings = make_settings(tmp_path)
    audit = AuditLog(settings)
    audit.started(
        tool="write_serial",
        capability="serial_tx",
        target={},
        invocations=[],
        input_sha256=None,
    )
    audit.close()
    path = settings.audit_dir / "write_audit.jsonl"
    with path.open("a", encoding="utf-8") as handle:
        handle.write('{"phase": "latched"}\n')
    with pytest.raises(StartupError, match="corrupted"):
        AuditLog(settings)



def test_workspace_dump_path_rejects_symlink_into_audit(tmp_path) -> None:
    settings = make_settings(tmp_path)
    ensure_workspace(settings)
    settings.audit_dir.mkdir(parents=True)
    audit_path = settings.audit_dir / "write_audit.jsonl"
    audit_path.write_text("audit\n")
    link = settings.dumps_dir / "x.bin"
    link.symlink_to(audit_path)
    with open_dump_directory(settings) as dumps, pytest.raises(WorkspaceViolation, match="already exists"):
        flashrom_reader.require_unused_dump_path(dumps, link)
    assert audit_path.read_text() == "audit\n"


def test_find_backup_rejects_non_object_and_unbound_sidecar(tmp_path) -> None:
    settings = make_settings(tmp_path)
    ensure_workspace(settings)
    target = settings.dumps_dir / "a.bin"
    target.write_bytes(b"\x00" * CHIP_SIZE)
    target.chmod(0o600)
    digest = hashlib.sha256(target.read_bytes()).hexdigest()
    sidecar = flashrom_reader.verification_record_path(target)
    sidecar.write_text("[]", encoding="utf-8")
    sidecar.chmod(0o600)
    with open_dump_directory(settings) as dumps, ExitStack() as lifetime, pytest.raises(MissingVerifiedBackupError):
        flashrom_writer._find_backup(dumps, digest, ERASE_CHIP, CHIP_SIZE, lifetime)

    other = settings.dumps_dir / "b.bin"
    other.write_bytes(target.read_bytes())
    other.chmod(0o600)
    record = {
        "tool": "dump_spi_flash_verified",
        "path": str(other),
        "sha256": digest,
        "size_bytes": CHIP_SIZE,
        "chip_name": ERASE_CHIP,
    }
    sidecar.write_text(json.dumps(record), encoding="utf-8")
    with open_dump_directory(settings) as dumps, ExitStack() as lifetime, pytest.raises(MissingVerifiedBackupError):
        flashrom_writer._find_backup(dumps, digest, ERASE_CHIP, CHIP_SIZE, lifetime)


@pytest.mark.parametrize("bad_sidecar", ["oversized", "deeply_nested"])
def test_find_backup_skips_corrupt_sidecar_and_finds_verified_backup(tmp_path, bad_sidecar) -> None:
    settings = make_settings(tmp_path)
    settings.dumps_dir.mkdir(parents=True, mode=0o700)
    settings.workspace.chmod(0o700)
    data = b"\x00" * CHIP_SIZE
    digest = hashlib.sha256(data).hexdigest()
    record = {
        "tool": "dump_spi_flash_verified", "sha256": digest, "size_bytes": CHIP_SIZE, "chip_name": ERASE_CHIP,
    }
    suspect = settings.dumps_dir / "a.bin"
    suspect.write_bytes(data)
    suspect.chmod(0o600)
    suspect_record = json.dumps({**record, "path": str(suspect)})
    if bad_sidecar == "oversized":
        suspect_record += " " * (16 * 1024)
    else:
        nested = "[" * JSON_MAX_DEPTH + "null" + "]" * JSON_MAX_DEPTH
        suspect_record = f'{{"nested": {nested}, {suspect_record[1:]}'
    suspect_sidecar = flashrom_reader.verification_record_path(suspect)
    suspect_sidecar.write_text(suspect_record, encoding="utf-8")
    suspect_sidecar.chmod(0o600)
    with open_dump_directory(settings) as dumps, ExitStack() as lifetime, pytest.raises(MissingVerifiedBackupError):
        flashrom_writer._find_backup(dumps, digest, ERASE_CHIP, CHIP_SIZE, lifetime)

    verified = settings.dumps_dir / "b.bin"
    verified.write_bytes(data)
    verified.chmod(0o600)
    verified_sidecar = flashrom_reader.verification_record_path(verified)
    verified_sidecar.write_text(json.dumps({**record, "path": str(verified)}), encoding="utf-8")
    verified_sidecar.chmod(0o600)

    with open_dump_directory(settings) as dumps, ExitStack() as lifetime:
        receipt = flashrom_writer._find_backup(dumps, digest, ERASE_CHIP, CHIP_SIZE, lifetime)
        assert receipt.path == verified


def test_flash_program_unaligned_length_does_not_launch_openocd(tmp_path, monkeypatch, staged_artifact) -> None:
    settings = make_settings(tmp_path, all_caps_policy())
    ensure_workspace(settings)
    image = settings.workspace / "image.bin"
    image.write_bytes(b"\x01" * 5)
    staged, digest = staged_artifact(settings, image)
    monkeypatch.setattr(openocd_writer, "execute", lambda *a, **kw: pytest.fail("unexpected hardware call"))
    with pytest.raises(VerificationError, match="4-byte aligned"):
        openocd_writer.write_image(
            settings, pid=0x55DD, speed_khz=1000, transport="swd",
            target_cfg="target/nrf52.cfg", usb_location="1-2", staged_image=staged,
            image_sha256=digest, start_address="0x00", target_mode="flash_program", reset_after=True,
        )


def test_can_selection_ignores_unconfigured_other_spec(tmp_path) -> None:
    from waveshare_bench_mcp.drivers.discovery import DetectedDevice
    from waveshare_bench_mcp.server import BenchContext, _can_device

    settings = make_settings(tmp_path)
    unconfigured = DeviceSpec(
        alias="can_other",
        description="unconfigured",
        device_class="can",
        transport="serial",
        vid=0x1A86,
        pid=0x7523,
    )
    configured = DeviceSpec(
        alias="waveshare_can_a",
        description="configured",
        device_class="can",
        transport="serial",
        vid=0x1A86,
        pid=0x7523,
        usb_location="1-4",
        silent_mode_code=2,
    )
    item = DetectedDevice(
        spec=configured,
        serial_port="/dev/ttyUSB1",
        usb_location="1-4",
    )
    ctx = BenchContext(
        settings=settings,
        specs=[unconfigured, configured],
        audit=None,  # type: ignore[arg-type]
        detected_override=[item],
    )
    assert _can_device(ctx, "/dev/ttyUSB1") is item
    assert _can_device(ctx, "waveshare_can_a") is item
    duplicate = DetectedDevice(
        spec=configured,
        serial_port="/dev/ttyUSB1",
        usb_location="1-5",
    )
    ctx.detected_override = [item, duplicate]
    with pytest.raises(AmbiguousAdapterError):
        _can_device(ctx, "/dev/ttyUSB1")


@pytest.mark.parametrize("selector", ["waveshare_can_a", "waveshare_can_a#0", "/dev/ttyUSB1"])
async def test_listen_rejects_duplicate_commissioned_can_serial(
    read_only_context, monkeypatch, selector,
) -> None:
    ctx = read_only_context
    ctx.detected_override = None
    ctx.specs = [
        DeviceSpec(
            alias="waveshare_can_a", description="CAN", device_class="can", transport="serial",
            vid=0x1A86, pid=0x7523, serial_number="SN", silent_mode_code=1,
            serial_port="/dev/ttyUSB1" if selector == "/dev/ttyUSB1" else None,
        ),
    ]
    first = FakePort(0x1A86, 0x7523, "/dev/ttyUSB1")
    second = FakePort(0x1A86, 0x7523, "/dev/ttyUSB2")
    second.location = "1-4"
    scans = iter([[first, second]] if selector.endswith("#0") else [[first], [first, second]])
    monkeypatch.setattr(discovery, "_default_serial_enumerator", lambda _specs: next(scans))
    monkeypatch.setattr(discovery, "_default_usb_enumerator", list)

    def unexpected_capture(**kwargs):
        pytest.fail("an ambiguous commissioned adapter must not open")

    monkeypatch.setattr("waveshare_bench_mcp.server.can_adapter.capture", unexpected_capture)
    with pytest.raises(ToolError, match="ambiguous_adapter"):
        await build_server(context=ctx).call_tool("listen_can", {"device_alias_or_port": selector})


@pytest.mark.parametrize("selector", ["by_serial", "by_location", "/dev/ttyUSB1"])
async def test_listen_rejects_overlapping_can_commissioning(read_only_context, monkeypatch, selector) -> None:
    ctx = read_only_context
    ctx.detected_override = None
    can_spec = dict(description="CAN", device_class="can", transport="serial", vid=0x1A86, pid=0x7523)
    ctx.specs = [
        DeviceSpec(alias="by_serial", serial_number="SN", silent_mode_code=1, **can_spec),
        DeviceSpec(alias="by_location", usb_location="1-2", silent_mode_code=2, **can_spec),
    ]
    monkeypatch.setattr(discovery, "_default_usb_enumerator", list)
    monkeypatch.setattr(
        discovery, "_default_serial_enumerator", lambda _specs: [FakePort(0x1A86, 0x7523, "/dev/ttyUSB1")],
    )

    def unexpected_capture(**kwargs):
        pytest.fail("conflicting CAN commissions must not open the tty")

    monkeypatch.setattr("waveshare_bench_mcp.server.can_adapter.capture", unexpected_capture)
    with pytest.raises(ToolError, match="ambiguous_adapter"):
        await build_server(context=ctx).call_tool("listen_can", {"device_alias_or_port": selector})


@pytest.mark.parametrize("value", [True, "10", 10.0])
async def test_listen_can_rejects_coerced_preview_limits_before_discovery(
    read_only_context, monkeypatch, value,
) -> None:
    def unexpected_operation(*args, **kwargs):
        pytest.fail("invalid preview limits must not reach discovery or the capture driver")

    monkeypatch.setattr(read_only_context, "detected", unexpected_operation)
    monkeypatch.setattr("waveshare_bench_mcp.server.can_adapter.capture", unexpected_operation)
    with pytest.raises(ToolError, match=r"(?s)max_preview_frames.*int_type"):
        await build_server(context=read_only_context).call_tool("listen_can", {"max_preview_frames": value})


@pytest.mark.parametrize(("field", "value", "error_type"), [
    ("extended", "true", "bool_type"),
    ("extended", 1, "bool_type"),
    ("rtr", "true", "bool_type"),
    ("rtr", 1, "bool_type"),
    ("inter_frame_gap_ms", True, "int_type"),
    ("inter_frame_gap_ms", "10", "int_type"),
    ("inter_frame_gap_ms", 10.0, "int_type"),
])
async def test_send_can_rejects_coerced_inputs_before_discovery(
    write_context, monkeypatch, field, value, error_type,
) -> None:
    write_context.settings = replace(write_context.settings, allow_unconfirmed_can_tx=True)
    frame = {"id": "123"}
    arguments = {"can_bitrate": 500_000, "frames": [frame]}
    if field == "inter_frame_gap_ms":
        arguments[field] = value
        location = field
    else:
        frame[field] = value
        location = rf"frames\.0\.{field}"

    def unexpected_operation(*args, **kwargs):
        pytest.fail("invalid CAN inputs must not reach discovery or the transmit driver")

    monkeypatch.setattr(write_context, "detected", unexpected_operation)
    monkeypatch.setattr("waveshare_bench_mcp.server.can_adapter.send", unexpected_operation)
    with pytest.raises(ToolError, match=rf"(?s){location}.*{error_type}"):
        await build_server(context=write_context).call_tool("send_can_frames", arguments)

    assert not write_context.audit.path.read_bytes()


def test_can_unconfigured_dev_keeps_identity_error(tmp_path) -> None:
    from waveshare_bench_mcp.drivers.discovery import DetectedDevice, DeviceSpec
    from waveshare_bench_mcp.server import BenchContext, _can_device

    settings = make_settings(tmp_path)
    unconfigured = DeviceSpec(
        alias="waveshare_can_a",
        description="unconfigured",
        device_class="can",
        transport="serial",
        vid=0x1A86,
        pid=0x7523,
    )
    detected = DetectedDevice(spec=unconfigured, status="unconfigured")
    ctx = BenchContext(
        settings=settings,
        specs=[unconfigured],
        audit=None,  # type: ignore[arg-type]
        detected_override=[detected],
    )
    with pytest.raises(AdapterIdentityError):
        _can_device(ctx, "/dev/ttyUSB1")

    configured = DeviceSpec(
        alias="waveshare_can_a",
        description="configured",
        device_class="can",
        transport="serial",
        vid=0x1A86,
        pid=0x7523,
        usb_location="1-4",
        silent_mode_code=1,
    )
    ctx = BenchContext(
        settings=settings,
        specs=[configured],
        audit=None,  # type: ignore[arg-type]
        detected_override=[DetectedDevice(spec=configured, serial_port="/dev/ttyUSB9", usb_location="1-4")],
    )
    with pytest.raises(AdapterNotFoundError):
        _can_device(ctx, "/dev/ttyUSB1")


def test_flash_program_connection_failure_is_not_retried(tmp_path, monkeypatch, staged_artifact) -> None:
    settings = make_settings(tmp_path, all_caps_policy())
    ensure_workspace(settings)
    image = settings.workspace / "image.bin"
    image.write_bytes(b"\x00" * 16)
    staged, digest = staged_artifact(settings, image)
    calls = []
    executable = tmp_path / "openocd"
    executable.touch()
    request = dict(
        pid=0x55DD, speed_khz=1000, transport="swd", target_cfg="target/nrf52.cfg", usb_location="1-2",
    )

    def fail_session(*args, **kwargs):
        calls.append(kwargs["commands"])
        argv = ("openocd",)
        result = RunResult(argv, 1, "", "connection lost", False, 0.01)
        return openocd_reader.OpenOcdExecution(result, argv, "")

    monkeypatch.setattr(openocd_writer, "execute", fail_session)
    with pytest.raises(VerificationError, match="connection lost"):
        openocd_writer.write_image(
            settings,
            **request,
            staged_image=staged,
            image_sha256=digest,
            start_address="0x00000000",
            target_mode="flash_program",
            qualified=openocd_reader.QualifiedOpenOcd(
                executable=str(executable), config_text="", executable_stat=executable.stat(),
                request=openocd_reader.OpenOcdRequest(**request, nrf_flash=True),
            ),
        )
    assert len(calls) == 1
    assert "reset init" not in calls[0]
