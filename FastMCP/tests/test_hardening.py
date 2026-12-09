from __future__ import annotations

import re
import shutil
import subprocess
import sys
import time
from dataclasses import replace
from pathlib import Path

import pytest

from waveshare_bench_mcp import runner
from waveshare_bench_mcp.drivers import can_adapter, flashrom_reader, openocd_reader, openocd_writer, serial_capture
from waveshare_bench_mcp.drivers.serial_endpoint import SerialEndpoint
from waveshare_bench_mcp.drivers.waveshare_can_a import CanFrame
from waveshare_bench_mcp.errors import (
    AdapterIdentityError,
    CanProtocolError,
    IndeterminateHardwareError,
    TargetIdentityMismatchError,
    ToolInputError,
    VerificationError,
)
from waveshare_bench_mcp.models import SpiProbeResult
from waveshare_bench_mcp.runner import RunResult
from waveshare_bench_mcp.safety import require_binary_image, stage_file
from waveshare_bench_mcp.settings import CAPABILITIES, Settings, WritePolicy

from .conftest import can, make_settings, spi_census, uart


class FakeSerial:
    def __init__(self, port=None, baud=None, **kwargs):
        self.out_waiting = 0
        self.writes: list[bytes] = []
        self.closed = False
        self.reads = [b""]

    def read(self, size: int) -> bytes:
        return self.reads.pop(0) if self.reads else b""

    def write(self, data: bytes) -> int:
        self.writes.append(data)
        return len(data)

    def close(self) -> None:
        self.closed = True


def test_descendant_holding_pipes_is_killed() -> None:
    code = (
        "import subprocess,sys,time;"
        "subprocess.Popen([sys.executable,'-c','import time; time.sleep(30)']);"
        "time.sleep(30)"
    )
    started = time.monotonic()
    result = runner.run([sys.executable, "-c", code], timeout=0.4)
    assert result.timed_out
    assert time.monotonic() - started < 10


def test_can_capture_refuses_when_silent_setup_does_not_drain(tmp_path, monkeypatch) -> None:
    settings = make_settings(tmp_path)
    settings.workspace.mkdir(parents=True)
    monkeypatch.setattr(can_adapter, "drain", lambda *args, **kwargs: False)
    monkeypatch.setattr(can_adapter, "open_port", FakeSerial)
    with pytest.raises(CanProtocolError, match="did not drain"):
        can_adapter.capture(
            endpoint=SerialEndpoint.from_device(can()),
            host_baudrate=2_000_000,
            bitrate=500_000,
            frame_mode="variable",
            silent_mode_code=1,
            duration_sec=0.1,
            workspace=settings.workspace,
            max_preview_frames=10,
        )


def test_can_send_refuses_when_normal_setup_does_not_drain(tmp_path, monkeypatch) -> None:
    settings = replace(
        make_settings(tmp_path, WritePolicy(enabled=True, capabilities=frozenset({"can_tx"}))),
        allow_unconfirmed_can_tx=True,
    )
    settings.workspace.mkdir(mode=0o700, parents=True)
    fake = FakeSerial()
    monkeypatch.setattr(can_adapter, "drain", lambda *args, **kwargs: False)
    monkeypatch.setattr(can_adapter, "open_port", lambda *args, **kwargs: fake)
    with pytest.raises(CanProtocolError, match="silent-mode restore also failed"):
        can_adapter.send(
            endpoint=SerialEndpoint.from_device(can()),
            host_baudrate=2_000_000,
            bitrate=500_000,
            frame_mode="variable",
            silent_mode_code=2,
            frames=[CanFrame(arbitration_id=0x123, extended=False, rtr=False, data=b"\x00")],
            inter_frame_gap_ms=1,
            settings=settings,
            audit_id="test-audit-id",
        )
    assert all(len(write) == 20 for write in fake.writes)
    assert [write[13] for write in fake.writes] == [0, 2]


def test_serial_disconnect_is_an_error_not_empty_capture(tmp_path, monkeypatch) -> None:
    settings = make_settings(tmp_path)
    settings.workspace.mkdir(parents=True)

    class Disconnect(FakeSerial):
        def read(self, size: int) -> bytes:
            raise OSError("device unplugged")

    monkeypatch.setattr(serial_capture, "open_port", Disconnect)
    with pytest.raises(ToolInputError, match="unplugged"):
        serial_capture.capture(
            endpoint=SerialEndpoint.from_device(uart()),
            baudrate=115200,
            duration_sec=0.5,
            workspace=settings.workspace,
        )


def test_binary_image_guard_rejects_autodetected_formats(tmp_path, staged_artifact) -> None:
    settings = make_settings(tmp_path)
    settings.workspace.mkdir(mode=0o700)
    for payload in (b"\x7fELF\x01\x01\x01", b":10000000", b"S0060000"):
        path = settings.workspace / "image.bin"
        path.write_bytes(payload)
        staged, _ = staged_artifact(settings, path)
        with pytest.raises(ToolInputError):
            require_binary_image(staged)
    ok = settings.workspace / "ok.bin"
    ok.write_bytes(b"\x00\x01\x02\x03")
    staged, _ = staged_artifact(settings, ok)
    require_binary_image(staged)


def _settings(tmp_path) -> Settings:
    settings = make_settings(tmp_path, WritePolicy(enabled=True, capabilities=frozenset(CAPABILITIES)))
    return settings.__class__(
        workspace=settings.workspace,
        devices_path=settings.devices_path,
        policy=settings.policy,
        ram_range=(0x20000000, 0x20020000),
    )


_FAKE_JTAG_TCL = """
set part 0x52832
set geometry {4096 128}
set flash_kib 512
set bank_name nrf52.flash
set bank_driver nrf5
set bank_base 0x00000000
set bank_size 0
set probed_bank_size 0x80000
set bank_target nrf52.cpu
set extra_banks {}
set missing_bank_field {}
set target_names nrf52.cpu
set target_current nrf52.cpu
array set target_state {nrf52.cpu running other.cpu running}
set work_area 16384
set work_area_reads 0
set protect_0 0
set protect_1 0
set id_read_count 0
set device_id {0xfedcba98 0x76543210}
set device_change_at 999
set corrupt_offset -1
proc target {operation} {
    switch -- $operation {
        names {return $::target_names}
        current {
            if {[info exists ::on_target_current]} {uplevel #0 $::on_target_current}
            return $::target_current
        }
        default {error "unexpected target operation: $operation"}
    }
}
proc targets {args} {
    if {![llength $args]} {return $::target_names}
    if {[llength $args] != 1 || [lindex $args 0] ni $::target_names} {
        error "unexpected target selection: $args"
    }
    set ::target_current [lindex $args 0]
}
proc nrf52.cpu {operation {key ""} args} {
    if {$operation eq "curstate"} {return $::target_state(nrf52.cpu)}
    if {$key ne "-work-area-size"} {error "unexpected target option: $key"}
    if {$operation eq "configure"} {
        puts "work area [lindex $args 0]"
        set ::work_area [lindex $args 0]
    } elseif {$operation eq "cget"} {
        puts "work area cget $::work_area"
        if {[info exists ::power_loss_at_work_area] && [incr ::work_area_reads] == $::power_loss_at_work_area} {
            power_dropout
        }
    } else {
        error "unexpected target operation: $operation"
    }
    return $::work_area
}
proc other.cpu {operation} {
    if {$operation ne "curstate"} {error "unexpected target operation: $operation"}
    return $::target_state(other.cpu)
}
proc init {} {
    puts init
    if {[info exists ::override_work_area]} {set ::work_area $::override_work_area}
    if {[info exists ::on_init]} {uplevel #0 $::on_init}
}
proc halt {} {
    puts halt
    set ::target_state($::target_current) halted
    if {[info exists ::on_halt]} {uplevel #0 $::on_halt}
}
proc resume {} {
    puts resume
    set ::target_state($::target_current) running
}
proc read_memory {address width count} {
    puts "read $address"
    if {$width != 32} {error "unexpected read width: $width"}
    switch -- $address {
        0x10000010 {return $::geometry}
        0x10000100 {return $::part}
        0x10000110 {return $::flash_kib}
        0x10000060 {
            if {[incr ::id_read_count] >= $::device_change_at} {return {0x76543210 0xfedcba98}}
            return $::device_id
        }
        0x40000600 {return $::protect_0}
        0x40000604 {return $::protect_1}
        default {error "unexpected read address: $address"}
    }
}
proc flash {operation args} {
    switch -- $operation {
        list {
            puts "flash list"
            if {[info exists ::bank_list_error]} {error $::bank_list_error}
            set main [list name $::bank_name driver $::bank_driver target $::bank_target \
                base $::bank_base size $::bank_size]
            if {$::missing_bank_field ne ""} {dict unset main $::missing_bank_field}
            return [list $main \
                {name nrf52.uicr driver nrf5 target nrf52.cpu base 0x10001000 size 0} {*}$::extra_banks]
        }
        banks {
            puts "flash banks"
            return {#0 : nrf52.flash (nrf5) at 0x00000000, size 0x00080000, buswidth 1, chipwidth 1}
        }
        probe {
            puts "$operation $args"
            set ::bank_size $::probed_bank_size
            if {[info exists ::on_probe]} {uplevel #0 $::on_probe}
        }
        erase_sector {
            puts "$operation $args"
            if {[info exists ::on_erase]} {uplevel #0 $::on_erase}
        }
        write_bank {
            puts "$operation [lindex $args 0] [lindex $args 2]"
            set ::image [lindex $args 1]
        }
        default {error "unexpected flash operation: $operation"}
    }
}
proc load_image {path address format} {
    puts "load $address $format"
    set ::image $path
    if {[info exists ::on_load]} {uplevel #0 $::on_load}
}
proc dump_image {path address size} {
    puts "dump $address $size"
    set source [open $::image rb]
    set output [open $path wb]
    fcopy $source $output
    close $source
    if {$::corrupt_offset >= 0} {
        seek $output $::corrupt_offset
        puts -nonewline $output [binary format c 42]
    }
    close $output
    if {[info exists ::on_dump]} {uplevel #0 $::on_dump}
}
proc reset {action} {
    if {[info exists ::on_reset_dispatch]} {uplevel #0 $::on_reset_dispatch}
    ocd_process_reset $action
}
proc ocd_process_reset {action} {
    puts "reset $action"
    srst_asserted
    srst_deasserted
    set ::target_state($::target_current) [expr {$action eq "halt" ? "halted" : "running"}]
}
proc echo {value} {puts $value}
proc shutdown {} {
    if {[info exists ::on_shutdown]} {uplevel #0 $::on_shutdown}
}
"""


def _tcl_jtag_target(tmp_path, monkeypatch, overrides=""):
    # Tcl executes the real generated guards and host-side binary comparison;
    # emulate only the OpenOCD commands that would touch a physical target.
    tclsh = shutil.which("tclsh")
    if tclsh is None:
        pytest.skip("tclsh is needed to exercise generated OpenOCD command flow")
    runs = []

    def run(args, *, pass_fds, **kwargs):
        _, rejection_marker, _, config_path, _, commands = args
        script = tmp_path / "backend.tcl"
        script.write_text(
            "\n".join((_FAKE_JTAG_TCL, overrides, rejection_marker, Path(config_path).read_text(), commands)),
            encoding="utf-8",
        )
        argv = (tclsh, str(script))
        proc = subprocess.run(argv, capture_output=True, text=True, timeout=5, check=False, pass_fds=pass_fds)
        runs.append([
            line for line in proc.stdout.splitlines() if not line.startswith("HWBENCH_OPENOCD_")
        ])
        return RunResult(argv, proc.returncode, proc.stdout, proc.stderr, False, 0.01)

    monkeypatch.setattr(openocd_reader, "run_openocd", run)
    return runs


def _jtag_request(tmp_path, *, nrf_flash=False):
    executable = tmp_path / "openocd"
    executable.touch()
    request = dict(pid=0x55DD, speed_khz=1000, transport="swd", target_cfg="target/nrf52.cfg", usb_location="1-2")
    return dict(
        **request,
        qualified=openocd_reader.QualifiedOpenOcd(
            executable=str(executable), config_text="", executable_stat=executable.stat(),
            request=openocd_reader.OpenOcdRequest(**request, nrf_flash=nrf_flash),
        ),
    )


def _write_jtag(tmp_path, *, payload=b"\x00\xff\r\n\x80\xc3\xa9\x00", **overrides):
    settings = _settings(tmp_path)
    settings.workspace.mkdir(mode=0o700, exist_ok=True)
    image = settings.workspace / "image.bin"
    image.write_bytes(payload)
    staged, digest = stage_file(settings, str(image), max_bytes=len(payload))
    args = dict(
        staged_image=staged, image_sha256=digest,
        start_address="0x1FFFC", target_mode="flash_program",
    )
    request = _jtag_request(tmp_path, nrf_flash=overrides.get("target_mode", "flash_program") == "flash_program")
    with staged:
        return openocd_writer.write_image(settings, **(request | args | overrides))


def _control_jtag(tmp_path, action):
    settings = _settings(tmp_path)
    settings.workspace.mkdir(mode=0o700, exist_ok=True)
    return openocd_writer.control(settings, action=action, **_jtag_request(tmp_path))


@pytest.mark.parametrize("event", ["power_restore", "srst_asserted"])
@pytest.mark.parametrize(("mode", "address", "expected"), [
    ("flash_program", "0x0", ["work area 0", "init"]),
    ("ram_download", "0x20000000", ["init"]),
])
def test_jtag_program_refuses_startup_transition(tmp_path, monkeypatch, mode, address, expected, event) -> None:
    runs = _tcl_jtag_target(tmp_path, monkeypatch, f"set on_init {{{event}}}")
    with pytest.raises(IndeterminateHardwareError, match="power or reset transition"):
        _write_jtag(tmp_path, start_address=address, target_mode=mode, reset_after=True)
    assert runs == [expected]


@pytest.mark.parametrize("action", ["reset", "reset_halt"])
def test_jtag_control_does_not_reset_after_startup_srst(tmp_path, monkeypatch, action) -> None:
    runs = _tcl_jtag_target(tmp_path, monkeypatch, "set on_init {srst_asserted}")
    with pytest.raises(IndeterminateHardwareError, match="power or reset transition"):
        _control_jtag(tmp_path, action)
    assert runs == [["init"]]


@pytest.mark.parametrize(("action", "command"), [("reset", "reset run"), ("reset_halt", "reset halt")])
def test_jtag_control_allows_srst_during_explicit_reset(tmp_path, monkeypatch, action, command) -> None:
    runs = _tcl_jtag_target(tmp_path, monkeypatch)
    result = _control_jtag(tmp_path, action)
    assert result.ok and result.action == action
    assert runs == [["init", command]]


def test_jtag_control_refuses_srst_before_native_reset_hook(tmp_path, monkeypatch) -> None:
    runs = _tcl_jtag_target(
        tmp_path, monkeypatch, "set on_reset_dispatch {puts {reset dispatch}; srst_asserted}",
    )
    with pytest.raises(IndeterminateHardwareError, match="power or reset transition"):
        _control_jtag(tmp_path, "reset")
    assert runs == [["init", "reset dispatch"]]


def test_jtag_control_refuses_reset_that_never_entered_native_hook(tmp_path, monkeypatch) -> None:
    runs = _tcl_jtag_target(tmp_path, monkeypatch, 'proc reset {mode} {puts "reset $mode"}')
    with pytest.raises(IndeterminateHardwareError, match="did not enter the requested reset"):
        _control_jtag(tmp_path, "reset")
    assert runs == [["init", "reset run"]]


@pytest.mark.parametrize("reset_after", [False, True])
def test_jtag_program_refuses_missing_reset_hook_before_mutation(tmp_path, monkeypatch, reset_after) -> None:
    runs = _tcl_jtag_target(tmp_path, monkeypatch, "rename ocd_process_reset {}")
    with pytest.raises(
        VerificationError, match=r"(?s)OpenOCD rejected the target configuration before init:.*ocd_process_reset",
    ) as error:
        _write_jtag(tmp_path, reset_after=reset_after)
    assert type(error.value) is VerificationError
    assert runs == [[]]


@pytest.mark.parametrize(("mode", "address"), [("flash_program", "0x0"), ("ram_download", "0x20000000")])
def test_jtag_program_blocks_unrequested_reset_from_halt_callback(tmp_path, monkeypatch, mode, address) -> None:
    runs = _tcl_jtag_target(tmp_path, monkeypatch, "set on_halt {catch {reset init}}")
    with pytest.raises(IndeterminateHardwareError, match="power or reset transition"):
        _write_jtag(tmp_path, start_address=address, target_mode=mode)
    assert "halt" in runs[0]
    assert not any(line.startswith(("erase", "write", "load", "reset")) for line in runs[0])


@pytest.mark.parametrize(("action", "command", "event"), [
    ("halt", "halt", "srst_asserted"),
    ("resume", "resume", "srst_deasserted"),
    ("reset", "reset run", "power_dropout"),
    ("reset_halt", "reset halt", "power_dropout"),
])
def test_jtag_control_rejects_shutdown_transition(tmp_path, monkeypatch, action, command, event) -> None:
    runs = _tcl_jtag_target(tmp_path, monkeypatch, f"set on_shutdown {{{event}}}")
    with pytest.raises(IndeterminateHardwareError, match="transition"):
        _control_jtag(tmp_path, action)
    assert runs == [["init", command]]


@pytest.mark.parametrize(("mode", "address"), [("flash_program", "0x0"), ("ram_download", "0x20000000")])
@pytest.mark.parametrize(("reset_after", "event"), [
    (False, "power_dropout"), (True, "power_dropout"), (False, "srst_asserted"), (True, "srst_asserted"),
])
def test_jtag_program_rejects_shutdown_transition_after_verification(
    tmp_path, monkeypatch, mode, address, reset_after, event,
) -> None:
    runs = _tcl_jtag_target(tmp_path, monkeypatch, f"set on_shutdown {{{event}}}")
    with pytest.raises(IndeterminateHardwareError, match="transition"):
        _write_jtag(tmp_path, start_address=address, target_mode=mode, reset_after=reset_after)
    assert len(runs) == 1
    assert ("reset run" in runs[0]) is reset_after
    assert re.fullmatch(r"HWBENCH_JTAG_HOST_VERIFIED_[0-9a-f]{32} 8", runs[0][-1])


def test_ram_program_refuses_switch_during_target_acquisition(tmp_path, monkeypatch) -> None:
    runs = _tcl_jtag_target(
        tmp_path, monkeypatch,
        "set target_names {nrf52.cpu other.cpu}; set on_target_current {catch {targets other.cpu}}",
    )
    with pytest.raises(IndeterminateHardwareError, match="could not bind the selected target"):
        _write_jtag(tmp_path, start_address="0x20000000", target_mode="ram_download")
    assert runs == [["init"]]


@pytest.mark.parametrize("work_area_read", [3, 4])
def test_flash_program_stops_on_power_loss_reported_by_last_guard(tmp_path, monkeypatch, work_area_read) -> None:
    runs = _tcl_jtag_target(tmp_path, monkeypatch, f"set power_loss_at_work_area {work_area_read}")
    with pytest.raises(IndeterminateHardwareError, match="power or reset transition"):
        _write_jtag(tmp_path, reset_after=True)
    assert [line for line in runs[0] if line.startswith(("erase", "write", "reset"))] == (
        ["erase_sector 0 31 32"] if work_area_read == 4 else []
    )


@pytest.mark.parametrize("reset_after", [False, True])
def test_jtag_flash_qualifies_two_affected_pages_in_one_session(tmp_path, monkeypatch, reset_after) -> None:
    # Page 30 and page 33 are protected but neither intersects the image.
    runs = _tcl_jtag_target(tmp_path, monkeypatch, "set protect_0 0x40000000; set protect_1 2")
    result = _write_jtag(tmp_path, reset_after=reset_after)
    assert result.verified and result.implies_erase
    assert result.reset_performed is reset_after
    assert result.start_address == "0x0001fffc"
    assert len(runs) == 1
    boundary = ["read 0x40000600", "read 0x40000604", "read 0x10000060", "flash list", "work area cget 0"]
    assert runs[0][:-1] == [
        "work area 0", "init", "work area cget 0", "halt", "work area cget 0",
        "read 0x10000010", "read 0x10000100", "read 0x10000110", "read 0x10000060",
        "flash list", "probe 0", *boundary, "erase_sector 0 31 32",
        *boundary, "write_bank 0 0x0001fffc", "dump 0x0001fffc 8", "read 0x10000060",
        *(["reset run"] if reset_after else []),
    ]
    assert re.fullmatch(r"HWBENCH_JTAG_HOST_VERIFIED_[0-9a-f]{32} 8", runs[0][-1])


@pytest.mark.parametrize("setting,reason", [
    ("set part 0x52840", "Expected nRF52832 silicon"),
    ("set geometry {2048 256}", "Expected nRF52832 silicon"),
    ("set flash_kib 256", "Expected nRF52832 silicon"),
    ("set device_id {0xffffffff 0xffffffff}", "No usable"),
    ("set bank_name arbitrary.bank", "not the qualified"),
    ("set bank_driver stm32f2x", "not the qualified"),
    ("set bank_target other.cpu", "not the qualified"),
    ("set bank_base 0x10001000", "not the qualified"),
    ("set protect_1 1", "page is protected"),
    ("set protect_0 0x80000000", "page is protected"),
    ("set device_change_at 2", "device ID changed"),
    ("set override_work_area 16384", "Unexpected target RAM work area"),
])
def test_jtag_flash_rejects_unqualified_target_before_erase_or_reset(tmp_path, monkeypatch, setting, reason) -> None:
    runs = _tcl_jtag_target(tmp_path, monkeypatch, setting)
    with pytest.raises(IndeterminateHardwareError, match=reason):
        _write_jtag(tmp_path, reset_after=True)
    assert len(runs) == 1
    assert not any(line.startswith(("erase", "write", "reset")) for line in runs[0])


def test_jtag_flash_rechecks_target_work_area_after_halt(tmp_path, monkeypatch) -> None:
    runs = _tcl_jtag_target(tmp_path, monkeypatch, "set on_halt {set work_area 16384}")
    with pytest.raises(IndeterminateHardwareError, match="Unexpected target RAM work area"):
        _write_jtag(tmp_path, reset_after=True)
    assert runs == [["work area 0", "init", "work area cget 0", "halt", "work area cget 16384"]]


@pytest.mark.parametrize("boundary", ["probe", "erase"])
@pytest.mark.parametrize("change,reason", [
    ("set bank_name arbitrary.bank", "not the qualified"),
    ("set bank_driver stm32f2x", "not the qualified"),
    ("set bank_target other.cpu", "not the qualified"),
    ("set bank_base 0x10001000", "not the qualified"),
    ("set bank_size 262144", "does not match the qualified size"),
    ("set protect_1 1", "page is protected"),
    ("set protect_1 {0 0}", "Incomplete nRF52832 flash protection read"),
    ("set work_area 16384", "Unexpected target RAM work area"),
    ("set target_current other.cpu", "expected nrf52.cpu target"),
    ("set device_id {0x76543210 0xfedcba98}", "device ID changed"),
    ("set ::hwbench_connection_changed 1", "power or reset transition"),
])
def test_jtag_flash_requalifies_after_probe_and_erase(tmp_path, monkeypatch, boundary, change, reason) -> None:
    runs = _tcl_jtag_target(tmp_path, monkeypatch, f"set on_{boundary} {{{change}}}")
    with pytest.raises(IndeterminateHardwareError, match=reason):
        _write_jtag(tmp_path, reset_after=True)
    assert len(runs) == 1
    assert [line for line in runs[0] if line.startswith(("erase", "write", "dump", "reset"))] == (
        ["erase_sector 0 31 32"] if boundary == "erase" else []
    )


@pytest.mark.parametrize("field", ["name", "driver", "target", "base", "size"])
def test_jtag_flash_requires_complete_bank_after_probe(tmp_path, monkeypatch, field) -> None:
    runs = _tcl_jtag_target(tmp_path, monkeypatch, f"set on_probe {{set missing_bank_field {field}}}")
    with pytest.raises(IndeterminateHardwareError, match=f"bank 0 is missing the required {field} field"):
        _write_jtag(tmp_path, reset_after=True)
    assert "probe 0" in runs[0]
    assert not any(line.startswith(("erase", "write", "reset")) for line in runs[0])


@pytest.mark.parametrize("field,bank", [
    ("name", "base 0x10002000"),
    ("base", "name other.flash"),
])
def test_jtag_flash_requires_alternate_bank_name_and_base(tmp_path, monkeypatch, field, bank) -> None:
    runs = _tcl_jtag_target(tmp_path, monkeypatch, f"set on_probe {{set extra_banks [list {{{bank}}}]}}")
    with pytest.raises(IndeterminateHardwareError, match=f"bank 2 is missing the required {field} field"):
        _write_jtag(tmp_path, reset_after=True)
    assert "probe 0" in runs[0]
    assert not any(line.startswith(("erase", "write", "reset")) for line in runs[0])


@pytest.mark.parametrize("name,base", [
    ("nrf52.flash", "0x10002000"),  # Duplicate qualified name.
    ("alias.flash", "0x00000000"),  # Second bank at the main flash base.
    ("tail.flash", "0x00040000"),  # Second bank inside main flash.
    ("0", "0x10002000"),  # OpenOCD would treat a bank with this name as bank argument "0".
])
def test_jtag_flash_rejects_ambiguous_main_bank_after_probe(tmp_path, monkeypatch, name, base) -> None:
    extra = f"set extra_banks {{{{name {name} driver nrf5 target nrf52.cpu base {base} size 4096}}}}"
    runs = _tcl_jtag_target(tmp_path, monkeypatch, f"set on_probe {{{extra}}}")
    with pytest.raises(IndeterminateHardwareError, match="Ambiguous OpenOCD"):
        _write_jtag(tmp_path, reset_after=True)
    assert "probe 0" in runs[0]
    assert not any(line.startswith(("erase", "write", "reset")) for line in runs[0])


def test_jtag_flash_does_not_fall_back_to_unstructured_banks(tmp_path, monkeypatch) -> None:
    runs = _tcl_jtag_target(tmp_path, monkeypatch, "set bank_list_error {structured bank list unavailable}")
    with pytest.raises(IndeterminateHardwareError, match="structured bank list unavailable"):
        _write_jtag(tmp_path, reset_after=True)
    assert "flash list" in runs[0]
    assert not any(line.startswith(("flash banks", "probe", "erase", "write", "reset")) for line in runs[0])


@pytest.mark.parametrize("start_address,target_mode,message", [
    ("0x20000000", "other", "target_mode must be"),
    ("-0x1", "ram_download", "invalid OpenOCD hex address"),
    ("0x100000000", "ram_download", "exceeds the 32-bit address space"),
    ("0x1fffffff", "ram_download", "outside the configured RAM range"),
    ("0x20020000", "ram_download", "outside the configured RAM range"),
    ("0x0007ffff", "flash_program", "outside the qualified nRF52832 main flash"),
    ("0x00000001", "flash_program", "4-byte aligned"),
])
def test_jtag_static_write_range_rejects_invalid_starts(tmp_path, start_address, target_mode, message) -> None:
    settings = replace(make_settings(tmp_path), ram_range=(0x20000000, 0x20020000))
    with pytest.raises(VerificationError, match=message):
        openocd_writer.require_write_range(settings, start_address, target_mode)


@pytest.mark.parametrize("start_address,target_mode,payload,message", [
    ("0x2001ffff", "ram_download", b"\x01\x02", "outside the configured RAM range"),
    ("0x0007fffc", "flash_program", b"\x01" * 8, "outside the qualified nRF52832 main flash"),
    ("0x00000000", "flash_program", b"\x01\x02", "4-byte aligned"),
])
def test_jtag_valid_static_start_does_not_bypass_staged_extent_check(
    tmp_path, monkeypatch, start_address, target_mode, payload, message,
) -> None:
    settings = replace(make_settings(tmp_path), ram_range=(0x20000000, 0x20020000))
    assert openocd_writer.require_write_range(settings, start_address, target_mode) == int(start_address, 16)

    monkeypatch.setattr(openocd_writer, "execute", lambda *a, **kw: pytest.fail("unexpected OpenOCD call"))
    with pytest.raises(VerificationError, match=message):
        _write_jtag(tmp_path, start_address=start_address, target_mode=target_mode, payload=payload)


@pytest.mark.parametrize("overrides,message", [
    ({"start_address": "0x10001000"}, "outside"),  # UICR
    ({"start_address": "0x00000001"}, "4-byte aligned"),
    ({"start_address": "0x00000000\n"}, "invalid OpenOCD hex address"),
    ({"target_cfg": "target/stm32f4x.cfg"}, "supports only SWD"),
    ({"transport": "jtag"}, "supports only SWD"),
])
def test_jtag_flash_preflight_never_opens_unqualified_target(tmp_path, monkeypatch, overrides, message) -> None:
    monkeypatch.setattr(openocd_writer, "execute", lambda *a, **kw: pytest.fail("unexpected OpenOCD call"))
    with pytest.raises(VerificationError, match=message) as error:
        _write_jtag(tmp_path, reset_after=True, **overrides)
    assert type(error.value) is VerificationError


@pytest.mark.parametrize("reset_after", [False, True])
def test_jtag_ram_download_uses_debugger_byte_readback(tmp_path, monkeypatch, reset_after) -> None:
    runs = _tcl_jtag_target(tmp_path, monkeypatch)
    result = _write_jtag(
        tmp_path, start_address="0x000000002000000C", target_mode="ram_download", reset_after=reset_after,
    )
    assert result.verified and not result.implies_erase
    assert result.reset_performed is reset_after
    assert result.start_address == "0x2000000c"
    assert len(runs) == 1
    assert runs[0][:-1] == [
        "init", "halt", "load 0x2000000c bin", "dump 0x2000000c 8",
        *(["reset run"] if reset_after else []),
    ]
    assert re.fullmatch(r"HWBENCH_JTAG_HOST_VERIFIED_[0-9a-f]{32} 8", runs[0][-1])


def test_jtag_ram_without_reset_keeps_selected_target_halted_with_multiple_targets(tmp_path, monkeypatch) -> None:
    runs = _tcl_jtag_target(tmp_path, monkeypatch, """\
set target_names {nrf52.cpu other.cpu}
targets other.cpu
set on_shutdown {
    if {$::target_current ne "other.cpu" || $::target_state(other.cpu) ne "halted"
        || $::target_state(nrf52.cpu) ne "running"} {error {wrong target state}}
}
""")
    result = _write_jtag(tmp_path, start_address="0x20000000", target_mode="ram_download")
    assert result.verified and not result.reset_performed
    assert runs[0][:-1] == ["init", "halt", "load 0x20000000 bin", "dump 0x20000000 8"]


def test_jtag_ram_optional_reset_refuses_multiple_targets(tmp_path, monkeypatch) -> None:
    runs = _tcl_jtag_target(tmp_path, monkeypatch, "set target_names {nrf52.cpu other.cpu}")
    with pytest.raises(IndeterminateHardwareError, match="requires one OpenOCD target"):
        _write_jtag(tmp_path, start_address="0x20000000", target_mode="ram_download", reset_after=True)
    assert runs == [["init"]]


def test_jtag_ram_blocks_target_switch_in_halt_callback_before_load_or_reset(tmp_path, monkeypatch) -> None:
    runs = _tcl_jtag_target(tmp_path, monkeypatch, """\
set on_halt {
    lappend ::target_names other.cpu
    catch {targets other.cpu}
}
""")
    with pytest.raises(IndeterminateHardwareError, match="selected target"):
        _write_jtag(tmp_path, start_address="0x20000000", target_mode="ram_download", reset_after=True)
    assert runs == [["init", "halt"]]


@pytest.mark.parametrize(("step", "actions"), [
    ("halt", []),
    ("load", ["load 0x20000000 bin"]),
    ("dump", ["load 0x20000000 bin", "dump 0x20000000 8"]),
])
@pytest.mark.parametrize("change", [
    "lappend target_names other.cpu; set target_current other.cpu",
    "set target_state(nrf52.cpu) running",
])
def test_jtag_ram_checks_selected_halted_target_at_each_boundary(tmp_path, monkeypatch, step, actions, change) -> None:
    runs = _tcl_jtag_target(tmp_path, monkeypatch, f"set on_{step} {{{change}}}")
    with pytest.raises(IndeterminateHardwareError, match="selected target"):
        _write_jtag(tmp_path, start_address="0x20000000", target_mode="ram_download", reset_after=True)
    assert runs == [["init", "halt", *actions]]


def test_jtag_readback_mismatch_after_64k_refuses_reset(tmp_path, monkeypatch) -> None:
    runs = _tcl_jtag_target(tmp_path, monkeypatch, "set corrupt_offset 65536")
    with pytest.raises(IndeterminateHardwareError, match="differs from the image in the block at byte 65536"):
        _write_jtag(
            tmp_path, start_address="0x20000000", target_mode="ram_download", reset_after=True,
            payload=bytes(range(256)) * 257,
        )
    assert runs == [["init", "halt", "load 0x20000000 bin", "dump 0x20000000 65792"]]


def test_jtag_flash_does_not_reset_a_replaced_target_after_readback(tmp_path, monkeypatch) -> None:
    runs = _tcl_jtag_target(tmp_path, monkeypatch, "set device_change_at 4")
    with pytest.raises(IndeterminateHardwareError, match="device ID changed"):
        _write_jtag(tmp_path, reset_after=True)
    assert "dump 0x0001fffc 8" in runs[0]
    assert "reset run" not in runs[0]


def test_flashrom_probe_keeps_ambiguous_candidates(tmp_path, monkeypatch) -> None:
    output = (
        'Found Winbond flash chip "W25Q128.V" (16384 kB, SPI) on ch347_spi.\n'
        'Found Winbond flash chip "W25Q128.VV" (16384 kB, SPI) on ch347_spi.\n'
        'Multiple flash chip definitions match the detected chip(s): "W25Q128.V", "W25Q128.VV"\n'
        "Please specify which chip definition to use with the -c <chipname> option.\n"
    )
    monkeypatch.setattr(
        "waveshare_bench_mcp.runner.run",
        lambda argv, **kw: RunResult(tuple(argv), 1, output, "", False, 0.01),
    )
    probe = flashrom_reader.probe(spispeed="1.875M", detected=spi_census(), guard=lambda: None)
    assert len(probe.detected_chips) == 2
    with pytest.raises(TargetIdentityMismatchError):
        flashrom_reader.resolve_chip(probe, None)
    with pytest.raises(TargetIdentityMismatchError):
        flashrom_reader.resolve_chip(
            SpiProbeResult(
                detected_chips=[],
                adapter_pid="0x55db",
                spispeed="1.875M",
                raw_stdout_tail="",
                voltage_warning="",
            ),
            "W25Q128.V",
        )


def test_flashrom_probe_libusb_permission_is_mapped(monkeypatch) -> None:
    from waveshare_bench_mcp.errors import AdapterPermissionError

    monkeypatch.setattr(
        "waveshare_bench_mcp.runner.run",
        lambda argv, **kw: RunResult(tuple(argv), 1, "", "LIBUSB_ERROR_ACCESS", False, 0.01),
    )
    with pytest.raises(AdapterPermissionError, match="udev"):
        flashrom_reader.probe(detected=spi_census(), guard=lambda: None, spispeed="1.875M")


def test_spispeed_token_is_validated_before_hardware() -> None:
    with pytest.raises(VerificationError, match="spispeed"):
        flashrom_reader.probe(detected=spi_census(), guard=lambda: None, spispeed="1000")


def test_ram_download_requires_operator_ram_range(tmp_path, monkeypatch, staged_artifact) -> None:
    settings = make_settings(tmp_path, WritePolicy(enabled=True, capabilities=frozenset(CAPABILITIES)))
    with pytest.raises(VerificationError, match="HWBENCH_RAM_START"):
        openocd_writer.require_write_range(settings, "0x20000000", "ram_download")
    settings.workspace.mkdir(mode=0o700)
    image = settings.workspace / "image.bin"
    image.write_bytes(b"\x01\x02")
    staged, digest = staged_artifact(settings, image)
    monkeypatch.setattr(openocd_writer, "execute", lambda *a, **kw: pytest.fail("unexpected OpenOCD call"))
    with pytest.raises(VerificationError, match="HWBENCH_RAM_START"):
        openocd_writer.write_image(
            settings,
            pid=0x55DD,
            speed_khz=1000,
            transport="swd",
            target_cfg="target/stm32f4x.cfg",
            usb_location="1-2",
            staged_image=staged,
            image_sha256=digest,
            start_address="0x20000000",
            target_mode="ram_download",
            reset_after=False,
        )


def test_openocd_destructive_call_requires_selector(tmp_path, staged_artifact) -> None:
    settings = _settings(tmp_path)
    settings.workspace.mkdir(mode=0o700)
    image = settings.workspace / "image.bin"
    image.write_bytes(b"\x01\x02")
    staged, digest = staged_artifact(settings, image)
    with pytest.raises(AdapterIdentityError, match="stable adapter selector"):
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
            reset_after=False,
        )
