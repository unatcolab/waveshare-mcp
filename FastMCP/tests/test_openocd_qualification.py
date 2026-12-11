from __future__ import annotations

import errno
import json
import os
import re
import shutil
import subprocess
from dataclasses import replace
from hashlib import sha256
from pathlib import Path

import pytest
from mcp.server.fastmcp.exceptions import ToolError

from waveshare_bench_mcp import runner
from waveshare_bench_mcp import server as server_module
from waveshare_bench_mcp.drivers import openocd_reader, openocd_writer
from waveshare_bench_mcp.errors import (
    AdapterIdentityError,
    DependencyMissingError,
    IndeterminateHardwareError,
    VerificationError,
)
from waveshare_bench_mcp.models import JtagWriteResult
from waveshare_bench_mcp.safety import ensure_workspace

from .conftest import all_caps_policy, jtag_census, make_qualified_openocd, make_settings

_LEGACY = "target/nrf52.cfg"
_MODERN = "target/nordic/nrf52.cfg"
_GENERIC = "target/other.cfg"
_ADAPTER = {"pid": 0x55DD, "transport": "swd", "usb_location": "1-2", "speed_khz": 65000}

# Execute the real generated configuration and conditions in Tcl while
# checking namespace construction without requiring bubblewrap in unit tests.
_TCL = """
proc command {sub args} {
    switch -- $args {
        {} { return config }
        {adapter usb vid_pid} -
        {adapter usb product_name} -
        {adapter usb location} -
        {adapter serial} { return config }
        {ch347 vid_pid} { return $::legacy_mode }
        default { return unknown }
    }
}
proc noinit {} {}
proc init {} {error {Unexpected real init}}
proc {transport init} {} {error {Unexpected transport init}}
proc ocd_process_reset {mode} {error {Unexpected native reset}}
proc {adapter serial} {value} {set ::serial $value}
proc {adapter usb vid_pid} {args} {set ::usb_ids $args}
proc {adapter usb product_name} {value} {set ::product_name $value}
proc {adapter usb location} {args} {
    if {[llength $args]} {
        set ::location [string range [lindex $args 0] 0 [expr {$::location_limit - 1}]]
    }
    return "adapter usb location: $::location"
}
proc adapter {op args} {
    switch -- $op {
        driver {set ::driver [lindex $args 0]}
        usb {tailcall "adapter usb [lindex $args 0]" {*}[lrange $args 1 end]}
        serial {tailcall {adapter serial} {*}$args}
        name {return $::driver}
        speed {
            if {[llength $args]} {set ::speed [lindex $args 0]}
            return "adapter speed: $::speed kHz"
        }
    }
}
proc transport {op args} {
    if {$op eq "init"} {tailcall {transport init}}
    if {[llength $args]} {set ::transport [lindex $args 0]}
    return $::transport
}
foreach server {gdb telnet tcl} {
    proc $server {op args} [format {tailcall check_port %s {*}$args} $server]
}
proc tcl_port {value} {tcl port $value}
proc check_port {name args} {
    if {[llength $args] && $name ne $::deny_port_update} {set ::ports($name) [lindex $args 0]}
    return $::ports($name)
}
proc target {op} {
    if {$op eq "current" && [info exists ::current_target_override]} {return $::current_target_override}
    if {$op eq "current" && [info exists ::current_target]} {return $::current_target}
    return $::configured_target
}
proc target_command {target op args} {
    if {$op eq "curstate"} {
        if {[info exists ::dump_written] && $::startup eq "dump_polled_reset"} {srst_deasserted}
        return $::target_states($target)
    }
    set option [lindex $args 0]
    if {$op eq "configure"} {set ::target_options($option) [lindex $args 1]}
    return $::target_options($option)
}
interp alias {} nrf52.cpu {} target_command nrf52.cpu
interp alias {} board.cpu {} target_command board.cpu
proc flash {op args} {
    if {$op ne "list"} {error {Unexpected flash operation}}
    return $::banks
}
proc ocd_find args {error {Ambient lookup forbidden}}
proc find args {error {Ambient lookup forbidden}}
proc echo {text} {puts $text}
proc shutdown {} {
    if {$::usb_ids ne {0x1a86 0x55dd}} {error {Profile overrode the adapter VID/PID}}
    if {$::product_name ne ""} {error {Profile overrode the adapter product name}}
    if {[info exists ::expected_serial] && $::serial ne $::expected_serial} {
        error {Profile overrode the adapter serial}
    }
    if {[info exists ::expected_location] && $::location ne $::expected_location} {
        error {Profile overrode the adapter USB location}
    }
    if {$::target_options(-gdb-port) ne "disabled"} {error {Unexpected target GDB server}}
    foreach name {gdb telnet tcl} {
        if {$::ports($name) ne "disabled"} {error {Unexpected console}}
    }
    if {[info exists ::startup] && $::startup eq "shutdown_reset"} {srst_deasserted}
}
"""

# Model OpenOCD src/jtag/startup.tcl's recovery paths.
_RESET_RECOVERY_TCL = """
proc jtag_init {} {
    if {[catch {jtag arp_init} err] != 0} {init_reset startup}
}
proc init_reset {mode} {jtag arp_init-reset}
proc power_restore {} {reset init}
proc srst_deasserted {} {reset init}
"""

_PROFILELESS_TCL = """
rename ocd_process_reset {}
array set ::ports {gdb 3333 telnet 4444 tcl 6666}
set ::init_at_startup 1
set ::adapter_opened 0
set ::serial {}
set ::location {}
proc noinit {} {set ::init_at_startup 0}
proc jtag {op} {error "Unexpected JTAG $op"}
proc reset {mode} {error "Unexpected target reset $mode"}
proc init {} {
    set ::adapter_opened 1
    if {$::transport eq "jtag"} {jtag_init}
    transport init
}
proc scan_chain {} {error {Unexpected scan_chain}}
proc source {path} {error "Unexpected profile script $path"}
proc shutdown {} {
    if {$::init_at_startup || $::adapter_opened} {error {Unexpected adapter initialization}}
    if {[adapter name] ne "ch347" || [transport select] ne $::expected_transport ||
        $::usb_ids ne {0x1a86 0x55dd} || [target names] ne "" ||
        [adapter speed] ne "adapter speed: $::expected_speed kHz" || $::product_name ne "" ||
        $::serial ne $::expected_serial || $::location ne $::expected_location} {
        error {Incorrect adapter configuration}
    }
    foreach name {gdb telnet tcl} {
        if {$::ports($name) ne "disabled"} {error {Unexpected server port}}
    }
}
"""

_TARGET_TCL = """
proc jtag {op} {
    puts "jtag $op"
    if {$op eq "arp_init" && $::startup eq "arp_failure"} {error {JTAG arp_init failed}}
}
proc init {} {
    jtag_init
    set ::current_target $::configured_target
    set ::target_states($::current_target) running
    if {$::startup in {power_restore srst_deasserted}} {$::startup}
}
proc targets {args} {
    if {[llength $args]} {
        set ::current_target [lindex $args 0]
        if {[info exists ::current_target_override]} {set ::current_target_override $::current_target}
    }
}
proc reset {mode} {
    if {$::startup eq "reset_dispatch_srst"} {srst_asserted}
    ocd_process_reset $mode
}
proc ocd_process_reset {mode} {
    puts "reset $mode"
    init_reset $mode
    if {$mode ne "init"} {
        srst_asserted
        srst_deasserted
    }
}
proc halt {} {
    puts halt
    if {$::startup ni {during_halt halt_not_applied}} {set ::target_states($::current_target) halted}
    if {$::startup eq "during_halt"} {srst_deasserted}
}
proc resume {} {puts resume}
proc scan_chain {} {puts scan_chain}
proc dump_image {path address length} {
    if {$::startup eq "dump_same_target"} {
        set ::current_target_override nrf52.cpu
        targets $::current_target
        if {[target current] ne $::current_target} {error {Target reselection did not update event context}}
        unset ::current_target_override
    }
    if {$::startup eq "dump_switch_restored"} {
        set ::original_target $::current_target
        set ::target_states(nrf52.cpu) halted
        catch {targets nrf52.cpu}
    }
    puts dump_image
    set output [open $path wb]
    puts -nonewline $output data
    close $output
    set ::dump_written 1
    switch -- $::startup {
        during_dump {
            power_dropout
            set ::target_states($::current_target) running
        }
        dump_resumed {set ::target_states($::current_target) running}
        dump_switched {
            set ::current_target nrf52.cpu
            set ::target_states($::current_target) halted
        }
        dump_switch_restored {targets $::original_target}
    }
}
"""


@pytest.fixture
def tclsh():
    executable = shutil.which("tclsh")
    if not executable:
        pytest.skip("tclsh is needed to exercise the generated OpenOCD checks")
    return executable


@pytest.fixture
def openocd_install(tmp_path, monkeypatch):
    scripts = tmp_path / "trusted" / "scripts"
    for profile in (_LEGACY, _MODERN):
        path = scripts / profile
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(
            "source [find target/banks.tcl]\nadapter speed 9500\ntcl_port 6000\n"
            "adapter usb vid_pid 0x0001 0x0002\nadapter usb location 9-5\n"
        )
    (scripts / _GENERIC).write_text(
        "set ::configured_target board.cpu\nboard.cpu configure -gdb-port 5555\n"
        "tcl_port 6000\nadapter speed 9500\nadapter usb vid_pid 0x0001 0x0002\n"
        "adapter usb product_name other\nadapter usb location 9-5\n"
    )
    (scripts / "target" / "banks.tcl").write_text(
        "set ::banks {{name nrf52.flash driver nrf5 target nrf52.cpu base 0} "
        "{name nrf52.uicr driver nrf5 target nrf52.cpu base 0x10001000}}\n"
    )
    binary = tmp_path / "bin" / "openocd-real"
    binary.parent.mkdir()
    binary.touch()
    link = binary.with_name("openocd")
    link.symlink_to(binary.name)
    monkeypatch.setenv("OPENOCD_SCRIPTS", str(scripts))
    monkeypatch.setattr(runner, "require_binary", lambda name: str(link) if name == "openocd" else "/bin/bwrap")
    return scripts, binary


@pytest.fixture
def qualification(tmp_path, monkeypatch, tclsh, openocd_install):
    scripts, binary = openocd_install
    captured = []
    prelude = [
        "set legacy_mode unknown", "set location_limit 16",
        "set configured_target nrf52.cpu", "set deny_port_update {}",
    ]

    def isolated(argv, *, timeout, env, pass_fds):
        end = argv.index("--")
        sandbox = argv[:end]
        launch = argv[end + 1:]
        assert sandbox[0] == "/bin/bwrap"
        assert {"--unshare-all", "--unshare-user", "--disable-userns", "--new-session"} <= set(sandbox)
        assert set(sandbox) & {"--bind", "--dev-bind", "--share-net", "/sys", "/dev/bus/usb", "/"} == set()
        mounts = {tuple(sandbox[i + 1:i + 3]) for i, arg in enumerate(sandbox) if arg == "--ro-bind"}
        assert (str(binary), str(binary)) not in mounts
        fd, = pass_fds
        assert sandbox[-3:] == ["--ro-bind-fd", str(fd), str(binary)]
        assert os.path.samestat(os.fstat(fd), binary.stat())
        assert not os.get_inheritable(fd)
        assert (str(scripts), str(scripts)) in mounts
        runtime_mounts = {
            tuple(sandbox[i + 1:i + 3]) for i, arg in enumerate(sandbox) if arg == "--ro-bind-try"
        }
        for path in ("/etc/ld.so.cache", str(tmp_path / "lib"), str(tmp_path / "lib64")):
            assert (path, path) in runtime_mounts
        config = next(Path(source).read_text() for source, target in mounts if target == "/hwbench.cfg")
        assert launch[0] == str(binary)
        assert launch[1:2] == ["-c"] and launch[3:6] == ["-f", "/hwbench.cfg", "-c"]
        assert set(env) == {"LC_ALL", "PATH"} and timeout == 10
        assert "adapter usb vid_pid 0x1a86 0x55dd" in config
        checks = launch[-1]
        assert all(command not in checks for command in ("\ninit\n", "flash probe", "mass_erase", "read_memory"))
        assert "proc jtag_init" not in config and "proc jtag_init" not in checks
        captured.append(config)
        script = tmp_path / "mode.tcl"
        script.write_text("\n".join((_TCL, *prelude, launch[2], config, checks)))
        proc = subprocess.run([tclsh, str(script)], check=False, capture_output=True, text=True, timeout=5)
        return runner.RunResult(tuple(argv), proc.returncode, proc.stdout, proc.stderr, False, 0)

    monkeypatch.setattr(runner, "run", isolated)
    return scripts, binary, captured, prelude


def _active_markers(commands: str) -> tuple[str, str]:
    dispatch = re.search(r"^puts \{(HWBENCH_OPENOCD_DISPATCHED_[0-9a-f]{32})\}$", commands, re.MULTILINE)
    complete = re.search(r"^puts \{(HWBENCH_OPENOCD_COMPLETE_[0-9a-f]{32})\}$", commands, re.MULTILINE)
    assert dispatch is not None and complete is not None
    return dispatch[1], complete[1]


def _run_active_target_tcl(tmp_path, tclsh, prelude, startup, args, pass_fds):
    _, rejection_marker, _, config_path, _, commands = args
    script = tmp_path / "active_target.tcl"
    script.write_text("\n".join((
        _TCL, _TARGET_TCL, *prelude, f"set startup {startup}",
        rejection_marker, Path(config_path).read_text(), commands,
    )), encoding="utf-8")
    proc = subprocess.run(
        [tclsh, str(script)], check=False, capture_output=True, text=True, timeout=5, pass_fds=pass_fds,
    )
    # init calls jtag_init immediately in this fixture, so the checkpoint must lead the trace.
    dispatch, _ = _active_markers(commands)
    assert proc.stdout.startswith(f"{dispatch}\n")
    return runner.RunResult(tuple(args), proc.returncode, proc.stdout, proc.stderr, False, 0)


@pytest.mark.parametrize("profile", [_GENERIC, _LEGACY, _MODERN])
def test_qualifies_exact_config_and_reuses_it_in_driver(tmp_path, monkeypatch, qualification, profile) -> None:
    scripts, binary, captured, _ = qualification
    request = openocd_reader.OpenOcdRequest(target_cfg=profile, nrf_flash=profile != _GENERIC, **_ADAPTER)
    qualified = openocd_reader.qualify_target(target_cfg=profile, nrf_flash=request.nrf_flash, **_ADAPTER)
    assert qualified.config_text == captured[0]
    assert qualified.config_text.index(f"source {{{scripts / profile}}}") < qualified.config_text.rindex(
        "adapter speed 5000"
    )
    assert qualified.executable == str(binary)
    assert os.path.samestat(qualified.executable_stat, binary.stat())
    assert qualified.request == request
    monkeypatch.setattr(openocd_reader, "_render_config", lambda *a: pytest.fail("config was rendered again"))

    def run_real(args, *, executable, executable_fd, **kwargs):
        assert executable == str(binary)
        assert os.path.samestat(os.fstat(executable_fd), binary.stat())
        assert Path(args[args.index("-f") + 1]).read_text() == captured[0]
        dispatch, complete = _active_markers(args[-1])
        return runner.RunResult((executable, *args), 0, f"{dispatch}\n{complete}\n", "", False, 0)

    monkeypatch.setattr(openocd_reader, "run_openocd", run_real)
    settings = make_settings(tmp_path)
    ensure_workspace(settings)
    execution = openocd_reader.execute(
        settings, target_cfg=profile, commands="echo done", timeout=1, qualified=qualified,
        nrf_flash=request.nrf_flash, **_ADAPTER,
    )
    assert execution.result.ok


def _accepted_qualification(argv, **kwargs):
    marker = argv[-1].split("echo ")[-1].splitlines()[0]
    return runner.RunResult(tuple(argv), 0, marker, "", False, 0)


def _replace_executable(binary):
    replacement = binary.with_name("replacement")
    replacement.touch()
    replacement.replace(binary)


def _change_executable_mtime(binary):
    observed = binary.stat()
    os.utime(binary, ns=(observed.st_atime_ns, observed.st_mtime_ns - 1_000_000_000))


def test_replaced_executable_invalidates_successful_qualification(monkeypatch, openocd_install):
    _, binary = openocd_install
    original = binary.stat()
    pins = []

    def run_and_replace(argv, *, pass_fds, **kwargs):
        fd, = pass_fds
        pins.append(fd)
        option = argv.index("--ro-bind-fd")
        assert argv[option + 1:option + 3] == [str(fd), str(binary)]
        _replace_executable(binary)
        assert os.path.samestat(os.fstat(fd), original)
        assert not os.path.samestat(os.fstat(fd), binary.stat())
        return _accepted_qualification(argv)

    monkeypatch.setattr(runner, "run", run_and_replace)
    with pytest.raises(VerificationError, match="OpenOCD executable changed") as error:
        openocd_reader.qualify_target(target_cfg=_GENERIC, **_ADAPTER)
    assert type(error.value) is VerificationError
    fd, = pins
    with pytest.raises(OSError) as closed:
        os.fstat(fd)
    assert closed.value.errno == errno.EBADF


def test_profile_replaced_during_qualification_is_rejected(monkeypatch, openocd_install):
    scripts, _ = openocd_install
    profile = scripts / _GENERIC

    def replace_profile(argv, **kwargs):
        old = profile.stat()
        swap = profile.with_name("replacement.cfg")
        swap.write_bytes(profile.read_bytes())
        os.utime(swap, ns=(old.st_atime_ns, old.st_mtime_ns))
        swap.replace(profile)
        return _accepted_qualification(argv)

    monkeypatch.setattr(runner, "run", replace_profile)
    with pytest.raises(VerificationError, match="target script changed since qualification"):
        openocd_reader.qualify_target(target_cfg=_GENERIC, **_ADAPTER)


@pytest.mark.parametrize("change", ["in_place", "replaced_root", "missing"])
def test_profile_drift_after_guard_refuses_live_launch(tmp_path, monkeypatch, openocd_install, change):
    scripts, _ = openocd_install
    profile = scripts / _GENERIC
    monkeypatch.setattr(runner, "run", _accepted_qualification)
    qualified = openocd_reader.qualify_target(target_cfg=_GENERIC, **_ADAPTER)
    monkeypatch.setattr(openocd_reader, "run_openocd", lambda *a, **kw: pytest.fail("changed profile reached backend"))
    settings = make_settings(tmp_path)
    ensure_workspace(settings)

    def guard():
        if change == "in_place":
            before = profile.stat()
            profile.write_bytes(b"#" * before.st_size)
            os.utime(profile, ns=(before.st_atime_ns, before.st_mtime_ns))
        elif change == "replaced_root":
            saved = scripts.rename(scripts.with_name("old-scripts"))
            scripts.mkdir()
            (saved / "target").rename(scripts / "target")
        else:
            profile.unlink()

    with pytest.raises(VerificationError, match="qualified OpenOCD target script|target script changed") as refusal:
        openocd_reader.execute(
            settings, target_cfg=_GENERIC, commands="scan_chain", timeout=1, qualified=qualified,
            guard=guard, **_ADAPTER,
        )
    assert type(refusal.value) is VerificationError


def test_qualification_rejects_nonregular_executable(monkeypatch, openocd_install):
    _, binary = openocd_install
    binary.unlink()
    os.mkfifo(binary)
    monkeypatch.setattr(runner, "run", lambda *a, **kw: pytest.fail("nonregular executable reached bubblewrap"))
    with pytest.raises(DependencyMissingError, match="not a regular file"):
        openocd_reader.qualify_target(target_cfg=_GENERIC, **_ADAPTER)


def test_live_exec_uses_verified_pin_when_original_path_is_replaced(tmp_path, monkeypatch, openocd_install):
    _, binary = openocd_install

    def write_backend(path, label):
        path.write_text(
            "#!/bin/sh\n"
            'for commands in "$@"; do :; done\n'
            f'printf "%s\\n" {label}\n'
            'while IFS= read -r line; do\n'
            '    case "$line" in\n'
            '        "puts {HWBENCH_OPENOCD_DISPATCHED_"*"}"|"puts {HWBENCH_OPENOCD_COMPLETE_"*"}")\n'
            '            marker=${line#"puts {"}\n'
            '            printf "%s\\n" "${marker%\\}}"\n'
            '            ;;\n'
            '    esac\n'
            'done <<EOF\n'
            '$commands\n'
            'EOF\n',
            encoding="utf-8",
        )
        path.chmod(0o755)

    write_backend(binary, "original")
    replacement = binary.with_name("replacement")
    write_backend(replacement, "replacement")
    original_run = runner.run
    monkeypatch.setattr(runner, "run", _accepted_qualification)
    qualified = openocd_reader.qualify_target(target_cfg=_GENERIC, **_ADAPTER)
    monkeypatch.setattr(runner, "run", original_run)
    settings = make_settings(tmp_path)
    ensure_workspace(settings)

    popen = subprocess.Popen
    pins = []

    def swap_then_exec(argv, *, executable, pass_fds, **kwargs):
        assert argv[0] == str(binary)
        pin_path = Path(executable)
        assert pin_path.parent == Path("/proc/self/fd")
        fd = int(pin_path.name)
        assert fd in pass_fds
        assert os.path.samestat(os.fstat(fd), qualified.executable_stat)
        replacement.replace(binary)
        assert not os.path.samestat(os.fstat(fd), binary.stat())
        pins.append(fd)
        return popen(argv, executable=executable, pass_fds=pass_fds, **kwargs)

    monkeypatch.setattr(subprocess, "Popen", swap_then_exec)
    execution = openocd_reader.execute(
        settings, target_cfg=_GENERIC, commands="scan_chain", timeout=5, qualified=qualified, **_ADAPTER,
    )
    assert execution.result.ok
    dispatch, complete = _active_markers(execution.argv[-1])
    assert execution.result.stdout.splitlines() == ["original", dispatch, complete]
    assert execution.result.stderr == ""
    assert execution.argv[0] == str(binary)
    fd, = pins
    with pytest.raises(OSError) as closed:
        os.fstat(fd)
    assert closed.value.errno == errno.EBADF


@pytest.mark.parametrize(("modify", "error"), [
    (_replace_executable, "OpenOCD executable changed"),
    (_change_executable_mtime, "OpenOCD executable changed"),
    (Path.unlink, "Could not verify the qualified OpenOCD executable"),
])
def test_executable_is_rechecked_after_late_guard(tmp_path, monkeypatch, openocd_install, modify, error):
    _, binary = openocd_install
    monkeypatch.setattr(runner, "run", _accepted_qualification)
    qualified = openocd_reader.qualify_target(target_cfg=_GENERIC, **_ADAPTER)
    monkeypatch.setattr(runner, "run", lambda *a, **kw: pytest.fail("unexpected requalification"))
    monkeypatch.setattr(openocd_reader, "run_openocd", lambda *a, **kw: pytest.fail("unexpected live launch"))
    settings = make_settings(tmp_path)
    ensure_workspace(settings)
    guards = []

    def guard():
        guards.append("guard")
        modify(binary)

    with pytest.raises(VerificationError, match=error) as refusal:
        openocd_reader.execute(
            settings, target_cfg=_GENERIC, commands="scan_chain", timeout=1, qualified=qualified,
            guard=guard, **_ADAPTER,
        )
    assert type(refusal.value) is VerificationError
    assert guards == ["guard"]


@pytest.mark.parametrize("change", [
    {"pid": 0x55DE},
    {"speed_khz": 64000},  # Still capped to the same SWD speed.
    {"transport": "jtag"},
    {"target_cfg": _GENERIC},
    {"serial_number": "CH347-2"},
    {"usb_location": "1-3"},
    {"nrf_flash": True},
])
def test_qualification_cannot_be_reused_for_different_request(tmp_path, monkeypatch, openocd_install, change):
    monkeypatch.setattr(runner, "run", _accepted_qualification)
    request = _ADAPTER | {"target_cfg": _LEGACY, "serial_number": "CH347-1"}
    qualified = openocd_reader.qualify_target(**request)
    monkeypatch.setattr(runner, "run", lambda *a, **kw: pytest.fail("unexpected requalification"))
    monkeypatch.setattr(openocd_reader, "run_openocd", lambda *a, **kw: pytest.fail("unexpected live launch"))
    settings = make_settings(tmp_path)
    ensure_workspace(settings)
    with pytest.raises(VerificationError, match="not qualified for this target profile and adapter request"):
        openocd_reader.execute(
            settings, commands="scan_chain", timeout=1, qualified=qualified, **(request | change),
        )


@pytest.mark.parametrize(("transport", "denied_port", "location", "serial"), [
    ("jtag", "", "1-2", None),
    ("swd", "", "1-2", "CH347-1"),
    ("swd", "", None, None),
    ("jtag", "tcl", "1-2", None),
])
def test_profileless_probe_executes_only_configuration(
    tmp_path, monkeypatch, tclsh, transport, denied_port, location, serial,
):
    calls = []

    def guard():
        calls.append("guard")

    def run(args, *, pass_fds, **kwargs):
        assert calls == ["guard"]
        calls.append("configuration")
        assert args[:3] == ["-f", f"/proc/self/fd/{pass_fds[0]}", "-c"]
        config = Path(args[1]).read_text()
        script = tmp_path / "profileless.tcl"
        script.write_text("\n".join((
            _TCL, _RESET_RECOVERY_TCL, _PROFILELESS_TCL,
            "set legacy_mode unknown", "set location_limit 16", "set configured_target {}",
            f"set deny_port_update {{{denied_port}}}", f"set expected_transport {transport}",
            f"set expected_speed {5000 if transport == 'swd' else 60000}",
            f"set expected_location {{{location or ''}}}", f"set expected_serial {{{serial or ''}}}",
            config, args[3],
        )))
        proc = subprocess.run([tclsh, str(script)], check=False, capture_output=True, text=True, timeout=5)
        return runner.RunResult(tuple(args), proc.returncode, proc.stdout, proc.stderr, False, 0)

    monkeypatch.setattr(openocd_reader, "run_openocd", run)
    settings = make_settings(tmp_path)
    ensure_workspace(settings)
    params = _ADAPTER | {
        "transport": transport, "target_cfg": None, "guard": guard,
        "usb_location": location, "serial_number": serial,
    }
    if denied_port:
        with pytest.raises(VerificationError, match=f"OpenOCD did not disable the {denied_port} port"):
            openocd_reader.probe(settings, **params)
    else:
        result = openocd_reader.probe(settings, **params)
        assert result.tap_ids == []
        assert not result.target_left_halted
    assert calls == ["guard", "configuration"]


def test_target_probe_guard_runs_once_after_isolated_qualification(tmp_path, monkeypatch, qualification):
    _, binary, captured, _ = qualification
    calls = []

    def guard():
        assert len(captured) == 1
        calls.append("guard")

    def run(args, *, executable, **kwargs):
        assert calls == ["guard"]
        calls.append("target probe")
        assert executable == str(binary)
        assert Path(args[args.index("-f") + 1]).read_text() == captured[0]
        script = args[-1]
        assert script.count("proc jtag_init") == 1
        dispatch, flush, init, stable, scan, completion, end_flush, shutdown = script.splitlines()[-8:]
        assert dispatch.startswith("puts {HWBENCH_OPENOCD_DISPATCHED_")
        assert flush == end_flush == "flush stdout"
        assert init == "init" and stable == openocd_reader.REQUIRE_STABLE_CONNECTION
        assert scan == "scan_chain" and shutdown == "shutdown"
        checkpoint, complete = _active_markers(script)
        assert dispatch == f"puts {{{checkpoint}}}" and completion == f"puts {{{complete}}}"
        stdout = f"{checkpoint}\n 0  chip.tap Y 0x4ba00477\n{complete}\n"
        return runner.RunResult(tuple(args), 0, stdout, "", False, 0)

    monkeypatch.setattr(openocd_reader, "run_openocd", run)
    settings = make_settings(tmp_path, all_caps_policy())
    ensure_workspace(settings)
    result = openocd_reader.probe(
        settings, target_cfg=_GENERIC, guard=guard, **_ADAPTER,
    )
    assert result.tap_ids == ["0x4ba00477"]
    assert calls == ["guard", "target probe"]


@pytest.mark.parametrize(("operation", "startup", "expected"), [
    pytest.param(operation, startup, effect if startup == "ok" else (), id=f"{operation}-{startup}")
    for operation, effect in [
        ("probe", ("scan_chain",)),
        ("dump", ("halt", "dump_image")),
        ("halt", ("halt",)),
        ("resume", ("resume",)),
        ("reset", ("reset run", "profile init_reset run", "jtag arp_init-reset")),
        ("reset_halt", ("reset halt", "profile init_reset halt", "jtag arp_init-reset")),
    ]
    for startup in ("ok", "arp_failure", "power_restore", "srst_deasserted")
] + [
    pytest.param("dump", startup, ("halt",), id=f"dump-{startup}")
    for startup in ("during_halt", "halt_not_applied")
] + [
    pytest.param(operation, "shutdown_reset", (command,), id=f"{operation}-late-srst")
    for operation, command in [("probe", "scan_chain"), ("halt", "halt"), ("resume", "resume")]
] + [
    pytest.param(operation, "reset_dispatch_srst", (), id=f"{operation}-dispatch-srst")
    for operation in ("reset", "reset_halt")
])
def test_active_target_does_not_reset_during_startup(
    tmp_path, monkeypatch, tclsh, qualification, operation, startup, expected,
):
    scripts, _, _, prelude = qualification
    # The live startup guards must supersede profile definitions without
    # replacing init_reset, which OpenOCD calls with the explicit reset mode.
    with (scripts / _GENERIC).open("a", encoding="utf-8") as profile:
        profile.write(_RESET_RECOVERY_TCL + """
proc init_reset {mode} {
    puts "profile init_reset $mode"
    jtag arp_init-reset
}
""")
    commands_seen = []

    def run(args, *, pass_fds, **kwargs):
        result = _run_active_target_tcl(tmp_path, tclsh, prelude, startup, args, pass_fds)
        commands_seen.extend(
            line for line in result.stdout.splitlines()
            if not line.startswith((
                "HWBENCH_OPENOCD_DISPATCHED_", "HWBENCH_OPENOCD_COMPLETE_",
                "HWBENCH_OPENOCD_DUMP_STATE_", "HWBENCH_OPENOCD_SESSION_INVALID_",
            ))
        )
        return result

    monkeypatch.setattr(openocd_reader, "run_openocd", run)
    settings = make_settings(tmp_path, all_caps_policy())
    ensure_workspace(settings)
    params = _ADAPTER | {"target_cfg": _GENERIC, "transport": "jtag"}
    output = settings.dumps_dir / "dump.bin"

    def invoke():
        if operation == "probe":
            return openocd_reader.probe(settings, **params)
        if operation == "dump":
            return openocd_reader.dump_memory(
                settings, start_address="0x0", length_bytes=4, output=output, **params,
            )
        return openocd_writer.control(settings, action=operation, **params)

    if startup == "ok":
        invoke()
        if operation == "dump":
            assert output.read_bytes() == b"data"
    else:
        error = {
            "arp_failure": "JTAG arp_init failed",
            "halt_not_applied": "OpenOCD did not keep the selected target halted",
            "shutdown_reset": "reported a power, reset, or target-selection transition",
        }.get(startup, "power or reset transition")
        with pytest.raises(IndeterminateHardwareError, match=error):
            invoke()
        assert not output.exists()
    assert commands_seen == ["jtag arp_init", *expected]


@pytest.mark.asyncio
@pytest.mark.parametrize(("mode", "extra_taps"), [("probe_only", 0), ("probe_only", 1), ("dump_memory", 1)])
async def test_active_jtag_limits_tap_diagnostics_without_failing_operation(
    tmp_path, monkeypatch, tclsh, qualification, write_context, mode, extra_taps,
):
    _, _, _, prelude = qualification
    write_context.detected_override = jtag_census()

    def tap_rows(indices):
        return "".join(f" {idx} chip{idx}.tap Y 0x{idx:08X}\n" for idx in indices)

    def run(args, *, pass_fds, **kwargs):
        startup = "dump_same_target" if mode == "dump_memory" else "ok"
        result = _run_active_target_tcl(tmp_path, tclsh, prelude, startup, args, pass_fds)
        stdout = tap_rows(range(128, 192)) + " 1* board.cpu cortex_m little board.cpu halted\n" + result.stdout
        stderr = " 2* other.cpu cortex_m little other.cpu reset\n" + result.stderr + tap_rows(range(64 + extra_taps))
        return runner.RunResult(tuple(args), result.returncode, stdout, stderr, result.timed_out, result.duration_sec)

    monkeypatch.setattr(openocd_reader, "run_openocd", run)
    app = server_module.build_server(context=write_context)
    arguments = {"mode": mode, "target_cfg": _GENERIC}
    if mode == "dump_memory":
        arguments.update(start_address="0x0", length_bytes=4, output_filename="dump.bin")
    _, result = await app.call_tool("jtag_probe_and_dump", arguments)

    assert result["tap_ids"] == [f"0x{idx:08x}" for idx in (*range(128, 192), *range(64))]
    assert result["tap_ids_truncated"] is bool(extra_taps)
    if mode == "dump_memory":
        assert Path(result["output_path"]).read_bytes() == b"data"
        assert result["sha256"] == sha256(b"data").hexdigest()
        assert result["target_state_before"] == "running"
        assert result["target_left_halted"]
    events = [json.loads(line) for line in write_context.audit.path.read_text().splitlines()]
    assert [event["phase"] for event in events] == ["started", "completed"]


@pytest.mark.asyncio
@pytest.mark.parametrize(("startup", "error"), [
    ("during_dump", "power or reset transition"),
    ("dump_resumed", "OpenOCD did not keep the selected target halted"),
    ("dump_switched", "OpenOCD did not keep the selected target halted"),
    ("dump_switch_restored", "OpenOCD did not keep the selected target halted"),
    ("dump_polled_reset", "power or reset transition"),
    ("shutdown_reset", "reported a power, reset, or target-selection transition"),
])
async def test_dump_transition_rejects_complete_data_and_latches_audit(
    tmp_path, monkeypatch, tclsh, qualification, write_context, startup, error,
):
    _, _, captured, prelude = qualification
    write_context.detected_override = jtag_census()
    launches = []

    def run(args, *, pass_fds, **kwargs):
        launches.append(args)
        result = _run_active_target_tcl(tmp_path, tclsh, prelude, startup, args, pass_fds)
        _, dump_fd = pass_fds
        # A complete write must not be published if the target changed during the dump.
        assert os.pread(dump_fd, 5, 0) == b"data"
        startup_log, state_receipt, halt_log, dump_log = (
            line for line in result.stdout.splitlines()
            if not line.startswith((
                "HWBENCH_OPENOCD_DISPATCHED_", "HWBENCH_OPENOCD_COMPLETE_", "HWBENCH_OPENOCD_SESSION_INVALID_",
            ))
        )
        assert (startup_log, halt_log, dump_log) == ("jtag arp_init", "halt", "dump_image")
        assert state_receipt.startswith("HWBENCH_OPENOCD_DUMP_STATE_")
        assert state_receipt.endswith(" running")
        assert result.ok is (startup == "shutdown_reset")
        return result

    monkeypatch.setattr(openocd_reader, "run_openocd", run)
    server = server_module.build_server(context=write_context)
    arguments = {
        "mode": "dump_memory", "target_cfg": _GENERIC, "start_address": "0x0",
        "length_bytes": 4, "output_filename": "dump.bin",
    }
    with pytest.raises(ToolError, match=rf"(?s)indeterminate_hardware:.*{error}"):
        await server.call_tool("jtag_probe_and_dump", arguments)
    with pytest.raises(ToolError, match="indeterminate_audit"):
        await server.call_tool("jtag_probe_and_dump", arguments)

    assert len(captured) == len(launches) == 1
    assert not list(write_context.settings.dumps_dir.iterdir())
    events = [json.loads(line) for line in write_context.audit.path.read_text().splitlines()]
    assert [event["phase"] for event in events] == ["started", "latched", "failed"]


@pytest.mark.parametrize(("body", "failure"), [
    (None, "Unsupported CH347 VID/PID dialect"),
    ("catch {init}", "tried to leave config mode"),
    ("rename ocd_process_reset {}", "ocd_process_reset"),
    ("set ::banks {{name nrf5 driver nrf5 target nrf52.cpu base 0}}", "expected nRF52 main flash bank"),
    ("set ::banks {{name nrf52.flash target nrf52.cpu base 0}}", "missing the required driver field"),
    ("lappend ::banks {name alias driver nrf5 target nrf52.cpu base 0}", "more than one bank"),
])
def test_incompatible_openocd_config_is_refused(qualification, body, failure) -> None:
    scripts, _, _, prelude = qualification
    if body is None:
        # The native legacy handler is registered before the profile is sourced.
        prelude.append("set legacy_mode config")
    else:
        profile = scripts / _MODERN
        profile.write_text(profile.read_text() + body + "\n")
    with pytest.raises(VerificationError, match=failure) as error:
        openocd_reader.qualify_target(target_cfg=_MODERN, nrf_flash=True, **_ADAPTER)
    assert type(error.value) is VerificationError


def test_openocd_rejects_a_changed_effective_topology(qualification) -> None:
    scripts, _, _, _ = qualification
    profile = scripts / _GENERIC
    profile.write_text(profile.read_text() + "set ::location_limit 2\n")
    with pytest.raises(VerificationError, match="did not retain the complete USB port topology selector"):
        openocd_reader.qualify_target(target_cfg=_GENERIC, **_ADAPTER)


@pytest.mark.parametrize(("body", "failure"), [
    ("catch {init}", "tried to leave config mode.*init"),
    ("catch {transport init}", "tried to leave config mode.*transport init"),
    ("catch {shutdown}", "tried to leave config mode.*shutdown"),
    ("catch {adapter serial OTHER}", "forbidden selector.*adapter serial"),
    ("set ::deny_port_update tcl", "did not disable the tcl port"),
])
def test_generic_target_must_stay_in_config_mode_with_restorable_binding(qualification, body, failure) -> None:
    scripts, _, _, _ = qualification
    profile = scripts / _GENERIC
    profile.write_text(profile.read_text() + body + "\n")
    with pytest.raises(VerificationError, match=failure):
        openocd_reader.qualify_target(target_cfg=_GENERIC, **_ADAPTER)


def test_generic_target_restores_both_native_selectors(qualification) -> None:
    scripts, _, _, prelude = qualification
    prelude.extend(("set ::expected_serial CH347-1", "set ::expected_location 1-2"))
    profile = scripts / _GENERIC
    profile.write_text(profile.read_text() + "adapter serial OTHER\n")
    openocd_reader.qualify_target(target_cfg=_GENERIC, serial_number="CH347-1", **_ADAPTER)


def test_serial_only_target_forbids_setting_the_omitted_location(qualification) -> None:
    scripts, _, _, prelude = qualification
    prelude.append("set ::expected_serial CH347-1")
    profile = scripts / _GENERIC
    body = profile.read_text().replace("adapter usb location 9-5", "adapter serial OTHER")
    profile.write_text(body)
    arguments = _ADAPTER | {"usb_location": None, "serial_number": "CH347-1"}
    openocd_reader.qualify_target(target_cfg=_GENERIC, **arguments)
    profile.write_text(body + "catch {adapter usb location 9-5}\n")
    with pytest.raises(VerificationError, match="forbidden selector.*adapter usb location"):
        openocd_reader.qualify_target(target_cfg=_GENERIC, **arguments)


def test_generic_target_rejects_native_private_dialect_even_with_generic_script_text(qualification) -> None:
    _, _, _, prelude = qualification
    prelude.append("set legacy_mode config")
    with pytest.raises(VerificationError, match="Unsupported CH347 VID/PID dialect"):
        openocd_reader.qualify_target(target_cfg=_GENERIC, **_ADAPTER)


def test_openocd_overlength_topology_falls_back_only_when_optional_and_a_serial_is_usable() -> None:
    longest = "123-12.12.12.1.2"
    too_long = f"{longest}.2"
    assert len(longest) == 16
    resolve = openocd_reader.resolve_openocd_location
    assert resolve(f" {longest}:1.0 ", serial_number="CH347-1", required=True) == longest
    assert resolve(longest, serial_number=None) == longest
    assert resolve(too_long, serial_number="CH347-1") is None
    with pytest.raises(AdapterIdentityError, match="would truncate USB port topology"):
        resolve(too_long, serial_number="CH347-1", required=True)
    with pytest.raises(AdapterIdentityError, match="would truncate USB port topology"):
        resolve(too_long, serial_number=None)
    with pytest.raises(AdapterIdentityError, match="invalid USB port topology"):
        resolve("１-２", serial_number="CH347-1")
    with pytest.raises(AdapterIdentityError, match="adapter serial"):
        resolve(too_long, serial_number="CH347-1}\nshutdown")
    with pytest.raises(AdapterIdentityError, match="topology is unavailable"):
        resolve(None, serial_number="CH347-1", required=True)
    config = openocd_reader.config_text(
        target_cfg=None, serial_number="CH347-1", **(_ADAPTER | {"usb_location": too_long})
    )
    assert "adapter serial {CH347-1}" in config
    assert "adapter usb location" not in config


def test_openocd_rejects_unbound_target_before_resolving_the_profile(monkeypatch) -> None:
    monkeypatch.setattr(openocd_reader, "openocd_scripts_dir", lambda: pytest.fail("unbound profile resolved"))
    with pytest.raises(AdapterIdentityError, match="stable adapter selector"):
        openocd_reader.qualify_target(target_cfg=_GENERIC, **(_ADAPTER | {"usb_location": None}))


def test_generic_target_binding_is_restored_after_sourcing(tmp_path) -> None:
    profile = _GENERIC
    target = tmp_path / profile
    target.parent.mkdir()
    target.write_text("init\n")
    config = openocd_reader.config_text(scripts=tmp_path, target_cfg=profile, **_ADAPTER)
    setup, _, remaining = config.partition(f"source {{{target}}}")
    assert "adapter usb vid_pid 0x1a86 0x55dd" in setup
    assert "adapter usb location {1-2}" in setup
    assert "[adapter usb location]" in setup
    assert "adapter usb vid_pid 0x1a86 0x55dd" in remaining
    assert "adapter usb location {1-2}" in remaining
    assert "[adapter usb location]" in remaining
    assert "adapter speed 5000" in remaining


@pytest.mark.parametrize(("returncode", "timed_out", "extra_receipt"), [
    (0, False, None),
    (1, False, None),
    (0, True, None),
    (0, False, "rejection-stdout"),
    (0, False, "rejection-stderr"),
    (0, False, "dispatch-stderr"),
    (0, False, "configured-stderr"),
])
def test_qualification_requires_clean_exit_and_fresh_completion(
    monkeypatch, qualification, returncode, timed_out, extra_receipt,
):
    def run(argv, **kwargs):
        # An error can emit output, and a process can exit without running checks.
        marker = argv[-1].split("echo ")[-1].splitlines()[0]
        stdout = marker if returncode or timed_out or extra_receipt else "OpenOCD configured successfully"
        stderr = ""
        if extra_receipt:
            rejected = argv[argv.index("--") + 3].split()[-1]
            assert rejected.startswith("HWBENCH_OPENOCD_CONFIG_REJECTED_")
            if extra_receipt == "rejection-stdout":
                stdout += f"\n{rejected}"
            elif extra_receipt == "rejection-stderr":
                stderr = rejected
            elif extra_receipt == "configured-stderr":
                stderr = rejected.replace("CONFIG_REJECTED", "CONFIGURED")
            else:
                stderr = rejected.replace("CONFIG_REJECTED", "DISPATCHED")
        return runner.RunResult(tuple(argv), returncode, stdout, stderr, timed_out, 0)

    monkeypatch.setattr(runner, "run", run)
    with pytest.raises(VerificationError, match="Hardware-free OpenOCD qualification failed"):
        openocd_reader.qualify_target(target_cfg=_GENERIC, **_ADAPTER)


@pytest.mark.parametrize("diagnostic", [
    "bwrap: No permissions to create a new namespace, likely because the kernel does not allow non-privileged users",
    "bwrap: Creating new namespace failed: Operation not permitted",
    "bwrap: setting up uid map: Permission denied",
    "prior diagnostic\nBWrap: setting up GID map: PERMISSION DENIED",
    "bwrap: No permissions to create new namespace",
])
def test_user_namespace_denial_is_an_actionable_dependency_error(monkeypatch, openocd_install, diagnostic):
    def run(argv, **kwargs):
        return runner.RunResult(tuple(argv), 1, "", diagnostic, False, 0)

    monkeypatch.setattr(runner, "run", run)
    with pytest.raises(DependencyMissingError, match="Enable unprivileged user namespaces"):
        openocd_reader.qualify_target(target_cfg=_GENERIC, **_ADAPTER)


@pytest.mark.parametrize("diagnostic", [
    pytest.param("bwrap: namespace setup failed\nPermission denied", id="cross-line"),
    pytest.param("bwrap: Permission denied before namespace setup", id="denial-before-context"),
    pytest.param("prior diagnostic\vbwrap: namespace setup: Permission denied", id="non-lf-separator"),
    pytest.param(" bwrap: namespace setup: Permission denied", id="indented-prefix"),
    pytest.param("bwrap: " + "namespace " * 4096 + "unrelated failure", id="repeated-context"),
])
def test_other_bubblewrap_diagnostics_are_generic_qualification_failures(monkeypatch, openocd_install, diagnostic):
    def run(argv, **kwargs):
        return runner.RunResult(tuple(argv), 1, "", diagnostic, False, 0)

    monkeypatch.setattr(runner, "run", run)
    with pytest.raises(VerificationError, match="Hardware-free OpenOCD qualification failed"):
        openocd_reader.qualify_target(target_cfg=_GENERIC, **_ADAPTER)


def test_bubblewrap_without_fd_bind_support_requires_upgrade(monkeypatch, openocd_install):
    def run(argv, **kwargs):
        return runner.RunResult(tuple(argv), 1, "", "bwrap: Unknown option --ro-bind-fd\n", False, 0)

    monkeypatch.setattr(runner, "run", run)
    with pytest.raises(DependencyMissingError, match="Upgrade bubblewrap"):
        openocd_reader.qualify_target(target_cfg=_GENERIC, **_ADAPTER)


@pytest.fixture
def nix_runtime_sandbox(monkeypatch):
    package = "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-openocd"
    dependency = "/nix/store/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb-libsigc++-2.12.1"
    executable = Path(f"{package}/bin/openocd")
    scripts = Path(f"{package}/share/openocd/scripts")
    monkeypatch.setattr(runner, "require_binary", lambda name: f"/usr/bin/{name}")

    def sandbox(stdout, *, returncode=0, timed_out=False):
        def query(argv, **kwargs):
            assert argv == ["/usr/bin/nix-store", "--query", "--requisites", package]
            return runner.RunResult(tuple(argv), returncode, stdout, "", timed_out, 0)

        monkeypatch.setattr(runner, "run", query)
        return openocd_reader._qualification_sandbox(executable, scripts)

    return package, dependency, sandbox


@pytest.mark.parametrize(("extra_packages", "ending"), [(1, ""), (1022, "\n")])
def test_nix_runtime_mounts_only_the_library_closure(nix_runtime_sandbox, extra_packages, ending):
    package, dependency, sandbox = nix_runtime_sandbox
    dependencies = [dependency, *(f"/nix/store/{i:032d}-{'x' * 211}" for i in range(extra_packages))]
    packages = [*dependencies, package]
    argv = sandbox("\n".join(packages) + ending)
    mounts = {
        tuple(argv[i + 1:i + 3])
        for i, arg in enumerate(argv)
        if arg == "--ro-bind-try" and argv[i + 1].startswith("/nix/store/")
    }
    libraries = {f"{root}/{lib}" for root in packages for lib in ("lib", "lib64")}
    assert mounts == {(lib, lib) for lib in libraries}
    assert set(argv).isdisjoint({"/nix/store", *packages, "--bind", "--bind-try", "--dev-bind", "--dev-bind-try"})


@pytest.mark.parametrize(("returncode", "timed_out"), [(1, False), (0, True)])
def test_nix_runtime_reports_failed_query_without_treating_diagnostics_as_records(
    nix_runtime_sandbox, returncode, timed_out,
):
    package, _, sandbox = nix_runtime_sandbox
    stdout = f"{package}\n" + "error\n" * 250_000 + "closure unavailable\n"
    with pytest.raises(DependencyMissingError, match="closure unavailable$") as error:
        sandbox(stdout, returncode=returncode, timed_out=timed_out)
    assert len(str(error.value)) < 4096


def test_nix_runtime_rejects_successful_query_with_too_many_packages(nix_runtime_sandbox):
    package, _, sandbox = nix_runtime_sandbox
    dependencies = "".join(f"/nix/store/{i:032d}-dependency-{i}\n" for i in range(1024))
    with pytest.raises(DependencyMissingError, match="exceeds 1024 package records"):
        sandbox(dependencies + f"{package}\n")


def test_nix_runtime_rejects_successful_query_with_too_much_text(nix_runtime_sandbox):
    package, _, sandbox = nix_runtime_sandbox
    with pytest.raises(DependencyMissingError, match="exceeds 256 KiB"):
        sandbox(f"{package}\n/nix/store/" + "x" * (256 * 1024))


@pytest.mark.parametrize("record", [
    "", "/nix//store/{child}", "/nix/store/./{child}", "/nix/store/{child}/nested", "/nix/store/..",
    "/nix/store/{child}\x00", "/nix/store/{child}\v/nix/store/{child}",
    "/nix/store/not-a-package", f"/nix/store/{'e' * 32}-bad-hash",
])
def test_nix_runtime_rejects_noncanonical_closure_records(nix_runtime_sandbox, record):
    package, _, sandbox = nix_runtime_sandbox
    with pytest.raises(DependencyMissingError, match="Could not determine the Nix OpenOCD runtime closure"):
        sandbox(f"{package}\n{record.format(child='b' * 32 + '-dep')}\n")


def test_nix_runtime_requires_requested_package_in_closure(nix_runtime_sandbox):
    _, dependency, sandbox = nix_runtime_sandbox
    with pytest.raises(DependencyMissingError, match="Could not determine the Nix OpenOCD runtime closure"):
        sandbox(f"{dependency}\n")


def test_portable_prefix_cannot_mount_host_sysfs(tmp_path, monkeypatch, qualification):
    (tmp_path / "lib").symlink_to("/sys")
    monkeypatch.setattr(runner, "run", lambda *a, **kw: pytest.fail("unsafe mount reached bubblewrap"))
    with pytest.raises(DependencyMissingError, match="Unsafe OpenOCD qualification mount"):
        openocd_reader.qualify_target(target_cfg=_GENERIC, **_ADAPTER)


@pytest.mark.asyncio
@pytest.mark.parametrize("approve", [False, True])
@pytest.mark.parametrize("target_mode", ["flash_program", "ram_download"])
async def test_program_qualification_precedes_staging_and_transaction(
    write_context, tmp_path, monkeypatch, approve, target_mode,
) -> None:
    write_context.detected_override = jtag_census()
    write_context.settings = replace(write_context.settings, ram_range=(0x20000000, 0x20000100))
    server = server_module.build_server(context=write_context)
    image = write_context.settings.workspace / "image.bin"
    image.write_bytes(b"data")
    calls = []
    flash = target_mode == "flash_program"
    target_cfg = _MODERN if flash else _GENERIC
    executable = tmp_path / "openocd"
    executable.touch()
    qualification = None
    stage_file = server_module.stage_file

    def phases():
        return [json.loads(line)["phase"] for line in write_context.audit.path.read_text().splitlines()]

    def qualify(**kwargs):
        nonlocal qualification
        calls.append("qualify")
        assert kwargs["target_cfg"] == target_cfg and kwargs["serial_number"] == "CH347-1"
        assert kwargs["usb_location"] == "1-2"
        assert kwargs["nrf_flash"] is flash
        assert "started" not in phases()
        if not approve:
            raise VerificationError("incompatible OpenOCD profile")
        qualification = make_qualified_openocd(
            executable, openocd_reader.OpenOcdRequest(**kwargs), text="exact config",
        )
        return qualification

    def stage(*args, **kwargs):
        calls.append("stage")
        assert "started" not in phases()
        return stage_file(*args, **kwargs)

    def write(*args, **kwargs):
        calls.append("write")
        assert phases() == ["started"]
        assert kwargs["qualified"] is qualification
        assert (kwargs["serial_number"], kwargs["usb_location"]) == ("CH347-1", "1-2")
        kwargs["guard"]()
        return JtagWriteResult(
            verified=True, target_mode=target_mode, image_sha256=kwargs["image_sha256"],
            start_address=kwargs["start_address"], implies_erase=flash, reset_performed=False,
            openocd_log_tail="", audit_id="",
        )

    monkeypatch.setattr(openocd_reader, "qualify_target", qualify)
    monkeypatch.setattr(server_module, "stage_file", stage)
    monkeypatch.setattr(openocd_writer, "write_image", write)
    args = {
        "image_path": image.name, "target_cfg": target_cfg, "target_mode": target_mode,
        "start_address": "0x0" if flash else "0x20000000",
    }
    if approve:
        result = await server.call_tool("jtag_write_image", args)
        assert result[1]["verified"]
        assert calls == ["qualify", "stage", "write"]
        assert phases() == ["started", "completed"]
    else:
        with pytest.raises(ToolError, match="incompatible OpenOCD profile"):
            await server.call_tool("jtag_write_image", args)
        assert calls == ["qualify"]
        assert phases() == ["denied"]


@pytest.mark.asyncio
@pytest.mark.parametrize("reset_after", [False, True])
async def test_program_missing_reset_hook_is_denied_before_staging(
    write_context, monkeypatch, qualification, reset_after,
) -> None:
    _, _, captured, prelude = qualification
    prelude.append("rename ocd_process_reset {}")
    write_context.detected_override = jtag_census()
    server = server_module.build_server(context=write_context)
    image = write_context.settings.workspace / "image.bin"
    image.write_bytes(b"data")

    monkeypatch.setattr(server_module, "stage_file", lambda *a, **kw: pytest.fail("image was staged"))
    monkeypatch.setattr(openocd_writer, "write_image", lambda *a, **kw: pytest.fail("writer was dispatched"))
    monkeypatch.setattr(openocd_reader, "run_openocd", lambda *a, **kw: pytest.fail("live OpenOCD was launched"))
    with pytest.raises(
        ToolError,
        match=(
            r"(?s)verification_failed: Hardware-free OpenOCD qualification failed.*"
            r"HWBENCH_OPENOCD_CONFIG_REJECTED_[0-9a-f]{32}.*ocd_process_reset"
        ),
    ):
        await server.call_tool("jtag_write_image", {
            "image_path": image.name, "target_cfg": _MODERN,
            "start_address": "0x0", "reset_after": reset_after,
        })

    assert len(captured) == 1
    events = [json.loads(line) for line in write_context.audit.path.read_text().splitlines()]
    assert [event["phase"] for event in events] == ["denied"]
    assert write_context.audit.admission_state() == "ready"


@pytest.mark.asyncio
@pytest.mark.parametrize(("tool", "args"), [
    ("jtag_probe_and_dump", {}),
    ("jtag_probe_and_dump", {"mode": "dump_memory", "length_bytes": 4, "start_address": "0x20000000"}),
    ("control_jtag_target", {"action": "halt"}),
])
async def test_rejected_generic_profile_is_denied_before_write_transaction(write_context, monkeypatch, tool, args):
    write_context.detected_override = jtag_census()
    server = server_module.build_server(context=write_context)
    qualified_requests = []

    def deny(**kwargs):
        qualified_requests.append(kwargs)
        raise VerificationError("profile tried init while sourcing")

    monkeypatch.setattr(openocd_reader, "qualify_target", deny)
    monkeypatch.setattr(openocd_reader, "run_openocd", lambda *a, **kw: pytest.fail("unqualified live OpenOCD"))
    with pytest.raises(ToolError, match="profile tried init while sourcing"):
        await server.call_tool(tool, args | {"target_cfg": _GENERIC})
    request, = qualified_requests
    assert request["target_cfg"] == _GENERIC and not request.get("nrf_flash", False)
    phases = [json.loads(line)["phase"] for line in write_context.audit.path.read_text().splitlines()]
    assert phases == ["denied"]


@pytest.mark.parametrize("target_cfg, transport", [("target/other.cfg", "swd"), (_LEGACY, "jtag")])
def test_unapproved_flash_profile_is_rejected_before_resolution(monkeypatch, target_cfg, transport) -> None:
    monkeypatch.setattr(openocd_reader, "openocd_scripts_dir", lambda: pytest.fail("unapproved profile resolved"))
    with pytest.raises(VerificationError, match="supports only SWD"):
        openocd_reader.qualify_target(
            target_cfg=target_cfg, nrf_flash=True, **(_ADAPTER | {"transport": transport}),
        )


def test_approved_name_cannot_alias_an_unapproved_profile(qualification) -> None:
    scripts, _, _, _ = qualification
    approved = scripts / _MODERN
    other = approved.with_name("other.cfg")
    approved.rename(other)
    approved.symlink_to(other.name)
    with pytest.raises(VerificationError, match="resolves to an unapproved target script"):
        openocd_reader.qualify_target(target_cfg=_MODERN, nrf_flash=True, **_ADAPTER)
