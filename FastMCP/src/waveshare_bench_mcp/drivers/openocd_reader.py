"""OpenOCD adapter probes and memory dumps.

Without a profile, OpenOCD checks configuration only: `init` would initialize
the adapter, run transport/DAP setup, and can drive the debug lines or trigger
reset recovery. Stock target scripts may additionally write debug, watchdog
and clock registers in `examine-end`, so any profile requires target control.
"""

from __future__ import annotations

import os
import re
import stat
import tempfile
from collections.abc import Callable, Iterator
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass
from pathlib import Path

from .. import runner
from ..errors import (
    AdapterIdentityError,
    DependencyMissingError,
    IndeterminateHardwareError,
    ToolInputError,
    VerificationError,
    WorkspaceViolation,
)
from ..models import JtagResult
from ..safety import (
    HEX_ADDRESS,
    PinnedArtifact,
    open_dump_directory,
    open_workspace_directory,
    publish_artifact_files,
    require_tcl_safe_path,
)
from ..settings import Settings
from .discovery import (
    CH347_GENERIC_USB_DIALECT,
    normalize_usb_location,
    openocd_scripts_dir,
    run_openocd,
    target_cfg_path,
)
from .flashrom_reader import require_unused_dump_path, verification_record_path

_USB_LOCATION = re.compile(r"[0-9]+-[0-9]+(?:\.[0-9]+)*")
# OpenOCD's adapter layer silently truncates longer selectors in config mode.
_USB_LOCATION_LIMIT = 16
OPENOCD_DUMP_MAX_BYTES = 16_777_216

_RUNTIME_LIBRARIES = ("/lib", "/lib64", "/lib32", "/usr/lib", "/usr/lib64", "/usr/lib32", "/usr/local/lib")
_NIX_CLOSURE_MAX_PACKAGES = 1024
# A Nix record fits in 256 ASCII bytes: store prefix, hash, dash, name and LF.
_NIX_CLOSURE_MAX_TEXT = 256 * 1024
_NIX_STORE_PACKAGE = re.compile(r"/nix/store/[0-9abcdfghijklmnpqrsvwxyz]{32}-[A-Za-z0-9+._?=-]{1,211}")
_FORBIDDEN_MOUNTS = (Path("/dev"), Path("/proc"), Path("/sys"))
# The first context also ends first; trying later contexts only rescans the suffix.
_BWRAP_USERNS_DENIAL = re.compile(
    r"^bwrap:(?:.*?no permissions to create (?:a )?new namespace|"
    r"(?>.*?(?:namespace|uid map|gid map)).*?(?:operation not permitted|permission denied))",
    re.IGNORECASE | re.MULTILINE,
)
_BWRAP_FD_BIND_UNSUPPORTED = re.compile(r"^bwrap: Unknown option --ro-bind-fd$", re.MULTILINE)
_RECEIPT_PREFIX = re.compile(
    r"HWBENCH_OPENOCD_(CONFIG_REJECTED|CONFIGURED|DISPATCHED|COMPLETE|SESSION_INVALID|QUALIFIED)_"
)

_MAX_TAP_IDS = 128
_TAP_LINE = re.compile(
    r"^[^\S\n]*+\d++[^\S\n]++\S++[^\S\n]++[YyNn][^\S\n]++(?P<idcode>0x[0-9a-fA-F]{1,8}+)(?!\S)",
    re.MULTILINE,
)

# OpenOCD's built-in find prefers cwd and then falls back through `-s`, user,
# site and compiled-in directories. Keep Tcl source/find within one root,
# including direct `source` calls and paths reached through symlinks.
_SCRIPT_LOOKUP = """\
rename ocd_find {}
rename find {}
proc ocd_find {name} {
    set path [file normalize [file join $::hwbench_scripts $name]]
    if {[string first "${::hwbench_scripts}/" $path] != 0 || ![file isfile $path]} {
        error "OpenOCD script is outside the selected scripts directory or not a file: $name"
    }
    return $path
}
proc find {name} { return [ocd_find $name] }
rename source hwbench_source
proc source {name} { uplevel 1 [list hwbench_source [find $name]] }
"""

_NRF_FLASH_PROFILES = frozenset({"target/nrf52.cfg", "target/nordic/nrf52.cfg"})
_STM32F1_FLASH_PROFILES = frozenset({"target/stm32f1x.cfg", "target/st/stm32f1x.cfg"})
_FLASH_PROFILES = {
    "nrf52": _NRF_FLASH_PROFILES,
    "stm32f1x": _STM32F1_FLASH_PROFILES,
}
_CONFIG_GUARDS = """\
set ::hwbench_blocked_command {}
set ::hwbench_saved_commands {}
proc hwbench_refuse_config_command {name} {
    set ::hwbench_blocked_command $name
    error "$name is forbidden while sourcing an OpenOCD target profile"
}
proc hwbench_block_config_command {name} {
    if {[llength [info commands $name]]} {
        set saved hwbench_config_command_[llength $::hwbench_saved_commands]
        rename $name $saved
        lappend ::hwbench_saved_commands $name $saved
        proc $name args [list hwbench_refuse_config_command $name]
    }
}
foreach hwbench_name [concat {init ocd_init {jtag arp_init} {jtag arp_init-reset} shutdown exit} \
                             [info commands {* init}]] {
    hwbench_block_config_command $hwbench_name
}
"""
_RESTORE_GUARDS = """\
if {$::hwbench_blocked_command ne "" || [command mode] ne "config"} {
    error "The OpenOCD script tried to leave config mode or use a forbidden selector: $::hwbench_blocked_command"
}
foreach {hwbench_name hwbench_saved} $::hwbench_saved_commands {
    rename $hwbench_name {}
    rename $hwbench_saved $hwbench_name
}
"""

_DISABLE_PORTS = """\
foreach hwbench_server {gdb telnet tcl} {
    $hwbench_server port disabled
    if {[string trim [$hwbench_server port]] ne "disabled"} {
        error "OpenOCD did not disable the $hwbench_server port"
    }
}
"""
_DISABLE_TARGET_PORTS = """\
foreach hwbench_target [target names] {
    $hwbench_target configure -gdb-port disabled
    if {[string trim [$hwbench_target cget -gdb-port]] ne "disabled"} {
        error "OpenOCD did not disable the GDB port for $hwbench_target"
    }
}
"""

# Replace OpenOCD's JTAG startup recovery and adapter sense callbacks after
# sourcing the profile. Leave init_reset alone: explicit reset modes use it.
_NO_AUTOMATIC_RESETS = """\
set ::hwbench_connection_changed 0
set ::hwbench_allow_srst 0
proc jtag_init {} { jtag arp_init }
proc hwbench_connection_transition {} {
    set ::hwbench_connection_changed 1
    puts $::hwbench_session_invalid
}
foreach event {power_dropout power_restore} {
    proc $event {} { hwbench_connection_transition }
}
foreach event {srst_asserted srst_deasserted} {
    proc $event {} {
        if {!$::hwbench_allow_srst} { hwbench_connection_transition }
    }
}
"""
REQUIRE_STABLE_CONNECTION = (
    "if {$::hwbench_connection_changed} { error {OpenOCD detected a power or reset transition} }"
)
# Native reset dispatch can poll before invoking ocd_process_reset. Allow SRST
# only after entering that hook and checking everything reported before it.
_INSTALL_REQUESTED_RESET_GUARD = """\
if {[catch {
    set ::hwbench_requested_reset_mode {}
    rename ocd_process_reset hwbench_native_process_reset
    proc ocd_process_reset {mode} {
        if {$::hwbench_requested_reset_mode ne $mode} {
            hwbench_connection_transition
            error {OpenOCD attempted an unrequested reset}
        }
        set ::hwbench_requested_reset_mode {}
        if {$::hwbench_connection_changed} { error {OpenOCD detected a power or reset transition} }
        if {[info exists ::hwbench_target_changed] && $::hwbench_target_changed} {
            error {OpenOCD tried to change the selected target}
        }
        set ::hwbench_allow_srst 1
        uplevel 1 [list hwbench_native_process_reset $mode]
    }
} hwbench_reset_guard_error]} {
    echo $::hwbench_config_rejected
    error "OpenOCD could not install the ocd_process_reset guard: $hwbench_reset_guard_error"
}"""


def _requested_reset(mode: str) -> str:
    return (
        f"set ::hwbench_requested_reset_mode {mode}\nreset {mode}\n"
        "if {!$::hwbench_allow_srst} { error {OpenOCD did not enter the requested reset} }\n"
        "set ::hwbench_allow_srst 0"
    )


# OpenOCD can poll before dispatching native commands and run a profile
# callback between checks and operations that use the globally selected target.
_REQUIRE_BOUND_TARGET = (
    "if {$::hwbench_target_changed || $::hwbench_bound_target eq {}} "
    "{ error {OpenOCD could not bind the selected target} }"
)
_BIND_TARGET = "\n".join((
    """\
set ::hwbench_bound_target {}
set ::hwbench_target_changed 0
rename targets hwbench_bound_targets
proc targets {args} {
    if {![llength $args] || ($::hwbench_bound_target ne {} &&
        [llength $args] == 1 && [lindex $args 0] eq $::hwbench_bound_target)} {
        return [hwbench_bound_targets {*}$args]
    }
    set ::hwbench_target_changed 1
    puts $::hwbench_session_invalid
    error {OpenOCD tried to change the selected target}
}
set ::hwbench_bound_target [target current]""",
    REQUIRE_STABLE_CONNECTION,
    _REQUIRE_BOUND_TARGET,
))
_REQUIRE_BOUND_TARGET_HALTED = "\n".join((
    "set hwbench_observed_target [target current]",
    "set hwbench_observed_state [$::hwbench_bound_target curstate]",
    REQUIRE_STABLE_CONNECTION,
    """\
if {$::hwbench_target_changed || $hwbench_observed_target ne $::hwbench_bound_target ||
    $hwbench_observed_state ne "halted"} {
    error {OpenOCD did not keep the selected target halted}
}""",
))

# Check interpreter state, not a human-formatted bank listing or a version
# banner. `flash list` in config mode reports declarations without probing.
_NRF_FLASH_CONFIG_CHECKS = """\
if {[target names] ne "nrf52.cpu" || [target current] ne "nrf52.cpu"} {
    error {OpenOCD did not configure the expected nrf52.cpu target}
}
nrf52.cpu configure -work-area-size 0
if {[nrf52.cpu cget -work-area-size] != 0} {
    error {OpenOCD did not disable the target RAM work area}
}
set banks [flash list]
if {[llength $banks] == 0} { error {OpenOCD flash list did not report bank 0} }
set bank [lindex $banks 0]
foreach field {name driver target base} {
    if {![dict exists $bank $field]} {
        error "OpenOCD flash list bank 0 is missing the required $field field"
    }
}
set base [dict get $bank base]
if {[dict get $bank name] ne "nrf52.flash" || [dict get $bank driver] ne "nrf5" ||
    [dict get $bank target] ne "nrf52.cpu" || ![string is integer -strict $base] || $base != 0} {
    error {OpenOCD did not configure the expected nRF52 main flash bank}
}
set index 0
foreach bank [lrange $banks 1 end] {
    incr index
    if {![dict exists $bank base]} {
        error "OpenOCD flash list bank $index is missing the required base field"
    }
    set base [dict get $bank base]
    if {![string is integer -strict $base] || $base < 0} {
        error {Invalid base address in OpenOCD flash list}
    }
    if {$base == 0} {
        error {OpenOCD declared more than one bank at address zero}
    }
}
"""

_STM32F1_FLASH_CONFIG_CHECKS = """\
if {[target names] ne "stm32f1x.cpu" || [target current] ne "stm32f1x.cpu"} {
    error {OpenOCD did not configure the expected stm32f1x.cpu target}
}
stm32f1x.cpu configure -work-area-size 0
if {[stm32f1x.cpu cget -work-area-size] != 0} {
    error {OpenOCD did not disable the target RAM work area}
}
set banks [flash list]
if {[llength $banks] == 0} { error {OpenOCD flash list did not report bank 0} }
set bank [lindex $banks 0]
foreach field {name driver target base} {
    if {![dict exists $bank $field]} {
        error "OpenOCD flash list bank 0 is missing the required $field field"
    }
}
set base [dict get $bank base]
if {[dict get $bank name] ne "stm32f1x.flash" || [dict get $bank driver] ne "stm32f1x" ||
    [dict get $bank target] ne "stm32f1x.cpu" || ![string is integer -strict $base] || $base != 0x08000000} {
    error {OpenOCD did not configure the expected STM32F1x main flash bank}
}
set index 0
foreach bank [lrange $banks 1 end] {
    incr index
    if {![dict exists $bank base]} {
        error "OpenOCD flash list bank $index is missing the required base field"
    }
    set base [dict get $bank base]
    if {![string is integer -strict $base] || $base < 0} {
        error {Invalid base address in OpenOCD flash list}
    }
    if {$base >= 0x08000000 && $base < 0x08080000} {
        error {OpenOCD declared an overlapping flash bank in [0x08000000, 0x08080000)}
    }
}
"""


@dataclass(frozen=True)
class OpenOcdRequest:
    pid: int
    speed_khz: int
    transport: str
    target_cfg: str | None
    serial_number: str | None = None
    usb_location: str | None = None
    nrf_flash: bool = False
    flash_profile: str | None = None

    def __post_init__(self) -> None:
        if self.nrf_flash and self.flash_profile not in (None, "nrf52"):
            raise ValueError(f"conflicting nrf_flash=True and flash_profile={self.flash_profile!r}")
        if self.nrf_flash and self.flash_profile is None:
            object.__setattr__(self, "flash_profile", "nrf52")
        elif self.flash_profile == "nrf52" and not self.nrf_flash:
            object.__setattr__(self, "nrf_flash", True)


@dataclass(frozen=True, slots=True)
class _TargetScript:
    root: Path
    path: Path
    root_stat: os.stat_result
    file_stat: os.stat_result

    @classmethod
    def capture(cls, target_cfg: str, scripts: Path | None) -> _TargetScript:
        root = scripts.resolve() if scripts is not None else openocd_scripts_dir()
        path = target_cfg_path(target_cfg, scripts=root)
        try:
            root_stat, file_stat = root.lstat(), path.lstat()
        except OSError as exc:
            raise VerificationError(f"Could not inspect the OpenOCD target script {path}: {exc}") from exc
        if not stat.S_ISDIR(root_stat.st_mode) or not stat.S_ISREG(file_stat.st_mode):
            raise VerificationError(f"OpenOCD scripts root or target script changed before qualification: {path}")
        return cls(root, path, root_stat, file_stat)

    def require_current(self) -> None:
        try:
            root_stat, file_stat = self.root.lstat(), self.path.lstat()
        except OSError as exc:
            raise VerificationError(f"Could not verify the qualified OpenOCD target script {self.path}: {exc}") from exc
        if (
            not stat.S_ISDIR(root_stat.st_mode)
            or not os.path.samestat(root_stat, self.root_stat)
            or not stat.S_ISREG(file_stat.st_mode)
            or _file_fingerprint(file_stat) != _file_fingerprint(self.file_stat)
        ):
            raise VerificationError(f"OpenOCD scripts root or target script changed since qualification: {self.path}")


@dataclass(frozen=True)
class QualifiedOpenOcd:
    executable: str
    config_text: str
    request: OpenOcdRequest
    executable_stat: os.stat_result
    target_script: _TargetScript


@dataclass(frozen=True)
class OpenOcdExecution:
    result: runner.RunResult
    argv: tuple[str, ...]
    config_text: str


def _checked_serial(serial_number: str | None) -> str | None:
    if not serial_number:
        return None
    if not serial_number.strip() or "\0" in serial_number:
        raise AdapterIdentityError("OpenOCD cannot safely use the adapter's blank or NUL-containing USB serial")
    try:
        return require_tcl_safe_path(serial_number, "adapter serial")
    except ToolInputError as exc:
        raise AdapterIdentityError(exc.message) from exc


def resolve_openocd_location(
    usb_location: str | None, *, serial_number: str | None, required: bool = False
) -> str | None:
    """Return the native topology selector; never silently weaken a required selector."""
    location = normalize_usb_location(usb_location)
    if location is None:
        if required:
            raise AdapterIdentityError(
                "OpenOCD requires the configured USB port topology, but the adapter's topology is unavailable"
            )
        return None
    if not _USB_LOCATION.fullmatch(location):
        raise AdapterIdentityError(f"invalid USB port topology {location!r}")
    if len(location) > _USB_LOCATION_LIMIT:
        if not required and _checked_serial(serial_number):
            return None
        raise AdapterIdentityError(
            f"OpenOCD would truncate USB port topology {location!r}; use a shorter physical port chain "
            "or select the adapter by a usable USB serial without requiring this topology"
        )
    return location


def require_openocd_selector(
    serial_number: str | None, usb_location: str | None
) -> None:
    """Refuse target control unless the adapter has a stable USB selector."""
    serial = _checked_serial(serial_number)
    location = resolve_openocd_location(usb_location, serial_number=serial)
    if serial is None and location is None:
        raise AdapterIdentityError(
            "OpenOCD target control requires a stable adapter selector: the CH347 "
            "reports neither a serial number nor a usable USB port topology."
        )


def openocd_address(start_address: str, length: int) -> int:
    if not isinstance(start_address, str) or not HEX_ADDRESS.fullmatch(start_address):
        raise VerificationError(f"invalid OpenOCD hex address {start_address!r}")
    address = int(start_address, 16)
    if type(length) is not int or length <= 0:
        raise VerificationError("OpenOCD memory range must have positive length")
    if address + length > 0x1_0000_0000:
        raise VerificationError("OpenOCD memory range exceeds the 32-bit address space")
    return address


def _capped_speed(speed_khz: int, transport: str) -> int:
    if type(speed_khz) is not int:
        raise VerificationError("adapter_speed_khz must be an integer")
    return min(max(speed_khz, 100), 5000 if transport == "swd" else 60000)


def require_nrf_flash_profile(target_cfg: str, transport: str) -> None:
    if target_cfg not in _NRF_FLASH_PROFILES or transport != "swd":
        raise VerificationError(
            "flash_program supports only SWD with target/nrf52.cfg or "
            "target/nordic/nrf52.cfg on nRF52832 512 KiB"
        )


def resolve_flash_profile(target_cfg: str, transport: str) -> str:
    """Return the qualified OpenOCD SWD flash profile name ('nrf52' or 'stm32f1x')."""
    if transport == "swd":
        if target_cfg in _NRF_FLASH_PROFILES:
            return "nrf52"
        if target_cfg in _STM32F1_FLASH_PROFILES:
            return "stm32f1x"
    raise VerificationError(
        "flash_program supports only SWD with target/nrf52.cfg (or target/nordic/nrf52.cfg) "
        "on nRF52832 512 KiB, or target/stm32f1x.cfg (or target/st/stm32f1x.cfg) on STM32F1x"
    )


def _safe_mount(path: Path) -> str:
    resolved = path.resolve()
    if resolved == Path("/") or any(resolved.is_relative_to(root) for root in _FORBIDDEN_MOUNTS):
        raise DependencyMissingError(f"Unsafe OpenOCD qualification mount: {path}")
    return str(path)


def _nix_runtime_libraries(executable: Path) -> list[Path]:
    store = Path("/nix/store")
    if not executable.is_relative_to(store):
        return []
    parts = executable.relative_to(store).parts
    if not parts:
        return []
    package = store / parts[0]
    # Nix records absolute loader and RPATH locations. Expose only lib/lib64
    # from this package's closure, not the complete store or environment.
    nix_store = runner.require_binary("nix-store")
    try:
        result = runner.run(
            [nix_store, "--query", "--requisites", str(package)],
            timeout=5, env={"LC_ALL": "C", "PATH": os.defpath},
        )
    except (OSError, runner.BackendSupervisionError) as exc:
        raise DependencyMissingError(f"Could not query the Nix OpenOCD runtime closure: {exc}") from exc
    error = "Could not determine the Nix OpenOCD runtime closure"
    if not result.ok:
        raise DependencyMissingError(f"{error}: {result.tail()}")
    stdout = result.stdout
    if len(stdout) > _NIX_CLOSURE_MAX_TEXT:
        raise DependencyMissingError(f"{error}: output exceeds {_NIX_CLOSURE_MAX_TEXT // 1024} KiB")
    # The runner normalizes LF. Split at most once per allowed record, leaving
    # either an empty final item for the optional LF or evidence of overflow.
    records = stdout.split("\n", _NIX_CLOSURE_MAX_PACKAGES)
    if not records[-1]:
        records.pop()
    if len(records) > _NIX_CLOSURE_MAX_PACKAGES:
        raise DependencyMissingError(f"{error}: output exceeds {_NIX_CLOSURE_MAX_PACKAGES} package records")
    if str(package) not in records or any(not _NIX_STORE_PACKAGE.fullmatch(line) for line in records):
        raise DependencyMissingError(f"{error}: {result.tail()}")
    return [path / lib for path in map(Path, records) for lib in ("lib", "lib64")]


def _qualification_sandbox(executable: Path, scripts: Path) -> list[str]:
    # Start empty; configure runtime and script mounts before mounting the
    # generated config and exact executable at launch.
    bwrap = runner.require_binary("bwrap")
    nix_libraries = _nix_runtime_libraries(executable)
    argv = [
        bwrap,
        "--unshare-all", "--unshare-user", "--disable-userns",
        "--die-with-parent", "--new-session", "--cap-drop", "ALL",
        "--proc", "/proc", "--remount-ro", "/proc", "--dev", "/dev",
        "--dir", "/tmp", "--chdir", "/tmp",
    ]
    parent = executable.parent
    prefix = parent.parent if parent.name in {"bin", "sbin"} else parent
    runtime = [
        Path("/etc/ld.so.cache"), *map(Path, _RUNTIME_LIBRARIES),
        prefix / "lib", prefix / "lib64", *nix_libraries,
    ]
    for path in dict.fromkeys(runtime):
        mount = _safe_mount(path)
        argv.extend(("--ro-bind-try", mount, mount))
    mount = _safe_mount(scripts)
    argv.extend(("--ro-bind", mount, mount))
    return argv


def _marker(stage: str, nonce: str) -> str:
    return f"HWBENCH_OPENOCD_{stage}_{nonce}"


def _scan_receipts(result: runner.RunResult, nonce: str) -> tuple[set[str], set[str], bool]:
    """Track all occurrences and prove dispatch/completion order only on stdout."""
    seen: set[str] = set()
    exact_unique: set[str] = set()
    ordered_stdout = False
    nonce_length = len(nonce)
    for stream, output in enumerate((result.stdout, result.stderr)):
        size = len(output)
        for match in _RECEIPT_PREFIX.finditer(output):
            nonce_start = match.end()
            if not output.startswith(nonce, nonce_start):
                continue
            stage = match[1]
            if stage in seen:
                exact_unique.discard(stage)
                continue
            seen.add(stage)
            start = match.start()
            end = nonce_start + nonce_length
            if (start == 0 or output[start - 1] == "\n") and (end == size or output[end] == "\n"):
                if stream == 0 and stage == "COMPLETE" and "DISPATCHED" in exact_unique:
                    ordered_stdout = True
                exact_unique.add(stage)
    return seen, exact_unique, ordered_stdout


def _file_fingerprint(info: os.stat_result) -> tuple[int, int, int, int, int]:
    # Ignore atime: qualification itself reads scripts and executes the backend.
    return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns


def _require_matching_executable(
    executable: str | Path, current: os.stat_result, expected: os.stat_result,
) -> None:
    if not stat.S_ISREG(current.st_mode) or _file_fingerprint(current) != _file_fingerprint(expected):
        raise VerificationError(f"OpenOCD executable changed since qualification began: {executable}")


@contextmanager
def _pin_executable(
    executable: str | Path, *, expected: os.stat_result | None = None,
) -> Iterator[tuple[int, os.stat_result]]:
    fd = None
    try:
        try:
            # O_PATH does not open a device or block on a FIFO; fstat rejects
            # those along with a symlink substituted at the final component.
            fd = os.open(executable, os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC)
            current = os.fstat(fd)
        except OSError as exc:
            if expected is not None:
                raise VerificationError(
                    f"Could not verify the qualified OpenOCD executable at {executable}: {exc}"
                ) from exc
            raise DependencyMissingError(f"Could not inspect the selected OpenOCD executable: {exc}") from exc
        if expected is not None:
            _require_matching_executable(executable, current, expected)
        elif not stat.S_ISREG(current.st_mode):
            raise DependencyMissingError(f"The selected OpenOCD executable is not a regular file: {executable}")
        yield fd, current
    finally:
        if fd is not None:
            os.close(fd)


def _require_unchanged_executable(executable: Path, expected: os.stat_result) -> None:
    try:
        current = executable.lstat()
    except OSError as exc:
        raise VerificationError(f"Could not verify the qualified OpenOCD executable at {executable}: {exc}") from exc
    _require_matching_executable(executable, current, expected)


def qualify_target(
    *,
    pid: int,
    speed_khz: int,
    transport: str,
    target_cfg: str,
    serial_number: str | None = None,
    usb_location: str | None = None,
    nrf_flash: bool = False,
    flash_profile: str | None = None,
) -> QualifiedOpenOcd:
    """Exercise the exact target configuration with no access to bench hardware.

    Pin the executable and check the selected script and scripts-root identity.
    These checks do not freeze dependencies, runtime libraries, or in-place writes.
    Keep the installed toolchain operator-controlled.
    """
    effective_profile = flash_profile or ("nrf52" if nrf_flash else None)
    request = OpenOcdRequest(
        pid=pid, speed_khz=speed_khz, transport=transport, target_cfg=target_cfg,
        serial_number=serial_number, usb_location=usb_location,
        nrf_flash=nrf_flash or effective_profile == "nrf52",
        flash_profile=effective_profile,
    )
    if effective_profile == "nrf52":
        require_nrf_flash_profile(target_cfg, transport)
    elif effective_profile is not None:
        resolved = resolve_flash_profile(target_cfg, transport)
        if resolved != effective_profile:
            raise VerificationError(f"target_cfg {target_cfg!r} does not match flash profile {effective_profile!r}")
    require_openocd_selector(serial_number, usb_location)
    text, target_script = _render_config(request, None)
    assert target_script is not None
    scripts = target_script.root
    try:
        executable = Path(runner.require_binary("openocd")).resolve(strict=True)
    except OSError as exc:
        raise DependencyMissingError(f"Could not inspect the selected OpenOCD executable: {exc}") from exc
    nonce = os.urandom(16).hex()
    marker = _marker("QUALIFIED", nonce)
    rejected = _marker("CONFIG_REJECTED", nonce)
    with (
        _pin_executable(executable) as (executable_fd, executable_stat),
        tempfile.TemporaryDirectory(prefix="hwbench_openocd_qualify_", ignore_cleanup_errors=True) as private,
    ):
        argv = _qualification_sandbox(executable, scripts)
        config = Path(private) / "openocd.cfg"
        config.write_text(text, encoding="utf-8")
        argv.extend((
            "--ro-bind", str(config), "/hwbench.cfg",
            # A runtime or scripts mount may cover the executable's parent.
            "--ro-bind-fd", str(executable_fd), _safe_mount(executable),
            "--", str(executable),
            "-c", f"set ::hwbench_config_rejected {rejected}",
            "-f", "/hwbench.cfg", "-c", f"{_INSTALL_REQUESTED_RESET_GUARD}\necho {marker}\nshutdown",
        ))
        try:
            result = runner.run(
                argv, timeout=10, env={"LC_ALL": "C", "PATH": os.defpath}, pass_fds=(executable_fd,),
            )
        except (OSError, runner.BackendSupervisionError) as exc:
            raise DependencyMissingError(f"Could not run isolated OpenOCD qualification: {exc}") from exc
        finally:
            _require_unchanged_executable(executable, executable_stat)
            target_script.require_current()
    if not result.ok and _BWRAP_FD_BIND_UNSUPPORTED.search(result.stderr):
        raise DependencyMissingError(
            "OpenOCD qualification requires bubblewrap with --ro-bind-fd support. "
            "Upgrade bubblewrap; no pathname-based fallback is used."
        )
    if not result.ok and _BWRAP_USERNS_DENIAL.search(result.stderr):
        raise DependencyMissingError(
            "OpenOCD qualification requires working bubblewrap user namespaces. "
            "Enable unprivileged user namespaces for this service or run it in an environment "
            f"that permits bubblewrap; no unsandboxed fallback is used. {result.tail()}"
        )
    if result.ok:
        seen, exact_unique, _ = _scan_receipts(result, nonce)
        if "QUALIFIED" in exact_unique and len(seen) == 1:
            return QualifiedOpenOcd(
                executable=str(executable), config_text=text, request=request, executable_stat=executable_stat,
                target_script=target_script,
            )
    raise VerificationError(
        f"Hardware-free OpenOCD qualification failed for {executable} with {scripts}: {result.tail()}"
    )


def config_text(
    *,
    pid: int,
    speed_khz: int,
    transport: str,
    target_cfg: str | None,
    serial_number: str | None = None,
    usb_location: str | None = None,
    scripts: Path | None = None,
    nrf_flash: bool = False,
    flash_profile: str | None = None,
) -> str:
    request = OpenOcdRequest(
        pid=pid, speed_khz=speed_khz, transport=transport, target_cfg=target_cfg,
        serial_number=serial_number, usb_location=usb_location,
        nrf_flash=nrf_flash, flash_profile=flash_profile,
    )
    return _render_config(request, scripts)[0]


def _render_config(request: OpenOcdRequest, scripts: Path | None) -> tuple[str, _TargetScript | None]:
    transport = request.transport
    if transport not in {"jtag", "swd"}:
        raise VerificationError("transport must be 'jtag' or 'swd'")
    serial = _checked_serial(request.serial_number)
    location = resolve_openocd_location(request.usb_location, serial_number=serial)
    binding = [
        CH347_GENERIC_USB_DIALECT,
        f"adapter usb vid_pid 0x1a86 0x{request.pid:04x}",
        # The generic driver may also support product name filtering; clear
        # it to keep VID/PID and the selected stable identifier authoritative.
        'if {[command mode adapter usb product_name] eq "config"} { adapter usb product_name {} }',
    ]
    omitted_selectors = []
    # The libusb backend checks USB topology, then opens the device and checks its serial.
    if serial is not None:
        binding.extend((
            'if {[command mode adapter serial] ne "config"} { error {OpenOCD lacks a native serial selector} }',
            f"adapter serial {{{serial}}}",
        ))
    else:
        omitted_selectors.append("adapter serial")
    if location is not None:
        binding.extend((
            'if {[command mode adapter usb location] ne "config"} '
            "{ error {OpenOCD lacks a native USB location selector} }",
            f"adapter usb location {{{location}}}",
            f'if {{[string trim [adapter usb location]] ne "adapter usb location: {location}"}} '
            "{ error {OpenOCD did not retain the complete USB port topology selector} }",
        ))
    else:
        omitted_selectors.append("adapter usb location")
    speed = _capped_speed(request.speed_khz, transport)
    setup = [
        "adapter driver ch347", *binding, f"adapter speed {speed}", _DISABLE_PORTS,
        f"transport select {transport}",
    ]
    if request.target_cfg is None:
        return "\n".join(("noinit", *setup, "")), None
    target_script = _TargetScript.capture(request.target_cfg, scripts)
    root = require_tcl_safe_path(target_script.root, "OpenOCD scripts directory")
    effective_profile = request.flash_profile
    if effective_profile is not None:
        allowed_scripts = _FLASH_PROFILES.get(effective_profile, frozenset())
        if target_script.path.relative_to(target_script.root).as_posix() not in allowed_scripts:
            raise VerificationError(
                f"The selected {effective_profile} profile resolves to an unapproved target script"
            )
    source = require_tcl_safe_path(target_script.path, "target_cfg path")
    lines = [
        "noinit",
        "if {[catch {",
        *setup,
        _CONFIG_GUARDS,
        # OpenOCD cannot clear an omitted filter once the profile has set it.
        # Both active filters can instead be reapplied after sourcing.
        *(f"hwbench_block_config_command {{{selector}}}" for selector in omitted_selectors),
        f"set ::hwbench_scripts {{{root}}}", _SCRIPT_LOOKUP, f"source {{{source}}}",
        _RESTORE_GUARDS, *binding, f"adapter speed {speed}", _DISABLE_PORTS, _DISABLE_TARGET_PORTS,
        f'if {{[adapter name] ne "ch347" || [transport select] ne "{transport}"}} '
        "{ error {OpenOCD did not retain CH347 and the requested transport} }",
        f'if {{[string trim [adapter speed]] ne "adapter speed: {speed} kHz"}} '
        "{ error {OpenOCD did not apply the capped adapter speed} }",
        *(
            [_NRF_FLASH_CONFIG_CHECKS]
            if effective_profile == "nrf52"
            else [_STM32F1_FLASH_CONFIG_CHECKS]
            if effective_profile == "stm32f1x"
            else []
        ),
        "} hwbench_config_error]} {",
        "    echo $::hwbench_config_rejected",
        "    error $hwbench_config_error",
        "}",
    ]
    return "\n".join(lines) + "\n", target_script


def execute(
    settings: Settings,
    *,
    pid: int,
    speed_khz: int,
    transport: str,
    target_cfg: str | None,
    commands: str,
    timeout: float,
    serial_number: str | None = None,
    usb_location: str | None = None,
    qualified: QualifiedOpenOcd | None = None,
    nrf_flash: bool = False,
    flash_profile: str | None = None,
    pass_fds: tuple[int, ...] = (),
    guard: Callable[[], object] | None = None,
    before_init: str = "",
) -> OpenOcdExecution:
    """Run post-init target commands, with optional live configuration before init."""
    effective_profile = flash_profile or ("nrf52" if nrf_flash else None)
    if target_cfg is None and (commands or before_init or effective_profile is not None):
        raise VerificationError("OpenOCD commands require a qualified target profile")
    if target_cfg is not None:
        require_openocd_selector(serial_number, usb_location)
    if target_cfg is not None and qualified is None:
        qualified = qualify_target(
            pid=pid, speed_khz=speed_khz, transport=transport, target_cfg=target_cfg,
            serial_number=serial_number, usb_location=usb_location,
            nrf_flash=nrf_flash, flash_profile=effective_profile,
        )
    if qualified is not None and (
        target_cfg is None
        or qualified.request != OpenOcdRequest(
            pid=pid, speed_khz=speed_khz, transport=transport, target_cfg=target_cfg,
            serial_number=serial_number, usb_location=usb_location,
            nrf_flash=nrf_flash or effective_profile == "nrf52",
            flash_profile=effective_profile,
        )
    ):
        raise VerificationError("OpenOCD configuration was not qualified for this target profile and adapter request")
    nonce = os.urandom(16).hex()
    complete = _marker("COMPLETE" if qualified is not None else "CONFIGURED", nonce)
    if qualified is not None:
        rejected = _marker("CONFIG_REJECTED", nonce)
        prefix = ["-c", f"set ::hwbench_config_rejected {rejected}"]
        text = qualified.config_text
        script = f"puts {{{complete}}}\nflush stdout\nshutdown"
    else:
        prefix = []
        text = config_text(
            pid=pid, speed_khz=speed_khz, transport=transport, target_cfg=None,
            serial_number=serial_number, usb_location=usb_location,
        )
        script = f"echo {complete}\nshutdown"
    if commands:
        invalid = _marker("SESSION_INVALID", nonce)
        dispatched = _marker("DISPATCHED", nonce)
        script = "\n".join(
            part for part in (
                f"set ::hwbench_session_invalid {invalid}", _NO_AUTOMATIC_RESETS,
                _INSTALL_REQUESTED_RESET_GUARD,
                # Jim commands do not trigger OpenOCD's native dispatch polling.
                f"puts {{{dispatched}}}", "flush stdout", before_init,
                "init", REQUIRE_STABLE_CONNECTION, commands, script,
            ) if part
        )
    with (
        open_workspace_directory(settings) as workspace,
        PinnedArtifact(workspace, "openocd_cfg") as config,
        ExitStack() as descriptors,
    ):
        with os.fdopen(config._require_open(), "w", encoding="utf-8", closefd=False) as handle:
            handle.write(text)
        config.freeze()
        argv = [*prefix, "-f", config.backend_path, "-c", script]
        executable = qualified.executable if qualified is not None else None
        backend_fds = (config.fd, *pass_fds)
        # A failed endpoint check is pre-I/O, not a backend supervision failure.
        if guard is not None:
            guard()
        executable_fd = None
        if qualified is not None:
            executable_fd, _ = descriptors.enter_context(
                _pin_executable(qualified.executable, expected=qualified.executable_stat)
            )
            qualified.target_script.require_current()
        try:
            result = run_openocd(
                argv, timeout=timeout, executable=executable, pass_fds=backend_fds, executable_fd=executable_fd,
            )
        except runner.BackendSupervisionError as exc:
            if target_cfg is not None:
                raise IndeterminateHardwareError(
                    f"OpenOCD supervision failed; target state is indeterminate: {exc}"
                ) from exc
            raise
        if qualified is not None and not result.timed_out:
            try:
                qualified.target_script.require_current()
            except VerificationError as exc:
                raise IndeterminateHardwareError(
                    f"OpenOCD target script evidence changed during execution; target state is indeterminate: {exc}"
                ) from exc
    if qualified is None:
        if result.ok and not result.has_unique_marker(complete):
            raise VerificationError(f"OpenOCD did not confirm adapter configuration acceptance: {result.tail()}")
    elif not result.timed_out:
        seen, exact_unique, ordered_stdout = _scan_receipts(result, nonce)
        # Unsupported phases never authorize the run. Even malformed active
        # receipts make a pre-init refusal uncertain.
        if (
            not seen.isdisjoint(("QUALIFIED", "CONFIGURED"))
            or (not commands and not seen.isdisjoint(("DISPATCHED", "SESSION_INVALID")))
            or ("CONFIG_REJECTED" in seen and (result.ok or len(seen) > 1))
        ):
            raise IndeterminateHardwareError(
                "OpenOCD reported contradictory target configuration receipts; target state is indeterminate"
            )
        if result.returncode > 0 and "CONFIG_REJECTED" in exact_unique:
            raise VerificationError(f"OpenOCD rejected the target configuration before init: {result.tail()}")
        if result.ok:
            # Shutdown can still report a transition after completion.
            # Any emission invalidates the session, even repeats.
            if "SESSION_INVALID" in seen:
                raise IndeterminateHardwareError(
                    "OpenOCD reported a power, reset, or target-selection transition; target state is indeterminate"
                )
            if "COMPLETE" not in exact_unique:
                raise IndeterminateHardwareError(
                    "OpenOCD did not confirm target operation completion; "
                    f"target state is indeterminate: {result.tail()}"
                )
            if commands and ("DISPATCHED" not in exact_unique or not ordered_stdout):
                raise IndeterminateHardwareError(
                    "OpenOCD did not confirm target dispatch before completion on stdout; "
                    "target state is indeterminate: "
                    f"{result.tail()}"
                )
    return OpenOcdExecution(result=result, argv=result.argv, config_text=text)


def parse_tap_ids(*outputs: str) -> tuple[list[str], bool]:
    """Return the first 128 TAP IDs from the streams in order, and whether any were omitted."""
    tap_ids: list[str] = []
    for output in outputs:
        if "0x" not in output:
            continue
        for match in _TAP_LINE.finditer(output):
            if len(tap_ids) == _MAX_TAP_IDS:
                return tap_ids, True
            tap_ids.append(match["idcode"].lower())
    return tap_ids, False


def _parse_dump_state(marker: str, *outputs: str) -> str | None:
    """Read one exact state receipt without splitting the output streams."""
    after_lf = "\n" + marker
    state = None
    for output in outputs:
        start = 0
        if not output.startswith(marker):
            newline = output.find(after_lf)
            if newline < 0:
                continue
            start = newline + 1
        if state is not None or output.find(after_lf, start) >= 0:
            return None
        value_start = start + len(marker)
        if not output.startswith(" ", value_start):
            return None
        value_start += 1
        for candidate in ("halted", "running", "reset"):
            end = value_start + len(candidate)
            if output.startswith(candidate, value_start) and (end == len(output) or output[end] == "\n"):
                state = candidate
                break
        else:
            return None
    return state


def probe(
    settings: Settings,
    *,
    pid: int,
    speed_khz: int,
    transport: str,
    target_cfg: str | None,
    serial_number: str | None = None,
    usb_location: str | None = None,
    qualified: QualifiedOpenOcd | None = None,
    guard: Callable[[], object] | None = None,
) -> JtagResult:
    if target_cfg is not None:
        settings.policy.require("jtag_control")
        require_openocd_selector(serial_number, usb_location)
    execution = execute(
        settings,
        pid=pid,
        speed_khz=speed_khz,
        transport=transport,
        target_cfg=target_cfg,
        commands="scan_chain" if target_cfg is not None else "",
        timeout=60,
        serial_number=serial_number,
        usb_location=usb_location,
        qualified=qualified,
        guard=guard,
    )
    if target_cfg is not None and execution.result.timed_out:
        raise IndeterminateHardwareError(
            "OpenOCD target probe timed out; target state is indeterminate"
        )
    if not execution.result.ok:
        operation = "probe" if target_cfg is not None else "configuration check"
        message = f"OpenOCD {operation} failed: {execution.result.tail()}"
        if target_cfg is not None:
            raise IndeterminateHardwareError(f"{message}; target state is indeterminate")
        raise VerificationError(message)
    tap_ids, tap_ids_truncated = (
        parse_tap_ids(execution.result.stdout, execution.result.stderr) if target_cfg is not None else ([], False)
    )
    return JtagResult(
        mode="probe_only",
        tap_ids=tap_ids,
        tap_ids_truncated=tap_ids_truncated,
        output_path=None,
        sha256=None,
        target_state_before=None,
        target_left_halted=False,
        openocd_log_tail=execution.result.tail(),
    )


def dump_memory(
    settings: Settings,
    *,
    pid: int,
    speed_khz: int,
    transport: str,
    target_cfg: str,
    start_address: str,
    length_bytes: int,
    output: Path,
    serial_number: str | None = None,
    usb_location: str | None = None,
    qualified: QualifiedOpenOcd | None = None,
    guard: Callable[[], object] | None = None,
) -> JtagResult:
    settings.policy.require("jtag_control")
    if type(length_bytes) is not int or not 1 <= length_bytes <= OPENOCD_DUMP_MAX_BYTES:
        raise VerificationError(f"OpenOCD memory dump length must be an integer from 1 to {OPENOCD_DUMP_MAX_BYTES}")
    require_openocd_selector(serial_number, usb_location)
    address = openocd_address(start_address, length_bytes)
    with open_dump_directory(settings) as dumps, ExitStack() as lifetime:
        name = require_unused_dump_path(dumps, output)
        temporary = lifetime.enter_context(PinnedArtifact(dumps, "jtag_dump", publishable=True))
        state_marker = _marker("DUMP_STATE", os.urandom(16).hex())
        commands = (
            f"{_BIND_TARGET}\n"
            f'echo "{state_marker} [$::hwbench_bound_target curstate]"\n'
            f"{REQUIRE_STABLE_CONNECTION}\n{_REQUIRE_BOUND_TARGET}\nhalt\n{_REQUIRE_BOUND_TARGET_HALTED}\n"
            f"dump_image {{{temporary.backend_path}}} 0x{address:08x} {length_bytes};\n"
            f"{_REQUIRE_BOUND_TARGET_HALTED}"
        )
        execution = execute(
            settings,
            pid=pid,
            speed_khz=speed_khz,
            transport=transport,
            target_cfg=target_cfg,
            commands=commands,
            timeout=180,
            serial_number=serial_number,
            usb_location=usb_location,
            qualified=qualified,
            pass_fds=(temporary.fd,),
            guard=guard,
        )
        if execution.result.timed_out:
            raise IndeterminateHardwareError(
                "OpenOCD target dump timed out; target state is indeterminate"
            )
        if not execution.result.ok:
            raise IndeterminateHardwareError(
                f"OpenOCD dump failed; target state is indeterminate: {execution.result.tail()}"
            )
        stdout, stderr = execution.result.stdout, execution.result.stderr
        try:
            digest, verified_stat = temporary.sha256(length_bytes)
            receipt = publish_artifact_files(
                dumps, (name, temporary, verified_stat), reserved_name=verification_record_path(output).name,
            )
        except (OSError, WorkspaceViolation) as exc:
            raise IndeterminateHardwareError(
                f"Could not publish the OpenOCD dump; target state is indeterminate: {exc}"
            ) from exc
        tap_ids, tap_ids_truncated = parse_tap_ids(stdout, stderr)
        return JtagResult(
            mode="dump_memory",
            tap_ids=tap_ids,
            tap_ids_truncated=tap_ids_truncated,
            output_path=str(receipt.path),
            sha256=digest,
            target_state_before=_parse_dump_state(state_marker, stdout, stderr),
            target_left_halted=True,
            openocd_log_tail=execution.result.tail(),
        )
