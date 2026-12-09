"""OpenOCD programming and target control (write-capability paths)."""

from __future__ import annotations

import os
from collections.abc import Callable

from ..errors import IndeterminateHardwareError, VerificationError, WorkspaceViolation
from ..models import JtagControlResult, JtagWriteResult
from ..safety import PinnedArtifact, open_workspace_directory, require_binary_image
from ..settings import Settings
from .openocd_reader import (
    _BIND_TARGET,
    _REQUIRE_BOUND_TARGET_HALTED,
    OPENOCD_DUMP_MAX_BYTES,
    REQUIRE_STABLE_CONNECTION,
    QualifiedOpenOcd,
    _requested_reset,
    execute,
    openocd_address,
    require_openocd_selector,
    resolve_flash_profile,
)

# Nordic nRF52832 512-KiB main flash (base 0x00000000, 4-KiB pages) and
# STMicroelectronics STM32F1x Medium/High-Density main flash (RM0008: base 0x08000000,
# up to 512 KiB, 1-KiB pages on 0x410 MD or 2-KiB pages on 0x414 HD, 16-bit halfword writes).
_PAGE_SIZE = 4096
_PAGE_COUNT = 128
_FLASH_SIZE = _PAGE_SIZE * _PAGE_COUNT
_STM32F1_FLASH_BASE = 0x08000000
_STM32F1_MAX_FLASH_SIZE = 512 * 1024
_BPROT = (0x40000600, 0x40000604, 0x40000610, 0x40000614)
_VERIFIED_MARKER = "HWBENCH_JTAG_HOST_VERIFIED"
_REQUIRE_SAME_NRF = (
    "if {[read_memory 0x10000060 32 2] ne $hwbench_device} "
    "{ error {The nRF52832 FICR device ID changed during this session} }"
)
_REQUIRE_SAME_STM32F1 = (
    "if {[read_memory 0x1ffff7e8 32 3] ne $hwbench_device} "
    "{ error {The STM32F1x 96-bit unique device ID changed during this session} }"
)
_CONTROL_COMMANDS = {
    "halt": "halt",
    "resume": "resume",
    "reset": _requested_reset("run"),
    "reset_halt": _requested_reset("halt"),
}


def _nrf52832_flash_commands(address: int, size: int, staged_image: str) -> list[str]:
    first, last = address // _PAGE_SIZE, (address + size - 1) // _PAGE_SIZE
    require_target = (
        'if {[target names] ne "nrf52.cpu" || [target current] ne "nrf52.cpu"} '
        '{ error {OpenOCD is not connected to the expected nrf52.cpu target} }'
    )
    require_no_work_area = (
        'if {[nrf52.cpu cget -work-area-size] != 0} { error {Unexpected target RAM work area} }'
    )
    commands = [
        f"""\
proc hwbench_require_main_bank {{probed}} {{
    set banks [flash list]
    if {{[llength $banks] == 0}} {{ error {{OpenOCD flash list did not report bank 0}} }}
    set main [lindex $banks 0]
    set fields {{name driver target base}}
    if {{$probed}} {{ lappend fields size }}
    foreach field $fields {{
        if {{![dict exists $main $field]}} {{
            error "OpenOCD flash list bank 0 is missing the required $field field"
        }}
    }}
    set base [dict get $main base]
    if {{[dict get $main name] ne "nrf52.flash" || [dict get $main driver] ne "nrf5" ||
        [dict get $main target] ne "nrf52.cpu" || ![string is integer -strict $base] || $base != 0}} {{
        error {{OpenOCD bank 0 is not the qualified nRF52832 main flash bank}}
    }}
    if {{$probed}} {{
        set size [dict get $main size]
        if {{![string is integer -strict $size] || $size != {_FLASH_SIZE}}} {{
            error {{OpenOCD main flash bank does not match the qualified size}}
        }}
    }}
    set index 0
    foreach bank [lrange $banks 1 end] {{
        incr index
        foreach field {{name base}} {{
            if {{![dict exists $bank $field]}} {{
                error "OpenOCD flash list bank $index is missing the required $field field"
            }}
        }}
        set name [dict get $bank name]
        set base [dict get $bank base]
        if {{![string is integer -strict $base] || $base < 0}} {{
            error {{Invalid base address in OpenOCD flash list}}
        }}
        # OpenOCD resolves bank names before interpreting a numeric bank index.
        if {{$name eq "nrf52.flash" || $name eq "0" || $base < {_FLASH_SIZE}}} {{
            error {{Ambiguous OpenOCD nRF52832 main flash bank}}
        }}
    }}
}}""",
        require_target,
        require_no_work_area,
        "halt",
        require_no_work_area,
        require_target,
        "set geometry [read_memory 0x10000010 32 2]",
        "if {[lindex [read_memory 0x10000100 32 1] 0] != 0x52832 || "
        f"[lindex $geometry 0] != {_PAGE_SIZE} || [lindex $geometry 1] != {_PAGE_COUNT} || "
        f"[lindex [read_memory 0x10000110 32 1] 0] != {_FLASH_SIZE // 1024}}} "
        "{ error {Expected nRF52832 silicon with 512 KiB main flash and 4 KiB pages} }",
        "set hwbench_device [read_memory 0x10000060 32 2]",
        "if {[llength $hwbench_device] != 2 || "
        "([lindex $hwbench_device 0] == 0 && [lindex $hwbench_device 1] == 0) || "
        "([lindex $hwbench_device 0] == 0xffffffff && [lindex $hwbench_device 1] == 0xffffffff)} "
        "{ error {No usable nRF52832 FICR device ID} }",
        "hwbench_require_main_bank 0",
        REQUIRE_STABLE_CONNECTION,
        "flash probe 0",
    ]
    before_mutation = [require_target]
    for group in range(first // 32, last // 32 + 1):
        low = max(first - 32 * group, 0)
        high = min(last - 32 * group, 31)
        mask = ((1 << (high - low + 1)) - 1) << low
        before_mutation.extend((
            f"set hwbench_protection [read_memory 0x{_BPROT[group]:08x} 32 1]",
            "if {[llength $hwbench_protection] != 1} { error {Incomplete nRF52832 flash protection read} }",
            f"if {{([lindex $hwbench_protection 0] & 0x{mask:08x}) != 0}} "
            "{ error {At least one affected nRF52832 flash page is protected} }",
        ))
    before_mutation.extend((
        _REQUIRE_SAME_NRF,
        "hwbench_require_main_bank 1",
        require_no_work_area,
        REQUIRE_STABLE_CONNECTION,
    ))
    commands.extend((
        *before_mutation,
        f"flash erase_sector 0 {first} {last}",
        *before_mutation,
        f"flash write_bank 0 {{{staged_image}}} 0x{address:08x}",
    ))
    return commands


def _stm32f1x_flash_commands(address: int, size: int, staged_image: str) -> list[str]:
    offset = address - _STM32F1_FLASH_BASE
    require_target = (
        'if {[target names] ne "stm32f1x.cpu" || [target current] ne "stm32f1x.cpu"} '
        '{ error {OpenOCD is not connected to the expected stm32f1x.cpu target} }'
    )
    require_no_work_area = (
        'if {[stm32f1x.cpu cget -work-area-size] != 0} { error {Unexpected target RAM work area} }'
    )
    commands = [
        f"""\
proc hwbench_require_stm32_bank {{probed expected_size}} {{
    set banks [flash list]
    if {{[llength $banks] == 0}} {{ error {{OpenOCD flash list did not report bank 0}} }}
    set main [lindex $banks 0]
    set fields {{name driver target base}}
    if {{$probed}} {{ lappend fields size }}
    foreach field $fields {{
        if {{![dict exists $main $field]}} {{
            error "OpenOCD flash list bank 0 is missing the required $field field"
        }}
    }}
    set base [dict get $main base]
    if {{[dict get $main name] ne "stm32f1x.flash" || [dict get $main driver] ne "stm32f1x" ||
        [dict get $main target] ne "stm32f1x.cpu" || ![string is integer -strict $base] ||
        $base != {_STM32F1_FLASH_BASE}}} {{
        error {{OpenOCD bank 0 is not the qualified STM32F1x main flash bank}}
    }}
    if {{$probed}} {{
        set sz [dict get $main size]
        if {{![string is integer -strict $sz] || $sz != $expected_size}} {{
            error {{OpenOCD STM32F1x main flash size does not match silicon F_SIZE}}
        }}
    }}
    set index 0
    foreach bank [lrange $banks 1 end] {{
        incr index
        foreach field {{name base}} {{
            if {{![dict exists $bank $field]}} {{
                error "OpenOCD flash list bank $index is missing the required $field field"
            }}
        }}
        set name [dict get $bank name]
        set base [dict get $bank base]
        if {{![string is integer -strict $base] || $base < 0}} {{
            error {{Invalid base address in OpenOCD flash list}}
        }}
        set end_addr [expr {{{_STM32F1_FLASH_BASE} + ($probed ? $expected_size : {_STM32F1_MAX_FLASH_SIZE})}}]
        if {{$name eq "stm32f1x.flash" || $name eq "0" || ($base >= {_STM32F1_FLASH_BASE} && $base < $end_addr)}} {{
            error {{Ambiguous OpenOCD STM32F1x main flash bank}}
        }}
    }}
}}""",
        require_target,
        require_no_work_area,
        "halt",
        require_no_work_area,
        require_target,
        "set idcode_words [read_memory 0xe0042000 32 1]",
        "if {[llength $idcode_words] != 1} { error {Incomplete STM32F1x DBGMCU_IDCODE read} }",
        "set dev_id [expr {[lindex $idcode_words 0] & 0xfff}]",
        "if {$dev_id == 0x410} { set hwbench_page_size 1024; set hwbench_wrp_pages 4 } "
        "elseif {$dev_id == 0x414} { set hwbench_page_size 2048; set hwbench_wrp_pages 2 } "
        "else { error {Expected STM32F1x Medium-Density (0x410) or High-Density (0x414) silicon} }",
        "set f_size_words [read_memory 0x1ffff7e0 16 1]",
        "if {[llength $f_size_words] != 1} { error {Incomplete STM32F1x F_SIZE read} }",
        "set f_size_kb [lindex $f_size_words 0]",
        "set hwbench_flash_size [expr {$f_size_kb * 1024}]",
        f"if {{$hwbench_flash_size < 16384 || $hwbench_flash_size > {_STM32F1_MAX_FLASH_SIZE} || "
        f"{offset + size} > $hwbench_flash_size}} "
        "{ error {Image exceeds the attached STM32F1x silicon flash size} }",
        "set hwbench_device [read_memory 0x1ffff7e8 32 3]",
        "if {[llength $hwbench_device] != 3 || "
        "([lindex $hwbench_device 0] == 0 && [lindex $hwbench_device 1] == 0 && [lindex $hwbench_device 2] == 0) || "
        "([lindex $hwbench_device 0] == 0xffffffff && [lindex $hwbench_device 1] == 0xffffffff && "
        "[lindex $hwbench_device 2] == 0xffffffff)} "
        "{ error {No usable STM32F1x 96-bit unique device ID} }",
        "hwbench_require_stm32_bank 0 0",
        REQUIRE_STABLE_CONNECTION,
        "flash probe 0",
        f"set hwbench_first [expr {{{offset} / $hwbench_page_size}}]",
        f"set hwbench_last [expr {{({offset + size - 1}) / $hwbench_page_size}}]",
        """\
proc hwbench_check_stm32_prot {first last wrp_pages} {
    set obr_words [read_memory 0x4002201c 32 1]
    if {[llength $obr_words] != 1} { error {Incomplete STM32F1x FLASH_OBR read} }
    set obr [lindex $obr_words 0]
    if {($obr & 0x2) != 0} { error {STM32F1x readout protection (RDP) is active} }
    set wrpr_words [read_memory 0x40022020 32 1]
    if {[llength $wrpr_words] != 1} { error {Incomplete STM32F1x FLASH_WRPR read} }
    set wrpr [lindex $wrpr_words 0]
    for {set page $first} {$page <= $last} {incr page} {
        set bit [expr {$page / $wrp_pages}]
        if {$bit > 31} { set bit 31 }
        if {(($wrpr >> $bit) & 1) == 0} {
            error "STM32F1x flash page $page is write-protected in FLASH_WRPR"
        }
    }
}""",
    ]
    before_mutation = [
        require_target,
        "hwbench_check_stm32_prot $hwbench_first $hwbench_last $hwbench_wrp_pages",
        _REQUIRE_SAME_STM32F1,
        "hwbench_require_stm32_bank 1 $hwbench_flash_size",
        require_no_work_area,
        REQUIRE_STABLE_CONNECTION,
    ]
    commands.extend((
        *before_mutation,
        "flash erase_sector 0 $hwbench_first $hwbench_last",
        *before_mutation,
        f"flash write_bank 0 {{{staged_image}}} 0x{offset:08x}",
    ))
    return commands


def _readback_commands(staged_image: str, readback: str, address: int, size: int) -> list[str]:
    # dump_image uses debugger reads. Compare binary files on the *host* inside
    # this OpenOCD process, so reset cannot precede verification or reopen an
    # adapter. verify_image would upload and execute a target checksum algorithm.
    return [
        f"dump_image {{{readback}}} 0x{address:08x} {size}",
        f"if {{[file size {{{readback}}}] != {size} || [file size {{{staged_image}}}] != {size}}} "
        "{ error {OpenOCD readback or staged image has the wrong length} }",
        f"set expected [open {{{staged_image}}} rb]",
        f"set actual [open {{{readback}}} rb]",
        f"for {{set offset 0}} {{$offset < {size}}} {{incr offset 65536}} {{",
        "    if {![string equal [read $expected 65536] [read $actual 65536]]} {",
        "        error \"OpenOCD debugger readback differs from the image in the block at byte $offset\"",
        "    }",
        "}",
        "close $actual",
        "close $expected",
    ]


def require_write_range(
    settings: Settings,
    start_address: str,
    target_mode: str,
    *,
    size: int | None = None,
    flash_profile: str = "nrf52",
) -> int:
    """Validate the write extent, or the smallest possible extent before staging."""
    if target_mode not in ("ram_download", "flash_program"):
        raise VerificationError("target_mode must be 'ram_download' or 'flash_program'")
    flash_program = target_mode == "flash_program"
    if size is None:
        size = 2 if (flash_program and flash_profile == "stm32f1x") else (4 if flash_program else 1)
    address = openocd_address(start_address, size)
    end = address + size
    if flash_program:
        if flash_profile == "stm32f1x":
            if address < _STM32F1_FLASH_BASE or end > _STM32F1_FLASH_BASE + _STM32F1_MAX_FLASH_SIZE:
                raise VerificationError(
                    f"image range 0x{address:08x}..0x{end:08x} is outside "
                    "the qualified STM32F1x main flash [0x08000000, 0x08080000)"
                )
            if address % 2 or size % 2:
                raise VerificationError("STM32F1x flash image address and length must be 2-byte aligned")
        else:
            if end > _FLASH_SIZE:
                raise VerificationError(
                    f"image range 0x{address:08x}..0x{end:08x} is outside "
                    "the qualified nRF52832 main flash [0x00000000, 0x00080000)"
                )
            if address % 4 or size % 4:
                raise VerificationError("nRF52832 flash image address and length must be 4-byte aligned")
    else:
        if settings.ram_range is None:
            raise VerificationError(
                "RAM download requires an operator-configured range: set "
                "HWBENCH_RAM_START and HWBENCH_RAM_END (for example 0x20000000/0x20020000)."
            )
        ram_start, ram_end = settings.ram_range
        if not ram_start <= address < end <= ram_end:
            raise VerificationError(
                f"RAM image 0x{address:x}..0x{end:x} is outside the "
                f"configured RAM range 0x{ram_start:x}..0x{ram_end:x}"
            )
    return address


def write_image(
    settings: Settings,
    *,
    pid: int,
    speed_khz: int,
    transport: str,
    target_cfg: str,
    staged_image: PinnedArtifact,
    image_sha256: str,
    start_address: str,
    target_mode: str,
    reset_after: bool = False,
    serial_number: str | None = None,
    usb_location: str | None = None,
    qualified: QualifiedOpenOcd | None = None,
    guard: Callable[[], object] | None = None,
) -> JtagWriteResult:
    settings.policy.require("jtag_program")
    require_openocd_selector(serial_number, usb_location)
    size = staged_image.require_frozen_image(image_sha256).st_size
    if not 1 <= size <= OPENOCD_DUMP_MAX_BYTES:
        raise VerificationError(f"staged image is {size} bytes; expected 1..{OPENOCD_DUMP_MAX_BYTES} bytes")
    staged_path = staged_image.backend_path
    require_binary_image(staged_image)
    flash_program = target_mode == "flash_program"
    flash_profile = resolve_flash_profile(target_cfg, transport) if flash_program else None
    address = require_write_range(
        settings, start_address, target_mode, size=size, flash_profile=flash_profile or "nrf52"
    )
    canonical_address = f"0x{address:08x}"
    if not flash_program:
        programming = [
            _BIND_TARGET,
            "halt",
            _REQUIRE_BOUND_TARGET_HALTED,
            f"load_image {{{staged_path}}} {canonical_address} bin",
            _REQUIRE_BOUND_TARGET_HALTED,
        ]
    elif flash_profile == "stm32f1x":
        programming = _stm32f1x_flash_commands(address, size, staged_path)
    else:
        programming = _nrf52832_flash_commands(address, size, staged_path)

    def check_image_before_launch() -> None:
        if guard is not None:
            guard()
        staged_image.require_frozen_image(image_sha256)

    with open_workspace_directory(settings) as workspace, PinnedArtifact(workspace, "jtag_readback") as readback:
        marker = f"{_VERIFIED_MARKER}_{os.urandom(16).hex()} {size}"
        finish = []
        if flash_profile == "stm32f1x":
            finish.extend((_REQUIRE_SAME_STM32F1, REQUIRE_STABLE_CONNECTION))
        elif flash_program:
            finish.extend((_REQUIRE_SAME_NRF, REQUIRE_STABLE_CONNECTION))
        else:
            finish.append(_REQUIRE_BOUND_TARGET_HALTED)
        if reset_after:
            finish.append(_requested_reset("run"))
        commands = [
            *(
                ['if {[llength [target names]] != 1} { error {reset_after requires one OpenOCD target} }']
                if reset_after and not flash_program else []
            ),
            *programming,
            *_readback_commands(staged_path, readback.backend_path, address, size),
            *finish,
            f"echo {{{marker}}}",
        ]
        before_init_cmd = (
            "stm32f1x.cpu configure -work-area-size 0"
            if flash_profile == "stm32f1x"
            else "nrf52.cpu configure -work-area-size 0"
            if flash_program
            else ""
        )
        execution = execute(
            settings,
            pid=pid,
            speed_khz=speed_khz,
            transport=transport,
            target_cfg=target_cfg,
            commands="\n".join(commands),
            timeout=900 if flash_program else 180,
            # Disable fast RAM loaders so target SRAM never executes uploaded code.
            before_init=before_init_cmd,
            serial_number=serial_number,
            usb_location=usb_location,
            qualified=qualified,
            nrf_flash=flash_profile == "nrf52",
            flash_profile=flash_profile,
            pass_fds=(staged_image.fd, readback.fd),
            guard=check_image_before_launch,
        )
        if execution.result.timed_out:
            raise IndeterminateHardwareError(
                "OpenOCD programming timed out; target state is indeterminate, re-probe before retrying"
            )
        if not execution.result.ok:
            raise IndeterminateHardwareError(
                f"OpenOCD programming failed; target state is indeterminate: {execution.result.tail()}"
            )
        if not execution.result.has_unique_marker(marker, prefix=_VERIFIED_MARKER):
            raise IndeterminateHardwareError(
                f"OpenOCD did not confirm verification of all {size} image bytes; "
                f"target state is indeterminate: {execution.result.tail()}"
            )
        # Tcl compares before any optional reset. Independently check the
        # pinned artifact before reporting programming success to the caller.
        try:
            digest, _ = readback.sha256(size)
        except (OSError, WorkspaceViolation) as exc:
            raise IndeterminateHardwareError(
                f"Could not verify the pinned OpenOCD readback; target state is indeterminate: {exc}"
            ) from exc
        if digest != image_sha256:
            raise IndeterminateHardwareError(
                "OpenOCD readback SHA-256 does not match the staged image; target state is indeterminate"
            )
    return JtagWriteResult(
        verified=True,
        target_mode=target_mode,
        image_sha256=image_sha256,
        start_address=canonical_address,
        implies_erase=flash_program,
        reset_performed=reset_after,
        openocd_log_tail=execution.result.tail(),
        audit_id="",
    )


def control(
    settings: Settings,
    *,
    pid: int,
    speed_khz: int,
    transport: str,
    target_cfg: str,
    action: str,
    serial_number: str | None = None,
    usb_location: str | None = None,
    qualified: QualifiedOpenOcd | None = None,
    guard: Callable[[], object] | None = None,
) -> JtagControlResult:
    settings.policy.require("jtag_control")
    require_openocd_selector(serial_number, usb_location)
    commands = _CONTROL_COMMANDS.get(action)
    if commands is None:
        raise VerificationError(f"unknown action {action!r}")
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
        guard=guard,
    )
    if execution.result.timed_out:
        raise IndeterminateHardwareError("OpenOCD control timed out; target state is indeterminate")
    if not execution.result.ok:
        raise IndeterminateHardwareError(
            f"OpenOCD {action} failed; target state is indeterminate: {execution.result.tail()}"
        )
    return JtagControlResult(
        action=action,
        ok=True,
        openocd_log_tail=execution.result.tail(),
        audit_id="",
    )
