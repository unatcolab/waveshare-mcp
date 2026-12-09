from __future__ import annotations

import asyncio
import hashlib
import os
import stat
import subprocess
import sys
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace

import pytest
from mcp.server.fastmcp.exceptions import ToolError

from waveshare_bench_mcp import safety, server
from waveshare_bench_mcp.audit import AuditLog
from waveshare_bench_mcp.drivers import discovery, flashrom_reader, openocd_reader
from waveshare_bench_mcp.drivers.discovery import DetectedDevice, DeviceSpec
from waveshare_bench_mcp.drivers.serial_endpoint import SerialEndpoint
from waveshare_bench_mcp.errors import AdapterBusyError, AdapterPermissionError
from waveshare_bench_mcp.models import SerialCaptureResult
from waveshare_bench_mcp.settings import Settings

from .conftest import REPO, ch347, make_settings, uart

_IDENTITY = "adapter@1-2"
_CAPTURE_FILE = "fake-capture.bin"


@pytest.fixture
def lock_root(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    parent = tmp_path / "lock-parent"
    parent.mkdir(mode=0o700)
    monkeypatch.setattr(safety, "_DEVICE_LOCK_PARENT", parent)
    return parent / f"waveshare-bench-mcp-{os.geteuid()}"


@pytest.mark.parametrize(
    ("bus", "pid", "tool"),
    [("spi", 0x55DB, "probe_spi_flash"), ("jtag", 0x55DD, "jtag_probe_and_dump")],
)
@pytest.mark.parametrize(
    ("locked_change", "error"),
    [
        ("hidden-backend", r"ambiguous_adapter: 2 physical CH347 adapters"),
        ("unknown-sibling", r"adapter_identity: .*USB backend census is incomplete"),
        ("unknown-selected", r"adapter_identity: .*USB backend census is incomplete"),
    ],
)
@pytest.mark.asyncio
async def test_usb_census_under_lock_refuses_hidden_or_unidentified_backend(
    tmp_path, lock_root, monkeypatch, bus, pid, tool, locked_change, error
) -> None:
    device_map = tmp_path / "devices.yaml"
    device_map.write_text(
        "devices:\n"
        "  - alias: only_selected_backend\n"
        "    device_class: ch347\n"
        "    transport: usb\n"
        "    vid: 0x1a86\n"
        f"    pid: {pid:#x}\n",
        encoding="utf-8",
    )
    settings = replace(make_settings(tmp_path), devices_path=device_map)
    visible = SimpleNamespace(idVendor=0x1A86, idProduct=pid, bus=1, port_numbers=(1,))
    fresh = {
        "hidden-backend": [visible, SimpleNamespace(idVendor=0x1A86, idProduct=0x55DE, bus=1, port_numbers=(2,))],
        "unknown-sibling": [visible, SimpleNamespace(idVendor=None, idProduct=0x55DE, bus=1, port_numbers=(2,))],
        "unknown-selected": [SimpleNamespace(idVendor=0x1A86, bus=1, port_numbers=(1,))],
    }[locked_change]
    scans = 0

    def usb_census():
        nonlocal scans
        scans += 1
        if scans == 1:
            return [visible]
        with pytest.raises(AdapterBusyError):
            with safety.device_lock("ch347"):
                pytest.fail("fresh raw USB census ran outside the CH347 physical lock")
        return fresh

    def unexpected_probe(*args, **kwargs):
        pytest.fail(f"{bus.upper()} would have opened a backend without confirming a unique adapter")

    def unexpected_tty_census(_specs):
        pytest.fail(f"{bus.upper()} USB selection must not enumerate tty devices")

    monkeypatch.setattr(discovery, "_default_usb_enumerator", usb_census)
    monkeypatch.setattr(discovery, "_default_serial_enumerator", unexpected_tty_census)
    if bus == "spi":
        monkeypatch.setattr(flashrom_reader, "probe", unexpected_probe)
    else:
        monkeypatch.setattr(openocd_reader, "run_openocd", unexpected_probe)
    audit = AuditLog(settings)
    try:
        app = server.build_server(context=server.BenchContext(settings, discovery.load_devices(device_map), audit))
        with pytest.raises(ToolError, match=error):
            await app.call_tool(tool, {})
        assert scans == 2
        assert lock_root.is_dir()
    finally:
        audit.close()


def _fake_capture(*, workspace: Path, endpoint: SerialEndpoint, baudrate: int, **_kwargs) -> SerialCaptureResult:
    path = workspace / _CAPTURE_FILE
    data = b"UART test data"
    path.write_bytes(data)
    return SerialCaptureResult(
        port=endpoint.port,
        baudrate=baudrate,
        bytes_captured=len(data),
        raw_path=str(path),
        preview_log_path=str(path.with_suffix(".log")),
        sha256=hashlib.sha256(data).hexdigest(),
        preview=data.decode(),
        capture_truncated=False,
        preview_truncated=False,
    )


async def _capture_uart(settings: Settings) -> None:
    device = uart()
    audit = AuditLog(settings)
    try:
        app = server.build_server(context=server.BenchContext(settings, [], audit, [device]))
        await app.call_tool("capture_serial", {"device_alias_or_port": device.alias})
    finally:
        audit.close()


def _run_contender() -> None:
    lock_parent, workdir = map(Path, sys.argv[1:])
    with pytest.MonkeyPatch.context() as monkeypatch:
        monkeypatch.setattr(safety, "_DEVICE_LOCK_PARENT", lock_parent)
        monkeypatch.setattr(server, "capture", _fake_capture)
        try:
            asyncio.run(_capture_uart(make_settings(workdir)))
        except ToolError as exc:
            if "adapter_busy" not in str(exc):
                raise
            print("busy")
        else:
            print("captured")


@pytest.mark.asyncio
async def test_same_adapter_conflicts_across_processes_and_workspaces(
    tmp_path: Path, lock_root: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    holder = make_settings(tmp_path / "holder")
    contender_workdir = tmp_path / "contender"
    contender = make_settings(contender_workdir)

    def run_contender() -> str:
        result = subprocess.run(
            [
                sys.executable,
                "-c",
                "from tests.test_physical_adapter_locks import _run_contender; _run_contender()",
                str(lock_root.parent),
                str(contender_workdir),
            ],
            cwd=REPO,
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        assert result.returncode == 0, result.stderr
        return result.stdout.strip()

    def capture_while_locked(*, workspace: Path, **kwargs) -> SerialCaptureResult:
        assert workspace == holder.workspace
        assert run_contender() == "busy"
        assert (contender.audit_dir / "write_audit.jsonl").is_file()
        assert not (contender.workspace / _CAPTURE_FILE).exists()
        return _fake_capture(workspace=workspace, **kwargs)

    monkeypatch.setattr(server, "capture", capture_while_locked)
    await _capture_uart(holder)
    assert (holder.workspace / _CAPTURE_FILE).is_file()
    assert run_contender() == "captured"
    assert (contender.workspace / _CAPTURE_FILE).is_file()


def test_device_lock_reuses_private_entry_and_allows_distinct_identity(lock_root: Path) -> None:
    with safety.device_lock(_IDENTITY):
        (entry,) = lock_root.iterdir()
        assert stat.S_IMODE(lock_root.stat().st_mode) == 0o700
        assert stat.S_IMODE(entry.stat().st_mode) == 0o600
        inode = entry.stat().st_ino
        with pytest.raises(AdapterBusyError), safety.device_lock(_IDENTITY):
            pytest.fail("same adapter lock unexpectedly acquired")
        with safety.device_lock("another-adapter"):
            assert len(list(lock_root.iterdir())) == 2
    with safety.device_lock(_IDENTITY):
        assert entry.stat().st_ino == inode


def test_device_lock_accepts_write_search_only_parent(lock_root: Path) -> None:
    parent = lock_root.parent
    parent.chmod(0o300)
    try:
        with safety.device_lock(_IDENTITY):
            with pytest.raises(AdapterBusyError), safety.device_lock(_IDENTITY):
                pytest.fail("same adapter lock unexpectedly acquired")
        with safety.device_lock(_IDENTITY):
            assert lock_root.is_dir()

        parent.chmod(0o322)  # Group/other can write and there is no sticky bit.
        with pytest.raises(AdapterPermissionError, match="unsafe physical adapter lock parent"):
            with safety.device_lock(_IDENTITY):
                pytest.fail("unsafe lock parent accepted")
    finally:
        parent.chmod(0o700)


@pytest.mark.parametrize("kind", ["parent-symlink", "parent-mode", "directory-symlink", "directory-mode"])
def test_unsafe_lock_directory_is_rejected(lock_root: Path, tmp_path: Path, kind: str) -> None:
    target = tmp_path / "untouched"
    target.mkdir(mode=0o700)
    if kind == "parent-symlink":
        lock_root.parent.rmdir()
        lock_root.parent.symlink_to(target, target_is_directory=True)
    elif kind == "parent-mode":
        lock_root.parent.chmod(0o777)  # No sticky bit, so others can replace its entries.
    elif kind == "directory-symlink":
        lock_root.symlink_to(target, target_is_directory=True)
    else:
        lock_root.mkdir()
        lock_root.chmod(0o755)

    with pytest.raises(AdapterPermissionError), safety.device_lock(_IDENTITY):
        pytest.fail("unsafe lock directory accepted")
    assert not list(target.iterdir())
    if kind == "directory-mode":
        assert stat.S_IMODE(lock_root.stat().st_mode) == 0o755
    if kind == "parent-mode":
        assert not lock_root.exists()


@pytest.mark.parametrize("kind", ["symlink", "hardlink", "fifo", "mode"])
def test_unsafe_lock_entry_is_rejected(lock_root: Path, tmp_path: Path, kind: str) -> None:
    with safety.device_lock(_IDENTITY):
        (entry,) = lock_root.iterdir()
    target = tmp_path / "untouched"
    target.write_bytes(b"must not be changed")
    target.chmod(0o600)
    if kind == "mode":
        entry.chmod(0o644)
    else:
        entry.unlink()
        if kind == "symlink":
            entry.symlink_to(target)
        elif kind == "hardlink":
            os.link(target, entry)
        else:
            os.mkfifo(entry, mode=0o600)

    with pytest.raises(AdapterPermissionError), safety.device_lock(_IDENTITY):
        pytest.fail("unsafe lock entry accepted")
    assert target.read_bytes() == b"must not be changed"
    if kind == "mode":
        assert stat.S_IMODE(entry.stat().st_mode) == 0o644


@pytest.mark.parametrize("kind", ["directory", "file"])
def test_foreign_owned_lock_entry_is_rejected(lock_root: Path, monkeypatch: pytest.MonkeyPatch, kind: str) -> None:
    with safety.device_lock(_IDENTITY):
        (entry,) = lock_root.iterdir()
    foreign = (lock_root if kind == "directory" else entry).stat()
    real_fstat = os.fstat

    def fstat_with_foreign_owner(fd: int) -> os.stat_result | SimpleNamespace:
        info = real_fstat(fd)
        if (info.st_dev, info.st_ino) == (foreign.st_dev, foreign.st_ino):
            return SimpleNamespace(st_mode=info.st_mode, st_uid=os.geteuid() + 1, st_nlink=info.st_nlink)
        return info

    monkeypatch.setattr(safety.os, "fstat", fstat_with_foreign_owner)
    with pytest.raises(AdapterPermissionError, match="UID"), safety.device_lock(_IDENTITY):
        pytest.fail("foreign lock entry accepted")


@pytest.mark.parametrize("usb_can_read_serial", [True, False])
def test_ch347_lock_key_ignores_asymmetric_endpoint_discovery(usb_can_read_serial: bool) -> None:
    usb = ch347()
    tty = DetectedDevice(
        spec=DeviceSpec(alias="ch347_uart", description="UART", device_class="uart", transport="ch347", vid=0x1A86),
        serial_port="/dev/ttyUSB9",
    )
    if not usb_can_read_serial:
        tty.serial_number = usb.serial_number
        usb.serial_number = None
    assert usb.lock_id == tty.lock_id == "ch347"
    assert usb.lock_id != uart().lock_id


@pytest.mark.parametrize(
    ("pid", "product"),
    [(0x55DB, None), (0x55E8, "WCH CH347 legacy"), (0x55E8, None), (None, None)],
)
@pytest.mark.asyncio
async def test_generic_wch_mapping_contends_with_legacy_ch347_lock(
    tmp_path, lock_root, monkeypatch, pid, product
) -> None:
    usb_device = SimpleNamespace(idVendor=0x1A86, idProduct=pid, bus=1, port_numbers=(2,))
    tty_port = SimpleNamespace(
        vid=0x1A86, pid=pid, device="/dev/ttyACM0", location="1-2:1.0", serial_number=None, product=product
    )
    renamed = replace(uart().spec, alias="custom_bridge", vid=0x1A86, pid=None, transport="serial")
    (generic_tty,) = discovery.enumerate_devices(
        [renamed], usb_enumerator=list, serial_enumerator=lambda: [tty_port]
    )
    (generic_usb,) = discovery.enumerate_devices(
        [replace(renamed, transport="usb")], usb_enumerator=lambda: [usb_device], serial_enumerator=list
    )
    non_wch = uart()
    settings = make_settings(tmp_path)
    monkeypatch.setattr(server, "capture", _fake_capture)
    audit = AuditLog(settings)
    try:
        ctx = server.BenchContext(settings, [renamed, non_wch.spec], audit, [generic_tty, non_wch])
        app = server.build_server(context=ctx)
        # An existing CH347 process may still hold the original lock key.
        with safety.device_lock("ch347"):
            with pytest.raises(ToolError, match="adapter_busy"):
                await app.call_tool("capture_serial", {"device_alias_or_port": generic_tty.alias})
            assert not (settings.workspace / _CAPTURE_FILE).exists()
            with pytest.raises(AdapterBusyError), safety.device_lock(generic_usb.lock_id):
                pytest.fail("a generic USB map escaped the physical CH347 lock")
            await app.call_tool("capture_serial", {"device_alias_or_port": non_wch.alias})
            assert (settings.workspace / _CAPTURE_FILE).is_file()
    finally:
        audit.close()


def test_uart_aliases_share_lock_across_interfaces_on_same_usb_adapter() -> None:
    first = uart(alias="channel_a", port="/dev/ttyUSB0")
    second = uart(alias="channel_b", port="/dev/ttyUSB1")
    first.port_index = 0
    first.usb_location = " 1-3 :1.0 "
    first.serial_number = "known-serial"
    second.port_index = 1
    second.usb_location = "1-3:1.1"
    assert first.alias == "channel_a#0"
    assert second.alias == "channel_b#1"
    assert first.lock_id == second.lock_id == "usb:1-3"
    assert not first.endpoint_matches(second)


def test_usb_only_lock_uses_serial_before_normalized_location() -> None:
    adapter = replace(uart(), serial_port=None, usb_location=" 1-3 :1.0 ")
    assert adapter.lock_id == "usb:1-3"

    adapter.serial_number = "known-serial"
    assert adapter.lock_id == "serial:known-serial"


@pytest.mark.parametrize("location", ["", " \t ", ":1.0", " \t :1.0", 123])
@pytest.mark.parametrize(
    ("port", "serial", "expected"),
    [
        ("/dev/ttyUSB0", "known-serial", "serial:known-serial"),
        ("/dev/ttyUSB0", None, "tty:/dev/ttyUSB0"),
        (None, None, "alias:channel_a"),
    ],
)
def test_malformed_usb_location_uses_fallback_lock_key(location, port, serial, expected) -> None:
    adapter = replace(
        uart(alias="channel_a"), usb_location=location, serial_port=port, serial_number=serial, port_index=4,
    )
    assert adapter.alias == "channel_a#4"
    assert adapter.lock_id == expected
