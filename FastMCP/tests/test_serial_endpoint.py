from __future__ import annotations

import errno
import fcntl
import hashlib
import json
import os
import resource
import select
import stat
import struct
import time
from contextlib import ExitStack, closing, contextmanager, nullcontext
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace

import pytest
from mcp.server.fastmcp.exceptions import ToolError
from serial.serialutil import SerialException, SerialTimeoutException

from waveshare_bench_mcp import audit, safety, server
from waveshare_bench_mcp.audit import AuditLog
from waveshare_bench_mcp.drivers import can_adapter, discovery, serial_capture, serial_endpoint, serial_writer
from waveshare_bench_mcp.errors import AdapterIdentityError

from .conftest import all_caps_policy, can, ch347, make_settings, uart


class _FakeTtyKernel:
    """Use real node/dirfd lifetimes, with no actual tty or USB access."""

    def __init__(self, root, device, monkeypatch, *, ancestry_depth=0):
        self.dev_directory = root / "dev"
        self.dev_directory.mkdir()
        self.dev = os.makedev(188, 0)
        self.char = root / "dev-char"
        self.char.mkdir()
        self.class_tty = root / "class" / "tty"
        self.class_tty.mkdir(parents=True)
        self.devices = root / "devices"
        self._node_numbers = {}
        self.port, self.usb, self.interface, self.tty = self.add_tty(device, 0, ancestry_depth=ancestry_depth)
        self.opens: list[Path] = []
        self.configured: list[Path] = []
        self.writes: list[tuple[Path, bytes]] = []
        self.reads: list[Path] = []
        self.on_open = None
        self.on_configure = None
        self.on_write = None
        self.kernel_dev = self.dev

        def char_fstat(fd):
            info = os.fstat(fd)
            rdev = self._node_numbers.get((info.st_dev, info.st_ino))
            if rdev is not None:
                return SimpleNamespace(
                    st_mode=stat.S_IFCHR | 0o600,
                    st_dev=info.st_dev,
                    st_ino=info.st_ino,
                    st_rdev=rdev,
                )
            return info

        class StatProxy:
            def __getattr__(self, name):
                return getattr(os, name)

            fstat = staticmethod(char_fstat)

        def tty_ioctl(fd, request, arg):
            assert request == serial_endpoint._TIOCGDEV and arg == bytes(4)
            assert not str(self.target(fd)).startswith("/dev/")
            return struct.pack("I", self.kernel_dev)

        monkeypatch.setattr(serial_endpoint, "os", StatProxy())
        monkeypatch.setattr(serial_endpoint, "_SYS_DEV_CHAR", self.char)
        monkeypatch.setattr(discovery, "_SYS_CLASS_TTY", self.class_tty)
        monkeypatch.setattr(discovery, "_DEV_DIRECTORY", self.dev_directory)
        monkeypatch.setattr(serial_endpoint, "fcntl", SimpleNamespace(ioctl=tty_ioctl))

        serial = serial_capture.Serial
        real_open = serial.open

        def driver_open(port):
            assert port.portstr.startswith("/proc/self/fd/")
            self.opens.append(Path(os.readlink(port.portstr)))
            if self.on_open:
                self.on_open()
            return real_open(port)

        def configure(port, *, force_update):
            assert force_update
            self.configured.append(self.target(port.fd))
            if self.on_configure:
                self.on_configure()

        def write(fd, data):
            self.writes.append((self.target(fd), bytes(data)))
            if self.on_write:
                self.on_write()
            return len(data)

        def read(fd, size):
            self.reads.append(self.target(fd))
            return b""

        monkeypatch.setattr(serial, "open", driver_open)
        monkeypatch.setattr(serial, "_reconfigure_port", configure)
        monkeypatch.setattr(serial, "_update_dtr_state", lambda _: None)
        monkeypatch.setattr(serial, "_update_rts_state", lambda _: None)
        monkeypatch.setattr(serial, "_reset_input_buffer", lambda _: None)
        monkeypatch.setattr(serial_capture, "os", SimpleNamespace(read=read, write=write))
        monkeypatch.setattr(serial, "out_waiting", property(lambda _: 0))

    def add_tty(self, device, index, *, ancestry_depth=0):
        name = f"ttyUSB{index}"
        port = self.dev_directory / name
        port.touch()
        info = port.stat()
        self._node_numbers[(info.st_dev, info.st_ino)] = os.makedev(188, index)
        usb = self.devices / device.usb_location
        interface = usb / f"{device.usb_location}:1.0"
        tty = interface.joinpath(*(["bridge"] * ancestry_depth), name, name)
        tty.mkdir(parents=True)
        dev = f"188:{index}"
        self._init_tty(tty, interface, dev)
        (self.char / dev).symlink_to(tty, target_is_directory=True)
        (self.class_tty / name).symlink_to(tty, target_is_directory=True)
        (usb / "uevent").write_text("DEVTYPE=usb_device\n")
        (usb / "idVendor").write_text(f"{device.spec.vid:04x}\n")
        (usb / "idProduct").write_text(f"{device.spec.pid:04x}\n")
        (interface / "uevent").write_text("DEVTYPE=usb_interface\n")
        return port, usb, interface, tty

    def _init_tty(self, tty, interface, dev):
        (tty / "subsystem").symlink_to(self.class_tty, target_is_directory=True)
        (tty / "device").symlink_to(interface, target_is_directory=True)
        (tty / "dev").write_text(f"{dev}\n")

    def reassign_same_device_number(self):
        self.tty.rename(self.tty.with_name("old_generation"))
        self.tty.mkdir()
        self._init_tty(self.tty, self.interface, "188:0")

    def target(self, fd):
        return Path(os.readlink(f"/proc/self/fd/{fd}"))


@pytest.fixture
def endpoint_app(tmp_path, monkeypatch):
    lock_parent = tmp_path / "locks"
    lock_parent.mkdir(mode=0o700)
    monkeypatch.setattr(safety, "_DEVICE_LOCK_PARENT", lock_parent)
    monkeypatch.setattr(discovery, "_default_usb_enumerator", list)
    audit = None

    def create(*, is_can=False, omit_binding=False):
        nonlocal audit
        device = can() if is_can else uart()
        kernel = _FakeTtyKernel(tmp_path, device, monkeypatch)
        if omit_binding:
            reported = SimpleNamespace(
                device=str(kernel.port),
                vid=device.spec.vid,
                pid=device.spec.pid,
                location=device.usb_location,
                serial_number=None,
            )
            monkeypatch.setattr(discovery, "_default_serial_enumerator", lambda _specs: [reported])
        settings = make_settings(tmp_path, all_caps_policy())
        if is_can:
            settings = replace(settings, allow_unconfirmed_can_tx=True)
        audit = AuditLog(settings)
        context = server.BenchContext(settings, [device.spec], audit)
        return server.build_server(context=context), context, kernel

    yield create
    if audit is not None:
        audit.close()


@pytest.mark.parametrize("is_can", [False, True], ids=["uart", "can"])
async def test_serial_resolution_skips_raw_usb_but_inventory_scans_both(endpoint_app, monkeypatch, is_can):
    app, ctx, kernel = endpoint_app(is_can=is_can)
    tty_spec, = ctx.specs
    usb_spec = ch347().spec
    ctx.specs.append(usb_spec)
    calls = []
    enumerate_ttys = discovery._default_serial_enumerator

    def scan_ttys(specs):
        calls.append("tty")
        return enumerate_ttys(specs)

    def scan_usb():
        calls.append("usb")
        return [SimpleNamespace(idVendor=usb_spec.vid, idProduct=usb_spec.pid, bus=1, port_numbers=(2,))]

    monkeypatch.setattr(discovery, "_default_serial_enumerator", scan_ttys)
    monkeypatch.setattr(discovery, "_default_usb_enumerator", scan_usb)
    monkeypatch.setattr(server, "tool_inventory", lambda: (discovery.ToolsAvailable(), discovery.ToolsDetail()))

    resolve = server._can_device if is_can else server._uart_device
    endpoint = resolve(ctx, tty_spec.alias)
    assert endpoint.serial_port == str(kernel.port)
    assert calls == ["tty"]

    with safety.device_lock(endpoint.lock_id):
        fresh = ctx.revalidate_locked(endpoint)
    assert calls == ["tty", "tty"]
    assert isinstance(fresh, discovery.DetectedDevices)
    assert fresh.serial_complete and not fresh.usb_backend_complete

    _, inventory = await app.call_tool("list_hardware", {})
    assert calls.count("tty") == 3
    assert calls.count("usb") == 1
    assert {row["alias"]: row["serial_port"] for row in inventory["devices"]} == {
        tty_spec.alias: str(kernel.port),
        usb_spec.alias: None,
    }


@pytest.mark.parametrize(
    ("failure", "complete"),
    [
        ("disappeared", True),
        ("non_usb", True),
        ("missing_non_usb_uevents", True),
        ("missing_usb_uevents", False),
        ("untyped_usb_uevents", False),
        ("bad_ancestor_subsystem", False),
        ("no_dev_node", False),
        ("wrong_node", False),
        ("wrong_char_mapping", False),
        ("replaced_node", False),
        ("bad_subsystem", False),
        ("missing_vid", False),
        ("bad_vid", False),
    ],
)
def test_default_serial_census_keeps_bound_tty_when_another_candidate_fails(tmp_path, monkeypatch, failure, complete):
    device = uart()
    kernel = _FakeTtyKernel(tmp_path, device, monkeypatch)
    other_port, other_usb, other_interface, other_tty = kernel.add_tty(replace(device, usb_location="1-5"), 1)
    other_vid = other_usb / "idVendor"
    if failure in {"no_dev_node", "non_usb", "wrong_node"}:
        other_port.unlink()
        if failure == "non_usb":
            (other_interface / "uevent").write_text("DRIVER=serial8250\n")
            (other_usb / "uevent").write_text("DRIVER=pnp\n")
        elif failure == "wrong_node":
            other_port.symlink_to(kernel.port)
    elif failure == "bad_vid":
        other_vid.write_text("invalid\n")
    elif failure in {"disappeared", "missing_vid"}:
        other_vid.unlink()
    elif failure == "wrong_char_mapping":
        char_entry = kernel.char / "188:1"
        char_entry.unlink()
        char_entry.symlink_to(kernel.tty, target_is_directory=True)
    elif failure == "bad_subsystem":
        subsystem = other_tty / "subsystem"
        subsystem.unlink()
        subsystem.symlink_to("unexpected")
    elif failure == "bad_ancestor_subsystem":
        (other_interface / "uevent").unlink()
        (other_interface / "subsystem").touch()
        (other_usb / "uevent").unlink()
    elif failure in {"missing_non_usb_uevents", "missing_usb_uevents", "untyped_usb_uevents"}:
        is_usb = failure != "missing_non_usb_uevents"
        if not is_usb:
            other_port.unlink()
        bus = tmp_path / "bus" / ("usb" if is_usb else "pnp")
        bus.mkdir(parents=True)
        for ancestor in (other_interface, other_usb):
            if failure == "untyped_usb_uevents":
                (ancestor / "uevent").write_text("DRIVER=unknown\n")
            else:
                (ancestor / "uevent").unlink()
            (ancestor / "subsystem").symlink_to(bus, target_is_directory=True)

    def open_path(path, flags, *args, **kwargs):
        if path in {str(kernel.port), str(other_port)}:
            assert flags == os.O_PATH | os.O_CLOEXEC
        if failure == "disappeared" and path == "idVendor" and kernel.target(kwargs["dir_fd"]) == other_usb:
            other_tty.rename(other_tty.with_name("removed_tty"))
        if failure == "replaced_node" and path == "dev" and kernel.target(kwargs["dir_fd"]) == other_tty:
            other_port.rename(other_port.with_name("old_node"))
            other_port.touch()
        return os.open(path, flags, *args, **kwargs)

    monkeypatch.setattr(serial_endpoint.os, "open", open_path)
    census = discovery.enumerate_devices([device.spec], usb_enumerator=list)
    bound, = census
    assert census.serial_complete is complete
    assert bound.serial_port == str(kernel.port)
    assert bound.tty_snapshot is not None
    assert bound.usb_location == kernel.interface.name
    assert not kernel.opens
    if not complete:
        with pytest.raises(AdapterIdentityError, match="USB tty census is incomplete"):
            discovery.find_uart(census, [device.spec], device.spec.alias)


@pytest.mark.parametrize("replace_class_generation", [False, True])
def test_attached_non_usb_tty_is_classified_once_without_probing_its_node(
    tmp_path, monkeypatch, replace_class_generation,
):
    device = uart()
    kernel = _FakeTtyKernel(tmp_path, device, monkeypatch)
    port, usb, interface, tty = kernel.add_tty(replace(device, usb_location="1-5"), 1, ancestry_depth=24)
    (interface / "uevent").write_text("DRIVER=serial8250\n")
    (usb / "uevent").write_text("DRIVER=pnp\n")
    walks = 0

    def open_path(path, flags, *args, **kwargs):
        nonlocal walks
        assert path != str(port)
        if path == ".." and kernel.target(kwargs["dir_fd"]) == tty:
            walks += 1
            if replace_class_generation:
                tty.rename(tty.with_name("old_generation"))
                tty.mkdir()
        return os.open(path, flags, *args, **kwargs)

    monkeypatch.setattr(serial_endpoint.os, "open", open_path)
    census = discovery._default_serial_enumerator([device.spec])

    bound, = census
    assert bound.device == str(kernel.port)
    assert census.complete is not replace_class_generation
    assert walks == 1
    assert not kernel.opens


def test_usb_tty_does_not_need_a_device_link(tmp_path, monkeypatch):
    device = uart()
    kernel = _FakeTtyKernel(tmp_path, device, monkeypatch)
    (kernel.tty / "device").unlink()

    census = discovery._default_serial_enumerator([device.spec])

    bound, = census
    assert bound.device == str(kernel.port)
    assert census.complete
    assert not kernel.opens


@pytest.mark.parametrize(("target_subdir", "complete"), [("tty", True), ("tty-other", False)])
def test_only_canonical_virtual_tty_links_are_skipped(tmp_path, monkeypatch, target_subdir, complete):
    device = uart()
    kernel = _FakeTtyKernel(tmp_path, device, monkeypatch)
    name = "tty0"
    # Without the virtual fast path, the missing subsystem must be treated as inconclusive.
    (kernel.devices / "virtual" / target_subdir / name).mkdir(parents=True)
    (kernel.class_tty / name).symlink_to(f"../../devices/virtual/{target_subdir}/{name}", target_is_directory=True)

    census = discovery._default_serial_enumerator([device.spec])

    bound, = census
    assert bound.device == str(kernel.port)
    assert census.complete is complete
    assert not kernel.opens


def test_failed_tty_class_scan_is_incomplete(tmp_path, monkeypatch):
    monkeypatch.setattr(discovery, "_SYS_CLASS_TTY", tmp_path / "missing-tty-class")

    census = discovery.enumerate_devices([uart().spec], usb_enumerator=list)

    assert not census
    assert not census.serial_complete


def test_uart_census_distinguishes_pid_zero_from_wildcard():
    wildcard = replace(uart().spec, alias="wildcard", pid=None)
    exact = replace(wildcard, alias="zero", pid=0)
    ports = [
        SimpleNamespace(vid=wildcard.vid, pid=0, device="/dev/ttyUSB7"),
        SimpleNamespace(vid=wildcard.vid, pid=None, device="/dev/ttyUSB2"),
        SimpleNamespace(vid=wildcard.vid, pid=1, device="/dev/ttyUSB7"),
    ]
    detected = discovery.enumerate_devices(
        [wildcard, exact], usb_enumerator=list, serial_enumerator=lambda: iter(ports)
    )

    # The later observation of ttyUSB7 replaces the earlier one only for the wildcard.
    assert [(item.alias, item.serial_port, item.pid) for item in detected] == [
        ("wildcard#0", "/dev/ttyUSB2", None),
        ("wildcard#1", "/dev/ttyUSB7", 1),
        ("zero", "/dev/ttyUSB7", 0),
    ]


@pytest.mark.parametrize(
    ("product", "label", "expected"),
    [
        (b"WCH CH347 legacy\n", b"\xff\n", "WCH CH347 legacy"),
        (None, b"WCH CH347 UART\n", "WCH CH347 UART"),
        (b" \n", b"WCH CH347 UART\n", "WCH CH347 UART"),
        (b"WCH UART\n", b"WCH CH347 UART\n", "WCH UART"),
        (None, None, None),
        (None, b" \n", None),
    ],
)
def test_default_serial_census_uses_usb_product_for_unknown_ch347(tmp_path, monkeypatch, product, label, expected):
    device = uart()
    device.spec = replace(device.spec, vid=discovery.CH347_VID, pid=0x55E8, transport="ch347")
    kernel = _FakeTtyKernel(tmp_path, device, monkeypatch)
    if product is not None:
        (kernel.usb / "product").write_bytes(product)
    if label is not None:
        (kernel.interface / "interface").write_bytes(label)

    census = discovery._default_serial_enumerator([device.spec])
    observation, = census
    assert census.complete
    assert observation.product == expected
    detected = discovery.enumerate_devices([device.spec], usb_enumerator=list, serial_enumerator=lambda: census)
    if expected and "CH347" in expected:
        bound, = detected
        assert bound.pid == 0x55E8
        assert bound.lock_id == "ch347"
    else:
        assert not detected
    with serial_endpoint.tty_lease(str(kernel.port)) as lease:
        assert lease.snapshot.product is None
        assert lease.snapshot == observation.tty_snapshot
    assert not kernel.opens


@pytest.mark.parametrize("attribute", ["product", "interface"])
@pytest.mark.parametrize("denied", [False, True])
def test_unreadable_unknown_ch347_label_keeps_healthy_row_but_refuses_alias(tmp_path, monkeypatch, attribute, denied):
    device = uart()
    device.spec = replace(device.spec, vid=discovery.CH347_VID, pid=0x55E8, transport="ch347")
    kernel = _FakeTtyKernel(tmp_path, device, monkeypatch)
    _, other_usb, other_interface, _ = kernel.add_tty(replace(device, usb_location="1-5"), 1)
    (kernel.usb / "product").write_bytes(b"WCH CH347 legacy\n")
    (other_interface / "interface").write_bytes(b"WCH CH347 UART\n")
    bad_directory = other_usb if attribute == "product" else other_interface
    (bad_directory / attribute).write_bytes(b"WCH CH347 UART\n" if denied else b"\xff\n")

    if denied:
        def open_path(path, flags, *args, **kwargs):
            if Path(path).name == attribute and kernel.target(kwargs["dir_fd"]) == bad_directory:
                raise PermissionError(errno.EACCES, os.strerror(errno.EACCES), path)
            return os.open(path, flags, *args, **kwargs)

        monkeypatch.setattr(serial_endpoint.os, "open", open_path)

    census = discovery.enumerate_devices([device.spec], usb_enumerator=list)

    bound, = census
    assert not census.serial_complete
    assert bound.serial_port == str(kernel.port)
    assert bound.tty_snapshot.product == "WCH CH347 legacy"
    with pytest.raises(AdapterIdentityError, match="USB tty census is incomplete"):
        discovery.find_uart(census, [device.spec], device.spec.alias)
    assert not kernel.opens


def test_ftdi_census_does_not_open_product_or_interface_label(tmp_path, monkeypatch):
    device = uart()
    kernel = _FakeTtyKernel(tmp_path, device, monkeypatch)
    ch347_spec = replace(device.spec, alias="legacy_ch347", vid=discovery.CH347_VID, pid=0x55E8, transport="ch347")
    (kernel.usb / "product").write_bytes(b"\xff\n")
    (kernel.interface / "interface").write_bytes(b"\xff\n")

    def open_path(path, flags, *args, **kwargs):
        assert Path(path).name not in {"product", "interface"}
        return os.open(path, flags, *args, **kwargs)

    monkeypatch.setattr(serial_endpoint.os, "open", open_path)
    census = discovery._default_serial_enumerator([device.spec, ch347_spec])

    observation, = census
    assert census.complete
    assert observation.device == str(kernel.port)
    assert observation.product is None
    assert not kernel.opens


def test_usb_tty_identity_requires_nearest_interfaces_direct_usb_parent(tmp_path, monkeypatch):
    kernel = _FakeTtyKernel(tmp_path, uart(), monkeypatch, ancestry_depth=1)
    (kernel.tty.parent.parent / "uevent").write_text("DEVTYPE=usb_interface\n")

    with pytest.raises(OSError, match="USB tty interface has no matching USB device parent"):
        with serial_endpoint.tty_lease(str(kernel.port)):
            pytest.fail("accepted an outer interface in place of the nearest USB interface")


_WRITE_ARGS = {"device_alias_or_port": "isolated_multibus", "baudrate": 115200, "payload": "ping"}


def test_tty_lease_bounds_descriptors_on_deep_ancestry(tmp_path, monkeypatch):
    device = uart()
    kernel = _FakeTtyKernel(tmp_path, device, monkeypatch, ancestry_depth=24)
    (kernel.usb / "serial").write_bytes(b" A \n")
    opened = set()

    def live_fds():
        return {fd for fd in opened if os.path.lexists(f"/proc/self/fd/{fd}")}

    def bounded_open(path, flags, *args, **kwargs):
        # Two pins for the lease, plus two slots for the parent walk and attributes.
        if len(live_fds()) >= 4:
            raise OSError(errno.EMFILE, os.strerror(errno.EMFILE), path)
        fd = os.open(path, flags, *args, **kwargs)
        opened.add(fd)
        return fd

    monkeypatch.setattr(serial_endpoint.os, "open", bounded_open)
    try:
        with serial_endpoint.tty_lease(str(kernel.port)) as lease:
            snapshot = lease.snapshot
            assert (snapshot.vid, snapshot.pid) == (device.spec.vid, device.spec.pid)
            assert snapshot.serial_number == " A "
            assert snapshot.usb_location == kernel.interface.name
            assert {kernel.target(fd) for fd in live_fds()} == {kernel.port, kernel.tty}
    finally:
        leaked = live_fds()
        for fd in leaked:
            os.close(fd)
        assert not leaked


async def test_tty_identity_preserves_padding_and_removes_only_sysfs_line_ending(endpoint_app) -> None:
    app, ctx, kernel = endpoint_app()
    ctx.specs[0] = replace(ctx.specs[0], serial_number=" A ")
    serial = kernel.usb / "serial"
    serial.write_bytes(b" A \n")

    _, result = await app.call_tool("write_serial", _WRITE_ARGS)
    assert result["bytes_written"] == 4
    assert kernel.writes == [(kernel.port, b"ping")]

    serial.write_bytes(b"A\n")
    with pytest.raises(ToolError, match="adapter_not_found"):
        await app.call_tool("write_serial", _WRITE_ARGS)
    assert kernel.writes == [(kernel.port, b"ping")]


def _serial_write_event(payload, accepted_bytes, error_type):
    return {
        "kind": "serial_write",
        "operation": "uart_payload",
        "requested_bytes": len(payload),
        "sha256": hashlib.sha256(payload).hexdigest(),
        "accepted_bytes": accepted_bytes,
        "error_type": error_type,
    }


@pytest.mark.parametrize(
    ("is_can", "tool", "args"),
    [
        (False, "write_serial", _WRITE_ARGS),
        (False, "capture_serial", {"device_alias_or_port": "isolated_multibus"}),
        (False, "estimate_uart_baud", {"device_alias_or_port": "isolated_multibus"}),
        (True, "listen_can", {}),
    ],
)
async def test_reused_tty_number_during_open_is_refused_before_setup(endpoint_app, is_can, tool, args):
    app, context, kernel = endpoint_app(is_can=is_can)
    kernel.on_open = kernel.reassign_same_device_number
    with pytest.raises(ToolError, match=r"adapter_identity:.*sysfs generation changed"):
        await app.call_tool(tool, args)
    assert kernel.opens == [kernel.port]
    assert kernel.configured == kernel.writes == kernel.reads == []
    assert not context.audit.blocked
    events = [json.loads(line) for line in context.audit.path.read_text().splitlines()]
    if tool == "write_serial":
        assert [(event["phase"], event["capability"]) for event in events] == [
            ("started", "serial_tx"), ("failed", "serial_tx")
        ]
    else:
        event, = events
        assert (event["tool"], event["phase"], event["capability"]) == (tool, "denied", None)
        assert event["error"].startswith("adapter_identity:")


async def test_same_metadata_replug_between_inventory_and_lock_is_refused(endpoint_app, monkeypatch):
    app, context, kernel = endpoint_app()
    detect = context.detected
    scans = 0

    def detecting():
        nonlocal scans
        scans += 1
        if scans == 2:
            kernel.reassign_same_device_number()
        return detect()

    monkeypatch.setattr(context, "detected", detecting)
    with pytest.raises(ToolError, match="adapter_not_found"):
        await app.call_tool("write_serial", _WRITE_ARGS)
    assert scans == 2
    assert kernel.opens == kernel.configured == kernel.writes == kernel.reads == []
    assert not context.audit.blocked


async def test_uart_alias_becoming_ambiguous_under_lock_never_opens(endpoint_app, monkeypatch):
    app, context, kernel = endpoint_app()
    detect = context.detected
    scans = 0

    def detecting():
        nonlocal scans
        scans += 1
        fresh = detect()
        if scans == 2:
            fresh.append(replace(fresh[0], serial_port="/dev/ttyUSB1", usb_location="1-5:1.0"))
        return fresh

    monkeypatch.setattr(context, "detected", detecting)
    with pytest.raises(ToolError, match=r"ambiguous_adapter:.*multiple UART endpoints"):
        await app.call_tool("capture_serial", {"device_alias_or_port": "isolated_multibus"})
    assert scans == 2
    assert kernel.opens == kernel.configured == kernel.writes == kernel.reads == []
    event, = [json.loads(line) for line in context.audit.path.read_text().splitlines()]
    assert (event["tool"], event["phase"], event["capability"]) == ("capture_serial", "denied", None)
    assert event["error"].startswith("ambiguous_adapter:")


async def test_opened_tty_kernel_device_must_match_device_node(endpoint_app):
    app, _, kernel = endpoint_app(is_can=True)
    kernel.kernel_dev = os.makedev(188, 1)
    with pytest.raises(ToolError, match="adapter_identity"):
        await app.call_tool("listen_can", {})
    assert kernel.opens == [kernel.port]
    assert kernel.configured == kernel.writes == kernel.reads == []


async def test_no_kernel_binding_refuses_can_setup_without_opening(endpoint_app):
    app, _, kernel = endpoint_app(is_can=True, omit_binding=True)
    with pytest.raises(ToolError, match="no kernel USB tty binding"):
        await app.call_tool("listen_can", {})
    assert kernel.opens == kernel.configured == kernel.writes == kernel.reads == []


@pytest.mark.parametrize("tool", ["capture_serial", "estimate_uart_baud", "listen_can"])
async def test_passive_tty_generation_change_after_setup_preserves_identity_error(endpoint_app, tool):
    is_can = tool == "listen_can"
    app, context, kernel = endpoint_app(is_can=is_can)
    kernel.on_configure = kernel.reassign_same_device_number
    args = {} if is_can else {"device_alias_or_port": "isolated_multibus"}

    with pytest.raises(ToolError, match=r"adapter_identity:.*sysfs generation changed"):
        await app.call_tool(tool, args)
    assert kernel.configured == [kernel.port]
    assert kernel.writes == kernel.reads == []
    event, = [json.loads(line) for line in context.audit.path.read_text().splitlines()]
    assert (event["tool"], event["phase"], event["capability"]) == (tool, "denied", None)
    assert event["error"].startswith("adapter_identity:")


async def test_unplug_after_setup_refuses_even_first_payload(endpoint_app):
    app, context, kernel = endpoint_app()
    kernel.on_configure = kernel.reassign_same_device_number
    with pytest.raises(ToolError, match=r"sysfs generation changed"):
        await app.call_tool("write_serial", _WRITE_ARGS)
    assert kernel.configured == [kernel.port]
    assert kernel.writes == kernel.reads == []
    assert not context.audit.blocked
    started, failed = map(json.loads, context.audit.path.read_text().splitlines())
    assert (started["phase"], failed["phase"]) == ("started", "failed")
    assert failed["invocations"] == [_serial_write_event(b"ping", 0, "AdapterIdentityError")]


async def test_can_unplug_after_arming_blocks_frames_and_restore_on_new_tty(endpoint_app):
    app, context, kernel = endpoint_app(is_can=True)
    kernel.on_write = kernel.reassign_same_device_number
    with pytest.raises(ToolError, match=r"can_restore_failed:.*sysfs generation changed"):
        await app.call_tool(
            "send_can_frames", {"can_bitrate": 500000, "frames": [{"id": "123", "data_hex": "01"}]}
        )
    (target, command), = kernel.writes
    assert target == kernel.port
    assert len(command) == 20 and command[13] == 0  # normal-mode setup only
    assert context.audit.blocked


@pytest.mark.parametrize("is_can", [False, True], ids=["uart", "can"])
async def test_disconnect_during_empty_queue_ioctl_does_not_confirm_drain(endpoint_app, monkeypatch, is_can):
    app, context, kernel = endpoint_app(is_can=is_can)

    def empty_queue(_):
        kernel.reassign_same_device_number()
        return 0

    monkeypatch.setattr(serial_capture.Serial, "out_waiting", property(empty_queue))
    if is_can:
        tool = "send_can_frames"
        args = {"can_bitrate": 500000, "frames": [{"id": "123", "data_hex": "01"}]}
        error = "can_restore_failed"
        operation = "can_arm"
    else:
        tool, args = "write_serial", _WRITE_ARGS
        error = "indeterminate_hardware"
        operation = "uart_payload"
    with pytest.raises(ToolError, match=rf"{error}:.*sysfs generation changed"):
        await app.call_tool(tool, args)

    assert context.audit.blocked
    (_, accepted), = kernel.writes
    if is_can:
        assert len(accepted) == 20 and accepted[13] == 0
    else:
        assert accepted == b"ping"
    started, latched, failed = map(json.loads, context.audit.path.read_text().splitlines())
    assert [event["phase"] for event in (started, latched, failed)] == ["started", "latched", "failed"]
    assert failed["invocations"][:2] == [
        _serial_write_event(accepted, len(accepted), None) | {"operation": operation},
        {"kind": "serial_drain", "operation": operation, "completed": False, "error_type": "AdapterIdentityError"},
    ]


@pytest.mark.parametrize(("tool", "args", "operation"), [
    ("uds_request", {"service_id": "0x22", "data_hex": "F190"}, "uds_tx"),
    ("uds_sweep_dids", {"dids": ["0xF190"]}, "uds_sweep_tx"),
])
async def test_uds_deadline_stops_partial_host_write_but_preserves_restore(
    endpoint_app, monkeypatch, tool, args, operation,
):
    app, context, kernel = endpoint_app(is_can=True)
    elapsed = 0.0
    clock = SimpleNamespace(monotonic=lambda: elapsed, time=time.time)
    monkeypatch.setattr(can_adapter, "time", clock)
    monkeypatch.setattr(can_adapter, "MAX_CAPTURE_SECONDS", 0.05)
    monkeypatch.setattr(serial_writer, "time", clock)
    monkeypatch.setattr(serial_capture.Timeout, "TIME", staticmethod(clock.monotonic))
    original_write = serial_capture.os.write
    attempts = []

    def partial_write(fd, data):
        nonlocal elapsed
        data = bytes(data)
        attempts.append(data)
        if len(attempts) == 2:
            elapsed = 0.06
            return original_write(fd, data[:2])
        return original_write(fd, data)

    monkeypatch.setattr(serial_capture.os, "write", partial_write)
    with pytest.raises(ToolError, match=r"indeterminate_hardware:.*Write timeout"):
        await app.call_tool(tool, args)

    arm, frame, restore = attempts
    assert len(arm) == len(restore) == 20
    assert arm[13] == 0 and restore[13] == 1
    assert [data for _, data in kernel.writes] == [arm, frame[:2], restore]
    assert not kernel.reads
    assert context.audit.blocked
    _, _, failed = map(json.loads, context.audit.path.read_text().splitlines())
    if tool == "uds_sweep_dids":
        outcome = failed["outcome"]
        assert outcome["dids_attempted"] == 1
        assert outcome["frames_tx"] == 0
        assert outcome["positive_count"] == outcome["nrc_count"] == outcome["timeout_count"] == 0
        assert outcome["aborted_early"] and outcome["abort_reason"]
        assert outcome["frame_submission_indeterminate"] and outcome["adapter_restored_silent"]
    assert failed["invocations"][2:] == [
        _serial_write_event(frame, 2, "SerialTimeoutException") | {"operation": operation},
        _serial_write_event(restore, len(restore), None) | {"operation": "can_restore"},
        {"kind": "serial_drain", "operation": "can_restore", "completed": True, "error_type": None},
    ]


async def test_replaced_dev_path_never_retargets_open_or_write(endpoint_app):
    app, _, kernel = endpoint_app()
    original = kernel.port.with_name("original")

    def replace_node():
        kernel.port.rename(original)
        kernel.port.touch()

    kernel.on_open = replace_node
    result = await app.call_tool("write_serial", _WRITE_ARGS)
    assert result[1]["bytes_written"] == 4
    assert kernel.opens == [kernel.port]
    assert kernel.configured == [original]
    assert kernel.writes == [(original, b"ping")]


@contextmanager
def _open_pty_serial(monkeypatch, *, min_fd=None):
    master, slave = os.openpty()
    try:
        os.set_blocking(master, False)
        pin = f"/proc/self/fd/{slave}"
        info = os.fstat(slave)
        snapshot = serial_endpoint.TtySnapshot((info.st_dev, info.st_ino), info.st_rdev, (0, 0), 0, 0, None, "1-1")
        endpoint = serial_endpoint.SerialEndpoint(os.ttyname(slave), 0, 0, None, "1-1", snapshot)

        def check(fd):
            assert os.path.sameopenfile(fd, slave)

        lease = SimpleNamespace(snapshot=snapshot, open_path=pin, check=check)
        monkeypatch.setattr(serial_capture, "tty_lease", lambda _: nullcontext(lease))
        real_open = os.open

        def open_high(path, flags, *args, **kwargs):
            fd = real_open(path, flags, *args, **kwargs)
            if path != pin:
                return fd
            try:
                return fcntl.fcntl(fd, fcntl.F_DUPFD_CLOEXEC, min_fd)
            finally:
                os.close(fd)

        with monkeypatch.context() as patch:
            if min_fd is not None:
                patch.setattr(os, "open", open_high)
            port = serial_capture.open_port(endpoint, 115200)
        with port:
            assert not os.get_blocking(port.fileno())
            yield port, master
    finally:
        os.close(slave)
        os.close(master)


@pytest.fixture
def pty_serial(monkeypatch):
    with _open_pty_serial(monkeypatch) as pair:
        yield pair


@pytest.fixture
def high_fd_serial(monkeypatch):
    min_fd = 1024  # Linux select()'s FD_SETSIZE, not a limit on poll().
    soft_limit, _ = resource.getrlimit(resource.RLIMIT_NOFILE)
    if soft_limit != resource.RLIM_INFINITY and soft_limit <= min_fd:
        pytest.skip("RLIMIT_NOFILE does not permit a tty fd outside select()'s fd set")
    with _open_pty_serial(monkeypatch, min_fd=min_fd) as pair:
        assert pair[0].fileno() >= min_fd
        yield pair


def _read_pty(master, size):
    poller = select.poll()
    poller.register(master, select.POLLIN)
    data = bytearray()
    while len(data) < size:
        assert poller.poll(1000), "no serial data arrived at the PTY master"
        chunk = os.read(master, size - len(data))
        assert chunk
        data.extend(chunk)
    return bytes(data)


@pytest.mark.parametrize("payload", [b"\x00\xff\x10\x20", b"\x00\xff"])
async def test_uart_write_timeout_audits_pty_accepted_prefix(tmp_path, monkeypatch, pty_serial, payload):
    port, master = pty_serial
    port.write_timeout = 0.05
    elapsed = 0.0
    attempted = []

    def late_write(fd, data):
        nonlocal elapsed
        assert fd == port.fileno()
        attempted.append(bytes(data))
        count = os.write(fd, data[:2])
        elapsed += 0.06
        return count

    def unexpected_drain(*args):
        pytest.fail("a timed-out write must not drain the queue")

    lock_parent = tmp_path / "locks"
    lock_parent.mkdir(mode=0o700)
    monkeypatch.setattr(safety, "_DEVICE_LOCK_PARENT", lock_parent)
    monkeypatch.setattr(serial_capture.Timeout, "TIME", staticmethod(lambda: elapsed))
    monkeypatch.setattr(serial_capture, "os", SimpleNamespace(read=os.read, write=late_write))
    monkeypatch.setattr(serial_writer, "open_port", lambda *args, **kwargs: port)
    monkeypatch.setattr(serial_writer, "drain", unexpected_drain)

    device = uart(port=port.port)
    settings = make_settings(tmp_path, all_caps_policy())
    with closing(AuditLog(settings)) as log:
        context = server.BenchContext(settings, [device.spec], log, detected_override=[device])
        match = "Write timeout after accepting 2 bytes" if len(payload) == 2 else "Write timeout"
        with pytest.raises(ToolError, match=f"indeterminate_hardware:.*{match}"):
            await server.build_server(context=context).call_tool(
                "write_serial", {**_WRITE_ARGS, "payload": payload.hex(), "encoding": "hex"}
            )
        assert log.blocked
        started, latched, failed = map(json.loads, log.path.read_text().splitlines())

    assert [event["phase"] for event in (started, latched, failed)] == ["started", "latched", "failed"]
    assert started["audit_id"] == latched["audit_id"] == failed["audit_id"]
    assert started["capability"] == latched["capability"] == failed["capability"] == "serial_tx"
    assert started["input_sha256"] == failed["input_sha256"] == hashlib.sha256(payload).hexdigest()
    assert failed["invocations"] == [_serial_write_event(payload, 2, "SerialTimeoutException")]
    assert failed["error"].startswith("IndeterminateHardwareError:")
    assert attempted == [payload]
    assert _read_pty(master, 2) == payload[:2]


@pytest.mark.parametrize("same_port", [True, False])
def test_pty_write_audits_base_exception_only_for_exact_port(monkeypatch, pty_serial, same_port):
    port, master = pty_serial
    payload = b"abcdef"
    attempted = []

    class WriteInterrupted(BaseException):
        pass

    class Proxy:
        def write(self, data):
            return port.write(data)

    interrupted = WriteInterrupted()

    def short_write(fd, data):
        attempted.append(bytes(data))
        if len(attempted) > 1:
            raise interrupted
        return os.write(fd, data[:2])

    monkeypatch.setattr(serial_capture, "os", SimpleNamespace(read=os.read, write=short_write))
    with audit.capture_invocations() as invocations:
        with pytest.raises(WriteInterrupted) as error:
            audit.record_serial_write(port if same_port else Proxy(), payload, operation="uart_payload")

    assert error.value is interrupted
    assert invocations == [_serial_write_event(payload, 2 if same_port else None, "WriteInterrupted")]
    assert attempted == [payload, payload[2:]]
    assert _read_pty(master, 2) == payload[:2]


def test_high_fd_serial_round_trip_and_quiet_timeout(high_fd_serial):
    port, master = high_fd_serial
    assert os.write(master, b"\x00rx\xff") == 4
    assert port.read(4) == b"\x00rx\xff"
    assert port.write(b"\xfftx\x00") == 4
    assert _read_pty(master, 4) == b"\xfftx\x00"

    started = time.monotonic()
    assert port.read(1) == b""
    assert 0.07 <= time.monotonic() - started < 1.0


def test_high_fd_serial_write_stall_times_out_after_partial_submission(high_fd_serial):
    port, master = high_fd_serial
    port.write_timeout = 0.05
    payload = bytes(range(256)) * 4096  # Larger than the PTY queue; the master does not drain.
    started = time.monotonic()
    with pytest.raises(SerialTimeoutException):
        port.write(payload)
    assert 0.03 <= time.monotonic() - started < 1.0
    assert _read_pty(master, 2) == payload[:2]


@pytest.mark.parametrize(("write_timeout", "expected_wait"), [(None, 25), (0.010, 10), (2.0, 25)])
def test_serial_deadline_caps_poll_wait_on_backpressure(pty_serial, monkeypatch, write_timeout, expected_wait):
    port, master = pty_serial
    port.write_timeout = write_timeout
    elapsed = 0.0
    waits = []

    class BlockedPoller:
        def poll(self, milliseconds):
            nonlocal elapsed
            waits.append(milliseconds)
            elapsed += milliseconds / 1000
            return []

    monkeypatch.setattr(serial_capture.Timeout, "TIME", staticmethod(lambda: elapsed))
    monkeypatch.setattr(port, "_write_poller", BlockedPoller())
    with pytest.raises(SerialTimeoutException, match="Write timeout"):
        port.write(b"pending", deadline=0.025)
    assert waits == [expected_wait]
    with pytest.raises(BlockingIOError):
        os.read(master, 1)


@pytest.mark.parametrize("identity_changes", [False, True])
def test_high_fd_serial_short_write_never_retries_accepted_prefix(high_fd_serial, monkeypatch, identity_changes):
    port, master = high_fd_serial
    attempted = []
    changed = AdapterIdentityError("tty generation changed")
    check = port._lease.check

    def short_write(fd, data):
        attempted.append(bytes(data))
        return os.write(fd, data[:2])

    def check_generation(fd):
        check(fd)
        if identity_changes and attempted:
            raise changed

    monkeypatch.setattr(serial_capture, "os", SimpleNamespace(read=os.read, write=short_write))
    monkeypatch.setattr(port._lease, "check", check_generation)
    if identity_changes:
        with audit.capture_invocations() as invocations:
            with pytest.raises(SerialException, match="after accepting 2 bytes") as exc:
                audit.record_serial_write(port, b"abcdef", operation="uart_payload")
        assert invocations == [_serial_write_event(b"abcdef", 2, "SerialException")]
        assert exc.value.__cause__ is changed
        assert attempted == [b"abcdef"]
        assert _read_pty(master, 2) == b"ab"
    else:
        assert port.write(b"abcdef") == 6
        assert attempted == [b"abcdef", b"cdef", b"ef"]
        assert _read_pty(master, 6) == b"abcdef"


@pytest.mark.parametrize("payload", [b"ab", b"abcd"])
def test_high_fd_serial_keeps_one_deadline_across_short_io(high_fd_serial, monkeypatch, payload):
    port, master = high_fd_serial
    port.timeout = port.write_timeout = 0.05
    elapsed = 0.0

    def advance(result):
        nonlocal elapsed
        elapsed += 0.03
        return result

    monkeypatch.setattr(serial_capture.Timeout, "TIME", staticmethod(lambda: elapsed))
    monkeypatch.setattr(
        serial_capture,
        "os",
        SimpleNamespace(
            read=lambda fd, size: advance(os.read(fd, min(size, 1))),
            write=lambda fd, data: advance(os.write(fd, data[:1])),
        ),
    )

    with audit.capture_invocations() as invocations:
        with pytest.raises(SerialTimeoutException):
            audit.record_serial_write(port, payload, operation="uart_payload")
    assert invocations == [_serial_write_event(payload, 2, "SerialTimeoutException")]
    assert elapsed == pytest.approx(0.06)
    assert _read_pty(master, 2) == b"ab"

    elapsed = 0.0
    assert os.write(master, b"efgh") == 4
    assert port.read(4) == b"ef"
    assert elapsed == pytest.approx(0.06)


def test_high_fd_serial_zero_timeout_and_cancellation(high_fd_serial):
    port, master = high_fd_serial
    port.timeout = port.write_timeout = 0
    assert port.read(1) == b""

    port.cancel_write()
    assert port.write(b"x") == 0
    assert port.write(b"y") == 1
    assert _read_pty(master, 1) == b"y"

    port.cancel_read()
    assert os.write(master, b"z") == 1
    assert port.read(1) == b""
    port.timeout = 0.1
    assert port.read(1) == b"z"


def test_pty_pollers_are_lazy_and_rebuilt_after_reopen(pty_serial, monkeypatch):
    port, master = pty_serial
    make_poller = serial_capture._io_poller
    registrations = []

    def track_poller(fd, event, abort_fd):
        registrations.append((fd, event, abort_fd))
        return make_poller(fd, event, abort_fd)

    def open_fds():
        return (
            port.fileno(),
            port.pipe_abort_read_r,
            port.pipe_abort_write_r,
            port.pipe_abort_read_w,
            port.pipe_abort_write_w,
        )

    monkeypatch.setattr(serial_capture, "_io_poller", track_poller)
    first_fds = open_fds()
    fd, read_abort, write_abort, *_ = first_fds
    assert os.write(master, b"ab") == 2
    assert port.read(1) == b"a"
    assert port.read(1) == b"b"
    assert registrations == [(fd, select.POLLIN, read_abort)]
    assert port.write(b"c") == 1
    assert port.write(b"d") == 1
    assert _read_pty(master, 2) == b"cd"
    assert registrations == [(fd, select.POLLIN, read_abort), (fd, select.POLLOUT, write_abort)]

    port.cancel_read()
    port.cancel_write()
    port.close()
    with ExitStack() as reserved:
        # Occupy the old tty and cancellation fd numbers during the new open.
        for fd in sorted(first_fds):
            reserved.callback(os.close, fcntl.fcntl(master, fcntl.F_DUPFD_CLOEXEC, fd))
        port.open()
        second_fds = open_fds()
        assert set(first_fds).isdisjoint(second_fds)
        assert len(registrations) == 2

        assert os.write(master, b"ef") == 2
        assert port.read(1) == b"e"
        port.cancel_read()
        assert port.read(1) == b""
        assert port.read(1) == b"f"
        assert port.write(b"g") == 1
        port.cancel_write()
        assert port.write(b"x") == 0
        assert port.write(b"h") == 1
        assert _read_pty(master, 2) == b"gh"
        with pytest.raises(BlockingIOError):
            os.read(master, 1)

        fd, read_abort, write_abort, *_ = second_fds
        assert registrations[2:] == [(fd, select.POLLIN, read_abort), (fd, select.POLLOUT, write_abort)]
