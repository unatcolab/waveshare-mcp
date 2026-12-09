"""Linux USB-tty identity, including the kernel generation behind a device number."""

from __future__ import annotations

import fcntl
import os
import stat
import struct
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING

from ..errors import AdapterIdentityError

if TYPE_CHECKING:
    from collections.abc import Callable, Iterator

    from .discovery import DetectedDevice

_SYS_DEV_CHAR = Path("/sys/dev/char")
_TIOCGDEV = 0x80045432  # Linux asm-generic/ioctls.h: _IOR('T', 0x32, unsigned int)
_TIOCGDEV_BUF = b"\0\0\0\0"
_UNPACK_UINT = struct.Struct("I").unpack
_DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC


def normalize_usb_location(value: object) -> str | None:
    """Reduce a text USB interface location to the physical bus and port chain."""
    return (value.split(":", 1)[0].strip() or None) if isinstance(value, str) else None


def normalize_usb_serial(value: object) -> str | None:
    """Treat non-text and blank USB serials as absent; preserve nonblank text."""
    return value if isinstance(value, str) and value.strip() else None


def serial_location_matches(actual: str | None, expected: str) -> bool:
    if ":" in expected:
        return actual == expected
    return normalize_usb_location(actual) == expected


def _inode(info: os.stat_result) -> tuple[int, int]:
    return info.st_dev, info.st_ino


def _read_attr(directory: int, name: str) -> str:
    with os.fdopen(
        os.open(name, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW, dir_fd=directory), encoding="utf-8", newline="",
    ) as handle:
        # Linux sysfs adds one LF; remaining bytes belong to the attribute.
        return handle.read().removesuffix("\n")


@dataclass(frozen=True)
class TtySnapshot:
    node: tuple[int, int]
    rdev: int
    tty: tuple[int, int]
    vid: int
    pid: int
    serial_number: str | None
    usb_location: str
    product: str | None = field(default=None, compare=False)


@dataclass(frozen=True)
class SerialEndpoint:
    """Expected physical endpoint, not an authorization to open a tty path alone."""

    port: str
    vid: int
    pid: int
    serial_number: str | None
    usb_location: str | None
    snapshot: TtySnapshot | None

    @classmethod
    def from_device(cls, device: DetectedDevice) -> SerialEndpoint:
        spec = device.spec
        port, vid = device.serial_port, spec.vid
        pid = spec.pid if device.pid is None else device.pid
        serial = device.serial_number or spec.serial_number
        location = device.usb_location or spec.usb_location
        if not port or vid is None or pid is None or not (serial or location):
            raise AdapterIdentityError(f"no physical USB tty identity for {device.identity}; refusing serial access")
        if (
            (spec.serial_number and serial != spec.serial_number)
            or (spec.usb_location and not serial_location_matches(location, spec.usb_location))
        ):
            raise AdapterIdentityError(f"USB tty {port} no longer matches its configured selector")
        return cls(port, vid, pid, serial, location, device.tty_snapshot)

    def matches(self, actual: TtySnapshot) -> bool:
        return (
            (self.vid, self.pid) == (actual.vid, actual.pid)
            and (self.serial_number is None or self.serial_number == actual.serial_number)
            and (self.usb_location is None or serial_location_matches(actual.usb_location, self.usb_location))
        )


@dataclass(frozen=True)
class _TtyLease:
    snapshot: TtySnapshot
    sysfs_path: Path
    node_fd: int

    @property
    def open_path(self) -> str:
        # Opening the pinned node cannot follow a later /dev symlink or name.
        return f"/proc/self/fd/{self.node_fd}"

    def check(self, fd: int) -> None:
        """Check the open tty (not its pathname) and that its generation is live."""
        try:
            opened = os.fstat(fd)
            kernel_dev = _UNPACK_UINT(fcntl.ioctl(fd, _TIOCGDEV, _TIOCGDEV_BUF))[0]
            if (
                not stat.S_ISCHR(opened.st_mode)
                or _inode(opened) != self.snapshot.node
                or opened.st_rdev != self.snapshot.rdev
                or kernel_dev != self.snapshot.rdev
                or _inode(os.stat(self.sysfs_path)) != self.snapshot.tty
            ):
                raise OSError("tty device or sysfs generation changed")
        except OSError as exc:
            raise AdapterIdentityError(f"opened USB tty is no longer the selected endpoint: {exc}") from exc


def _usb_product(device_fd: int, interface_fd: int) -> str | None:
    try:
        product = _read_attr(device_fd, "product")
    except FileNotFoundError:
        pass
    else:
        if product.strip():
            return product
    try:
        label = _read_attr(interface_fd, "interface")
    except FileNotFoundError:
        return None
    return label if label.strip() else None


def _usb_identity(
    tty_fd: int, generation: tuple[int, int], *, needs_product: Callable[[int, int], bool] | None = None,
) -> tuple[int, int, str | None, str, str | None] | None:
    if Path(os.readlink("subsystem", dir_fd=tty_fd)).name != "tty":
        raise OSError("sysfs device is not a tty")
    directory = tty_fd
    interface: str | None = None
    interface_fd: int | None = None
    child_inode = generation
    try:
        # Follow the actual sysfs parent chain, borrowing tty_fd for the first step.
        while True:
            previous = directory
            directory = os.open("..", _DIR_FLAGS, dir_fd=previous)
            if previous != tty_fd and previous != interface_fd:
                os.close(previous)
            parent_inode = _inode(os.fstat(directory))
            if parent_inode[0] != child_inode[0] or parent_inode == child_inode:
                if interface is None:
                    return None
                break
            child_inode = parent_inode
            try:
                uevent = _read_attr(directory, "uevent").splitlines()
            except FileNotFoundError:
                if interface is not None:
                    raise
                uevent = []
            if interface is None:
                if "DEVTYPE=usb_interface" in uevent:
                    interface = Path(os.readlink(f"/proc/self/fd/{directory}")).name
                    if needs_product is not None:
                        # Keep the actual interface pinned for a possible descriptor fallback.
                        interface_fd = directory
                elif "DEVTYPE=usb_device" in uevent:
                    raise OSError("USB tty has no observable USB interface")
                else:
                    # A USB ancestor with no observable type must not be skipped.
                    try:
                        subsystem = os.readlink("subsystem", dir_fd=directory)
                    except FileNotFoundError:
                        continue
                    if Path(subsystem).name == "usb":
                        raise OSError("USB tty ancestor has no observable device type")
                continue
            location = Path(os.readlink(f"/proc/self/fd/{directory}")).name
            if "DEVTYPE=usb_device" not in uevent or not interface.startswith(location + ":"):
                raise OSError("USB tty interface has no matching USB device parent")
            try:
                serial = normalize_usb_serial(_read_attr(directory, "serial"))
            except FileNotFoundError:
                serial = None
            vid = int(_read_attr(directory, "idVendor"), 16)
            pid = int(_read_attr(directory, "idProduct"), 16)
            if not (0 <= vid <= 0xFFFF and 0 <= pid <= 0xFFFF):
                raise ValueError("USB tty VID/PID is out of range")
            product = None
            if needs_product is not None and needs_product(vid, pid):
                assert interface_fd is not None
                product = _usb_product(directory, interface_fd)
            return vid, pid, serial, interface, product
        raise OSError("no USB interface/device ancestry for tty")
    finally:
        if directory != tty_fd:
            os.close(directory)
        if interface_fd is not None and interface_fd != directory:
            os.close(interface_fd)


def _pin_tty_node(port: str, stack: ExitStack) -> tuple[int, os.stat_result, str]:
    node_fd = os.open(port, os.O_PATH | os.O_CLOEXEC)
    stack.callback(os.close, node_fd)
    node = os.fstat(node_fd)
    if not stat.S_ISCHR(node.st_mode):
        raise OSError("not a character device")
    return node_fd, node, f"{os.major(node.st_rdev)}:{os.minor(node.st_rdev)}"


def _check_tty_number(tty: int, dev: str) -> None:
    if _read_attr(tty, "dev") != dev:
        raise OSError("sysfs tty does not own the selected device number")


def _check_tty_paths(
    port: str, node: tuple[int, int], sysfs_path: Path, generation: tuple[int, int],
) -> None:
    if _inode(os.stat(sysfs_path)) != generation or _inode(os.stat(port)) != node:
        raise OSError("tty changed during USB identity discovery")


@contextmanager
def tty_lease(port: str) -> Iterator[_TtyLease]:
    """Pin the sysfs tty generation across open, setup, and every operation."""
    with ExitStack() as stack:
        node_fd, node, dev = _pin_tty_node(port, stack)
        sysfs_path = _SYS_DEV_CHAR / dev
        tty = os.open(sysfs_path, _DIR_FLAGS)
        stack.callback(os.close, tty)
        generation = _inode(os.fstat(tty))
        _check_tty_number(tty, dev)
        identity = _usb_identity(tty, generation)
        if identity is None:
            raise OSError("no USB interface/device ancestry for tty")
        node_inode = _inode(node)
        _check_tty_paths(port, node_inode, sysfs_path, generation)
        yield _TtyLease(TtySnapshot(node_inode, node.st_rdev, generation, *identity), sysfs_path, node_fd)


def observe_class_tty(
    class_path: str, port: str, *, needs_product: Callable[[int, int], bool],
) -> TtySnapshot | None:
    """Classify the pinned tty and read product only when needed to select it."""
    with ExitStack() as stack:
        tty = os.open(class_path, _DIR_FLAGS)
        stack.callback(os.close, tty)
        generation = _inode(os.fstat(tty))
        identity = _usb_identity(tty, generation, needs_product=needs_product)
        snapshot = None
        if identity is not None:
            _, node, dev = _pin_tty_node(port, stack)
            _check_tty_number(tty, dev)
            node_inode = _inode(node)
            _check_tty_paths(port, node_inode, _SYS_DEV_CHAR / dev, generation)
            snapshot = TtySnapshot(node_inode, node.st_rdev, generation, *identity)
        if _inode(os.stat(class_path)) != generation:
            raise OSError("tty class generation changed during USB identity discovery")
        return snapshot
