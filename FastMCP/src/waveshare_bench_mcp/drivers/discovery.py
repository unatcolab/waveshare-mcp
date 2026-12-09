"""USB/serial enumeration and CH347 mode/capability mapping.

The CH347 board encodes its DIP mode in the USB product ID. A PID therefore
proves eligibility, not physical identity. WCH endpoints share a lock;
OpenOCD pinning uses the USB bus/port path.
"""

from __future__ import annotations

import contextlib
import os
import re
import stat
import tempfile
from collections.abc import Callable, Iterable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from functools import cache
from pathlib import Path

import yaml

from .. import runner
from ..errors import (
    AdapterIdentityError,
    AdapterNotFoundError,
    AmbiguousAdapterError,
    CanConfigurationUnconfirmedError,
    DependencyMissingError,
    DeviceClassError,
    StartupError,
    WrongAdapterModeError,
)
from ..models import HardwareDevice, ToolsAvailable, ToolsDetail
from ..runner import run, which
from .can_adapter import require_silent_mode_code
from .serial_endpoint import (
    TtySnapshot,
    normalize_usb_location,
    normalize_usb_serial,
    observe_class_tty,
    serial_location_matches,
)

CH347_VID = 0x1A86
_CH347_M2_PID = 0x55DC
CH347_PIDS = {
    0x55DA: "M0",
    0x55DB: "M1",
    _CH347_M2_PID: "M2",
    0x55DD: "M3",
    0x55DE: "CH347F",
    0x55E7: "unknown",
}
CH347_UART_PIDS = frozenset(CH347_PIDS) - {_CH347_M2_PID}
_CH347_UART_MIN_BAUD = 1200
_CH347_UART_MAX_BAUD = {0x55DA: 9_000_000, 0x55DB: 7_500_000, 0x55DD: 7_500_000}
# flashrom v1.8.0 programmers/ch347_spi.c: devs_ch347_spi.
CH347_SPI_PIDS = frozenset({0x55DB, 0x55DE})
CH347_JTAG_PIDS = frozenset({0x55DD, 0x55DE})
_FLIPPER_USB_ID = (0x0483, 0x5740)
# These VID/PIDs can be dedicated devices in another workspace. A local map
# cannot prove that a generic bridge with a shared identity is safe to use.
_NON_UART_USB_IDS = frozenset({(0x1A86, 0x7523), _FLIPPER_USB_ID, (CH347_VID, _CH347_M2_PID)})

CH347_GENERIC_USB_DIALECT = """\
if {[command mode adapter usb vid_pid] ne "config" ||
    [command mode ch347 vid_pid] ne "unknown"} {
    error {Unsupported CH347 VID/PID dialect: use an OpenOCD build with generic USB selection}
}
"""

MODE_REQUIREMENTS = {
    "spi": "SPI-capable mode M1 (PID 0x55db) or CH347F (0x55de)",
    "jtag": "JTAG mode M3 (PID 0x55dd) or CH347F (0x55de)",
}
_DEVICE_CLASSES = {"uart", "ch347", "can", "flipper"}
_ROOT_KEYS = {"devices"}
_MAX_DEVICE_MAP_BYTES = 256 * 1024
_ENTRY_KEYS = {
    "alias", "description", "device_class", "transport", "vid", "pid", "min_baudrate", "max_baudrate",
    "ch347_mode", "host_baudrate", "notes", "serial_port", "serial_number", "usb_location", "silent_mode_code",
}
_FLIPPER_TTY_PATH = re.compile(r"/dev/ttyACM[0-9]+")


@dataclass(frozen=True)
class DeviceSpec:
    alias: str
    description: str
    device_class: str
    transport: str
    vid: int | None = None
    pid: int | None = None
    max_baudrate: int | None = None
    ch347_mode: str | None = None
    host_baudrate: int = 2_000_000
    notes: str | None = None
    serial_port: str | None = None
    serial_number: str | None = None
    usb_location: str | None = None
    silent_mode_code: int | None = None
    min_baudrate: int | None = None

    def __post_init__(self) -> None:
        if self.transport == "ch347" and self.min_baudrate is None:
            object.__setattr__(self, "min_baudrate", _CH347_UART_MIN_BAUD)


@dataclass
class DetectedDevice:
    spec: DeviceSpec
    serial_port: str | None = None
    usb_location: str | None = None
    usb_location_reliable: bool = True
    serial_number: str | None = None
    mode: str | None = None
    status: str = "connected"
    port_index: int | None = None
    pid: int | None = None
    tty_snapshot: TtySnapshot | None = None
    usb_attachment: tuple[int, int] | None = None

    @property
    def alias(self) -> str:
        if self.port_index is not None:
            return f"{self.spec.alias}#{self.port_index}"
        return self.spec.alias

    @property
    def identity(self) -> str:
        if self.usb_location:
            return f"{self.spec.alias}@{self.usb_location}"
        if self.serial_port:
            return f"{self.spec.alias}@{self.serial_port}"
        return self.spec.alias

    @property
    def lock_id(self) -> str:
        """Physical lock key, not the logical alias."""
        if self.spec.vid == CH347_VID or self.spec.device_class == "ch347" or self.spec.transport == "ch347":
            # PID and product labels are not reliable across tty and libusb
            # observations. Keep the legacy key to contend with already-running
            # CH347 operations, even when an endpoint is mapped as generic UART.
            return "ch347"
        location = normalize_usb_location(self.usb_location)
        if self.serial_port and location:
            return f"usb:{location}"
        if self.serial_number:
            return f"serial:{self.serial_number}"
        if self.serial_port:
            return f"tty:{self.serial_port}"
        if location:
            return f"usb:{location}"
        return f"alias:{self.spec.alias}"

    @property
    def _usb_pid(self) -> int | None:
        return self.pid if self.pid is not None else self.spec.pid

    @property
    def min_baudrate(self) -> int | None:
        configured = self.spec.min_baudrate
        if self.spec.vid == CH347_VID and self._usb_pid in _CH347_UART_MAX_BAUD:
            return max(configured or 0, _CH347_UART_MIN_BAUD)
        return configured

    @property
    def max_baudrate(self) -> int | None:
        configured = self.spec.max_baudrate
        pid = self._usb_pid
        if self.spec.vid == CH347_VID and pid is not None:
            mode_cap = _CH347_UART_MAX_BAUD.get(pid)
            if mode_cap is not None:
                return mode_cap if configured is None else min(configured, mode_cap)
        return configured

    def endpoint_matches(self, expected: DetectedDevice) -> bool:
        """Match a concrete endpoint and any attachment evidence originally observed."""
        if self.spec.device_class != expected.spec.device_class:
            return False
        if self.spec.vid != expected.spec.vid or self._usb_pid != expected._usb_pid:
            return False
        if expected.serial_port is not None:
            if self.serial_port != expected.serial_port:
                return False
        else:
            if self.serial_port is not None:
                return False
            if self.spec.alias != expected.spec.alias:
                return False
            if expected.usb_attachment is not None and self.usb_attachment != expected.usb_attachment:
                return False
        if expected.tty_snapshot is not None and self.tty_snapshot != expected.tty_snapshot:
            return False
        expected_serial = normalize_usb_serial(expected.serial_number)
        expected_location = normalize_usb_location(expected.usb_location)
        if not expected_serial and not expected_location:
            return False
        if expected_serial and normalize_usb_serial(self.serial_number) != expected_serial:
            return False
        if expected.usb_location:
            if expected.serial_port is not None:
                return serial_location_matches(self.usb_location, expected.usb_location)
            if self.usb_location_reliable != expected.usb_location_reliable:
                return False
            if normalize_usb_location(self.usb_location) != expected_location:
                return False
        return True

    def capabilities(self) -> dict[str, bool]:
        pid = self._usb_pid
        if self.spec.device_class == "ch347" and self.spec.vid == CH347_VID:
            return {
                "uart": pid in CH347_UART_PIDS,
                "spi": pid in CH347_SPI_PIDS,
                "jtag": pid in CH347_JTAG_PIDS,
            }
        return {
            "uart": (
                self.spec.device_class == "uart"
                and self.serial_port is not None
                and (self.spec.vid, pid) not in _NON_UART_USB_IDS
            ),
            "spi": False,
            "jtag": False,
        }


def _hex(value: int | None) -> str | None:
    return None if value is None else f"0x{value:04x}"


class _DeviceMapLoader(yaml.SafeLoader):
    """Load plain YAML without silently overriding or inheriting settings."""

    def compose_node(self, parent, index):
        if self.check_event(yaml.AliasEvent):
            event = self.peek_event()
            raise yaml.YAMLError(f"YAML aliases are not allowed: *{event.anchor}{event.start_mark}")
        return super().compose_node(parent, index)

    def construct_mapping(self, node, deep=False):
        if not isinstance(node, yaml.MappingNode):
            return super().construct_mapping(node, deep=deep)
        mapping = {}
        for key_node, value_node in node.value:
            key = self.construct_object(key_node, deep=deep)
            if not isinstance(key, str):
                raise yaml.YAMLError(f"YAML mapping keys must be strings{key_node.start_mark}")
            if key in mapping:
                raise yaml.YAMLError(f"duplicate YAML key {key!r}{key_node.start_mark}")
            mapping[key] = self.construct_object(value_node, deep=deep)
        return mapping


def _reject_unknown_keys(mapping: dict, allowed: set[str], where: str) -> None:
    if unknown := mapping.keys() - allowed:
        names = ", ".join(repr(key) for key in sorted(unknown))
        raise StartupError(f"{where}: unknown key(s): {names}")


def load_devices(path: Path | str) -> list[DeviceSpec]:
    try:
        fd = os.open(path, os.O_PATH | os.O_NOFOLLOW)
        try:
            before = os.fstat(fd)
            if not stat.S_ISREG(before.st_mode):
                raise StartupError(f"{path}: devices map must be a regular file")
            if before.st_size > _MAX_DEVICE_MAP_BYTES:
                raise StartupError(f"{path}: devices map exceeds {_MAX_DEVICE_MAP_BYTES} bytes")
            with open(f"/proc/self/fd/{fd}", "rb") as handle:
                source = handle.read(_MAX_DEVICE_MAP_BYTES + 1)
            after = os.fstat(fd)
            if len(source) > _MAX_DEVICE_MAP_BYTES:
                raise StartupError(f"{path}: devices map exceeds {_MAX_DEVICE_MAP_BYTES} bytes")
            if (
                len(source) != before.st_size
                or after.st_size != before.st_size
                or after.st_mtime_ns != before.st_mtime_ns
                or after.st_ctime_ns != before.st_ctime_ns
            ):
                raise StartupError(f"{path}: devices map changed while being read")
            text = source.decode("utf-8")
        finally:
            os.close(fd)
    except (OSError, ValueError) as exc:
        raise StartupError(f"{path}: cannot read devices map as UTF-8: {exc}") from exc
    try:
        raw = yaml.load(text, Loader=_DeviceMapLoader)
    except (yaml.YAMLError, ValueError, RecursionError) as exc:
        raise StartupError(f"{path}: invalid devices map YAML: {exc}") from exc
    if not isinstance(raw, dict):
        raise StartupError(f"{path}: expected a YAML mapping containing a devices list")
    _reject_unknown_keys(raw, _ROOT_KEYS, str(path))
    entries = raw.get("devices")
    if not isinstance(entries, list) or not entries:
        raise StartupError(f"{path}: devices must be a nonempty list")
    specs: list[DeviceSpec] = []
    aliases: set[str] = set()
    for index, entry in enumerate(entries, start=1):
        if not isinstance(entry, dict):
            raise StartupError(f"{path}: devices entry {index} must be a mapping")
        alias = entry.get("alias")
        if not isinstance(alias, str) or not alias.strip() or alias != alias.strip():
            raise StartupError(f"{path}: devices entry {index} alias must be a nonempty trimmed string; got {alias!r}")
        where = f"{path}: device {alias!r}"
        _reject_unknown_keys(entry, _ENTRY_KEYS, where)
        if alias in aliases:
            raise StartupError(f"{where}: duplicate device alias")
        if "/" in alias or "#" in alias:
            raise StartupError(
                f"{where}: alias must not contain '/' or '#' (reserved for tty paths and indexed aliases)"
            )
        aliases.add(alias)
        device_class = _device_text(entry.get("device_class"), f"{where}: device_class")
        if device_class not in _DEVICE_CLASSES:
            choices = ", ".join(sorted(_DEVICE_CLASSES))
            raise StartupError(f"{where}: device_class must be one of {choices}; got {device_class!r}")
        serial_port = _device_selector(entry.get("serial_port"), f"{where}: serial_port")
        if serial_port is not None:
            if "\0" in serial_port:
                raise StartupError(f"{where}: serial_port must not contain NUL")
            if not serial_port.startswith("/"):
                raise StartupError(f"{where}: serial_port must be an absolute path")
            try:
                os.fsencode(serial_port)
            except UnicodeEncodeError as exc:
                raise StartupError(f"{where}: serial_port is not encodable as a filesystem path") from exc
        serial_number = _device_selector(entry.get("serial_number"), f"{where}: serial_number", trim=False)
        usb_location = _device_selector(entry.get("usb_location"), f"{where}: usb_location")
        silent_mode_code = None
        host_baudrate = _parse_int(entry.get("host_baudrate", 2_000_000), f"{where}: host_baudrate")
        if device_class == "can" and (host_baudrate is None or not 9600 <= host_baudrate <= 2_000_000):
            raise StartupError(f"{where}: CAN host_baudrate must be between 9600 and 2000000")
        if "silent_mode_code" in entry or (device_class == "can" and (serial_number or usb_location)):
            try:
                silent_mode_code = require_silent_mode_code(entry.get("silent_mode_code"))
            except CanConfigurationUnconfirmedError as exc:
                raise StartupError(f"{where}: {exc.message}") from exc
        if host_baudrate is None or host_baudrate <= 0:
            raise StartupError(f"{where}: host_baudrate must be a positive integer")
        spec = DeviceSpec(
            alias=alias,
            description=_device_text(entry.get("description", alias), f"{where}: description"),
            device_class=device_class,
            transport=_device_text(entry.get("transport", "usb"), f"{where}: transport"),
            vid=_parse_usb_id(entry.get("vid"), f"{where}: vid"),
            pid=_parse_usb_id(entry.get("pid"), f"{where}: pid"),
            min_baudrate=_parse_optional_baudrate(entry.get("min_baudrate"), f"{where}: min_baudrate"),
            max_baudrate=_parse_optional_baudrate(entry.get("max_baudrate"), f"{where}: max_baudrate"),
            ch347_mode=_optional_device_text(entry.get("ch347_mode"), f"{where}: ch347_mode"),
            host_baudrate=host_baudrate,
            notes=_optional_device_text(entry.get("notes"), f"{where}: notes"),
            serial_port=serial_port,
            serial_number=serial_number,
            usb_location=usb_location,
            silent_mode_code=silent_mode_code,
        )
        if spec.device_class == "ch347" and spec.transport == "usb" and spec.serial_port is not None:
            raise StartupError(f"{where}: serial_port is not supported for CH347 USB aliases")
        if spec.device_class == "uart" and (spec.vid, spec.pid) == (CH347_VID, _CH347_M2_PID):
            raise StartupError(f"{where}: CH347 M2 exposes no native tty; device_class must not be uart")
        if spec.min_baudrate is not None and spec.max_baudrate is not None and spec.min_baudrate > spec.max_baudrate:
            raise StartupError(f"{where}: min_baudrate must not exceed max_baudrate")
        specs.append(spec)
    return specs


def _device_text(value: object, field: str) -> str:
    if not isinstance(value, str):
        raise StartupError(f"{field} must be a string")
    return value


def _optional_device_text(value: object, field: str) -> str | None:
    return None if value is None else _device_text(value, field)


def _device_selector(value: object, field: str, *, trim: bool = True) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str) or not value.strip():
        raise StartupError(f"{field} must be a nonempty string or null; quote numeric-looking selectors")
    return value.strip() if trim else value


def _parse_int(value: object, field: str) -> int | None:
    if value is None:
        return None
    if type(value) is int:
        return value
    if isinstance(value, str):
        try:
            return int(value, 0)
        except ValueError as exc:
            raise StartupError(f"{field} must be an integer or null; got {value!r}") from exc
    raise StartupError(f"{field} must be an integer or null; got {value!r}")


def _parse_usb_id(value: object, field: str) -> int | None:
    parsed = _parse_int(value, field)
    if parsed is not None and not 0 <= parsed <= 0xFFFF:
        raise StartupError(f"{field} must be between 0x0000 and 0xffff")
    return parsed


def _parse_optional_baudrate(value: object, field: str) -> int | None:
    parsed = _parse_int(value, field)
    if parsed is not None and parsed <= 0:
        raise StartupError(f"{field} must be a positive integer or null")
    return parsed


def _default_usb_enumerator() -> list[object] | None:
    try:
        import usb.core  # type: ignore[import-not-found]
        from usb.backend import libusb1  # type: ignore[import-not-found]

        # Use the same modern libusb backend as the Linux CH347 tools;
        # PyUSB's automatic selection imports legacy backends as well.
        backend = libusb1.get_backend()
        if backend is None:
            return None
        # Exhaust the scan here so a failed census cannot expose partial results.
        return list(usb.core.find(find_all=True, backend=backend))
    except Exception:
        return None


_SYS_CLASS_TTY = Path("/sys/class/tty")
_DEV_DIRECTORY = Path("/dev")


@dataclass(frozen=True, slots=True)
class _SerialObservation:
    device: str
    vid: int
    pid: int
    serial_number: str | None
    location: str
    product: str | None
    tty_snapshot: TtySnapshot


class _SerialCensus(list[_SerialObservation]):
    def __init__(self) -> None:
        super().__init__()
        self.complete = True


def _default_serial_enumerator(specs: list[DeviceSpec]) -> _SerialCensus:
    product_specs = [
        spec for spec in specs
        if spec.transport == "ch347"
        and (spec.device_class == "uart" or _is_commissioned_can(spec))
    ]

    def needs_product(vid: int, pid: int) -> bool:
        return pid not in CH347_UART_PIDS and any(
            _serial_ids_match(spec, vid, pid) for spec in product_specs
        )

    result = _SerialCensus()
    try:
        with os.scandir(_SYS_CLASS_TTY) as entries:
            candidates = list(entries)
    except OSError:
        result.complete = False
        return result

    for candidate in candidates:
        try:
            # Only a canonical kernel virtual tty link rules out USB without a walk.
            if os.readlink(candidate.path) == f"../../devices/virtual/tty/{candidate.name}":
                continue
            port = str(_DEV_DIRECTORY / candidate.name)
            tty = observe_class_tty(candidate.path, port, needs_product=needs_product)
        except (OSError, ValueError):
            # A live but unbound or unreadable tty could hide another endpoint.
            try:
                os.stat(candidate.path)
            except FileNotFoundError:
                continue
            except OSError:
                pass
            result.complete = False
            continue
        if tty is None:
            continue
        result.append(_SerialObservation(port, tty.vid, tty.pid, tty.serial_number, tty.usb_location, tty.product, tty))
    return result


def _usb_attr(device: object, name: str) -> object:
    with contextlib.suppress(Exception):
        return getattr(device, name, None)
    return None


def _usb_id(device: object, name: str) -> int | None:
    value = _usb_attr(device, name)
    return value if type(value) is int and 0 <= value <= 0xFFFF else None


def _observe_usb_topology(device: object) -> tuple[str | None, bool, tuple[int, int] | None]:
    """Return the location, whether it is a port chain, and the attachment."""
    bus = _usb_attr(device, "bus")
    if type(bus) is not int or not 1 <= bus <= 255:
        return None, False, None
    address = _usb_attr(device, "address")
    attachment = (bus, address) if type(address) is int and 1 <= address <= 127 else None
    ports = _usb_attr(device, "port_numbers")
    if isinstance(ports, (tuple, list)) and ports and all(type(port) is int and 1 <= port <= 255 for port in ports):
        return f"{bus}-{'.'.join(map(str, ports))}", True, attachment
    # The address helps identify this attachment, but OpenOCD's selector
    # matches libusb port numbers, never an ephemeral device address.
    return (f"{bus}-{attachment[1]}" if attachment else None), False, attachment


@dataclass(slots=True)
class _UsbObservation:
    """Memoize USB fields, including failed reads, for one census."""

    device: object
    vid: int
    pid: int | None
    _topology: tuple[str | None, bool, tuple[int, int] | None] | None = None
    _serial_number: str | None = None
    _serial_observed: bool = False

    @property
    def topology(self) -> tuple[str | None, bool, tuple[int, int] | None]:
        if self._topology is None:
            self._topology = _observe_usb_topology(self.device)
        return self._topology

    @property
    def serial_number(self) -> str | None:
        if not self._serial_observed:
            self._serial_number = normalize_usb_serial(_usb_attr(self.device, "serial_number"))
            self._serial_observed = True
        return self._serial_number


class DetectedDevices(list[DetectedDevice]):
    """Mapped devices, physical USB backend counts, and independent USB/tty census status."""

    def __init__(
        self,
        items: Iterable[DetectedDevice],
        *,
        spi_pids: tuple[int, ...],
        jtag_pids: tuple[int, ...] = (),
        serial_complete: bool = True,
        usb_backend_complete: bool = True,
    ) -> None:
        super().__init__(items)
        self.spi_pids = spi_pids
        self.jtag_pids = jtag_pids
        self.serial_complete = serial_complete
        self.usb_backend_complete = usb_backend_complete


def require_complete_usb_backend(detected: list[DetectedDevice]) -> DetectedDevices:
    """Require a raw USB census that cannot hide an eligible CH347 backend."""
    if not isinstance(detected, DetectedDevices) or not detected.usb_backend_complete:
        raise AdapterIdentityError(
            "CH347 USB backend census is incomplete; cannot confirm a unique physical backend"
        )
    return detected


def require_unique_spi_backend(detected: list[DetectedDevice], expected: DetectedDevice) -> None:
    """flashrom scans ALL backend VID/PIDs; the alias map cannot narrow it."""
    detected = require_complete_usb_backend(detected)
    if not detected.spi_pids:
        raise AdapterNotFoundError("no physical CH347 SPI backend found in the raw USB census")
    if len(detected.spi_pids) != 1:
        raise AmbiguousAdapterError(
            f"{len(detected.spi_pids)} physical CH347 adapters match the flashrom backend; "
            "the device map cannot select one. Attach exactly one."
        )
    if detected.spi_pids[0] != expected._usb_pid:
        raise AdapterNotFoundError("the CH347 SPI backend in the raw USB census differs from the selected adapter")


def _is_ch347_product(product: object) -> bool:
    return isinstance(product, str) and "CH347" in product.upper()


def _serial_location(port: object) -> str | None:
    location = getattr(port, "location", None)
    if isinstance(location, str):
        stripped = location.strip()
        if stripped:
            return stripped
    return None


def _is_commissioned_can(spec: DeviceSpec) -> bool:
    return spec.device_class == "can" and bool(spec.serial_number or spec.usb_location)


def _serial_ids_match(spec: DeviceSpec, vid: int | None, pid: int | None) -> bool:
    if spec.vid is None or vid != spec.vid or (spec.pid is not None and pid != spec.pid):
        return False
    if (vid, pid) == (CH347_VID, _CH347_M2_PID):
        return False
    if spec.device_class == "uart" and (vid, pid) in _NON_UART_USB_IDS:
        return False
    return spec.device_class != "can" or (vid, pid) != _FLIPPER_USB_ID


def _matches_serial_spec(
    port: object, spec: DeviceSpec, resolve_tty_path: Callable[[str], str], *, check_serial_port: bool = True
) -> bool:
    vid = getattr(port, "vid", None)
    pid = getattr(port, "pid", None)
    if not _serial_ids_match(spec, vid, pid):
        return False
    if (
        spec.transport == "ch347"
        and pid not in CH347_UART_PIDS
        and not _is_ch347_product(getattr(port, "product", None))
    ):
        return False
    if check_serial_port and spec.serial_port is not None:
        if resolve_tty_path(port.device) != resolve_tty_path(spec.serial_port):
            return False
    if spec.serial_number is not None:
        if spec.serial_number != normalize_usb_serial(getattr(port, "serial_number", None)):
            return False
    if spec.usb_location is None:
        return True
    location = _serial_location(port)
    return location is not None and serial_location_matches(location, spec.usb_location)


def _flipper_matches_usb(
    device: DetectedDevice,
    port_vid: int | None,
    port_pid: int | None,
    port_serial: str | None,
    port_location: str | None,
) -> bool:
    if device.spec.vid != port_vid or device.pid != port_pid:
        return False
    has_serial_pair = bool(port_serial and device.serial_number)
    has_topology_pair = bool(port_location and device.usb_location and device.usb_location_reliable)
    return (
        (has_serial_pair or has_topology_pair)
        and (not has_serial_pair or port_serial == device.serial_number)
        and (not has_topology_pair or port_location == device.usb_location)
    )


def _merge_flipper_cdc(devices: list[DetectedDevice], ports: list[object]) -> None:
    if not devices:
        return
    # Each USB row keeps its first path; None marks a row with multiple edges.
    path_by_usb_row: dict[int, str | None] = {}
    matches_by_path: dict[str, int] = {}
    for port in ports:
        path = port.device
        vid, pid = getattr(port, "vid", None), getattr(port, "pid", None)
        serial = normalize_usb_serial(getattr(port, "serial_number", None))
        location = normalize_usb_location(getattr(port, "location", None))
        path_matches = matches_by_path.get(path, 0)
        for index, device in enumerate(devices):
            # An edge can be skipped only after both sides are already ambiguous.
            if path_matches == 2 and path_by_usb_row.get(index, path) is None:
                continue
            if _flipper_matches_usb(device, vid, pid, serial, location):
                # Repeated matching observations of the same path are separate edges.
                path_by_usb_row[index] = None if index in path_by_usb_row else path
                if path_matches < 2:
                    path_matches += 1
        if path_matches:
            matches_by_path[path] = path_matches
    for index, path in path_by_usb_row.items():
        if path is not None and matches_by_path[path] == 1:
            devices[index].serial_port = path


def enumerate_devices(
    specs: list[DeviceSpec],
    *,
    usb_enumerator: Callable[[], Iterable[object]] | None = None,
    serial_enumerator: Callable[[], Iterable[object]] | None = None,
    scan_usb: bool = True,
) -> DetectedDevices:
    """Map observed endpoints; a skipped raw USB scan is not a complete USB census."""
    serial_scan = serial_enumerator() if serial_enumerator is not None else _default_serial_enumerator(specs)
    serial_by_selector: dict[tuple[int | None, int | None], list[object]] = {
        (spec.vid, spec.pid): []
        for spec in specs
        if spec.vid is not None
        and (
            spec.device_class == "uart"
            or _is_commissioned_can(spec)
            or (spec.device_class == "flipper" and spec.transport == "usb")
        )
    }
    reserved_ports: set[str] = set()
    # Keep census order in each bucket so a later observation of the same path wins.
    for port in serial_scan:
        path = getattr(port, "device", None)
        if not isinstance(path, str) or not path:
            continue
        vid, pid = getattr(port, "vid", None), getattr(port, "pid", None)
        if (vid, pid) in _NON_UART_USB_IDS:
            reserved_ports.add(path)
        if (vendor_matches := serial_by_selector.get((vid, None))) is not None:
            vendor_matches.append(port)
        if pid is not None and (pid_matches := serial_by_selector.get((vid, pid))) is not None:
            pid_matches.append(port)
    usb_devices = None
    if scan_usb:
        usb_devices = list(usb_enumerator()) if usb_enumerator is not None else _default_usb_enumerator()
    usb_backend_complete = usb_devices is not None
    # Share path comparisons within this census without carrying symlink results into the next one.
    resolve_tty_path = cache(os.path.realpath)
    usb_by_selector: dict[tuple[int, int | None], list[_UsbObservation]] = {
        (spec.vid, spec.pid): [] for spec in specs if spec.transport == "usb" and spec.vid is not None
    } if usb_devices else {}
    mapped_vids = {vid for vid, _ in usb_by_selector}
    # USB objects stay alive throughout the census. Use their object identity
    # so overlapping selectors share observations without comparing devices.
    observations: dict[int, _UsbObservation] = {}
    spi_pids: list[int] = []
    jtag_pids: list[int] = []
    for dev in usb_devices or ():
        key = id(dev)
        usb = observations.get(key)
        if usb is None:
            vid = _usb_id(dev, "idVendor")
            if vid is None:
                usb_backend_complete = False
                continue
            if vid != CH347_VID and vid not in mapped_vids:
                continue
            pid = _usb_id(dev, "idProduct")
            if vid == CH347_VID and pid is None:
                usb_backend_complete = False
            usb = _UsbObservation(dev, vid, pid)
            observations[key] = usb
        # Count every raw backend candidate, even when no alias selects it.
        if usb.vid == CH347_VID and usb.pid is not None:
            if usb.pid in CH347_SPI_PIDS:
                spi_pids.append(usb.pid)
            if usb.pid in CH347_JTAG_PIDS:
                jtag_pids.append(usb.pid)
        if (vendor_matches := usb_by_selector.get((usb.vid, None))) is not None:
            vendor_matches.append(usb)
        if usb.pid is not None and (pid_matches := usb_by_selector.get((usb.vid, usb.pid))) is not None:
            pid_matches.append(usb)
    detected = DetectedDevices(
        (),
        spi_pids=tuple(spi_pids),
        jtag_pids=tuple(jtag_pids),
        serial_complete=not isinstance(serial_scan, _SerialCensus) or serial_scan.complete,
        usb_backend_complete=usb_backend_complete,
    )
    # A tty path may narrow which endpoint is displayed, but it isn't stable
    # evidence that a commissioned CAN selector identifies exactly one unit.
    can_ports = {
        spec: {
            port.device: port
            for port in serial_by_selector.get((spec.vid, spec.pid), ())
            if _matches_serial_spec(port, spec, resolve_tty_path, check_serial_port=False)
        }
        for spec in specs
        if _is_commissioned_can(spec)
    }
    reserved_ports.update(path for ports in can_ports.values() for path in ports)
    flipper_ports = {
        spec: [
            port
            for port in serial_by_selector.get((spec.vid, spec.pid), ())
            if _FLIPPER_TTY_PATH.fullmatch(port.device) and _matches_serial_spec(port, spec, resolve_tty_path)
        ]
        for spec in specs
        if spec.device_class == "flipper" and spec.transport == "usb"
    }
    reserved_ports.update(port.device for ports in flipper_ports.values() for port in ports)

    can_claims: dict[str, DetectedDevice] = {}
    for spec in specs:
        if spec.device_class == "can" and spec not in can_ports:
            detected.append(DetectedDevice(spec=spec, status="unconfigured"))
            continue
        is_ch347 = spec.device_class == "ch347"
        matches: Iterable[_UsbObservation] = ()
        if spec.transport == "usb":
            if is_ch347 and spec.serial_port is not None:
                raise StartupError(f"device {spec.alias!r}: serial_port is not supported for CH347 USB aliases")
            if spec.vid is not None:
                matches = usb_by_selector.get((spec.vid, spec.pid), ())
        usb_matches = []
        wanted_location = normalize_usb_location(spec.usb_location) if matches else None
        for usb in matches:
            pid = usb.pid
            if spec.device_class == "uart" and (spec.vid, pid) in _NON_UART_USB_IDS:
                continue
            if spec.device_class == "can" and (spec.vid, pid) == _FLIPPER_USB_ID:
                continue
            location, location_reliable, attachment = usb.topology
            # The parent USB observation proves physical topology, not the tty interface.
            if spec.usb_location is not None and (not location_reliable or wanted_location != location):
                continue
            serial_number = usb.serial_number
            if spec.serial_number is not None and spec.serial_number != serial_number:
                continue
            mode = None
            if is_ch347:
                mode = CH347_PIDS.get(pid, "unknown") if spec.vid == CH347_VID and pid is not None else "unknown"
            usb_matches.append(
                DetectedDevice(
                    spec=spec,
                    usb_location=location,
                    usb_location_reliable=location_reliable,
                    serial_number=serial_number,
                    mode=mode,
                    pid=pid,
                    usb_attachment=attachment,
                )
            )
        if spec in flipper_ports:
            _merge_flipper_cdc(usb_matches, flipper_ports[spec])
        detected.extend(usb_matches)
        if spec.device_class not in {"uart", "can"}:
            continue

        status = "connected"
        if spec.device_class == "can":
            raw_matches = can_ports[spec]
            if len(raw_matches) > 1:
                status = "ambiguous"
            if spec.serial_port is None or not raw_matches:
                port_matches = raw_matches
            else:
                wanted_path = resolve_tty_path(spec.serial_port)
                port_matches = {
                    path: port for path, port in raw_matches.items() if resolve_tty_path(path) == wanted_path
                }
        else:
            # Dedicated CAN and Flipper ports cannot also be generic UARTs.
            port_matches = {
                port.device: port
                for port in serial_by_selector.get((spec.vid, spec.pid), ())
                if port.device not in reserved_ports and _matches_serial_spec(port, spec, resolve_tty_path)
            }
        for index, (path, port) in enumerate(sorted(port_matches.items())):
            port_pid = getattr(port, "pid", None)
            mode = CH347_PIDS.get(port_pid, spec.ch347_mode) if spec.vid == CH347_VID else spec.ch347_mode
            item = DetectedDevice(
                spec=spec,
                serial_port=path,
                usb_location=_serial_location(port),
                serial_number=normalize_usb_serial(getattr(port, "serial_number", None)),
                mode=mode,
                status=status,
                port_index=index if len(port_matches) > 1 else None,
                pid=port_pid,
                tty_snapshot=getattr(port, "tty_snapshot", None),
            )
            # Count only the admitted endpoints from each commissioning.
            if spec.device_class == "can":
                existing = can_claims.setdefault(resolve_tty_path(path), item)
                if existing is not item:
                    existing.status = item.status = "ambiguous"
            detected.append(item)
    return detected


def to_hardware_models(detected: list[DetectedDevice]) -> list[HardwareDevice]:
    models: list[HardwareDevice] = []
    for item in detected:
        caps = item.capabilities()
        models.append(
            HardwareDevice(
                alias=item.alias,
                description=item.spec.description,
                vid=_hex(item.spec.vid) or "unknown",
                pid=_hex(item._usb_pid) or "unknown",
                device_class=item.spec.device_class,
                serial_port=item.serial_port,
                bus_type=item.spec.transport,
                status=item.status,
                mode=item.mode,
                uart_available=caps["uart"],
                spi_available=caps["spi"],
                jtag_available=caps["jtag"],
                min_baudrate=item.min_baudrate,
                max_baudrate=item.max_baudrate,
                usb_location=item.usb_location,
            )
        )
    return models


def find_uart(
    detected: list[DetectedDevice],
    specs: list[DeviceSpec],
    alias_or_port: str,
) -> DetectedDevice:
    path_request = alias_or_port.startswith("/dev/") or os.path.sep in alias_or_port
    matches = [
        item
        for item in detected
        if item.serial_port
        and (
            item.serial_port == alias_or_port
            if path_request
            else alias_or_port == item.spec.alias or alias_or_port == item.alias
        )
    ]
    uart_matches = [item for item in matches if item.spec.device_class == "uart"]
    if len(uart_matches) == 1:
        if not path_request and isinstance(detected, DetectedDevices) and not detected.serial_complete:
            raise AdapterIdentityError("USB tty census is incomplete; cannot confirm a unique UART alias")
        return uart_matches[0]
    if len(uart_matches) > 1:
        names = ", ".join(f"{item.alias} ({item.serial_port})" for item in uart_matches)
        raise AmbiguousAdapterError(f"{alias_or_port!r} matches multiple UART endpoints: {names}")
    if matches:
        device_class = matches[0].spec.device_class
        raise DeviceClassError(f"{alias_or_port} is {device_class}-class; use its dedicated tool")
    if path_request:
        raise DeviceClassError(f"{alias_or_port} is not an enumerated uart-class port.")
    for spec in specs:
        if spec.alias == alias_or_port and spec.device_class != "uart":
            raise DeviceClassError(f"{alias_or_port} is {spec.device_class}-class; use its dedicated tool")
    raise AdapterNotFoundError(f"no uart-class device matches {alias_or_port!r}")


def ch347_devices(detected: list[DetectedDevice], *, require: str) -> list[DetectedDevice]:
    """Return CH347 adapters eligible for `spi` or `jtag`, failing closed."""
    if require not in MODE_REQUIREMENTS:
        raise ValueError(f"unsupported CH347 mode requirement {require!r}")
    eligible_pids = CH347_SPI_PIDS if require == "spi" else CH347_JTAG_PIDS

    candidates = [
        item
        for item in detected
        if item.spec.device_class == "ch347"
        and item.spec.vid == CH347_VID
        and item._usb_pid in eligible_pids
    ]
    if candidates:
        return candidates
    wrong = [
        item
        for item in detected
        if item.spec.device_class == "ch347"
        and item.spec.vid == CH347_VID
        and item._usb_pid in CH347_PIDS
        and item._usb_pid not in eligible_pids
    ]
    if wrong:
        found = ", ".join(sorted({_hex(item._usb_pid) or "?" for item in wrong}))
        raise WrongAdapterModeError(
            f"CH347 found in the wrong mode ({found}); {MODE_REQUIREMENTS[require]}. "
            "Move the red DIP switch before power-on and power-cycle the adapter. "
            "The server cannot change the mode."
        )
    raise AdapterNotFoundError(
        f"no CH347 adapter for {require} found. Expected {MODE_REQUIREMENTS[require]}."
    )


def require_single_ch347(
    detected: list[DetectedDevice], *, require: str, require_stable: bool = False
) -> DetectedDevice:
    detected = require_complete_usb_backend(detected)
    candidates = ch347_devices(detected, require=require)
    if len(candidates) > 1:
        names = ", ".join(item.identity for item in candidates)
        advice = (
            "flashrom has no per-device selector. Attach exactly one adapter for SPI operations."
            if require == "spi"
            else "Attach exactly one eligible adapter for JTAG operations."
        )
        raise AmbiguousAdapterError(f"{len(candidates)} eligible CH347 adapters ({names}); {advice}")
    selected = candidates[0]
    if require == "spi":
        require_unique_spi_backend(detected, selected)
    elif require == "jtag":
        if len(detected.jtag_pids) > 1:
            raise AmbiguousAdapterError(
                f"{len(detected.jtag_pids)} physical CH347 adapters match the OpenOCD JTAG backend; "
                "the device map cannot select one. Attach exactly one."
            )
        if not detected.jtag_pids or detected.jtag_pids[0] != selected._usb_pid:
            raise AdapterNotFoundError("the CH347 JTAG USB census does not match the selected adapter")
    if require_stable and not (
        normalize_usb_serial(selected.serial_number)
        or (selected.usb_location_reliable and normalize_usb_location(selected.usb_location))
    ):
        raise AdapterIdentityError(
            f"cannot safely identify {selected.identity} for {require.upper()}: "
            "a USB serial number or reliable USB port topology is required"
        )
    return selected


def _inventory_result(probe: Callable[[], runner.RunResult]) -> runner.RunResult | None:
    try:
        result = probe()
    except (DependencyMissingError, OSError, runner.BackendSupervisionError):
        return None
    return result if result.ok else None


# Inventory is diagnostic: return at most this many characters of the first version line.
_INVENTORY_VERSION_MAX_CHARS = 256
_VERSION_NONSPACE = re.compile(r"\S")
_VERSION_LINE_BREAK = re.compile(r"[\n\r\v\f\x1c-\x1e\x85\u2028\u2029]")


def _inventory_version(result: runner.RunResult | None) -> str | None:
    if result is None:
        return None
    for output in (result.stdout, result.stderr):
        first = _VERSION_NONSPACE.search(output)
        if first is None:
            continue
        start = first.start()
        end = min(len(output), start + _INVENTORY_VERSION_MAX_CHARS)
        line_break = _VERSION_LINE_BREAK.search(output, start, end)
        if line_break:
            end = line_break.start()
        version = output[start:end]
        # Preserve the outer strip: whitespace on the first line is only
        # trailing whitespace of the whole stream if nothing follows it.
        if version[-1].isspace() and _VERSION_NONSPACE.search(output, end) is None:
            version = version.rstrip()
        return version
    return None


def _run_flashrom_inventory(executable: str, arg: str, *, timeout: float) -> runner.RunResult:
    with tempfile.TemporaryDirectory(prefix="hwbench_flashrom_", ignore_cleanup_errors=True) as cwd:
        return run([executable, arg], timeout=timeout, cwd=cwd, env={"LC_ALL": "C", "PATH": os.defpath})


# flashrom -L lists comma-separated programmer names, wrapping after commas.
# Require that section, not a token echoed by diagnostics or another report.
# Whitespace, names, and delimiters cannot overlap. Possessive repeats avoid
# keeping backtracking states for every name in a long listing.
_FLASHROM_PROGRAMMER_CHAR = r"[A-Za-z0-9_-]"
_FLASHROM_PROGRAMMERS = re.compile(
    r"^Supported programmers:[ \t]*+(?:\r?\n[ \t]*+)?"
    rf"({_FLASHROM_PROGRAMMER_CHAR}++(?:,[ \t]*+(?:\r?\n[ \t]*+)?{_FLASHROM_PROGRAMMER_CHAR}++)*+)"
    r"[ \t]*+\r?$",
    re.MULTILINE,
)
_FLASHROM_CH347_TOKEN = re.compile(rf"(?<!{_FLASHROM_PROGRAMMER_CHAR})ch347_spi(?!{_FLASHROM_PROGRAMMER_CHAR})")


def _flashrom_lists_ch347(output: str) -> bool:
    if "ch347_spi" not in output:
        return False
    header = "Supported programmers:"
    start = 0
    while True:
        pos = output.find(header, start)
        if pos < 0:
            return False
        if pos == 0 or output[pos - 1] == "\n":
            listing = _FLASHROM_PROGRAMMERS.match(output, pos)
            if listing is not None:
                return _FLASHROM_CH347_TOKEN.search(output, *listing.span(1)) is not None
        start = pos + 1


def _probe_flashrom_ch347(executable: str) -> bool:
    listing = _inventory_result(lambda: _run_flashrom_inventory(executable, "-L", timeout=10))
    return listing is not None and (
        _flashrom_lists_ch347(listing.stdout) or _flashrom_lists_ch347(listing.stderr)
    )


def _probe_openocd_ch347(executable: str) -> bool:
    # Explicit -c skips startup scripts; noinit keeps driver selection and
    # the VID/PID setter in config mode, without opening the adapter.
    marker = "HWBENCH_CH347_DRIVER_AVAILABLE"
    config = (
        "noinit\n"
        "adapter driver ch347\n"
        f"{CH347_GENERIC_USB_DIALECT}"
        f"adapter usb vid_pid 0x{CH347_VID:04x} 0x55dd\n"
        f"echo {marker}\n"
        "shutdown"
    )
    probe = _inventory_result(lambda: run_openocd(["-c", config], timeout=8, executable=executable))
    return probe is not None and probe.has_unique_marker(marker)


def tool_inventory() -> tuple[ToolsAvailable, ToolsDetail]:
    flashrom = which("flashrom")
    openocd = which("openocd")
    flashrom_version: str | None = None
    flashrom_ch347 = False
    openocd_version: str | None = None
    openocd_ch347 = False

    jobs: dict[str, Callable[[], object]] = {}
    if flashrom:
        jobs["flashrom_version"] = lambda: _inventory_version(
            _inventory_result(lambda: _run_flashrom_inventory(flashrom, "--version", timeout=5))
        )
        jobs["flashrom_ch347"] = lambda: _probe_flashrom_ch347(flashrom)
    if openocd:
        jobs["openocd_version"] = lambda: _inventory_version(
            _inventory_result(lambda: run_openocd(["--version"], timeout=5, executable=openocd))
        )
        jobs["openocd_ch347"] = lambda: _probe_openocd_ch347(openocd)

    if jobs:
        with ThreadPoolExecutor(max_workers=len(jobs)) as pool:
            futs = {name: pool.submit(fn) for name, fn in jobs.items()}
            if "flashrom_version" in futs:
                flashrom_version = futs["flashrom_version"].result()  # type: ignore[assignment]
                flashrom_ch347 = bool(futs["flashrom_ch347"].result())
            if "openocd_version" in futs:
                openocd_version = futs["openocd_version"].result()  # type: ignore[assignment]
                openocd_ch347 = bool(futs["openocd_ch347"].result())

    return (
        ToolsAvailable(flashrom=flashrom_ch347, openocd=openocd_ch347),
        ToolsDetail(
            flashrom_version=flashrom_version,
            flashrom_ch347_spi=flashrom_ch347,
            flashrom_installed=bool(flashrom),
            openocd_version=openocd_version,
            openocd_ch347=openocd_ch347,
            openocd_installed=bool(openocd),
        ),
    )


def run_openocd(
    args: list[str], *, timeout: float, executable: str | None = None,
    pass_fds: tuple[int, ...] = (),
    executable_fd: int | None = None,
) -> runner.RunResult:
    """Run without inheriting cwd, user startup paths, or Tcl-related environment.

    An explicit executable must be an already selected absolute path; use it
    as supplied so symlinks and parent components retain their meaning.
    """
    if executable is None:
        executable = runner.require_binary("openocd")
    elif not os.path.isabs(executable):
        raise ValueError("OpenOCD executable must be an absolute path")
    with tempfile.TemporaryDirectory(prefix="hwbench_openocd_", ignore_cleanup_errors=True) as cwd:
        return runner.run(
            [executable, *args], timeout=timeout, cwd=cwd,
            env={"LC_ALL": "C", "PATH": os.defpath}, pass_fds=pass_fds,
            executable_fd=executable_fd,
        )


def openocd_scripts_dir() -> Path:
    """Select one operator-trusted tree; never search other trees for missing files."""
    configured = os.environ.get("OPENOCD_SCRIPTS")
    if configured is not None:
        if "\x00" not in configured:
            try:
                path = Path(configured)
                if path.is_absolute() and path.is_dir():
                    resolved = path.resolve()
                    if resolved != Path("/"):
                        return resolved
            except (OSError, ValueError):
                pass
        raise DependencyMissingError("OPENOCD_SCRIPTS must name an absolute scripts directory")
    for path in (
        Path("/usr/share/openocd/scripts"),
        Path("/usr/local/share/openocd/scripts"),
        Path("/opt/homebrew/share/openocd/scripts"),
    ):
        if path.is_dir():
            resolved = path.resolve()
            if resolved != Path("/"):
                return resolved
    raise DependencyMissingError(
        "OpenOCD scripts directory not found. Install OpenOCD or set OPENOCD_SCRIPTS."
    )


def target_cfg_path(value: str, *, scripts: Path | None = None) -> Path:
    """Resolve a target cfg only within the selected tree's target directory."""
    candidate = Path(value)
    if ".." in candidate.parts or candidate.is_absolute():
        raise DeviceClassError(f"target_cfg {value!r} must be relative, e.g. target/stm32f4x.cfg")
    if not value.startswith("target/") or not value.endswith(".cfg"):
        raise DeviceClassError("target_cfg must be under target/ and end with .cfg")
    scripts = scripts.resolve() if scripts is not None else openocd_scripts_dir()
    try:
        resolved = (scripts / candidate).resolve(strict=True)
    except (OSError, RuntimeError, ValueError):
        resolved = None
    if resolved is None or scripts / "target" not in resolved.parents or not resolved.is_file():
        raise DeviceClassError(
            f"target_cfg {value!r} is not an installed OpenOCD target script in {scripts}"
        )
    return resolved
