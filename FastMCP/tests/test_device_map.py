from __future__ import annotations

import json
import os
from collections import Counter
from dataclasses import replace
from types import SimpleNamespace
from unittest.mock import Mock

import pytest
from mcp.server.fastmcp.exceptions import ToolError

from waveshare_bench_mcp import server
from waveshare_bench_mcp.drivers import can_adapter, discovery
from waveshare_bench_mcp.drivers.discovery import (
    DetectedDevice,
    DetectedDevices,
    DeviceSpec,
    ch347_devices,
    enumerate_devices,
    find_uart,
    load_devices,
    normalize_usb_location,
    require_single_ch347,
    require_unique_spi_backend,
    target_cfg_path,
    to_hardware_models,
)
from waveshare_bench_mcp.drivers.flashrom_reader import probe
from waveshare_bench_mcp.drivers.openocd_reader import config_text
from waveshare_bench_mcp.drivers.serial_endpoint import SerialEndpoint
from waveshare_bench_mcp.errors import (
    AdapterIdentityError,
    AdapterNotFoundError,
    AmbiguousAdapterError,
    DeviceClassError,
    StartupError,
    WrongAdapterModeError,
)
from waveshare_bench_mcp.settings import load_settings, parse_capabilities

from .conftest import DEVICES, can, ch347, uart


class FakeUsb:
    def __init__(self, vid: int, pid: int, address: int | None = 2, *, port_numbers: tuple[int, ...] = ()):
        self.idVendor = vid
        self.idProduct = pid
        self.bus = 1
        self.address = address
        self.port_numbers = port_numbers
        self.serial_number: str | None = f"SN{pid:04x}"


class FakePort:
    def __init__(
        self, vid: int, pid: int, device: str, location: str | None = "1-2", *, product: str | None = None
    ):
        self.vid = vid
        self.pid = pid
        self.device = device
        self.location = location
        self.serial_number: str | None = "SN"
        self.product = product


@pytest.mark.parametrize("is_usb", [True, False], ids=["libusb", "tty"])
def test_configured_serial_matches_the_literal_descriptor(tmp_path, is_usb):
    config = tmp_path / "devices.yaml"
    config.write_text(
        "devices:\n"
        "  - alias: exact\n"
        f"    device_class: {'ch347' if is_usb else 'uart'}\n"
        f"    transport: {'usb' if is_usb else 'ftdi'}\n"
        f"    vid: {0x1A86 if is_usb else 0x0403}\n"
        f"    pid: {0x55DB if is_usb else 0x6001}\n"
        '    serial_number: " A "\n',
        encoding="utf-8",
    )
    specs = load_devices(config)
    usb, ports = [], []
    if is_usb:
        desired = FakeUsb(0x1A86, 0x55DB, port_numbers=(2,))
        other = FakeUsb(0x1A86, 0x55DB, address=3, port_numbers=(3,))
        desired.serial_number, other.serial_number = " A ", "A"
        usb = [other, desired]
    else:
        wanted_port = FakePort(0x0403, 0x6001, "/dev/ttyUSB0", "1-2")
        other_port = FakePort(0x0403, 0x6001, "/dev/ttyUSB1", "1-3")
        wanted_port.serial_number, other_port.serial_number = " A ", "A"
        ports = [other_port, wanted_port]
    selected, = enumerate_devices(specs, usb_enumerator=lambda: usb, serial_enumerator=lambda: ports)
    assert selected.alias == "exact"
    assert selected.serial_number == " A "
    assert selected.usb_location == "1-2"


def ch347_specs() -> list[DeviceSpec]:
    return [
        DeviceSpec(
            alias="ch347_spi",
            description="spi",
            device_class="ch347",
            transport="usb",
            vid=0x1A86,
            pid=0x55DB,
            ch347_mode="M1",
        ),
        DeviceSpec(
            alias="ch347_jtag",
            description="jtag",
            device_class="ch347",
            transport="usb",
            vid=0x1A86,
            pid=0x55DD,
            ch347_mode="M3",
        ),
    ]


@pytest.mark.parametrize(("descriptor", "selector"), [(123, "123"), (b"123", "b'123'")])
@pytest.mark.parametrize("is_usb", [True, False], ids=["libusb", "tty"])
def test_nontext_serial_cannot_match_configured_literal(descriptor, selector, is_usb) -> None:
    if is_usb:
        base = ch347_specs()[0]
        usb = [SimpleNamespace(idVendor=base.vid, idProduct=base.pid, bus=1, address=2, serial_number=descriptor)]
        ports = []
    else:
        base = uart().spec
        usb = []
        ports = [SimpleNamespace(vid=base.vid, pid=base.pid, device="/dev/ttyUSB0", serial_number=descriptor)]
    by_serial = replace(base, alias="by_serial", serial_number=selector)
    detected = enumerate_devices([base, by_serial], usb_enumerator=lambda: usb, serial_enumerator=lambda: ports)

    (unrestricted,) = detected
    assert unrestricted.spec is base
    assert unrestricted.serial_number is None
    if is_usb:
        assert detected.spi_pids == (base.pid,)
        with pytest.raises(AdapterIdentityError, match="USB serial number or reliable USB port topology"):
            require_single_ch347(detected, require="spi", require_stable=True)


@pytest.fixture
def pyusb_backend(monkeypatch):
    from usb import core
    from usb.backend import libusb1

    get_backend = Mock()
    find = Mock()
    monkeypatch.setattr(libusb1, "get_backend", get_backend)
    monkeypatch.setattr(core, "find", find)
    return get_backend, find


def test_repo_device_map_loads() -> None:
    specs = load_devices(DEVICES)
    aliases = {spec.alias for spec in specs}
    assert {"isolated_multibus", "ch347_uart", "ch347_spi", "ch347_jtag", "waveshare_can_a"} <= aliases
    assert next(spec for spec in specs if spec.alias == "isolated_multibus").min_baudrate == 300
    assert next(spec for spec in specs if spec.alias == "ch347_uart").min_baudrate == 1200


@pytest.mark.parametrize(
    ("document", "message"),
    [
        ("", "mapping.*devices"),
        ("false", "mapping.*devices"),
        ("[]", "mapping.*devices"),
        ("devices: {}", "devices.*nonempty list"),
        ("devices: []", "devices.*nonempty list"),
        ("devices: [false]", "devices entry 1.*mapping"),
        ("devices: [{}]", "devices entry 1.*alias"),
        ("devices: [{alias: true}]", "devices entry 1.*alias"),
        ("devices: [{alias: ''}]", "devices entry 1.*alias"),
        ("devices: [", "invalid devices map YAML"),
        ("devices: []\nextra: true", "unknown key.*extra"),
        ("devices: [{alias: uart, device_class: uart, usb_locaton: '1-2'}]", "uart.*unknown key.*usb_locaton"),
        ("devices: []\ndevices: []", "duplicate YAML key 'devices'"),
        ("devices: [{alias: uart, device_class: uart, vid: 1, vid: 2}]", "duplicate YAML key 'vid'"),
        ("devices: [&spec {alias: uart, device_class: uart}, *spec]", "YAML aliases are not allowed"),
        ("devices: [{alias: a, device_class: uart}, {alias: a, device_class: can}]", "duplicate device alias"),
        ("devices: [{alias: ' a ', device_class: uart}]", "alias.*trimmed"),
        ("devices: [{alias: '/dev/ttyUSB1', device_class: uart}]", r"/dev/ttyUSB1.*reserved for tty paths"),
        ("devices: [{alias: 'uart#0', device_class: uart}]", r"uart#0.*reserved for tty paths"),
        ("devices: [{alias: a}]", "device_class"),
        ("devices: [{alias: a, device_class: unknown}]", "device_class"),
        ("devices: [{alias: a, device_class: uart, true: 0}]", "YAML mapping keys must be strings"),
    ],
)
def test_invalid_device_map_is_a_startup_error(tmp_path, document, message) -> None:
    path = tmp_path / "device-map.yaml"
    path.write_text(document, encoding="utf-8")
    with pytest.raises(StartupError, match=rf"device-map\.yaml.*{message}"):
        load_devices(path)


@pytest.mark.parametrize(
    ("kind", "reason"),
    [("fifo", "must be a regular file"), ("oversized", "exceeds 262144 bytes"), ("symlink", "must be a regular file")],
)
def test_devices_map_refuses_unusable_input_before_yaml_parsing(tmp_path, monkeypatch, kind, reason):
    path = tmp_path / "devices.yaml"
    if kind == "fifo":
        os.mkfifo(path)
    elif kind == "oversized":
        with path.open("wb") as handle:
            handle.truncate(262_145)
    else:
        path.symlink_to(DEVICES)

    def unexpected_parse(*args, **kwargs):
        pytest.fail("invalid devices map reached YAML parsing")

    monkeypatch.setattr(discovery.yaml, "load", unexpected_parse)
    with pytest.raises(StartupError, match=reason):
        load_devices(path)


def test_cli_device_map_refuses_a_symlink_leaf(tmp_path, monkeypatch) -> None:
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("HOME", str(tmp_path))
    maps = tmp_path / "maps"
    maps.mkdir()
    regular = maps / "devices.yaml"
    regular.write_bytes(DEVICES.read_bytes())
    (tmp_path / "linked-maps").symlink_to(maps, target_is_directory=True)
    (tmp_path / "linked-devices.yaml").symlink_to(regular)
    monkeypatch.setattr(
        server, "enumerate_devices", Mock(side_effect=AssertionError("startup must not enumerate hardware"))
    )

    argv = ["--workspace", str(tmp_path / "workspace"), "--devices"]
    for path in ("maps/devices.yaml", "~/linked-maps/devices.yaml"):
        server.build_server(load_settings([*argv, path], env={}))

    with pytest.raises(StartupError, match=r"linked-devices\.yaml: devices map must be a regular file"):
        server.build_server(load_settings([*argv, "linked-devices.yaml"], env={}))


@pytest.mark.parametrize("contents", [None, b"devices: \xff"])
def test_unreadable_or_non_utf8_device_map_is_a_startup_error(tmp_path, contents) -> None:
    path = tmp_path / "device-map.yaml"
    if contents is not None:
        path.write_bytes(contents)
    with pytest.raises(StartupError, match=r"device-map\.yaml.*read.*UTF-8"):
        load_devices(path)


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("vid", "true"),
        ("pid", "false"),
        ("max_baudrate", "false"),
        ("host_baudrate", "true"),
        ("min_baudrate", "true"),
        ("silent_mode_code", "false"),
        ("pid", "'not-hex'"),
        ("max_baudrate", "9600.0"),
        ("vid", "-1"),
        ("vid", "0x10000"),
        ("pid", "'-0x1'"),
        ("pid", "'0x10000'"),
        ("min_baudrate", "0"),
        ("max_baudrate", "-1"),
        ("host_baudrate", "null"),
        ("host_baudrate", "{requested: 9600}"),
        ("serial_number", "false"),
        ("serial_number", "0001"),
        ("serial_number", "''"),
        ("usb_location", "true"),
        ("usb_location", "[1, 2]"),
        ("serial_port", "false"),
        ("serial_port", "123"),
        ("device_class", "false"),
        ("description", "[]"),
        ("transport", "{}"),
        ("ch347_mode", "false"),
        ("notes", "0"),
    ],
)
def test_invalid_device_fields_name_alias_and_field(tmp_path, field, value) -> None:
    path = tmp_path / "devices.yaml"
    class_line = "    device_class: uart\n" if field != "device_class" else ""
    path.write_text(f"devices:\n  - alias: bench_can\n{class_line}    {field}: {value}\n", encoding="utf-8")
    with pytest.raises(StartupError, match=rf"bench_can.*{field}"):
        load_devices(path)


@pytest.mark.parametrize(
    ("value", "reason"),
    [
        (r'"/dev/ttyUSB0\0"', "must not contain NUL"),
        (r'"/dev/ttyUSB0\uD800"', "is not encodable as a filesystem path"),
        ('" ttyUSB0 "', "must be an absolute path"),
        ("../dev/ttyUSB0", "must be an absolute path"),
    ],
)
def test_invalid_serial_port_paths_are_startup_errors(tmp_path, value, reason) -> None:
    path = tmp_path / "devices.yaml"
    path.write_text(
        f"devices:\n  - alias: bench_uart\n    device_class: uart\n    serial_port: {value}\n",
        encoding="utf-8",
    )
    with pytest.raises(StartupError, match=rf"bench_uart.*serial_port {reason}"):
        load_devices(path)


def test_device_map_preserves_absolute_tty_symlink_without_requiring_a_target(tmp_path) -> None:
    selector = tmp_path / "bench tty #1"
    selector.symlink_to(tmp_path / "not-yet-attached")
    value = json.dumps(f" {selector} ", ensure_ascii=False)
    path = tmp_path / "devices.yaml"
    path.write_text(
        f"devices:\n  - alias: bench_uart\n    device_class: uart\n    serial_port: {value}\n",
        encoding="utf-8",
    )
    (spec,) = load_devices(path)
    assert spec.serial_port == str(selector)


def test_device_map_loads_quoted_numeric_fields_and_literal_selectors(tmp_path) -> None:
    path = tmp_path / "devices.yaml"
    path.write_text(
        "devices:\n"
        "  - alias: bench_can\n"
        "    device_class: can\n"
        "    transport: serial\n"
        "    vid: '0x1a86'\n"
        '    pid: "0x7523"\n'
        "    min_baudrate: '300'\n"
        "    max_baudrate: '115200'\n"
        '    host_baudrate: "2_000_000"\n'
        '    serial_number: "0001"\n'
        '    usb_location: "1-4"\n'
        "    serial_port: null\n"
        "    silent_mode_code: 1\n",
        encoding="utf-8",
    )
    assert load_devices(path) == [
        DeviceSpec(
            alias="bench_can",
            description="bench_can",
            device_class="can",
            transport="serial",
            vid=0x1A86,
            pid=0x7523,
            min_baudrate=300,
            max_baudrate=115_200,
            host_baudrate=2_000_000,
            serial_number="0001",
            usb_location="1-4",
            silent_mode_code=1,
        )
    ]


@pytest.mark.parametrize(
    ("minimum_line", "configured", "effective"),
    [("", 1200, 1200), ("    min_baudrate: 300\n", 300, 1200), ("    min_baudrate: 2400\n", 2400, 2400)],
)
def test_ch347_minimum_honors_hardware_floor(tmp_path, minimum_line, configured, effective) -> None:
    path = tmp_path / "devices.yaml"
    path.write_text(
        "devices:\n  - alias: adapter\n    device_class: uart\n    transport: ch347\n"
        "    vid: 0x1a86\n    max_baudrate: 9000000\n" + minimum_line,
        encoding="utf-8",
    )
    (spec,) = load_devices(path)
    assert spec.min_baudrate == configured
    (detected,) = enumerate_devices(
        [spec],
        usb_enumerator=list,
        serial_enumerator=lambda: [FakePort(0x1A86, 0x55DB, "/dev/ttyUSB0")],
    )
    (model,) = to_hardware_models([detected])
    assert (model.min_baudrate, model.max_baudrate) == (effective, 7_500_000)


@pytest.mark.parametrize(("pid", "ceiling"), [(0x55DA, 9_000_000), (0x55DB, 7_500_000), (0x55DD, 7_500_000)])
def test_ch347_baud_bounds_apply_to_custom_transports(pid, ceiling) -> None:
    spec = replace(uart().spec, vid=0x1A86, pid=pid, transport="serial", min_baudrate=300)
    port = FakePort(0x1A86, pid, "/dev/ttyACM0")
    for configured, expected in [(None, ceiling), (10_000_000, ceiling), (115_200, 115_200)]:
        (device,) = enumerate_devices(
            [replace(spec, max_baudrate=configured)], usb_enumerator=list, serial_enumerator=lambda: [port]
        )
        assert (device.min_baudrate, device.max_baudrate) == (1200, expected)
        (model,) = to_hardware_models([device])
        assert (model.min_baudrate, model.max_baudrate) == (1200, expected)


def test_device_minimum_cannot_exceed_maximum(tmp_path) -> None:
    path = tmp_path / "devices.yaml"
    path.write_text(
        "devices: [{alias: adapter, device_class: uart, transport: ch347, max_baudrate: 600}]\n",
        encoding="utf-8",
    )
    with pytest.raises(StartupError, match="min_baudrate.*max_baudrate"):
        load_devices(path)


def test_usb_id_range_includes_both_endpoints(tmp_path) -> None:
    path = tmp_path / "devices.yaml"
    path.write_text("devices: [{alias: adapter, device_class: uart, vid: 65535, pid: 0}]", encoding="utf-8")
    (spec,) = load_devices(path)
    assert (spec.vid, spec.pid) == (0xFFFF, 0)


def test_default_usb_census_passes_libusb1_backend_explicitly(pyusb_backend) -> None:
    get_backend, find = pyusb_backend
    backend = get_backend.return_value = object()
    find.return_value = iter([FakeUsb(0x1A86, 0x55DB, port_numbers=(2,))])

    detected = enumerate_devices(ch347_specs(), serial_enumerator=list)

    get_backend.assert_called_once_with()
    find.assert_called_once_with(find_all=True, backend=backend)
    assert detected.spi_pids == (0x55DB,)
    assert require_single_ch347(detected, require="spi").usb_location == "1-2"


@pytest.mark.parametrize("census", ["missing-backend", "failed-mid-census", "empty"])
def test_empty_or_unavailable_usb_census_preserves_tty_inventory(pyusb_backend, census) -> None:
    get_backend, find = pyusb_backend
    backend = get_backend.return_value = None if census == "missing-backend" else object()

    def failed_scan():
        yield FakeUsb(0x1A86, 0x55DB)
        yield FakeUsb(0x1A86, 0x55DD)
        raise OSError("USB census failed")

    find.return_value = failed_scan() if census == "failed-mid-census" else iter(())
    uart_spec, can_spec = uart().spec, can().spec
    ports = [
        FakePort(0x0403, 0x6001, "/dev/ttyUSB0"),
        FakePort(0x1A86, 0x7523, "/dev/ttyUSB1", "1-4:1.0"),
    ]
    detected = enumerate_devices([uart_spec, can_spec, *ch347_specs()], serial_enumerator=lambda: ports)

    get_backend.assert_called_once_with()
    if backend is not None:
        find.assert_called_once_with(find_all=True, backend=backend)
    else:
        find.assert_not_called()
    assert [(item.spec, item.serial_port) for item in detected] == [
        (uart_spec, "/dev/ttyUSB0"),
        (can_spec, "/dev/ttyUSB1"),
    ]
    assert detected.spi_pids == detected.jtag_pids == ()
    assert detected.serial_complete
    assert detected.usb_backend_complete is (census == "empty")
    for bus in ("spi", "jtag"):
        if census == "empty":
            with pytest.raises(AdapterNotFoundError, match=f"no CH347 adapter for {bus}"):
                require_single_ch347(detected, require=bus)
        else:
            with pytest.raises(AdapterIdentityError, match="USB backend census is incomplete"):
                require_single_ch347(detected, require=bus)


def test_pid_maps_to_ch347_mode() -> None:
    detected = enumerate_devices(
        ch347_specs(), usb_enumerator=lambda: [FakeUsb(0x1A86, 0x55DD)], serial_enumerator=lambda: []
    )
    modes = {item.mode for item in detected}
    assert modes == {"M3"}
    assert ch347_devices(detected, require="jtag")
    with pytest.raises(WrongAdapterModeError):
        ch347_devices(detected, require="spi")


def test_usb_inventory_distinguishes_missing_pid_from_zero() -> None:
    wildcard = replace(ch347_specs()[0], alias="wildcard", pid=None)
    exact = replace(wildcard, alias="zero", pid=0)
    missing_pid = SimpleNamespace(idVendor=wildcard.vid, idProduct=None, bus=1, port_numbers=(2,))
    zero_pid = FakeUsb(discovery.CH347_VID, 0, port_numbers=(3,))
    detected = enumerate_devices(
        [wildcard, exact], usb_enumerator=lambda: [missing_pid, zero_pid], serial_enumerator=list,
    )

    assert not detected.usb_backend_complete
    assert [(item.alias, item.usb_location, item.pid) for item in detected] == [
        ("wildcard", "1-2", None), ("wildcard", "1-3", 0), ("zero", "1-3", 0),
    ]
    assert [(item.pid, item.mode) for item in to_hardware_models(detected)] == [
        ("unknown", "unknown"), ("0x0000", "unknown"), ("0x0000", "unknown"),
    ]


def test_overlapping_usb_aliases_share_one_observation_per_census() -> None:
    reads: Counter[str] = Counter()

    class TransientUsb(SimpleNamespace):
        def __getattribute__(self, name: str):
            reads[name] += 1
            return super().__getattribute__(name)

        @property
        def serial_number(self) -> str:
            if reads["serial_number"] == 1:
                raise OSError("temporary USB descriptor failure")
            return " stable serial "

    exact = replace(ch347_specs()[0], pid=0x1234)
    wildcard = replace(exact, alias="ch347_by_topology", pid=None, usb_location="1-2")
    usb = TransientUsb(idVendor=exact.vid, idProduct=exact.pid, bus=1, address=7, port_numbers=(2,))

    def detect() -> DetectedDevices:
        return enumerate_devices([exact, wildcard], usb_enumerator=lambda: [usb], serial_enumerator=list)

    first = detect()
    assert [item.spec for item in first] == [exact, wildcard]
    assert [item.serial_number for item in first] == [None, None]
    assert [item.usb_location for item in first] == ["1-2", "1-2"]
    assert [item.usb_attachment for item in first] == [(1, 7), (1, 7)]
    observed = ("idVendor", "idProduct", "bus", "address", "port_numbers", "serial_number")
    assert reads == dict.fromkeys(observed, 1)

    second = detect()
    assert [item.serial_number for item in second] == [" stable serial ", " stable serial "]
    assert reads == dict.fromkeys(observed, 2)


@pytest.mark.parametrize("pid", [0x55DB, 0x55DD])
def test_ch347_usb_alias_requires_all_physical_selectors(pid) -> None:
    class UnselectedUsb(SimpleNamespace):
        @property
        def serial_number(self) -> str:
            pytest.fail("USB serial descriptor read for a device excluded by topology")

    (base,) = [spec for spec in ch347_specs() if spec.pid == pid]
    spec = replace(base, serial_number="selected", usb_location="1-2")
    selected = FakeUsb(0x1A86, pid, 7, port_numbers=(2,))
    selected.serial_number = "selected"
    wrong_serial = FakeUsb(0x1A86, pid, 8, port_numbers=(2,))
    wrong_location = UnselectedUsb(idVendor=0x1A86, idProduct=pid, bus=1, address=9, port_numbers=(3,))
    address_only = UnselectedUsb(idVendor=0x1A86, idProduct=pid, bus=1, address=2, port_numbers=())
    wrong_vid = FakeUsb(0x0403, pid, 10, port_numbers=(2,))
    wrong_vid.serial_number = "selected"
    rejected = [wrong_serial, wrong_location, address_only, wrong_vid]
    assert not enumerate_devices([spec], usb_enumerator=lambda: rejected, serial_enumerator=list)
    detected = enumerate_devices([spec], usb_enumerator=lambda: rejected + [selected], serial_enumerator=list)
    (matched,) = detected
    assert (detected.spi_pids if pid == 0x55DB else detected.jtag_pids) == (pid,) * 4
    assert (matched.serial_number, matched.usb_location, matched.usb_location_reliable) == ("selected", "1-2", True)


@pytest.mark.parametrize(
    ("device_class", "vid", "pid"),
    [("uart", 0x0403, 0x6001), ("can", 0x1A86, 0x7523), ("flipper", 0x0483, 0x5740)],
)
def test_non_ch347_usb_alias_requires_all_physical_selectors(device_class, vid, pid) -> None:
    spec = DeviceSpec(
        alias="selected",
        description="selected adapter",
        device_class=device_class,
        transport="usb",
        vid=vid,
        pid=pid,
        serial_number=" selected ",
        usb_location="1-2:1.1",
        silent_mode_code=1 if device_class == "can" else None,
    )
    selected = FakeUsb(vid, pid, 7, port_numbers=(2,))
    wrong_serial = FakeUsb(vid, pid, 8, port_numbers=(2,))
    wrong_port = FakeUsb(vid, pid, 9, port_numbers=(3,))
    address_only = FakeUsb(vid, pid, 2)
    selected.serial_number = wrong_port.serial_number = address_only.serial_number = " selected "
    wrong_serial.serial_number = "selected"

    (matched,) = enumerate_devices(
        [spec], usb_enumerator=lambda: [wrong_serial, wrong_port, address_only, selected], serial_enumerator=list
    )

    assert (matched.serial_number, matched.usb_location, matched.usb_location_reliable) == (" selected ", "1-2", True)


def test_usb_uart_parent_and_tty_report_availability_separately() -> None:
    unrestricted = replace(uart().spec, alias="any_interface", transport="usb")
    restricted = replace(unrestricted, alias="one_interface", usb_location="1-2:1.1")
    usb = FakeUsb(0x0403, 0x6001, port_numbers=(2,))
    ports = [
        FakePort(0x0403, 0x6001, "/dev/ttyUSB0", "1-2:1.0"),
        FakePort(0x0403, 0x6001, "/dev/ttyUSB1", "1-2:1.1"),
    ]

    detected = enumerate_devices(
        [unrestricted, restricted], usb_enumerator=lambda: [usb], serial_enumerator=lambda: ports
    )

    assert [(row.alias, row.serial_port, row.uart_available) for row in to_hardware_models(detected)] == [
        ("any_interface", None, False),
        ("any_interface#0", "/dev/ttyUSB0", True),
        ("any_interface#1", "/dev/ttyUSB1", True),
        ("one_interface", None, False),
        ("one_interface", "/dev/ttyUSB1", True),
    ]


def test_ch347_usb_alias_rejects_tty_path_selector(tmp_path) -> None:
    path = tmp_path / "devices.yaml"
    path.write_text(
        "devices:\n  - alias: bench_jtag\n    device_class: ch347\n    transport: usb\n"
        "    vid: 0x1a86\n    pid: 0x55dd\n    serial_port: /dev/ttyACM0\n",
        encoding="utf-8",
    )
    with pytest.raises(StartupError, match=r"bench_jtag.*serial_port is not supported for CH347 USB aliases"):
        load_devices(path)
    spec = replace(ch347_specs()[1], serial_port="/dev/ttyACM0")
    with pytest.raises(StartupError, match=r"ch347_jtag.*serial_port"):
        enumerate_devices([spec], usb_enumerator=list, serial_enumerator=list)


def test_raw_usb_census_includes_unmapped_backends_without_reading_usb_details() -> None:
    class UnmappedUsb(SimpleNamespace):
        def __getattr__(self, name: str) -> None:
            pytest.fail(f"USB attribute {name} read for an unmapped device")

    usb = [
        UnmappedUsb(idVendor=0x0403),
        UnmappedUsb(idVendor=0x1A86, idProduct=0x55DE),
        FakeUsb(0x1A86, 0x55DD),
        UnmappedUsb(idVendor=0x1A86, idProduct=0x55DB),
    ]
    detected = enumerate_devices([ch347_specs()[1]], usb_enumerator=lambda: usb, serial_enumerator=list)
    assert [item.pid for item in detected] == [0x55DD]
    assert detected.spi_pids == (0x55DE, 0x55DB)
    assert detected.jtag_pids == (0x55DE, 0x55DD)
    assert detected.usb_backend_complete


@pytest.mark.parametrize("field", ["idVendor", "idProduct"])
@pytest.mark.parametrize("invalid", ["missing", "unreadable", None, True, -1, 0x10000, 0x55DE + 0.5, "21982"])
def test_incomplete_raw_usb_identity_refuses_ch347_selection(field, invalid) -> None:
    class UnreadableUsb(SimpleNamespace):
        def __getattr__(self, name: str) -> None:
            if name == field and invalid == "unreadable":
                raise OSError(f"cannot read {name}")
            raise AttributeError(name)

    spec = replace(ch347_specs()[0], pid=0x55DE)
    healthy = FakeUsb(0x1A86, 0x55DE, port_numbers=(2,))
    hidden = UnreadableUsb(idVendor=0x1A86, idProduct=0x55DE)
    if invalid in ("missing", "unreadable"):
        delattr(hidden, field)
    else:
        setattr(hidden, field, invalid)

    detected = enumerate_devices([spec], usb_enumerator=lambda: [hidden, healthy], serial_enumerator=list)

    (mapped,) = detected
    assert (mapped.pid, mapped.usb_location) == (0x55DE, "1-2")
    assert detected.spi_pids == detected.jtag_pids == (0x55DE,)
    assert detected.serial_complete and not detected.usb_backend_complete
    for bus in ("spi", "jtag"):
        with pytest.raises(AdapterIdentityError, match="USB backend census is incomplete"):
            require_single_ch347(detected, require=bus)
    with pytest.raises(AdapterIdentityError, match="USB backend census is incomplete"):
        require_unique_spi_backend(detected, mapped)


def test_known_non_wch_vid_and_known_zero_pid_do_not_hide_ch347_backends() -> None:
    ch347f = replace(ch347_specs()[0], pid=0x55DE)
    other = replace(uart().spec, vid=0x0403, pid=None, transport="usb")
    usb = [
        SimpleNamespace(idVendor=0x0403),
        FakeUsb(0x1A86, 0),
        FakeUsb(0x1A86, 0x55DE),
    ]
    mapped_serial, mapped_ch347 = detected = enumerate_devices(
        [other, ch347f], usb_enumerator=lambda: usb, serial_enumerator=list,
    )
    assert mapped_serial.pid is None
    assert detected.usb_backend_complete
    assert require_single_ch347(detected, require="spi") is mapped_ch347
    assert require_single_ch347(detected, require="jtag") is mapped_ch347
    require_unique_spi_backend(detected, mapped_ch347)


@pytest.mark.parametrize("hidden_pid", [0x55DB, 0x55DE])
def test_flashrom_probe_rejects_backends_hidden_by_the_device_map(monkeypatch, hidden_pid) -> None:
    spec = replace(ch347_specs()[0], usb_location="1-2")
    visible = FakeUsb(0x1A86, 0x55DB, port_numbers=(2,))
    hidden = FakeUsb(0x1A86, hidden_pid, 3, port_numbers=(3,))
    detected = enumerate_devices([spec], usb_enumerator=lambda: [visible, hidden], serial_enumerator=list)
    (mapped,) = detected
    assert mapped.usb_location == "1-2"
    assert detected.spi_pids == (0x55DB, hidden_pid)

    def unexpected_launch(*args, **kwargs):
        pytest.fail("flashrom runner reached despite ambiguous physical adapters")

    monkeypatch.setattr("waveshare_bench_mcp.runner.run", unexpected_launch)
    with pytest.raises(AmbiguousAdapterError, match=r"2 physical CH347 adapters match the flashrom backend"):
        probe(detected=detected, guard=lambda: None, spispeed="1.875M")


@pytest.mark.parametrize(
    ("spi_pids", "message"),
    [
        ((), "no physical CH347 SPI backend found in the raw USB census"),
        ((0x55DE,), "the CH347 SPI backend in the raw USB census differs from the selected adapter"),
    ],
)
def test_flashrom_probe_rejects_inconsistent_raw_census_before_argument_validation(spi_pids, message) -> None:
    detected = DetectedDevices([ch347()], spi_pids=spi_pids)
    with pytest.raises(AdapterNotFoundError, match=message):
        probe(detected=detected, guard=lambda: None, spispeed="invalid")


@pytest.mark.parametrize("hidden_pid", [0x55DD, 0x55DE])
def test_jtag_raw_census_rejects_eligible_devices_hidden_by_map(hidden_pid) -> None:
    spec = replace(ch347_specs()[1], usb_location="1-2")
    visible = FakeUsb(0x1A86, 0x55DD, port_numbers=(2,))
    hidden = FakeUsb(0x1A86, hidden_pid, 3, port_numbers=(3,))
    detected = enumerate_devices([spec], usb_enumerator=lambda: [visible, hidden], serial_enumerator=list)
    (matched,) = detected
    assert matched.usb_location == "1-2"
    assert detected.jtag_pids == (0x55DD, hidden_pid)
    with pytest.raises(AmbiguousAdapterError, match=r"2 physical.*OpenOCD JTAG"):
        require_single_ch347(detected, require="jtag")


def test_jtag_rejects_a_missing_raw_census() -> None:
    adapter = ch347("ch347_jtag", 0x55DD, "M3")
    with pytest.raises(AdapterIdentityError, match="USB backend census is incomplete"):
        require_single_ch347([adapter], require="jtag")
    with pytest.raises(AdapterNotFoundError, match="census"):
        require_single_ch347(DetectedDevices([adapter], spi_pids=(), jtag_pids=()), require="jtag")


@pytest.mark.parametrize(("bus", "pid"), [("spi", 0x55DB), ("jtag", 0x55DD)])
def test_stable_ch347_selection_needs_serial_or_reliable_port_chain(bus, pid) -> None:
    usb = FakeUsb(0x1A86, pid)
    usb.serial_number = None

    def detect() -> DetectedDevices:
        return enumerate_devices(ch347_specs(), usb_enumerator=lambda: [usb], serial_enumerator=list)

    detected = detect()
    (fallback,) = detected
    assert fallback.usb_location == "1-2" and not fallback.usb_location_reliable
    assert require_single_ch347(detected, require=bus) is fallback
    with pytest.raises(AdapterIdentityError, match="USB serial number or reliable USB port topology"):
        require_single_ch347(detected, require=bus, require_stable=True)
    usb.port_numbers = (2,)
    assert require_single_ch347(detect(), require=bus, require_stable=True).usb_location_reliable
    usb.port_numbers = ()
    usb.serial_number = "stable"
    assert require_single_ch347(detect(), require=bus, require_stable=True).serial_number == "stable"


@pytest.mark.parametrize(
    ("bus", "address", "ports", "expected"),
    [
        (1, 7, (2, 3), ("1-2.3", True, (1, 7))),
        (1, None, (2,), ("1-2", True, None)),
        (1, 0, (2,), ("1-2", True, None)),
        (1, 7, None, ("1-7", False, (1, 7))),
        (1, 7, (2, 0), ("1-7", False, (1, 7))),
        (1, 7, (-2,), ("1-7", False, (1, 7))),
        (1, 7, (2.5,), ("1-7", False, (1, 7))),
        (1, 7, (True,), ("1-7", False, (1, 7))),
        (1, 7, ("2",), ("1-7", False, (1, 7))),
        (1, 7, b"\x02", ("1-7", False, (1, 7))),
        (1, 7, (2, 256), ("1-7", False, (1, 7))),
        (255, 127, (255,), ("255-255", True, (255, 127))),
        (256, 7, (2,), (None, False, None)),
        (1, 128, (2,), ("1-2", True, None)),
        (1, "7", None, (None, False, None)),
        (1, True, None, (None, False, None)),
        (0, 7, (2,), (None, False, None)),
        (1.5, 7, (2,), (None, False, None)),
        ("1", 7, (2,), (None, False, None)),
        (True, 7, (2,), (None, False, None)),
    ],
)
def test_raw_usb_topology_uses_only_valid_bus_ports_and_address(bus, address, ports, expected) -> None:
    usb = SimpleNamespace(idVendor=0x1A86, idProduct=0x55DD, bus=bus, address=address, port_numbers=ports)
    detected = enumerate_devices(ch347_specs(), usb_enumerator=lambda: [usb], serial_enumerator=list)

    (adapter,) = detected
    assert (adapter.usb_location, adapter.usb_location_reliable, adapter.usb_attachment) == expected
    assert detected.usb_backend_complete
    if adapter.usb_location_reliable:
        assert require_single_ch347(detected, require="jtag", require_stable=True) is adapter
    else:
        with pytest.raises(AdapterIdentityError, match="USB serial number or reliable USB port topology"):
            require_single_ch347(detected, require="jtag", require_stable=True)


@pytest.mark.parametrize(("bus", "pid"), [("spi", 0x55DB), ("jtag", 0x55DD)])
def test_ambiguous_same_pid_is_refused_with_bus_advice(bus: str, pid: int) -> None:
    detected = enumerate_devices(
        ch347_specs(),
        usb_enumerator=lambda: [FakeUsb(0x1A86, pid, 2), FakeUsb(0x1A86, pid, 3)],
        serial_enumerator=lambda: [],
    )
    with pytest.raises(AmbiguousAdapterError, match=bus.upper()) as excinfo:
        require_single_ch347(detected, require=bus)
    assert ("flashrom" in str(excinfo.value)) is (bus == "spi")


def test_uart_class_rejects_can_port() -> None:
    detected = [can("/dev/ttyUSB1"), uart()]
    with pytest.raises(DeviceClassError):
        find_uart(detected, [], "/dev/ttyUSB1")
    resolved = find_uart(detected, [], "isolated_multibus")
    assert resolved.serial_port == "/dev/ttyUSB0"


def test_incomplete_tty_census_refuses_uart_alias_but_not_bound_path() -> None:
    adapter = replace(uart(), port_index=0)
    detected = DetectedDevices([adapter], spi_pids=(), serial_complete=False)
    for selector in (adapter.spec.alias, adapter.alias):
        with pytest.raises(AdapterIdentityError, match="cannot confirm a unique UART alias"):
            find_uart(detected, [adapter.spec], selector)
    assert find_uart(detected, [adapter.spec], adapter.serial_port) is adapter


def test_uart_bare_alias_requires_unique_match_but_indexed_aliases_are_explicit() -> None:
    spec = uart().spec
    detected = enumerate_devices(
        [spec],
        usb_enumerator=lambda: [],
        serial_enumerator=lambda: [
            FakePort(0x0403, 0x6001, "/dev/ttyUSB7", location="1-7"),
            FakePort(0x0403, 0x6001, "/dev/ttyUSB1", location="1-1"),
        ],
    )
    assert [item.alias for item in detected] == ["isolated_multibus#0", "isolated_multibus#1"]
    with pytest.raises(AmbiguousAdapterError, match="multiple UART endpoints"):
        find_uart(detected, [spec], spec.alias)
    assert find_uart(detected, [spec], "isolated_multibus#0").serial_port == "/dev/ttyUSB1"
    assert find_uart(detected, [spec], "isolated_multibus#1").serial_port == "/dev/ttyUSB7"
    assert find_uart(detected, [spec], "/dev/ttyUSB7").alias == "isolated_multibus#1"


def test_uart_applies_every_configured_physical_selector() -> None:
    spec = replace(uart().spec, serial_number="SN", usb_location="1-2:1.1", serial_port="/dev/ttyUSB3")
    wrong_serial = FakePort(0x0403, 0x6001, "/dev/ttyUSB3", "1-2:1.1")
    wrong_serial.serial_number = "other"
    rejected = [
        wrong_serial,
        FakePort(0x0403, 0x6001, "/dev/ttyUSB2", "1-2:1.1"),
        FakePort(0x0403, 0x6001, "/dev/ttyUSB3", "1-2:1.0"),
    ]
    assert not enumerate_devices([spec], usb_enumerator=list, serial_enumerator=lambda: rejected)
    (device,) = enumerate_devices(
        [spec],
        usb_enumerator=list,
        serial_enumerator=lambda: [FakePort(0x0403, 0x6001, "/dev/ttyUSB3", "1-2:1.1")],
    )
    assert device.serial_port == "/dev/ttyUSB3"
    assert device.usb_location == "1-2:1.1"
    assert device.serial_number == "SN"


@pytest.mark.parametrize(("location", "selector"), [(123, "123"), (b"1-2", "b'1-2'")])
def test_nontext_tty_location_is_not_attachment_evidence(location, selector) -> None:
    base = uart().spec
    by_location = replace(base, alias="by_location", usb_location=selector)
    port = SimpleNamespace(vid=base.vid, pid=base.pid, device="/dev/ttyUSB0", location=location)
    (unrestricted,) = enumerate_devices(
        [base, by_location], usb_enumerator=list, serial_enumerator=lambda: [port],
    )

    assert unrestricted.spec is base
    assert unrestricted.usb_location is None
    with pytest.raises(AdapterIdentityError, match="no physical USB tty identity"):
        SerialEndpoint.from_device(unrestricted)


def test_uart_endpoint_keeps_observed_zero_pid_with_wildcard_config() -> None:
    spec = replace(uart().spec, pid=None)
    port = FakePort(0x0403, 0, "/dev/ttyUSB0")
    (device,) = enumerate_devices([spec], usb_enumerator=list, serial_enumerator=lambda: [port])

    assert SerialEndpoint.from_device(device).pid == 0


@pytest.mark.parametrize(
    ("spec", "status"), [(uart().spec, "connected"), (can().spec, "ambiguous")], ids=["uart", "can"]
)
def test_configured_tty_symlink_is_resolved_again_each_census(tmp_path, spec, status) -> None:
    paths = (tmp_path / "ttyUSB0", tmp_path / "ttyUSB1")
    for path in paths:
        path.touch()
    selector = tmp_path / "configured"
    spec = replace(spec, serial_port=str(selector))
    ports = [FakePort(spec.vid, spec.pid, str(path), "1-4:1.0") for path in paths]

    for path in paths:
        selector.symlink_to(path)
        (device,) = enumerate_devices([spec], usb_enumerator=list, serial_enumerator=lambda: ports)
        assert (device.serial_port, device.status) == (str(path), status)
        selector.unlink()


@pytest.mark.parametrize("pid", [0x7523, 0x5537])
def test_commissioned_can_port_is_not_claimed_by_an_earlier_generic_uart_alias(pid) -> None:
    can_spec = replace(can().spec, pid=pid)
    uart_spec = replace(uart().spec, vid=can_spec.vid, pid=pid)
    detected = enumerate_devices(
        [uart_spec, can_spec],
        usb_enumerator=lambda: [],
        serial_enumerator=lambda: [FakePort(0x1A86, pid, "/dev/ttyUSB1", "1-4:1.0")],
    )
    (device,) = detected
    assert device.spec is can_spec
    with pytest.raises(DeviceClassError):
        find_uart(detected, [uart_spec, can_spec], "/dev/ttyUSB1")


@pytest.mark.parametrize(
    ("vid", "pid", "path"),
    [(0x1A86, 0x7523, "/dev/ttyUSB0"), (0x0483, 0x5740, "/dev/ttyACM0")],
)
@pytest.mark.parametrize("transport", ["serial", "usb"])
def test_reserved_usb_identity_cannot_be_claimed_without_dedicated_map(vid, pid, path, transport) -> None:
    generic_uart = replace(uart().spec, vid=vid, pid=None, transport=transport)
    detected = enumerate_devices(
        [generic_uart],
        usb_enumerator=lambda: [FakeUsb(vid, pid)],
        serial_enumerator=lambda: [FakePort(vid, pid, path)],
    )
    assert not detected
    with pytest.raises(DeviceClassError, match="not an enumerated uart-class port"):
        find_uart(detected, [generic_uart], path)


@pytest.mark.parametrize("pid", [None, 0x5740])
@pytest.mark.parametrize("transport", ["serial", "usb"])
def test_can_alias_cannot_claim_flipper_by_observed_usb_identity(pid, transport) -> None:
    can_spec = replace(can().spec, vid=0x0483, pid=pid, transport=transport)
    detected = enumerate_devices(
        [can_spec],
        usb_enumerator=lambda: [FakeUsb(0x0483, 0x5740, port_numbers=(4,))],
        serial_enumerator=lambda: [FakePort(0x0483, 0x5740, "/dev/ttyACM0", "1-4:1.0")],
    )
    assert not detected


@pytest.mark.asyncio
async def test_can_tool_cannot_open_flipper_by_alias_or_tty(read_only_context, monkeypatch) -> None:
    spec = replace(can().spec, alias="misclassified_can", vid=0x0483, pid=None)
    port = FakePort(0x0483, 0x5740, "/dev/ttyACM0", "1-4:1.0")
    read_only_context.specs = [spec]
    read_only_context.detected_override = None
    monkeypatch.setattr(discovery, "_default_usb_enumerator", list)
    monkeypatch.setattr(discovery, "_default_serial_enumerator", lambda _specs: [port])

    def unexpected_capture(*args, **kwargs):
        pytest.fail("Flipper's tty must not be opened as CAN")

    monkeypatch.setattr(can_adapter, "capture", unexpected_capture)
    try:
        app = server.build_server(context=read_only_context)
        for selector in (spec.alias, port.device):
            with pytest.raises(ToolError, match="adapter_not_found:"):
                await app.call_tool("listen_can", {"device_alias_or_port": selector})
    finally:
        read_only_context.audit.close()


@pytest.mark.parametrize(
    ("usb_location", "serial_port", "expected"),
    [
        (None, None, [("/dev/ttyUSB0", "ambiguous"), ("/dev/ttyUSB1", "ambiguous")]),
        (None, "/dev/ttyUSB0", [("/dev/ttyUSB0", "ambiguous")]),
        ("1-2", "/dev/ttyUSB0", [("/dev/ttyUSB0", "connected")]),
    ],
)
def test_can_commissioning_uses_stable_selectors_for_physical_uniqueness(usb_location, serial_port, expected) -> None:
    can_spec = replace(can().spec, pid=0x5537, serial_number="SN", usb_location=usb_location, serial_port=serial_port)
    detected = enumerate_devices(
        [can_spec],
        usb_enumerator=list,
        serial_enumerator=lambda: [
            FakePort(0x1A86, 0x5537, "/dev/ttyUSB0", "1-2:1.0"),
            FakePort(0x1A86, 0x5537, "/dev/ttyUSB1", "1-3:1.0"),
        ],
    )
    assert [(item.serial_port, item.status) for item in detected] == expected


@pytest.mark.parametrize("second_silent_code", [1, 2])
def test_can_commissionings_cannot_overlap_on_the_same_tty(second_silent_code) -> None:
    first = replace(can().spec, alias="by_serial", serial_number="SN", usb_location=None)
    second = replace(can().spec, alias="by_topology", silent_mode_code=second_silent_code)
    port = FakePort(0x1A86, 0x7523, "/dev/ttyUSB0", "1-4:1.0")
    detected = enumerate_devices([first, second], usb_enumerator=list, serial_enumerator=lambda: [port])
    assert [(item.alias, item.serial_port, item.status) for item in detected] == [
        ("by_serial", "/dev/ttyUSB0", "ambiguous"),
        ("by_topology", "/dev/ttyUSB0", "ambiguous"),
    ]


@pytest.mark.parametrize(("first_location", "first_status"), [("1-4:1.0", "connected"), ("1-4", "ambiguous")])
def test_can_overlap_counts_only_admitted_tty_interfaces(first_location, first_status) -> None:
    first = replace(can().spec, alias="first", usb_location=first_location, serial_port="/dev/ttyUSB0")
    second = replace(can().spec, alias="second", usb_location="1-4:1.1", serial_port="/dev/ttyUSB1")
    ports = [
        FakePort(0x1A86, 0x7523, "/dev/ttyUSB0", "1-4:1.0"),
        FakePort(0x1A86, 0x7523, "/dev/ttyUSB1", "1-4:1.1"),
    ]
    detected = enumerate_devices([first, second], usb_enumerator=list, serial_enumerator=lambda: ports)
    assert [(item.alias, item.serial_port, item.status) for item in detected] == [
        ("first", "/dev/ttyUSB0", first_status),
        ("second", "/dev/ttyUSB1", "connected"),
    ]


def test_can_keeps_distinct_raw_rows_that_resolve_to_one_tty(tmp_path) -> None:
    tty = tmp_path / "ttyUSB0"
    tty.touch()
    link = tmp_path / "ttyUSB0-link"
    link.symlink_to(tty)
    spec = replace(can().spec, serial_port=str(tty))
    ports = [FakePort(0x1A86, 0x7523, str(path), "1-4:1.0") for path in (link, tty)]

    detected = enumerate_devices([spec], usb_enumerator=list, serial_enumerator=lambda: ports)
    assert [(item.serial_port, item.status) for item in detected] == [
        (str(tty), "ambiguous"),
        (str(link), "ambiguous"),
    ]


def test_ch347_uart_matches_any_mode_but_only_ch347_ports() -> None:
    spec = DeviceSpec(
        alias="ch347_uart",
        description="uart",
        device_class="uart",
        transport="ch347",
        vid=0x1A86,
        max_baudrate=9_000_000,
    )
    assert spec.min_baudrate == 1200
    detected = enumerate_devices(
        [spec],
        usb_enumerator=lambda: [],
        serial_enumerator=lambda: [
            FakePort(0x1A86, 0x55DD, "/dev/ttyUSB2"),
            FakePort(0x1A86, 0x7523, "/dev/ttyUSB3"),
        ],
    )
    assert [item.serial_port for item in detected] == ["/dev/ttyUSB2"]
    assert detected[0].mode == "M3"


def test_unknown_ch347_uart_pid_requires_observed_text_product() -> None:
    spec = replace(uart().spec, transport="ch347", vid=0x1A86, pid=None)
    ports = [
        SimpleNamespace(vid=spec.vid, pid=0x55E8, device="/dev/ttyUSB0", product=b"WCH CH347"),
        SimpleNamespace(vid=spec.vid, pid=0x55E8, device="/dev/ttyUSB1", description="WCH CH347"),
        FakePort(0x1A86, 0x55E8, "/dev/ttyUSB2", product="WCH ch347"),
    ]

    (selected,) = enumerate_devices([spec], usb_enumerator=list, serial_enumerator=lambda: ports)

    assert selected.serial_port == "/dev/ttyUSB2"


def test_ch347_m0_exposes_two_cdc_ttys_and_m2_is_inventory_only() -> None:
    specs = load_devices(DEVICES)
    usb_devices = [FakeUsb(0x1A86, 0x55DA), FakeUsb(0x1A86, 0x55DC)]
    ports = [
        FakePort(0x1A86, 0x55DA, "/dev/ttyACM0", "1-2:1.0", product="USB Dual_Serial"),
        FakePort(0x1A86, 0x55DA, "/dev/ttyACM1", "1-2:1.2", product="USB Dual_Serial"),
        FakePort(0x1A86, 0x55DC, "/dev/ttyACM2", "1-3:1.0", product="CH347"),
    ]
    detected = enumerate_devices(specs, usb_enumerator=lambda: usb_devices, serial_enumerator=lambda: ports)
    models = {model.alias: model for model in to_hardware_models(detected)}
    assert models["ch347_m0"].mode == "M0"
    for index in range(2):
        model = models[f"ch347_uart#{index}"]
        path = f"/dev/ttyACM{index}"
        assert (model.mode, model.serial_port, model.uart_available) == ("M0", path, True)
        assert find_uart(detected, specs, path).alias == model.alias
    hid = models["ch347_m2"]
    assert (hid.mode, hid.serial_port, hid.uart_available, hid.spi_available, hid.jtag_available) == (
        "M2", None, False, False, False,
    )
    assert detected.spi_pids == detected.jtag_pids == ()
    for bus in ("spi", "jtag"):
        with pytest.raises(WrongAdapterModeError, match=r"0x55da, 0x55dc"):
            require_single_ch347(detected, require=bus)
    with pytest.raises(DeviceClassError):
        find_uart(detected, specs, "/dev/ttyACM2")


def test_ch347_m2_map_cannot_claim_a_native_tty(tmp_path) -> None:
    path = tmp_path / "devices.yaml"
    path.write_text(
        "devices:\n  - alias: hid_uart\n    device_class: uart\n    transport: serial\n"
        "    vid: 0x1a86\n    pid: 0x55dc\n",
        encoding="utf-8",
    )
    with pytest.raises(StartupError, match=r"hid_uart.*M2 exposes no native tty"):
        load_devices(path)


def test_ch347_other_packaging_reports_uart_without_spi_jtag_or_a_hardware_baud_cap() -> None:
    specs = [
        replace(spec, min_baudrate=300) if spec.alias == "ch347_uart" else spec
        for spec in load_devices(DEVICES)
    ]
    usb = FakeUsb(0x1A86, 0x55E7, port_numbers=(2,))
    port = FakePort(0x1A86, 0x55E7, "/dev/ttyACM0", "1-2:1.0")
    detected = enumerate_devices(specs, usb_enumerator=lambda: [usb], serial_enumerator=lambda: [port])
    inventory = {model.alias: model for model in to_hardware_models(detected)}
    usb_row = inventory["ch347_other"]
    assert usb_row.mode == "unknown"
    assert usb_row.uart_available and not usb_row.spi_available and not usb_row.jtag_available
    assert (usb_row.min_baudrate, usb_row.max_baudrate) == (None, None)
    assert inventory["ch347_uart"].uart_available
    assert inventory["ch347_uart"].min_baudrate == 300
    assert find_uart(detected, specs, "/dev/ttyACM0").alias == "ch347_uart"


def test_target_cfg_rejects_traversal_and_absolute_paths() -> None:
    for value in ("target/../../etc/passwd", "/etc/passwd", "target/x.txt", "interface/x.cfg"):
        with pytest.raises(DeviceClassError):
            target_cfg_path(value)


@pytest.mark.parametrize(("ports", "location", "reliable"), [((), "1-2", False), ((2, 3), "1-2.3", True)])
def test_only_usb_port_topology_provides_a_reliable_location(ports, location, reliable) -> None:
    usb = FakeUsb(0x1A86, 0x55DD, port_numbers=ports)
    (detected,) = enumerate_devices(ch347_specs(), usb_enumerator=lambda: [usb], serial_enumerator=list)
    assert detected.usb_location == location
    assert detected.usb_location_reliable is reliable


def test_openocd_binds_serial_and_topology_when_both_are_available() -> None:
    text = config_text(
        pid=0x55DD,
        speed_khz=1000,
        transport="swd",
        target_cfg=None,
        serial_number="CH347-1",
        usb_location="1-2",
    )
    assert "adapter serial {CH347-1}" in text
    assert "adapter usb location {1-2}" in text


def test_openocd_serial_rejects_tcl_injection() -> None:
    with pytest.raises(AdapterIdentityError, match="adapter serial"):
        config_text(
            pid=0x55DD,
            speed_khz=1000,
            transport="swd",
            target_cfg=None,
            serial_number="x}\nshutdown",
        )


def test_usb_location_normalizes_tty_interface_suffix() -> None:
    assert normalize_usb_location(" 1-2.3 :1.0 ") == "1-2.3"
    spec = DeviceSpec(
        alias="waveshare_can_a",
        description="can",
        device_class="can",
        transport="serial",
        vid=0x1A86,
        pid=0x7523,
        usb_location="1-2.3",
        silent_mode_code=1,
    )
    detected = enumerate_devices(
        [spec],
        usb_enumerator=lambda: [],
        serial_enumerator=lambda: [
            FakePort(0x1A86, 0x7523, "/dev/ttyUSB1", location="1-2.3:1.0")
        ],
    )
    assert [item.serial_port for item in detected] == ["/dev/ttyUSB1"]


def test_endpoint_match_requires_both_serial_and_location_when_present() -> None:
    expected = ch347()
    expected.usb_location = "1-2"
    moved = ch347()
    moved.usb_location = "1-3"
    assert expected.endpoint_matches(expected)
    assert not expected.endpoint_matches(moved)
    fallback = replace(expected, usb_location_reliable=False)
    assert not fallback.endpoint_matches(expected)
    assert not expected.endpoint_matches(fallback)


def test_blank_usb_serial_does_not_identify_an_endpoint() -> None:
    usb = FakeUsb(0x1A86, 0x55DD, address=None)
    usb.serial_number = " \t "
    detected = enumerate_devices(ch347_specs(), usb_enumerator=lambda: [usb], serial_enumerator=list)
    (endpoint,) = detected
    assert endpoint.serial_number is None
    assert endpoint.usb_location is endpoint.usb_attachment is None
    assert not endpoint.endpoint_matches(endpoint)
    with pytest.raises(AdapterIdentityError, match="USB serial number or reliable USB port topology"):
        require_single_ch347(detected, require="jtag", require_stable=True)


def test_usb_endpoint_rejects_a_changed_attachment_at_the_same_topology_and_serial() -> None:
    def detect(address: int | None) -> DetectedDevice:
        usb = FakeUsb(0x1A86, 0x55DD, address, port_numbers=(2, 3))
        (device,) = enumerate_devices(ch347_specs(), usb_enumerator=lambda: [usb], serial_enumerator=list)
        return device

    original = detect(4)
    replacement = detect(5)
    unavailable = detect(None)
    assert original.usb_location == replacement.usb_location == "1-2.3"
    assert original.serial_number == replacement.serial_number
    assert original.usb_attachment == (1, 4)
    assert unavailable.usb_attachment is None
    assert detect(4).endpoint_matches(original)
    assert not replacement.endpoint_matches(original)
    assert not unavailable.endpoint_matches(original)
    assert original.endpoint_matches(unavailable)
    serial_only = replace(original, usb_location=None, usb_location_reliable=False)
    assert original.endpoint_matches(serial_only)
    assert not replacement.endpoint_matches(serial_only)


def test_openocd_config_disables_servers_and_pins_adapter() -> None:
    text = config_text(pid=0x55DD, speed_khz=1000, transport="swd", target_cfg=None)
    assert "adapter driver ch347" in text
    assert "adapter usb vid_pid 0x1a86 0x55dd" in text
    assert "transport select swd" in text
    # Ports are disabled in a guard loop, not emitted as literal
    # "<name>_port disabled" lines; the guard re-reads each value.
    assert "foreach hwbench_server {gdb telnet tcl}" in text
    assert "$hwbench_server port disabled" in text
    assert "OpenOCD did not disable the $hwbench_server port" in text
    assert "source" not in text


def test_capability_parser_rejects_unknown() -> None:
    assert parse_capabilities("all") == frozenset(
        {"serial_tx", "can_tx", "spi_acquire", "spi_program", "spi_erase", "jtag_program", "jtag_control"}
    )
    assert parse_capabilities("") == frozenset()
    with pytest.raises(StartupError):
        parse_capabilities("serial_tx,spi_write")


def test_missing_mode_error_names_dip_action() -> None:
    detected = [ch347("ch347_spi", 0x55DD, "M3")]
    with pytest.raises(WrongAdapterModeError) as excinfo:
        ch347_devices(detected, require="spi")
    assert "DIP" in str(excinfo.value)
    assert "power-cycle" in str(excinfo.value)


def test_ch347f_exposes_both_bus_capabilities() -> None:
    detected = [ch347("ch347f", 0x55DE, "CH347F")]
    assert ch347_devices(detected, require="spi")
    assert ch347_devices(detected, require="jtag")
    caps = detected[0].capabilities()
    assert caps == {"uart": True, "spi": True, "jtag": True}


@pytest.mark.parametrize("pid", [0x5740, 0x5537])
def test_flipper_cdc_joins_corresponding_usb_records_but_never_grants_uart(pid) -> None:
    default = next(spec for spec in load_devices(DEVICES) if spec.alias == "flipper_zero")
    flipper = replace(default, pid=pid)
    generic_uart = replace(uart().spec, vid=flipper.vid, pid=pid)
    usbs = [
        FakeUsb(0x0483, pid, 9, port_numbers=(2, 3)),
        FakeUsb(0x0483, pid, 8, port_numbers=(4,)),
    ]
    ports = [
        FakePort(0x0483, pid, "/dev/ttyACM1", "1-4:1.0"),
        FakePort(0x0483, pid, "/dev/ttyACM0", "1-2.3:1.1"),
    ]
    # Even with identical serials, reliable topology disambiguates the USB devices.
    for port in ports:
        port.serial_number = usbs[0].serial_number
    detected = enumerate_devices([generic_uart, flipper], usb_enumerator=lambda: usbs, serial_enumerator=lambda: ports)
    assert [(item.alias, item.usb_location, item.serial_port) for item in detected] == [
        ("flipper_zero", "1-2.3", "/dev/ttyACM0"),
        ("flipper_zero", "1-4", "/dev/ttyACM1"),
    ]
    for item in to_hardware_models(detected):
        assert not item.uart_available
    for alias_or_port in ("flipper_zero", "/dev/ttyACM0", "/dev/ttyACM1"):
        with pytest.raises(DeviceClassError):
            find_uart(detected, [generic_uart, flipper], alias_or_port)


@pytest.mark.parametrize(
    ("topology", "location", "serial", "path", "expected_path"),
    [
        ((2,), "1-2:1.0", None, "/dev/ttyACM0", "/dev/ttyACM0"),
        ((), None, "SN5740", "/dev/ttyACM0", "/dev/ttyACM0"),
        ((), "1-2:1.0", None, "/dev/ttyACM0", None),  # bus-address fallback is not topology
        ((2,), "1-2:1.0", "other", "/dev/ttyACM0", None),
        ((2,), "1-3:1.0", "SN5740", "/dev/ttyACM0", None),
        ((2,), "1-2:1.0", "SN5740", "/dev/ttyUSB0", None),
        ((2,), b"1-2:1.0", None, "/dev/ttyACM0", None),
        ((2,), 123, "SN5740", "/dev/ttyACM0", "/dev/ttyACM0"),
        ((2,), "1-2:1.0", "SN5740", b"/dev/ttyACM0", None),
        ((2,), "1-2:1.0", "SN5740", 123, None),
    ],
)
def test_flipper_merge_requires_cdc_and_compatible_physical_identity(
    topology, location, serial, path, expected_path,
) -> None:
    flipper = next(spec for spec in load_devices(DEVICES) if spec.alias == "flipper_zero")
    usb = FakeUsb(0x0483, 0x5740, port_numbers=topology)
    port = FakePort(0x0483, 0x5740, path, location)
    port.serial_number = serial
    (item,) = enumerate_devices([flipper], usb_enumerator=lambda: [usb], serial_enumerator=lambda: [port])
    assert item.serial_port == expected_path


@pytest.mark.parametrize(("usb_count", "cdc_count"), [(1, 2), (2, 1)])
def test_flipper_does_not_guess_ambiguous_pairings(usb_count, cdc_count) -> None:
    flipper = next(spec for spec in load_devices(DEVICES) if spec.alias == "flipper_zero")
    usbs = [FakeUsb(0x0483, 0x5740, index + 2) for index in range(usb_count)]
    ports = [FakePort(0x0483, 0x5740, f"/dev/ttyACM{index}") for index in range(cdc_count)]
    for port in ports:
        port.serial_number = usbs[0].serial_number
    detected = enumerate_devices([flipper], usb_enumerator=lambda: usbs, serial_enumerator=lambda: ports)
    assert [item.serial_port for item in detected] == [None] * usb_count


def test_flipper_pairs_unique_endpoints_alongside_ambiguous_endpoints() -> None:
    flipper = next(spec for spec in load_devices(DEVICES) if spec.alias == "flipper_zero")
    usbs = [FakeUsb(0x0483, 0x5740, index + 2) for index in range(3)]
    ports = [FakePort(0x0483, 0x5740, f"/dev/ttyACM{index}", None) for index in range(3)]
    ports[0].serial_number = ports[1].serial_number = usbs[0].serial_number
    usbs[2].serial_number = ports[2].serial_number = "unique"
    detected = enumerate_devices([flipper], usb_enumerator=lambda: usbs, serial_enumerator=lambda: ports)
    assert [item.serial_port for item in detected] == [None, None, "/dev/ttyACM2"]


@pytest.mark.parametrize("second_serial", ["SN5740", "other"], ids=["same-usb", "different-usb"])
def test_flipper_rejects_duplicate_matching_observations_of_a_tty(second_serial) -> None:
    flipper = next(spec for spec in load_devices(DEVICES) if spec.alias == "flipper_zero")
    usbs = [FakeUsb(0x0483, 0x5740, address) for address in (2, 3)]
    usbs[1].serial_number = "other"
    ports = [FakePort(0x0483, 0x5740, "/dev/ttyACM0", None) for _ in range(2)]
    ports[0].serial_number = usbs[0].serial_number
    ports[1].serial_number = second_serial
    detected = enumerate_devices([flipper], usb_enumerator=lambda: usbs, serial_enumerator=lambda: ports)
    assert [item.serial_port for item in detected] == [None, None]


def test_ch347_endpoints_share_lock_but_revalidate_separately() -> None:
    usb = ch347("ch347_spi", 0x55DB, "M1")
    usb.serial_number = None
    tty = DetectedDevice(
        spec=DeviceSpec(
            alias="ch347_uart",
            description="uart",
            device_class="uart",
            transport="ch347",
            vid=0x1A86,
            max_baudrate=9_000_000,
        ),
        serial_port="/dev/ttyUSB9",
        usb_location="1-2:1.0",
        pid=0x55DB,
    )
    assert usb.lock_id == tty.lock_id
    assert usb.endpoint_matches(usb)
    assert not usb.endpoint_matches(tty)
    assert tty.endpoint_matches(tty)
    assert not tty.endpoint_matches(usb)


def test_openocd_location_filters_bus_address_fallback() -> None:
    from waveshare_bench_mcp.server import _openocd_location

    reliable = ch347()
    assert _openocd_location(reliable) == "1-2"
    fallback = ch347()
    fallback.usb_location_reliable = False
    assert _openocd_location(fallback) is None


def test_openocd_preserves_configured_topology_in_live_arguments() -> None:
    adapter = ch347("ch347_jtag", pid=0x55DD, mode="M3")
    adapter.spec = replace(adapter.spec, serial_number=adapter.serial_number, usb_location="1-2")
    arguments = server._openocd_arguments(adapter, speed_khz=1000, transport="swd", target_cfg=None)
    assert arguments["serial_number"] == adapter.serial_number
    assert arguments["usb_location"] == "1-2"

    adapter.usb_location = "123-12.12.12.12.12"
    adapter.spec = replace(adapter.spec, usb_location=adapter.usb_location)
    with pytest.raises(AdapterIdentityError, match="topology"):
        server._openocd_arguments(adapter, speed_khz=1000, transport="swd", target_cfg=None)


async def test_jtag_rejects_empty_target_profile_before_discovery(read_only_context, monkeypatch) -> None:
    def unexpected():
        pytest.fail("blank target profile must not reach USB discovery")

    monkeypatch.setattr(read_only_context, "detected", unexpected)
    app = server.build_server(context=read_only_context)
    with pytest.raises(ToolError, match="tool_input_error:.*target_cfg"):
        await app.call_tool("jtag_probe_and_dump", {"target_cfg": ""})


async def test_jtag_probe_distinguishes_absent_identity_from_detachment(read_only_context, monkeypatch) -> None:
    adapter = ch347("ch347_jtag", pid=0x55DD, mode="M3")
    adapter.serial_number = None
    adapter.usb_location = None
    read_only_context.detected_override = DetectedDevices([adapter], spi_pids=(), jtag_pids=(0x55DD,))

    def unexpected(*args, **kwargs):
        pytest.fail("unidentifiable adapter must not reach the backend")

    monkeypatch.setattr(server.openocd_reader, "run_openocd", unexpected)
    app = server.build_server(context=read_only_context)
    with pytest.raises(ToolError, match="adapter_identity:.*no USB attachment identity"):
        await app.call_tool("jtag_probe_and_dump", {})
