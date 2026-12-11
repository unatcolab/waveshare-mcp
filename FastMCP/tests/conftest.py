from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path

import pytest

from waveshare_bench_mcp.audit import AuditLog
from waveshare_bench_mcp.drivers.discovery import DetectedDevice, DetectedDevices, DeviceSpec
from waveshare_bench_mcp.drivers.openocd_reader import OpenOcdRequest, QualifiedOpenOcd, _TargetScript
from waveshare_bench_mcp.safety import PinnedArtifact, stage_file
from waveshare_bench_mcp.server import BenchContext
from waveshare_bench_mcp.settings import CAPABILITIES, Settings, WritePolicy

REPO = Path(__file__).resolve().parents[1]
DEVICES = REPO / "src" / "waveshare_bench_mcp" / "devices.yaml"


def read_only_policy() -> WritePolicy:
    return WritePolicy(enabled=False, capabilities=frozenset())


def all_caps_policy() -> WritePolicy:
    return WritePolicy(enabled=True, capabilities=frozenset(CAPABILITIES))


def make_settings(tmp_path: Path, policy: WritePolicy | None = None) -> Settings:
    return Settings(
        workspace=tmp_path / "workspace",
        devices_path=DEVICES,
        policy=policy or read_only_policy(),
    )


def make_qualified_openocd(
    executable: Path, request: OpenOcdRequest, *, text: str = "", scripts: Path | None = None
) -> QualifiedOpenOcd:
    assert request.target_cfg is not None
    if scripts is None:
        scripts = executable.parent / "fixture-scripts"
        profile = scripts / request.target_cfg
        profile.parent.mkdir(parents=True, exist_ok=True)
        if not profile.exists():
            profile.touch()
    return QualifiedOpenOcd(
        executable=str(executable), config_text=text, request=request, executable_stat=executable.stat(),
        target_script=_TargetScript.capture(request.target_cfg, scripts),
    )


def ch347(alias: str = "ch347_spi", pid: int = 0x55DB, mode: str = "M1") -> DetectedDevice:
    spec = DeviceSpec(
        alias=alias,
        description="CH347 test adapter",
        device_class="ch347",
        transport="usb",
        vid=0x1A86,
        pid=pid,
        ch347_mode=mode,
    )
    return DetectedDevice(spec=spec, usb_location="1-2", serial_number="CH347-1", mode=mode)


def spi_census(adapter: DetectedDevice | None = None) -> DetectedDevices:
    return DetectedDevices([adapter if adapter is not None else ch347()], spi_pids=(0x55DB,))


def jtag_census() -> DetectedDevices:
    adapter = ch347("ch347_jtag", pid=0x55DD, mode="M3")
    return DetectedDevices([adapter], spi_pids=(), jtag_pids=(0x55DD,))


def uart(alias: str = "isolated_multibus", port: str = "/dev/ttyUSB0", max_baud: int = 921_600):
    spec = DeviceSpec(
        alias=alias,
        description="UART test adapter",
        device_class="uart",
        transport="ftdi",
        vid=0x0403,
        pid=0x6001,
        max_baudrate=max_baud,
    )
    return DetectedDevice(spec=spec, serial_port=port, usb_location="1-3")


def can(port: str = "/dev/ttyUSB1"):
    spec = DeviceSpec(
        alias="waveshare_can_a",
        description="CAN test adapter",
        device_class="can",
        transport="serial",
        vid=0x1A86,
        pid=0x7523,
        host_baudrate=2_000_000,
        usb_location="1-4",
        silent_mode_code=1,
    )
    return DetectedDevice(spec=spec, serial_port=port, usb_location="1-4")


@pytest.fixture
def settings(tmp_path: Path) -> Settings:
    return make_settings(tmp_path)


@pytest.fixture
def staged_artifact(request):
    def stage(settings: Settings, source: Path) -> tuple[PinnedArtifact, str]:
        artifact, digest = stage_file(settings, str(source), max_bytes=16 * 1024 * 1024)
        request.addfinalizer(artifact.close)
        return artifact, digest

    return stage


@pytest.fixture
def read_only_context(tmp_path: Path) -> Iterator[BenchContext]:
    settings = make_settings(tmp_path / "read_only")
    audit = AuditLog(settings)
    try:
        yield BenchContext(
            settings=settings,
            specs=[],
            audit=audit,
            detected_override=DetectedDevices([ch347(), uart(), can()], spi_pids=(0x55DB,)),
        )
    finally:
        audit.close()


@pytest.fixture
def write_context(tmp_path: Path) -> Iterator[BenchContext]:
    settings = make_settings(tmp_path / "write", all_caps_policy())
    audit = AuditLog(settings)
    try:
        yield BenchContext(
            settings=settings,
            specs=[],
            audit=audit,
            detected_override=DetectedDevices([ch347(), uart(), can()], spi_pids=(0x55DB,)),
        )
    finally:
        audit.close()
