from __future__ import annotations

import hashlib
from dataclasses import replace
from pathlib import Path

import pytest

from waveshare_bench_mcp.drivers.flashrom_reader import dump_verified, parse_chips, probe
from waveshare_bench_mcp.errors import (
    AdapterIdentityError,
    AdapterPermissionError,
    IndeterminateHardwareError,
    TargetIdentityMismatchError,
    VerificationError,
)
from waveshare_bench_mcp.runner import RunResult
from waveshare_bench_mcp.safety import ensure_workspace

from .conftest import all_caps_policy, ch347, make_settings, spi_census

CHIP_SIZE = 1024
CHIP_PROBE = 'Found Winbond flash chip "CHIP" (1 kB, SPI) on ch347_spi.'
ALIAS_PROBE = CHIP_PROBE.replace('"CHIP"', '"ALIAS"')
AMBIGUOUS_PROBE = (
    f"{CHIP_PROBE}\n{ALIAS_PROBE}\n"
    'Multiple flash chip definitions match the detected chip(s): "CHIP", "ALIAS"\n'
    "Please specify which chip definition to use with the -c <chipname> option."
)
FIRMWARE = b"firmware" + b"\xff" * (CHIP_SIZE - 8)


@pytest.fixture
def acquire(tmp_path):
    settings = make_settings(tmp_path, all_caps_policy())
    ensure_workspace(settings)
    detected = spi_census()

    def run(output, chip_name=None):
        return dump_verified(
            settings=settings, audit_id="test-audit-id", output=output,
            detected=detected, guard=lambda: None, spispeed="1.875M",
            chip_name=chip_name,
        )

    return run


def rr(argv, code: int = 0, out: str = "", err: str = "", *, timed_out=False) -> RunResult:
    return RunResult(tuple(argv), code, out, err, timed_out, 0.01)


def test_parse_flashrom_chips() -> None:
    output = (
        'Found Winbond flash chip "W25Q128.V" (16384 kB, SPI) on ch347_spi.\n'
        'Found GigaDevice flash chip "GD25Q64(B)" (8192 kB, SPI) on ch347_spi.\n'
    )
    chips = parse_chips(output)
    assert [(chip.vendor, chip.model, chip.size_kb) for chip in chips] == [
        ("Winbond", "W25Q128.V", 16384),
        ("GigaDevice", "GD25Q64(B)", 8192),
    ]


def test_parse_flashrom_chips_accepts_supported_limits() -> None:
    line = CHIP_PROBE.replace("1 kB", "262144 kB")
    report = (line + "\n") * 32
    assert [chip.size_kb for chip in parse_chips(report, report)] == [262144] * 64


@pytest.mark.parametrize("size", ["0", "262145", "9" * 400, "-1", "+1", "1.0", "١", "unknown"])
def test_parse_flashrom_chips_rejects_invalid_geometry_even_with_a_valid_candidate(size) -> None:
    invalid_line = ALIAS_PROBE.replace("1 kB", f"{size} kB")
    with pytest.raises(VerificationError, match="chip size"):
        parse_chips(CHIP_PROBE, invalid_line)


def test_diagnostic_probe_reports_ordinary_flashrom_ambiguity(monkeypatch) -> None:
    def fake_run(argv, **kwargs):
        assert argv == ["flashrom", "-p", "ch347_spi:spispeed=1.875M", "--flash-name"]
        return rr(argv, code=1, out=AMBIGUOUS_PROBE)

    monkeypatch.setattr("waveshare_bench_mcp.runner.run", fake_run)
    result = probe(spispeed="1.875M", detected=spi_census(), guard=lambda: None)
    assert [chip.model for chip in result.detected_chips] == ["CHIP", "ALIAS"]


@pytest.mark.parametrize(
    ("code", "report", "err", "timed_out", "error", "message"),
    [
        (1, CHIP_PROBE, "Error: probing failed.", False, VerificationError, "probing failed"),
        (1, f"{CHIP_PROBE}\n{ALIAS_PROBE}", "multiple", False, VerificationError, "probe failed"),
        (
            1, AMBIGUOUS_PROBE.replace('", "ALIAS"\n', '", "OTHER"\n'), "", False,
            VerificationError, "probe failed",
        ),
        (1, AMBIGUOUS_PROBE.rsplit("\n", 1)[0], "", False, VerificationError, "probe failed"),
        (
            1, AMBIGUOUS_PROBE.replace("\nPlease specify", "\nUnrelated output\nPlease specify"),
            "", False, VerificationError, "probe failed",
        ),
        (
            1, AMBIGUOUS_PROBE.replace('"ALIAS"', '"CHIP"'), "", False,
            VerificationError, "probe failed",
        ),
        (1, AMBIGUOUS_PROBE, "Error: probing failed.", False, VerificationError, "probe failed"),
        (1, AMBIGUOUS_PROBE, "CH347 read error", False, VerificationError, "CH347 read error"),
        (2, AMBIGUOUS_PROBE, "", False, VerificationError, "probe failed"),
        (-9, AMBIGUOUS_PROBE, "", False, VerificationError, "probe failed"),
        (1, AMBIGUOUS_PROBE, "", True, VerificationError, "timed out"),
        (1, AMBIGUOUS_PROBE, "LIBUSB_ERROR_ACCESS", False, AdapterPermissionError, "udev"),
    ],
)
def test_diagnostic_probe_rejects_failed_probe_with_found_lines(
    monkeypatch, code, report, err, timed_out, error, message,
) -> None:
    monkeypatch.setattr(
        "waveshare_bench_mcp.runner.run",
        lambda argv, **kw: rr(argv, code, report, err, timed_out=timed_out),
    )
    with pytest.raises(error, match=message):
        probe(spispeed="1.875M", detected=spi_census(), guard=lambda: None)


def test_filtered_diagnostic_probe_does_not_report_ordinary_ambiguity(monkeypatch) -> None:
    def fake_run(argv, **kwargs):
        assert argv[-3:] == ["-c", "CHIP", "--flash-name"]
        return rr(argv, code=1, out=AMBIGUOUS_PROBE)

    monkeypatch.setattr("waveshare_bench_mcp.runner.run", fake_run)
    with pytest.raises(VerificationError, match="probe failed"):
        probe(spispeed="1.875M", detected=spi_census(), guard=lambda: None, chip_name="CHIP")


@pytest.mark.parametrize(
    ("chip_name", "code", "report", "error", "message"),
    [
        (None, 1, CHIP_PROBE, VerificationError, "probe failed"),
        ("CHIP", 1, CHIP_PROBE, VerificationError, "probe failed"),
        (None, 1, AMBIGUOUS_PROBE, TargetIdentityMismatchError, "pass a chip_name"),
        ("CHIP", 1, AMBIGUOUS_PROBE, VerificationError, "probe failed"),
        ("CHIP", 0, f"{CHIP_PROBE}\n{CHIP_PROBE}", TargetIdentityMismatchError, "unique"),
        ("CHIP", 0, f"{CHIP_PROBE}\n{ALIAS_PROBE}", TargetIdentityMismatchError, "unique"),
        ("CHIP", 0, ALIAS_PROBE, TargetIdentityMismatchError, "not among"),
        ("CHIP", 0, f"Not {CHIP_PROBE}", TargetIdentityMismatchError, "not among"),
        (None, 0, CHIP_PROBE.replace("1 kB", f"{'9' * 400} kB"), VerificationError, "supported range"),
        ("CHIP", 0, (CHIP_PROBE + "\n") * 65, VerificationError, "too many Found lines"),
        (
            "CHIP", 0, f"{CHIP_PROBE}\nMultiple flash chip definitions match.",
            TargetIdentityMismatchError, "exactly one definition",
        ),
    ],
)
def test_acquire_refuses_an_unusable_probe_before_read(
    tmp_path, monkeypatch, acquire, chip_name, code, report, error, message,
) -> None:
    calls = []

    def fake_run(argv, **kwargs):
        calls.append(argv)
        assert argv[-1] == "--flash-name"
        return rr(argv, code, report)

    monkeypatch.setattr("waveshare_bench_mcp.runner.run", fake_run)
    destination = make_settings(tmp_path).dumps_dir / "firmware.bin"
    with pytest.raises(error, match=message):
        acquire(destination, chip_name=chip_name)
    selection = ["-c", chip_name] if chip_name else []
    assert calls == [["flashrom", "-p", "ch347_spi:spispeed=1.875M", *selection, "--flash-name"]]
    assert not list(destination.parent.iterdir())


def test_address_only_adapter_allows_diagnostics_but_refuses_acquisition(tmp_path, monkeypatch):
    settings = make_settings(tmp_path, all_caps_policy())
    detected = spi_census(
        replace(
            ch347(),
            usb_location=None,
            usb_location_reliable=False,
            serial_number=None,
            usb_attachment=(1, 7),
        )
    )
    calls = []

    def fake_run(argv, **kwargs):
        calls.append(argv)
        assert argv[-1] == "--flash-name"
        return rr(argv, out=CHIP_PROBE)

    monkeypatch.setattr("waveshare_bench_mcp.runner.run", fake_run)
    with pytest.raises(AdapterIdentityError):
        dump_verified(
            settings=settings,
            audit_id="test-audit-id",
            output=settings.dumps_dir / "firmware.bin",
            detected=detected,
            guard=lambda: None,
            spispeed="1.875M",
        )
    assert not calls

    diagnostic = probe(detected=detected, guard=lambda: None, spispeed="1.875M")
    assert [chip.model for chip in diagnostic.detected_chips] == ["CHIP"]
    assert len(calls) == 1


@pytest.mark.parametrize("fault", ["Could not change CS!", "CH347 write error", "CH347 read error"])
def test_acquire_refuses_exit_zero_probe_with_transport_error(
    tmp_path, monkeypatch, acquire, fault,
) -> None:
    def fake_run(argv, **kwargs):
        assert argv[-1] == "--flash-name"
        return rr(argv, out=CHIP_PROBE, err=fault)

    monkeypatch.setattr("waveshare_bench_mcp.runner.run", fake_run)
    destination = make_settings(tmp_path).dumps_dir / "firmware.bin"
    with pytest.raises(VerificationError, match=fault) as raised:
        acquire(destination)
    assert type(raised.value) is VerificationError
    assert not list(destination.parent.iterdir())


@pytest.mark.parametrize("chip_name", [None, "CHIP"])
def test_dual_read_stable_promotes_file(tmp_path, monkeypatch, acquire, chip_name) -> None:
    def fake_run(argv, **kwargs):
        if "--flash-name" in argv:
            selection = ["-c", chip_name] if chip_name else []
            assert argv == ["flashrom", "-p", "ch347_spi:spispeed=1.875M", *selection, "--flash-name"]
            return rr(argv, out=CHIP_PROBE)
        assert argv[argv.index("-c") + 1] == "CHIP"
        output = Path(argv[argv.index("-r") + 1])
        assert output == Path(f"/proc/self/fd/{kwargs['pass_fds'][0]}")
        output.write_bytes(FIRMWARE)
        return rr(argv)

    monkeypatch.setattr("waveshare_bench_mcp.runner.run", fake_run)
    destination = make_settings(tmp_path).dumps_dir / "firmware.bin"
    result = acquire(destination, chip_name=chip_name)
    assert result.verified
    assert destination.read_bytes() == FIRMWARE
    assert result.sha256 == hashlib.sha256(FIRMWARE).hexdigest()


def test_dual_read_mismatch_fails_and_cleans_up(tmp_path, monkeypatch, acquire) -> None:
    counter = {"n": 0}

    def fake_run(argv, **kwargs):
        if "--flash-name" in argv:
            return rr(argv, out=CHIP_PROBE)
        counter["n"] += 1
        output = Path(argv[argv.index("-r") + 1])
        assert output == Path(f"/proc/self/fd/{kwargs['pass_fds'][0]}")
        output.write_bytes((b"A" if counter["n"] == 1 else b"B") * CHIP_SIZE)
        return rr(argv)

    monkeypatch.setattr("waveshare_bench_mcp.runner.run", fake_run)
    destination = make_settings(tmp_path).dumps_dir / "firmware.bin"
    with pytest.raises(IndeterminateHardwareError, match="differ"):
        acquire(destination)
    assert not destination.exists()
    assert not list(destination.parent.iterdir())


def test_launched_read_failure_leaves_protection_unknown(tmp_path, monkeypatch, acquire) -> None:
    def fake_run(argv, **kwargs):
        if "--flash-name" in argv:
            return rr(argv, out=CHIP_PROBE)
        return rr(argv, code=1, err="no flash found")

    monkeypatch.setattr("waveshare_bench_mcp.runner.run", fake_run)
    with pytest.raises(IndeterminateHardwareError, match="no flash found"):
        acquire(make_settings(tmp_path).dumps_dir / "x.bin")


@pytest.mark.parametrize(
    ("report", "fatal"),
    [
        ("Could not change CS!", "Could not change CS!"),
        ("status\r\nCH347 read error\r\n", "CH347 read error"),
        ("status\rError: Programmer initialization failed.\r", "Programmer initialization failed"),
    ],
)
def test_matching_read_with_fatal_diagnostic_leaves_protection_unknown(
    tmp_path, monkeypatch, acquire, report, fatal,
):
    reads = 0

    def fake_run(argv, **kwargs):
        nonlocal reads
        if "--flash-name" in argv:
            return rr(argv, out=CHIP_PROBE)
        reads += 1
        Path(argv[argv.index("-r") + 1]).write_bytes(FIRMWARE)
        return rr(argv, err=report if reads == 2 else "Warning: test notice")

    monkeypatch.setattr("waveshare_bench_mcp.runner.run", fake_run)
    destination = make_settings(tmp_path).dumps_dir / "firmware.bin"
    with pytest.raises(IndeterminateHardwareError, match=fatal):
        acquire(destination)
    assert reads == 2
    assert not list(destination.parent.iterdir())


def test_standalone_dump_rejects_matching_but_short_reads(tmp_path, monkeypatch, acquire) -> None:
    def fake_run(argv, **kwargs):
        if "--flash-name" in argv:
            return rr(argv, out=CHIP_PROBE)
        Path(argv[argv.index("-r") + 1]).write_bytes(FIRMWARE[:-1])
        return rr(argv)

    monkeypatch.setattr("waveshare_bench_mcp.runner.run", fake_run)
    destination = make_settings(tmp_path).dumps_dir / "short.bin"
    with pytest.raises(IndeterminateHardwareError, match=r"1023 bytes.*expected 1024"):
        acquire(destination)
    assert not list(destination.parent.iterdir())


