from __future__ import annotations

import errno
import fcntl
import hashlib
import json
import os
from contextlib import ExitStack, contextmanager
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace

import pytest

from waveshare_bench_mcp import runner
from waveshare_bench_mcp.drivers import flashrom_reader, flashrom_writer
from waveshare_bench_mcp.drivers.flashrom_writer import erase_verified, write_verified
from waveshare_bench_mcp.errors import (
    AdapterIdentityError,
    AdapterPermissionError,
    DependencyMissingError,
    IndeterminateHardwareError,
    MissingVerifiedBackupError,
    TargetIdentityMismatchError,
    UnsupportedEraseStateError,
    VerificationError,
    WorkspaceViolation,
)
from waveshare_bench_mcp.models import SpiChip, SpiProbeResult
from waveshare_bench_mcp.runner import RunResult
from waveshare_bench_mcp.safety import JSON_MAX_DEPTH, PinnedArtifact, ensure_workspace, open_dump_directory
from waveshare_bench_mcp.settings import WritePolicy

from .conftest import all_caps_policy, ch347, make_settings, spi_census

CHIP_SIZE = 16 * 1024
BACKUP_DATA = b"\xaa" * CHIP_SIZE
PROGRAM_CHIP = "W25Q128.V"
PROGRAM_PROBE = f'Found Winbond flash chip "{PROGRAM_CHIP}" (16 kB, SPI) on ch347_spi.'
PROGRAM_ALIAS_PROBE = PROGRAM_PROBE.replace(PROGRAM_CHIP, "W25Q128.VV")
PROGRAM_AMBIGUITY = (
    f"{PROGRAM_PROBE}\n{PROGRAM_ALIAS_PROBE}\n"
    'Multiple flash chip definitions match the detected chip(s): "W25Q128.V", "W25Q128.VV"\n'
    "Please specify which chip definition to use with the -c <chipname> option."
)
ERASE_CHIP = "SST25VF016B"
ERASE_SIZE = 2048 * 1024
ERASE_PROBE = f'Found SST flash chip "{ERASE_CHIP}" (2048 kB, SPI) on ch347_spi.'
ERASE_BACKUP = b"\x00" * ERASE_SIZE
ERASE_BLANK = b"\xFF" * ERASE_SIZE


def probe_result(size_kb: int | None = 16) -> SpiProbeResult:
    chips = [SpiChip(vendor="Winbond", model="W25Q128.V", size_kb=size_kb)]
    return SpiProbeResult(
        detected_chips=chips,
        adapter_pid="0x55db",
        spispeed="937.5K",
        raw_stdout_tail="",
        voltage_warning="",
    )


def stage(settings, data: bytes, staged_artifact):
    ensure_workspace(settings)
    source = settings.workspace / "input.bin"
    source.write_bytes(data)
    return staged_artifact(settings, source)


def record_erase_backup(settings, *, chip_name=ERASE_CHIP):
    ensure_workspace(settings)
    backup = settings.dumps_dir / "backup.bin"
    digest = hashlib.sha256(ERASE_BACKUP).hexdigest()
    with (
        open_dump_directory(settings) as dumps,
        PinnedArtifact(dumps, "test_backup", publishable=True) as data,
        PinnedArtifact(dumps, "test_record", publishable=True) as metadata,
    ):
        Path(data.backend_path).write_bytes(ERASE_BACKUP)
        flashrom_reader.record_verified_dump(
            dumps, backup.name, sha256=digest, chip_name=chip_name, spispeed="937.5K",
            staged_dump=data, dump_stat=os.fstat(data.fd), metadata=metadata,
        )
    return backup, digest


def overwrite_in_place(path):
    before = path.stat()
    with path.open("r+b") as handle:
        handle.write(b"X")
    # Make the timestamp difference deterministic even on coarse filesystems.
    os.utime(path, ns=(before.st_atime_ns, before.st_mtime_ns - 1_000_000_000))
    after = path.stat()
    assert os.path.samestat(before, after)
    assert before.st_size == after.st_size


@pytest.mark.parametrize("change", ["replace", "overwrite"])
@pytest.mark.parametrize("artifact", ["data", "metadata"])
def test_erase_refuses_to_launch_mutation_after_verified_backup_is_replaced(
    tmp_path, monkeypatch, artifact, change,
):
    settings = make_settings(tmp_path, all_caps_policy())
    backup, digest = record_erase_backup(settings)
    replaced = backup if artifact == "data" else flashrom_reader.verification_record_path(backup)
    operations = []

    def fake_run(argv, **kwargs):
        if "--flash-name" in argv:
            return fake_probe(argv)
        assert "-r" in argv and "-E" not in argv
        operations.append("-r")
        Path(argv[argv.index("-r") + 1]).write_bytes(ERASE_BACKUP)
        if change == "overwrite":
            overwrite_in_place(replaced)
        else:
            previous = replaced.read_bytes()
            replaced.unlink()
            replaced.write_bytes(previous)  # Even identical bytes cannot substitute a different inode.
        return RunResult(tuple(argv), 0, "", "", False, 0.01)

    monkeypatch.setattr(runner, "run", fake_run)
    with pytest.raises(IndeterminateHardwareError, match="artifact .* changed"):
        erase_verified(
            settings=settings, detected=spi_census(), guard=lambda: None, chip_name=ERASE_CHIP,
            pre_erase_dump_sha256=digest, spispeed="937.5K",
        )
    assert operations == ["-r"]
    if change != "overwrite" or artifact != "data":
        assert backup.read_bytes() == ERASE_BACKUP


def fake_probe(argv, *, report=ERASE_PROBE, code=0):
    assert argv == ["flashrom", "-p", "ch347_spi:spispeed=937.5K", "--flash-name"]
    return RunResult(tuple(argv), code, report, "", False, 0.01)


mutation_failures = pytest.mark.parametrize(
    ("failure", "error", "message"),
    [
        ("mutation_timeout", IndeterminateHardwareError, "timed out"),
        ("mutation_nonzero", IndeterminateHardwareError, "exit 7.*mutation failed"),
        ("mutation_transport", IndeterminateHardwareError, "failed.*CH347 write error"),
        ("mutation_fatal", IndeterminateHardwareError, "failed.*Programmer initialization failed"),
        ("mutation_supervision", IndeterminateHardwareError, "could not be supervised"),
        ("mutation_not_launched", IndeterminateHardwareError, "preparation failed.*not installed"),
        ("mutation_exec_failed", IndeterminateHardwareError, "preparation failed.*could not exec"),
        ("read_timeout", IndeterminateHardwareError, "could not be verified.*read timeout"),
        ("read_permission", IndeterminateHardwareError, "could not be verified.*cannot access"),
        ("read_transport", IndeterminateHardwareError, "could not be verified.*CH347 read error"),
        ("read_fatal", IndeterminateHardwareError, "could not be verified.*probing failed"),
        ("read_backend_missing", IndeterminateHardwareError, "could not be verified.*not installed"),
        ("read_missing_file", IndeterminateHardwareError, "could not be verified.*contained 0 bytes"),
        ("read_short_file", IndeterminateHardwareError, "could not be verified.*expected"),
        ("read_unhashable", IndeterminateHardwareError, "could not be verified.*hash read failed"),
        ("read_hash_mismatch", IndeterminateHardwareError, "could not be verified"),
        ("read_start_mismatch", IndeterminateHardwareError, "could not be verified"),
    ],
)


def mutation_result(argv, failure):
    if failure == "mutation_timeout":
        return RunResult(tuple(argv), -9, "", "", True, 600)
    if failure == "mutation_nonzero":
        return RunResult(tuple(argv), 7, "", "mutation failed", False, 0.01)
    if failure == "mutation_transport":
        return RunResult(tuple(argv), 0, "", "CH347 write error\r\n", False, 0.01)
    if failure == "mutation_fatal":
        return RunResult(tuple(argv), 0, "Error: Programmer initialization failed.\n", "", False, 0.01)
    if failure == "mutation_supervision":
        raise runner.BackendSupervisionError("lost contact with launched process")
    if failure == "mutation_not_launched":
        raise DependencyMissingError("flashrom is not installed")
    if failure == "mutation_exec_failed":
        raise FileNotFoundError("could not exec flashrom")
    return RunResult(tuple(argv), 0, "", "", False, 0.01)


def unverified_read(argv, failure, expected):
    assert not failure.startswith("mutation_"), "read-back ran after a failed mutation"
    if failure == "read_timeout":
        return RunResult(tuple(argv), -9, "", "read timeout", True, 120)
    if failure == "read_permission":
        return RunResult(tuple(argv), 1, "", "libusb_error_access", False, 0.01)
    if failure == "read_backend_missing":
        raise DependencyMissingError("flashrom is not installed")
    if failure != "read_missing_file":
        data = expected
        if failure == "read_short_file":
            data = expected[:-1]
        elif failure == "read_hash_mismatch":
            data = expected[:-1] + b"\x00"
        elif failure == "read_start_mismatch":
            data = b"\x00" + expected[1:]
        Path(argv[argv.index("-r") + 1]).write_bytes(data)
    if failure == "read_transport":
        return RunResult(tuple(argv), 0, "", "CH347 read error", False, 0.01)
    if failure == "read_fatal":
        return RunResult(tuple(argv), 0, "", "Error: probing failed.\n", False, 0.01)
    return RunResult(tuple(argv), 0, "", "", False, 0.01)


def fail_artifact_hash(monkeypatch, filename):
    sha256 = PinnedArtifact.sha256

    def hash_file(artifact, expected_size):
        if artifact.path.name.startswith(filename):
            raise OSError("hash read failed")
        return sha256(artifact, expected_size)

    monkeypatch.setattr(PinnedArtifact, "sha256", hash_file)


def unexpected_write_artifact(*args, **kwargs):
    pytest.fail("unusable SPI geometry must be rejected before creating a write artifact")


@pytest.mark.parametrize("operation", ["program", "erase"])
def test_address_only_adapter_refuses_mutation_before_probe(
    tmp_path, monkeypatch, staged_artifact, operation,
):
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

    def unexpected_run(*args, **kwargs):
        pytest.fail("flashrom must not run without a stable adapter identity")

    monkeypatch.setattr(runner, "run", unexpected_run)
    if operation == "program":
        staged, image_sha = stage(settings, b"NEW", staged_artifact)
        with pytest.raises(AdapterIdentityError):
            write_verified(
                settings=settings,
                detected=detected,
                guard=lambda: None,
                staged_path=staged,
                source_label="input.bin",
                image_sha256=image_sha,
                chip_name=None,
                spispeed="937.5K",
            )
    else:
        with pytest.raises(AdapterIdentityError):
            erase_verified(
                settings=settings,
                detected=detected,
                guard=lambda: None,
                chip_name=ERASE_CHIP,
                pre_erase_dump_sha256=hashlib.sha256(ERASE_BACKUP).hexdigest(),
                spispeed="937.5K",
            )


@pytest.mark.parametrize(
    ("chip_name", "code", "report", "err", "error"),
    [
        (None, 1, PROGRAM_PROBE, "Error: probing failed.", VerificationError),
        (PROGRAM_CHIP, 1, PROGRAM_PROBE, "Error: probing failed.", VerificationError),
        (None, 1, PROGRAM_AMBIGUITY, "", TargetIdentityMismatchError),
        (PROGRAM_CHIP, 1, PROGRAM_AMBIGUITY, "", VerificationError),
        (PROGRAM_CHIP, 1, PROGRAM_AMBIGUITY, "Permission denied", AdapterPermissionError),
        (PROGRAM_CHIP, 0, PROGRAM_PROBE, "Could not change CS!", VerificationError),
        (None, 0, PROGRAM_PROBE, "Error: probing failed.", VerificationError),
        (PROGRAM_CHIP, 0, f"{PROGRAM_PROBE}\nError: Programmer initialization failed.", "", VerificationError),
        (None, 0, f"{PROGRAM_PROBE}\nFound {'x' * 1024}", "", VerificationError),
        (None, 0, PROGRAM_PROBE.replace("16 kB", f"{'9' * 400} kB"), "", VerificationError),
        (PROGRAM_CHIP, 0, PROGRAM_PROBE, PROGRAM_ALIAS_PROBE.replace("16 kB", "invalid"), VerificationError),
        (None, 0, (PROGRAM_PROBE + "\n") * 32, (PROGRAM_ALIAS_PROBE + "\n") * 33, VerificationError),
        (PROGRAM_CHIP, 0, f"{PROGRAM_PROBE}\n{PROGRAM_PROBE}", "", TargetIdentityMismatchError),
        (PROGRAM_CHIP, 0, f"{PROGRAM_PROBE}\n{PROGRAM_ALIAS_PROBE}", "", TargetIdentityMismatchError),
    ],
)
def test_program_refuses_an_unusable_probe_before_backup_or_write(
    tmp_path, monkeypatch, staged_artifact, chip_name, code, report, err, error,
) -> None:
    settings = make_settings(tmp_path, all_caps_policy())
    staged, image_sha = stage(settings, b"NEW", staged_artifact)
    calls = []

    def fake_run(argv, **kwargs):
        calls.append(argv)
        assert argv[-1] == "--flash-name"
        return RunResult(tuple(argv), code, report, err, False, 0.01)

    monkeypatch.setattr(runner, "run", fake_run)
    monkeypatch.setattr(flashrom_writer, "PinnedArtifact", unexpected_write_artifact)
    with pytest.raises(error) as raised:
        write_verified(
            settings=settings,
            detected=spi_census(),
            guard=lambda: None,
            staged_path=staged,
            source_label="input.bin",
            image_sha256=image_sha,
            chip_name=chip_name,
            spispeed="937.5K",
        )
    assert type(raised.value) is error
    selection = ["-c", chip_name] if chip_name else []
    assert calls == [["flashrom", "-p", "ch347_spi:spispeed=937.5K", *selection, "--flash-name"]]
    assert not list(settings.dumps_dir.iterdir())


def test_direct_program_rejects_fixture_over_16_mib_before_probe(tmp_path, monkeypatch):
    settings = make_settings(tmp_path, all_caps_policy())
    ensure_workspace(settings)
    monkeypatch.setattr(runner, "run", lambda *a, **kw: pytest.fail("oversized fixture reached flashrom"))
    with open_dump_directory(settings) as dumps, PinnedArtifact(dumps, "oversize_fixture") as staged:
        os.ftruncate(staged.fd, 16 * 1024 * 1024 + 1)
        staged.freeze()
        with pytest.raises(VerificationError, match="staged image exceeds the 16 MiB limit"):
            write_verified(
                settings=settings,
                detected=spi_census(),
                guard=lambda: None,
                staged_path=staged,
                source_label="oversized.bin",
                image_sha256="0" * 64,
                chip_name=None,
                spispeed="937.5K",
            )


def test_direct_program_rejects_wrong_digest_before_probe(tmp_path, monkeypatch, staged_artifact):
    settings = make_settings(tmp_path, all_caps_policy())
    staged, _ = stage(settings, b"NEW", staged_artifact)
    monkeypatch.setattr(flashrom_writer, "probe", lambda **kw: pytest.fail("wrong image digest reached probe"))
    with pytest.raises(WorkspaceViolation, match="image SHA-256 does not match frozen artifact"):
        write_verified(
            settings=settings,
            detected=spi_census(),
            guard=lambda: None,
            staged_path=staged,
            source_label="input.bin",
            image_sha256="0" * 64,
            chip_name=None,
            spispeed="937.5K",
        )


def test_program_checks_digest_of_bytes_copied_for_padding(tmp_path, monkeypatch, staged_artifact):
    settings = make_settings(tmp_path, all_caps_policy())
    staged, image_sha = stage(settings, b"NEW", staged_artifact)

    def probe(*args, **kwargs):
        os.fchmod(staged.fd, 0o600)
        fd = os.open(staged.backend_path, os.O_WRONLY)
        try:
            assert os.pwrite(fd, b"OLD", 0) == 3
        finally:
            os.close(fd)
        return probe_result()

    monkeypatch.setattr(flashrom_writer, "probe", probe)
    monkeypatch.setattr(runner, "run", lambda *a, **kw: pytest.fail("changed image reached backup or write"))
    with pytest.raises(VerificationError, match="image SHA-256 changed while padding"):
        write_verified(
            settings=settings,
            detected=spi_census(),
            guard=lambda: None,
            staged_path=staged,
            source_label="input.bin",
            image_sha256=image_sha,
            chip_name=None,
            spispeed="937.5K",
        )
    assert not list(settings.dumps_dir.iterdir())


@pytest.mark.parametrize("full_size", [False, True], ids=["padded", "full-size"])
def test_program_rechecks_actual_input_after_mutation_guard(tmp_path, monkeypatch, staged_artifact, full_size):
    settings = make_settings(tmp_path, all_caps_policy())
    staged, image_sha = stage(settings, b"A" * CHIP_SIZE if full_size else b"NEW", staged_artifact)
    to_program = [staged] if full_size else []
    reads = []

    class CaptureArtifact(PinnedArtifact):
        def __init__(self, directory, label, **kwargs):
            super().__init__(directory, label, **kwargs)
            if label == "spi_padded":
                to_program.append(self)

    def fake_run(argv, **kwargs):
        assert "-r" in argv, "changed input reached write"
        reads.append(argv)
        Path(argv[argv.index("-r") + 1]).write_bytes(BACKUP_DATA)
        return RunResult(tuple(argv), 0, "", "", False, 0.01)

    def guard():
        if len(reads) == 2:
            image, = to_program
            os.fchmod(image.fd, 0o600)

    monkeypatch.setattr(flashrom_writer, "PinnedArtifact", CaptureArtifact)
    monkeypatch.setattr(flashrom_writer, "probe", lambda **kw: probe_result())
    monkeypatch.setattr(runner, "run", fake_run)
    with pytest.raises(IndeterminateHardwareError, match="changed since freezing.*Write-protection state is unknown"):
        write_verified(
            settings=settings,
            detected=spi_census(),
            guard=guard,
            staged_path=staged,
            source_label="input.bin",
            image_sha256=image_sha,
            chip_name=None,
            spispeed="937.5K",
        )
    assert len(reads) == 2


@pytest.mark.parametrize("chip_name", [None, PROGRAM_CHIP])
@pytest.mark.parametrize("full_size", [False, True])
def test_program_uses_w_only_and_reads_back(tmp_path, monkeypatch, staged_artifact, full_size, chip_name) -> None:
    settings = make_settings(tmp_path, WritePolicy(enabled=True, capabilities=frozenset({"spi_program"})))
    chip_size = 256 * 1024
    backup_data = b"\xaa" * chip_size
    image = b"NEWFIRMWARE" * 6144
    expected = image.ljust(chip_size, b"\xff")
    if full_size:
        image = expected
    staged, image_sha = stage(settings, image, staged_artifact)
    staged.path.write_bytes(b"replacement image")
    argv_seen: list[list[str]] = []
    write_sizes: list[int] = []

    def fake_run(argv, **kwargs):
        argv_seen.append(list(argv))
        if "--flash-name" in argv:
            report = PROGRAM_PROBE.replace("16 kB", f"{chip_size // 1024} kB")
            return RunResult(tuple(argv), 0, report, "", False, 0.01)
        if "-w" in argv:
            image_path = Path(argv[argv.index("-w") + 1])
            assert image_path == Path(f"/proc/self/fd/{kwargs['pass_fds'][0]}")
            assert len(kwargs["pass_fds"]) == 1
            fd = kwargs["pass_fds"][0]
            assert (fd == staged.fd) is full_size
            assert os.fstat(fd).st_nlink == 0
            assert os.fstat(fd).st_mode & 0o7777 == 0o400
            assert fcntl.fcntl(fd, fcntl.F_GETFL) & os.O_ACCMODE == os.O_RDONLY
            assert image_path.read_bytes() == expected
            write_sizes.append(image_path.stat().st_size)
            paths = list(settings.dumps_dir.glob("pre_write_*.bin"))
            assert len(paths) == 1 and paths[0].read_bytes() == backup_data
            assert flashrom_reader.verification_record_path(paths[0]).is_file()
        if "-r" in argv:
            assert kwargs["pass_fds"] == (int(argv[argv.index("-r") + 1].rsplit("/", 1)[-1]),)
            Path(argv[argv.index("-r") + 1]).write_bytes(
                expected if write_sizes else backup_data
            )
        return RunResult(tuple(argv), 0, "", "", False, 0.01)

    monkeypatch.setattr("waveshare_bench_mcp.runner.run", fake_run)
    fail_artifact_hash(monkeypatch, ".image_" if full_size else ".spi_padded_")
    result = write_verified(
        settings=settings,
        detected=spi_census(),
        guard=lambda: None,
        staged_path=staged,
        source_label="input.bin",
        image_sha256=image_sha,
        chip_name=chip_name,
        spispeed="937.5K",
    )
    assert result.verified
    assert result.image_sha256 == image_sha
    assert result.readback_sha256 == hashlib.sha256(expected).hexdigest()
    probe_argv, first_read, second_read, write_argv, readback_argv = argv_seen
    selection = ["-c", chip_name] if chip_name else []
    assert probe_argv == ["flashrom", "-p", "ch347_spi:spispeed=937.5K", *selection, "--flash-name"]
    assert all("-r" in args for args in (first_read, second_read, readback_argv))
    assert "-w" in write_argv
    assert "-v" not in write_argv
    assert "-n" not in write_argv
    assert "-N" not in write_argv
    assert "-f" not in write_argv
    assert "-c" in write_argv
    staged_arg = Path(write_argv[write_argv.index("-w") + 1])
    assert staged_arg.parent == Path("/proc/self/fd")
    assert "input.bin" not in staged_arg.name
    assert write_sizes == [chip_size]
    backup = Path(result.backup_path)
    assert backup.read_bytes() == backup_data
    record = json.loads(flashrom_reader.verification_record_path(backup).read_text())
    assert record["size_bytes"] == chip_size
    assert record["sha256"] == result.backup_sha256
    assert staged.path.read_bytes() == b"replacement image"


@mutation_failures
def test_program_reports_phase_specific_failures(
    tmp_path, monkeypatch, failure, error, message, staged_artifact,
) -> None:
    settings = make_settings(tmp_path, all_caps_policy())
    staged, image_sha = stage(settings, b"NEW", staged_artifact)
    wrote = False
    monkeypatch.setattr(flashrom_writer, "probe", lambda **kwargs: probe_result())
    if failure == "read_unhashable":
        fail_artifact_hash(monkeypatch, ".spi_readback_")

    def fake_run(argv, **kwargs):
        nonlocal wrote
        if "-w" in argv:
            wrote = True
            return mutation_result(argv, failure)
        assert "-r" in argv
        if wrote:
            return unverified_read(argv, failure, b"NEW" + b"\xFF" * (CHIP_SIZE - 3))
        Path(argv[argv.index("-r") + 1]).write_bytes(BACKUP_DATA)
        return RunResult(tuple(argv), 0, "", "", False, 0.01)

    monkeypatch.setattr("waveshare_bench_mcp.runner.run", fake_run)
    with pytest.raises(error, match=message) as raised:
        write_verified(
            settings=settings,
            detected=spi_census(),
            guard=lambda: None,
            staged_path=staged,
            source_label="input.bin",
            image_sha256=image_sha,
            chip_name=None,
            spispeed="937.5K",
        )
    assert type(raised.value) is error
    if failure.endswith("_mismatch"):
        assert "full programmed image" in str(raised.value)
    backup, = settings.dumps_dir.glob("pre_write_*.bin")
    assert backup.read_bytes() == BACKUP_DATA
    assert flashrom_reader.verification_record_path(backup).is_file()


@pytest.mark.parametrize(
    ("issue", "error", "message"),
    [
        ("short", IndeterminateHardwareError, "expected 16384"),
        ("inconsistent", IndeterminateHardwareError, "reads differ"),
        ("unknown_size", VerificationError, "chip size is unknown"),
        ("oversized_chip", VerificationError, "supported range"),
        ("exec_failed", FileNotFoundError, "could not exec"),
    ],
)
def test_program_refuses_unverified_backup_before_mutation(
    tmp_path, monkeypatch, issue, error, message, staged_artifact,
) -> None:
    settings = make_settings(tmp_path, all_caps_policy())
    staged, image_sha = stage(settings, b"NEW", staged_artifact)
    size_kb = {"unknown_size": None, "oversized_chip": 262145}.get(issue, 16)
    monkeypatch.setattr(flashrom_writer, "probe", lambda **kwargs: probe_result(size_kb))
    if issue in {"unknown_size", "oversized_chip"}:
        monkeypatch.setattr(flashrom_writer, "PinnedArtifact", unexpected_write_artifact)
    reads = 0

    def fake_run(argv, **kwargs):
        nonlocal reads
        assert "-r" in argv
        reads += 1
        if issue == "exec_failed":
            raise FileNotFoundError("could not exec flashrom")
        data = BACKUP_DATA[:-1] if issue == "short" else bytes([reads]) * CHIP_SIZE
        Path(argv[argv.index("-r") + 1]).write_bytes(data)
        return RunResult(tuple(argv), 0, "", "", False, 0.01)

    monkeypatch.setattr("waveshare_bench_mcp.runner.run", fake_run)
    with pytest.raises(error, match=message) as raised:
        write_verified(
            settings=settings,
            detected=spi_census(),
            guard=lambda: None,
            staged_path=staged,
            source_label="input.bin",
            image_sha256=image_sha,
            chip_name=None,
            spispeed="937.5K",
        )
    assert type(raised.value) is error
    assert not list(settings.dumps_dir.iterdir())


def test_erase_checks_fresh_backup_before_mutation_and_reads_entire_blank_array(tmp_path, monkeypatch):
    settings = make_settings(tmp_path, WritePolicy(enabled=True, capabilities=frozenset({"spi_erase"})))
    backup, digest = record_erase_backup(settings)
    operations = []
    fresh_fd_path = None
    fresh_target = None

    def fake_run(argv, **kwargs):
        nonlocal fresh_fd_path, fresh_target
        if "--flash-name" in argv:
            operations.append("--flash-name")
            return fake_probe(argv)
        operation = argv[5]
        operations.append(operation)
        assert argv[3:5] == ["-c", ERASE_CHIP]
        if operation == "-E":
            assert len(argv) == 6
            assert fresh_fd_path is not None
            # The FD number may be reused by the blank-read artifact, but the
            # first full image must no longer occupy scratch space on disk.
            assert not fresh_fd_path.exists() or os.readlink(fresh_fd_path) != fresh_target
        else:
            assert operation == "-r"
            output = Path(argv[6])
            if "-E" not in operations:
                fresh_fd_path = output
                fresh_target = os.readlink(output)
                output.write_bytes(ERASE_BACKUP)
            else:
                output.write_bytes(ERASE_BLANK)
        return RunResult(tuple(argv), 0, "", "", False, 0.01)

    monkeypatch.setattr(runner, "run", fake_run)
    result = erase_verified(
        settings=settings,
        detected=spi_census(),
        guard=lambda: operations.append("guard"),
        chip_name=ERASE_CHIP,
        pre_erase_dump_sha256=digest,
        spispeed="937.5K",
    )
    assert result.erased and result.blank_verified
    assert Path(result.backup_path) == backup
    assert backup.read_bytes() == ERASE_BACKUP
    assert operations == ["guard", "--flash-name", "guard", "-r", "guard", "-E", "guard", "-r"]


def test_erase_does_not_use_matching_fresh_read_with_fatal_diagnostic(tmp_path, monkeypatch):
    settings = make_settings(tmp_path, all_caps_policy())
    backup, digest = record_erase_backup(settings)
    operations = []

    def fake_run(argv, **kwargs):
        operation = "--flash-name" if "--flash-name" in argv else argv[5]
        operations.append(operation)
        if operation == "--flash-name":
            return fake_probe(argv)
        assert operation == "-r"
        Path(argv[6]).write_bytes(ERASE_BACKUP)
        return RunResult(tuple(argv), 0, "Error: probing failed.\n", "", False, 0.01)

    monkeypatch.setattr(runner, "run", fake_run)
    with pytest.raises(IndeterminateHardwareError, match=r"probing failed.*Write-protection state is unknown"):
        erase_verified(
            settings=settings,
            detected=spi_census(),
            guard=lambda: None,
            chip_name=ERASE_CHIP,
            pre_erase_dump_sha256=digest,
            spispeed="937.5K",
        )
    assert operations == ["--flash-name", "-r"]
    assert backup.read_bytes() == ERASE_BACKUP


@mutation_failures
def test_erase_reports_phase_specific_failures(tmp_path, monkeypatch, failure, error, message):
    settings = make_settings(tmp_path, all_caps_policy())
    backup, digest = record_erase_backup(settings)
    mutated = False
    if failure == "read_unhashable":
        fail_artifact_hash(monkeypatch, ".spi_blank_")

    def fake_run(argv, **kwargs):
        nonlocal mutated
        if "--flash-name" in argv:
            return fake_probe(argv)
        if "-E" in argv:
            mutated = True
            return mutation_result(argv, failure)
        assert "-r" in argv
        if mutated:
            return unverified_read(argv, failure, ERASE_BLANK)
        Path(argv[argv.index("-r") + 1]).write_bytes(ERASE_BACKUP)
        return RunResult(tuple(argv), 0, "", "", False, 0.01)

    monkeypatch.setattr(runner, "run", fake_run)
    with pytest.raises(error, match=message) as raised:
        erase_verified(
            settings=settings,
            detected=spi_census(),
            guard=lambda: None,
            chip_name=ERASE_CHIP,
            pre_erase_dump_sha256=digest,
            spispeed="937.5K",
        )
    assert type(raised.value) is error
    if failure.endswith("_mismatch"):
        assert "blank check failed" in str(raised.value)
    assert mutated
    assert backup.read_bytes() == ERASE_BACKUP


@pytest.mark.parametrize("artifact", ["data", "metadata"])
def test_erase_rejects_backup_changed_during_validation(tmp_path, monkeypatch, artifact):
    settings = make_settings(tmp_path, all_caps_policy())
    backup, digest = record_erase_backup(settings)
    changed = backup if artifact == "data" else flashrom_reader.verification_record_path(backup)
    bounded_dump_sha256 = flashrom_writer.bounded_file_sha256

    def mutate_after_hash(handle, expected_size):
        result = bounded_dump_sha256(handle, expected_size)
        overwrite_in_place(changed)
        return result

    monkeypatch.setattr(flashrom_writer, "bounded_file_sha256", mutate_after_hash)
    monkeypatch.setattr(runner, "run", lambda argv, **kwargs: fake_probe(argv))
    with pytest.raises(MissingVerifiedBackupError, match="no server-recorded verified dump matches"):
        erase_verified(
            settings=settings,
            detected=spi_census(),
            guard=lambda: None,
            chip_name=ERASE_CHIP,
            pre_erase_dump_sha256=digest,
            spispeed="937.5K",
        )


@pytest.mark.parametrize("resize_by", [-1, 4096], ids=["truncated", "grown"])
def test_erase_rejects_backup_resized_before_hash(tmp_path, monkeypatch, resize_by):
    settings = make_settings(tmp_path, all_caps_policy())
    backup, digest = record_erase_backup(settings)
    bounded_dump_sha256 = flashrom_writer.bounded_file_sha256

    def resize_and_hash(handle, expected_size):
        with backup.open("r+b") as other:
            other.truncate(expected_size + resize_by)
        assert bounded_dump_sha256(handle, expected_size) is None
        assert handle.tell() == expected_size + min(resize_by, 1)
        return None

    monkeypatch.setattr(flashrom_writer, "bounded_file_sha256", resize_and_hash)
    monkeypatch.setattr(runner, "run", lambda argv, **kwargs: fake_probe(argv))
    with pytest.raises(MissingVerifiedBackupError, match="no server-recorded verified dump matches"):
        erase_verified(
            settings=settings,
            detected=spi_census(),
            guard=lambda: None,
            chip_name=ERASE_CHIP,
            pre_erase_dump_sha256=digest,
            spispeed="937.5K",
        )


def test_erase_rejects_invalid_digest_before_probe(tmp_path, monkeypatch):
    def unexpected_run(*args, **kwargs):
        pytest.fail("flashrom must not run with an invalid backup digest")

    monkeypatch.setattr(runner, "run", unexpected_run)
    with pytest.raises(MissingVerifiedBackupError, match="64 lowercase hex"):
        erase_verified(
            settings=make_settings(tmp_path, all_caps_policy()),
            detected=spi_census(),
            guard=lambda: None,
            chip_name=ERASE_CHIP,
            pre_erase_dump_sha256="A" * 64,
            spispeed="937.5K",
        )


@pytest.mark.parametrize("issue", ["missing", "wrong_model", "modified"])
def test_erase_requires_verified_backup_for_exact_chip(tmp_path, monkeypatch, issue):
    settings = make_settings(tmp_path, all_caps_policy())
    digest = hashlib.sha256(ERASE_BACKUP).hexdigest()
    if issue != "missing":
        chip_name = ERASE_CHIP if issue == "modified" else "SST25VF016B-alias"
        backup, _ = record_erase_backup(settings, chip_name=chip_name)
        if issue == "modified":
            backup.write_bytes(ERASE_BLANK)
    monkeypatch.setattr(runner, "run", lambda argv, **kwargs: fake_probe(argv))
    with pytest.raises(MissingVerifiedBackupError):
        erase_verified(
            settings=settings,
            detected=spi_census(),
            guard=lambda: None,
            chip_name=ERASE_CHIP,
            pre_erase_dump_sha256=digest,
            spispeed="937.5K",
        )


@pytest.mark.parametrize("entry", ["dump", "sidecar"])
@pytest.mark.parametrize("issue", ["hardlink", "nonprivate-mode"])
def test_erase_rejects_nonprivate_published_backup(tmp_path, monkeypatch, entry, issue):
    settings = make_settings(tmp_path, all_caps_policy())
    dump, digest = record_erase_backup(settings)
    sidecar = flashrom_reader.verification_record_path(dump)
    contents = {evidence: evidence.read_bytes() for evidence in (dump, sidecar)}
    path = dump if entry == "dump" else sidecar
    original = path.stat()
    outside = tmp_path / "outside-dumps"
    if issue == "hardlink":
        os.link(path, outside)
    else:
        path.chmod(0o644)

    def unexpected_use(*args, **kwargs):
        pytest.fail(f"nonprivate {entry} was parsed or hashed")

    validate = "bounded_file_sha256" if entry == "dump" else "decode_strict_json"
    monkeypatch.setattr(flashrom_writer, validate, unexpected_use)
    monkeypatch.setattr(runner, "run", lambda argv, **kwargs: fake_probe(argv))
    with pytest.raises(MissingVerifiedBackupError, match="no server-recorded verified dump matches"):
        erase_verified(
            settings=settings,
            detected=spi_census(),
            guard=lambda: None,
            chip_name=ERASE_CHIP,
            pre_erase_dump_sha256=digest,
            spispeed="937.5K",
        )

    assert {evidence: evidence.read_bytes() for evidence in contents} == contents
    current = path.stat()
    assert os.path.samestat(original, current)
    if issue == "hardlink":
        assert current.st_nlink == 2
        assert os.path.samestat(current, outside.stat())
        assert outside.read_bytes() == contents[path]
    else:
        assert current.st_nlink == 1
        assert current.st_mode & 0o7777 == 0o644


def test_find_backup_stops_scanning_after_a_verified_pair(tmp_path, monkeypatch):
    settings = make_settings(tmp_path, all_caps_policy())
    dump, digest = record_erase_backup(settings)
    sidecar = flashrom_reader.verification_record_path(dump)
    evidence_fds = {}
    open_regular = flashrom_writer.open_regular_file_fd
    scan_closed = False

    def entries():
        yield SimpleNamespace(name=sidecar.name)
        raise OSError(errno.EIO, "cannot read later directory entry")

    with open_dump_directory(settings) as dumps:
        @contextmanager
        def scan(directory_fd):
            nonlocal scan_closed
            assert directory_fd == dumps.fd
            try:
                yield entries()
            finally:
                scan_closed = True

        def track_open(name, *, dir_fd):
            assert dir_fd == dumps.fd
            fd = open_regular(name, dir_fd=dir_fd)
            evidence_fds[name] = fd
            return fd

        monkeypatch.setattr(flashrom_writer.os, "scandir", scan)
        monkeypatch.setattr(flashrom_writer, "open_regular_file_fd", track_open)
        with ExitStack() as lifetime:
            receipt = flashrom_writer._find_backup(dumps, digest, ERASE_CHIP, ERASE_SIZE, lifetime)
            assert receipt.path == dump
            assert scan_closed
            assert evidence_fds.keys() == {dump.name, sidecar.name}
            for name, fd in evidence_fds.items():
                assert os.path.samestat(os.fstat(fd), dumps.stat_entry(name))
        for fd in evidence_fds.values():
            with pytest.raises(OSError) as raised:
                os.fstat(fd)
            assert raised.value.errno == errno.EBADF


@pytest.mark.parametrize("entry", ["dump", "sidecar"])
def test_erase_does_not_open_nonregular_backup_entries_for_data(tmp_path, monkeypatch, entry):
    settings = make_settings(tmp_path, all_caps_policy())
    dump, digest = record_erase_backup(settings)
    path = dump if entry == "dump" else flashrom_reader.verification_record_path(dump)
    path.unlink()
    os.mkfifo(path)
    fifo_stat = path.stat()
    open_fd = os.open

    def reject_data_open(name, flags, *args, **kwargs):
        if name == path.name:
            assert flags & os.O_PATH, "opened the FIFO for data before checking its type"
        if isinstance(name, str) and name.startswith("/proc/self/fd/"):
            pinned = os.fstat(int(name.rsplit("/", 1)[-1]))
            assert not os.path.samestat(fifo_stat, pinned), "reopened a pinned FIFO for data"
        return open_fd(name, flags, *args, **kwargs)

    def probe_only(argv, **kwargs):
        assert argv[-1] == "--flash-name", "unverified backup allowed hardware read or erase"
        return fake_probe(argv)

    monkeypatch.setattr(os, "open", reject_data_open)
    monkeypatch.setattr(runner, "run", probe_only)
    with pytest.raises(MissingVerifiedBackupError):
        erase_verified(
            settings=settings,
            detected=spi_census(),
            guard=lambda: None,
            chip_name=ERASE_CHIP,
            pre_erase_dump_sha256=digest,
            spispeed="937.5K",
        )


@pytest.mark.parametrize(
    ("original", "replacement"),
    [
        ('"sha256": ', '"sha256": "wrong", "sha256": '),
        ('"size_bytes": ', '"size_bytes": 1, "size_bytes": '),
        (f'"size_bytes": {ERASE_SIZE}', f'"size_bytes": {ERASE_SIZE}.0'),
        ('"tool": ', '"extra": NaN, "tool": '),
        ('"tool": ', '"extra": 1e1000, "tool": '),
        ('"tool": ', '"extra": ' + "[" * JSON_MAX_DEPTH + "null" + "]" * JSON_MAX_DEPTH + ', "tool": '),
    ],
    ids=["duplicate-digest", "duplicate-size", "float-size", "nan", "float-overflow", "over-depth"],
)
def test_erase_rejects_invalid_backup_json(tmp_path, monkeypatch, original, replacement):
    settings = make_settings(tmp_path, all_caps_policy())
    backup, digest = record_erase_backup(settings)
    sidecar = flashrom_reader.verification_record_path(backup)
    record = sidecar.read_text(encoding="utf-8")
    sidecar.write_text(record.replace(original, replacement, 1), encoding="utf-8")
    monkeypatch.setattr(runner, "run", lambda argv, **kwargs: fake_probe(argv))
    with pytest.raises(MissingVerifiedBackupError, match="no server-recorded verified dump matches"):
        erase_verified(
            settings=settings,
            detected=spi_census(),
            guard=lambda: None,
            chip_name=ERASE_CHIP,
            pre_erase_dump_sha256=digest,
            spispeed="937.5K",
        )


@pytest.mark.parametrize("component", ["dumps_dir", "workspace"])
def test_erase_rejects_verified_backup_outside_replaced_directory(tmp_path, monkeypatch, component):
    settings = make_settings(tmp_path, all_caps_policy())
    ensure_workspace(settings)
    outside = make_settings(tmp_path / "outside")
    _, digest = record_erase_backup(outside)
    replaced = getattr(settings, component)
    replaced.rename(replaced.with_name(f"{replaced.name}.original"))
    replaced.symlink_to(getattr(outside, component), target_is_directory=True)
    calls = []

    def fake_run(argv, **kwargs):
        calls.append(argv)
        return fake_probe(argv)

    monkeypatch.setattr(runner, "run", fake_run)
    with pytest.raises(MissingVerifiedBackupError):
        erase_verified(
            settings=settings,
            detected=spi_census(),
            guard=lambda: None,
            chip_name=ERASE_CHIP,
            pre_erase_dump_sha256=digest,
            spispeed="937.5K",
        )
    assert [argv[-1] for argv in calls] == ["--flash-name"]


@pytest.mark.parametrize(("issue", "error", "message"), [
    ("mismatch", IndeterminateHardwareError, "do not match"),
    ("short", IndeterminateHardwareError, "expected 2097152"),
    ("timeout", IndeterminateHardwareError, "read timeout"),
    ("exec_failed", FileNotFoundError, "could not exec"),
])
def test_erase_refuses_unverified_fresh_read_before_mutation(tmp_path, monkeypatch, issue, error, message):
    settings = make_settings(tmp_path, all_caps_policy())
    _, digest = record_erase_backup(settings)

    def fake_run(argv, **kwargs):
        if "--flash-name" in argv:
            return fake_probe(argv)
        assert "-r" in argv and "-E" not in argv
        if issue == "exec_failed":
            raise FileNotFoundError("could not exec flashrom")
        if issue == "timeout":
            return RunResult(tuple(argv), -9, "", "read timeout", True, 120)
        data = ERASE_BACKUP[:-1] if issue == "short" else ERASE_BLANK
        Path(argv[argv.index("-r") + 1]).write_bytes(data)
        return RunResult(tuple(argv), 0, "", "", False, 0.01)

    monkeypatch.setattr(runner, "run", fake_run)
    with pytest.raises(error, match=message) as raised:
        erase_verified(
            settings=settings,
            detected=spi_census(),
            guard=lambda: None,
            chip_name=ERASE_CHIP,
            pre_erase_dump_sha256=digest,
            spispeed="937.5K",
        )
    assert type(raised.value) is error


@pytest.mark.parametrize(("chip_name", "report", "code", "error"), [
    # A plausible name and identical geometry cannot override the vendor/part boundary.
    (ERASE_CHIP, ERASE_PROBE.replace("Found SST ", "Found Other "), 0, UnsupportedEraseStateError),
    ("UnknownSPI", ERASE_PROBE.replace(ERASE_CHIP, "UnknownSPI"), 0, UnsupportedEraseStateError),
    ("W25Q128.V", 'Found Winbond flash chip "W25Q128.V" (16384 kB, SPI) on ch347_spi.', 0, UnsupportedEraseStateError),
    (ERASE_CHIP, ERASE_PROBE.replace("2048 kB", "16384 kB"), 0, UnsupportedEraseStateError),
    (ERASE_CHIP, ERASE_PROBE.replace("2048 kB", "0 kB"), 0, VerificationError),
    (ERASE_CHIP, ERASE_PROBE.replace("2048 kB", "262145 kB"), 0, VerificationError),
    (ERASE_CHIP, ERASE_PROBE.replace("2048 kB", "unknown size"), 0, VerificationError),
    (ERASE_CHIP, (ERASE_PROBE + "\n") * 65, 0, VerificationError),
    (ERASE_CHIP, ERASE_PROBE.replace(", SPI)", ", SPI NAND)"), 0, UnsupportedEraseStateError),
    (ERASE_CHIP, ERASE_PROBE.replace("Found", "Assuming"), 0, TargetIdentityMismatchError),
    ("AnotherModel", ERASE_PROBE, 0, TargetIdentityMismatchError),
    (ERASE_CHIP, ERASE_PROBE, 1, VerificationError),
    (ERASE_CHIP, f"{ERASE_PROBE}\nCould not change CS!", 0, VerificationError),
    (ERASE_CHIP, f"{ERASE_PROBE}\n{ERASE_PROBE}", 0, TargetIdentityMismatchError),
    (ERASE_CHIP, f"{ERASE_PROBE}\n{ERASE_PROBE.replace(ERASE_CHIP, 'Alias')}", 1, VerificationError),
    (
        ERASE_CHIP,
        f"{ERASE_PROBE}\n{ERASE_PROBE.replace(ERASE_CHIP, 'Alias')}\n"
        f'Multiple flash chip definitions match the detected chip(s): "{ERASE_CHIP}", "Alias"\n'
        "Please specify which chip definition to use with the -c <chipname> option.",
        1,
        TargetIdentityMismatchError,
    ),
    (ERASE_CHIP, f"{ERASE_PROBE}\nMultiple flash chip definitions match.", 0, TargetIdentityMismatchError),
])
def test_erase_refuses_without_unambiguous_exact_geometry(tmp_path, monkeypatch, chip_name, report, code, error):
    settings = make_settings(tmp_path, all_caps_policy())
    _, digest = record_erase_backup(settings, chip_name=chip_name)
    monkeypatch.setattr(runner, "run", lambda argv, **kwargs: fake_probe(argv, report=report, code=code))
    with pytest.raises(error) as raised:
        erase_verified(
            settings=settings,
            detected=spi_census(),
            guard=lambda: None,
            chip_name=chip_name,
            pre_erase_dump_sha256=digest,
            spispeed="937.5K",
        )
    assert type(raised.value) is error


@pytest.mark.parametrize("fatal", ["Error: probing failed.", "Error: Programmer initialization failed."])
@pytest.mark.parametrize("stream", ["stdout", "stderr"])
def test_erase_rejects_exit_zero_probe_with_fatal_line(tmp_path, monkeypatch, fatal, stream):
    settings = make_settings(tmp_path, all_caps_policy())
    backup, digest = record_erase_backup(settings)
    calls = []

    def fake_run(argv, **kwargs):
        calls.append(argv)
        assert argv[-1] == "--flash-name", "erase or fresh read ran after a contradictory probe"
        stdout = f"{ERASE_PROBE}\n{fatal}\n" if stream == "stdout" else ERASE_PROBE
        stderr = f"{fatal}\n" if stream == "stderr" else ""
        return RunResult(tuple(argv), 0, stdout, stderr, False, 0.01)

    monkeypatch.setattr(runner, "run", fake_run)
    with pytest.raises(VerificationError, match="flashrom probe failed") as raised:
        erase_verified(
            settings=settings,
            detected=spi_census(),
            guard=lambda: None,
            chip_name=ERASE_CHIP,
            pre_erase_dump_sha256=digest,
            spispeed="937.5K",
        )
    assert fatal in str(raised.value)
    assert calls == [["flashrom", "-p", "ch347_spi:spispeed=937.5K", "--flash-name"]]
    assert backup.read_bytes() == ERASE_BACKUP
