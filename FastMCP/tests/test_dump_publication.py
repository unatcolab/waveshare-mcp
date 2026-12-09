from __future__ import annotations

import errno
import hashlib
import os
import re
import stat
from pathlib import Path
from types import SimpleNamespace

import pytest

from waveshare_bench_mcp import runner
from waveshare_bench_mcp.drivers import flashrom_reader, openocd_reader
from waveshare_bench_mcp.errors import IndeterminateHardwareError, WorkspaceViolation
from waveshare_bench_mcp.safety import PinnedArtifact, PinnedDirectory, ensure_workspace, open_dump_directory

from .conftest import all_caps_policy, make_settings, spi_census

DUMP = b"\xaa" * 1024


def _backend_file(path, pass_fds):
    assert pass_fds == (int(Path(path).name),)
    assert path == f"/proc/self/fd/{pass_fds[0]}"
    return Path(path)


def call_dump(backend, settings, output, monkeypatch, write_stage):
    if backend == "spi":
        def flashrom(argv, **kwargs):
            if "--flash-name" in argv:
                return runner.RunResult(
                    tuple(argv), 0, 'Found Test flash chip "Unit" (1 kB, SPI).', "", False, 0.01
                )
            write_stage(_backend_file(argv[argv.index("-r") + 1], kwargs["pass_fds"]))
            return runner.RunResult(tuple(argv), 0, "", "", False, 0.01)

        monkeypatch.setattr(runner, "run", flashrom)
        return flashrom_reader.dump_verified(
            settings=settings, audit_id="test-audit-id", output=output,
            detected=spi_census(), guard=lambda: None, spispeed="937.5K",
        )

    def openocd(settings, *, commands, **kwargs):
        match = re.search(r"dump_image \{([^}]+)\}", commands)
        assert match is not None
        write_stage(_backend_file(match.group(1), kwargs["pass_fds"]))
        return SimpleNamespace(result=runner.RunResult(("openocd",), 0, "", "", False, 0.01))

    monkeypatch.setattr(openocd_reader, "execute", openocd)
    return openocd_reader.dump_memory(
        settings,
        pid=0x55DD,
        speed_khz=1000,
        transport="swd",
        target_cfg="target/stm32f4x.cfg",
        start_address="0x08000000",
        length_bytes=len(DUMP),
        output=output,
        usb_location="1-2",
    )


def test_spi_rejects_first_read_rewritten_during_second_read(tmp_path, monkeypatch) -> None:
    settings = make_settings(tmp_path, all_caps_policy())
    ensure_workspace(settings)
    destination = settings.dumps_dir / "bad-digest.bin"
    paths = []

    def write_stage(path):
        path.write_bytes(DUMP)
        if paths:
            first = paths[0]
            before = first.stat()
            first.write_bytes(b"\x55" * len(DUMP))
            os.utime(first, ns=(before.st_atime_ns, before.st_mtime_ns - 1_000_000_000))
        paths.append(path)

    with pytest.raises(IndeterminateHardwareError, match=r"artifact .*changed"):
        call_dump("spi", settings, destination, monkeypatch, write_stage)

    assert len(paths) == 2
    assert not list(settings.dumps_dir.iterdir())


@pytest.mark.parametrize("backend", ["spi", "jtag"])
def test_dump_rejects_output_widened_before_snapshot(tmp_path, monkeypatch, backend) -> None:
    settings = make_settings(tmp_path, all_caps_policy())
    ensure_workspace(settings)
    output = settings.dumps_dir / "wide-output.bin"
    staged_output = None

    def write_stage(path):
        nonlocal staged_output
        path.write_bytes(DUMP)
        if staged_output is None:
            # The first read is the publishable one; SPI's second read is anonymous.
            staged_output = path.readlink()
            path.chmod(0o644)
            assert stat.S_IMODE(staged_output.stat().st_mode) == 0o644

    with pytest.raises(IndeterminateHardwareError) as error:
        call_dump(backend, settings, output, monkeypatch, write_stage)

    assert isinstance(error.value.__cause__, WorkspaceViolation)
    assert staged_output is not None
    assert not staged_output.exists()
    assert not output.exists()
    assert not list(settings.dumps_dir.iterdir())


def test_spi_rejects_nonprivate_sidecar_before_first_public_link(tmp_path, monkeypatch) -> None:
    settings = make_settings(tmp_path, all_caps_policy())
    ensure_workspace(settings)
    output = settings.dumps_dir / "wide-sidecar.bin"
    sidecar = flashrom_reader.verification_record_path(output)
    record_verified_dump = flashrom_reader.record_verified_dump
    link = os.link
    staged_paths = []
    public_link_attempts = []

    def widen_sidecar(*args, **kwargs):
        metadata = kwargs["metadata"].path
        staged_paths.extend((kwargs["staged_dump"].path, metadata))
        metadata.chmod(0o644)
        assert stat.S_IMODE(metadata.stat().st_mode) == 0o644
        return record_verified_dump(*args, **kwargs)

    def observe_public_link(source, name, **kwargs):
        if name in (output.name, sidecar.name):
            public_link_attempts.append(name)
        return link(source, name, **kwargs)

    monkeypatch.setattr(flashrom_reader, "record_verified_dump", widen_sidecar)
    monkeypatch.setattr(os, "link", observe_public_link)
    with pytest.raises(IndeterminateHardwareError) as error:
        call_dump("spi", settings, output, monkeypatch, lambda path: path.write_bytes(DUMP))

    assert isinstance(error.value.__cause__, WorkspaceViolation)
    assert not public_link_attempts
    assert len(staged_paths) == 2
    assert not any(path.exists() for path in staged_paths)
    assert not output.exists()
    assert not sidecar.exists()
    assert not list(settings.dumps_dir.iterdir())


def test_pinned_artifact_publish_rejects_nonprivate_live_stage(tmp_path) -> None:
    settings = make_settings(tmp_path, all_caps_policy())
    ensure_workspace(settings)
    output = settings.dumps_dir / "direct.bin"

    with open_dump_directory(settings) as directory, PinnedArtifact(directory, "direct", publishable=True) as staged:
        staged.path.write_bytes(DUMP)
        staged.path.chmod(0o644)
        # A matching stamp must not make a nonprivate inode publishable.
        verified = staged.path.stat()
        with pytest.raises(WorkspaceViolation):
            staged.publish(directory, output.name, verified)
        current = staged.path.stat()
        assert stat.S_IMODE(current.st_mode) == 0o644
        assert current.st_nlink == 1
        assert not output.exists()

    assert not staged.path.exists()
    assert not list(settings.dumps_dir.iterdir())


@pytest.mark.parametrize("backend", ["spi", "jtag"])
def test_dump_rolls_back_same_inode_mutation_during_link(tmp_path, monkeypatch, backend) -> None:
    settings = make_settings(tmp_path, all_caps_policy())
    ensure_workspace(settings)
    destination = settings.dumps_dir / "changed-at-link.bin"
    link = os.link

    def mutate_after_link(source, name, **kwargs):
        link(source, name, **kwargs)
        if name == destination.name:
            before = destination.stat()
            destination.write_bytes(b"\x55" * len(DUMP))
            os.utime(destination, ns=(before.st_atime_ns, before.st_mtime_ns - 1_000_000_000))

    monkeypatch.setattr(os, "link", mutate_after_link)
    with pytest.raises(IndeterminateHardwareError, match=r"artifact .*changed during publication"):
        call_dump(backend, settings, destination, monkeypatch, lambda path: path.write_bytes(DUMP))
    assert not list(settings.dumps_dir.iterdir())


@pytest.mark.parametrize("backend", ["spi", "jtag"])
@pytest.mark.parametrize("protected", ["backup", "orphaned_metadata", "metadata_name"])
def test_dump_rejects_recovery_paths_before_backend(tmp_path, monkeypatch, backend, protected) -> None:
    settings = make_settings(tmp_path, all_caps_policy())
    ensure_workspace(settings)
    backup = settings.dumps_dir / "pre_write_flash.bin"
    record = flashrom_reader.verification_record_path(backup)
    record.write_bytes(b"provenance")
    if protected == "backup":
        backup.write_bytes(b"recovery data")
    output = record if protected == "metadata_name" else backup
    existing = {path: path.read_bytes() for path in settings.dumps_dir.iterdir()}

    with pytest.raises(WorkspaceViolation, match="already exists|reserved"):
        call_dump(backend, settings, output, monkeypatch, lambda path: pytest.fail("unexpected backend call"))
    assert {path: path.read_bytes() for path in settings.dumps_dir.iterdir()} == existing


@pytest.mark.parametrize("backend", ["spi", "jtag"])
def test_dump_does_not_overwrite_concurrent_publisher(tmp_path, monkeypatch, backend) -> None:
    settings = make_settings(tmp_path, all_caps_policy())
    ensure_workspace(settings)
    output = settings.dumps_dir / "race.bin"

    def write_stage(path):
        path.write_bytes(DUMP)
        output.write_bytes(b"concurrent artifact")

    with pytest.raises(IndeterminateHardwareError, match="already exists"):
        call_dump(backend, settings, output, monkeypatch, write_stage)
    assert output.read_bytes() == b"concurrent artifact"
    assert list(settings.dumps_dir.iterdir()) == [output]


@pytest.mark.parametrize("backend", ["spi", "jtag"])
def test_dump_rolls_back_only_its_dump_after_metadata_collision(tmp_path, monkeypatch, backend) -> None:
    settings = make_settings(tmp_path, all_caps_policy())
    ensure_workspace(settings)
    output = settings.dumps_dir / "race.bin"
    record = flashrom_reader.verification_record_path(output)

    def write_stage(path):
        path.write_bytes(DUMP)
        record.write_bytes(b"concurrent metadata")

    with pytest.raises(IndeterminateHardwareError, match="already exists"):
        call_dump(backend, settings, output, monkeypatch, write_stage)
    assert record.read_bytes() == b"concurrent metadata"
    assert list(settings.dumps_dir.iterdir()) == [record]


def test_spi_rolls_back_both_links_when_metadata_sync_fails(tmp_path, monkeypatch) -> None:
    settings = make_settings(tmp_path, all_caps_policy())
    ensure_workspace(settings)
    output = settings.dumps_dir / "sync.bin"
    record = flashrom_reader.verification_record_path(output)

    real_sync = PinnedDirectory.sync

    def sync(directory):
        assert directory.path == settings.dumps_dir
        if record.exists():
            assert output.is_file()
            raise OSError(errno.EIO, "metadata durability failed")

        real_sync(directory)

    monkeypatch.setattr(PinnedDirectory, "sync", sync)
    with pytest.raises(IndeterminateHardwareError, match="metadata durability failed"):
        call_dump("spi", settings, output, monkeypatch, lambda path: path.write_bytes(DUMP))
    assert not list(settings.dumps_dir.iterdir())


def test_jtag_publishes_new_file_from_private_staging(tmp_path, monkeypatch) -> None:
    settings = make_settings(tmp_path, all_caps_policy())
    ensure_workspace(settings)
    output = settings.dumps_dir / "new.bin"
    result = call_dump("jtag", settings, output, monkeypatch, lambda path: path.write_bytes(DUMP))
    assert result.output_path == str(output)
    assert result.sha256 == hashlib.sha256(DUMP).hexdigest()
    assert output.read_bytes() == DUMP
    published = output.stat()
    assert stat.S_IMODE(published.st_mode) == 0o600
    assert published.st_nlink == 1
    assert list(settings.dumps_dir.iterdir()) == [output]


@pytest.mark.parametrize("size", [0, len(DUMP) - 1, len(DUMP) + 1])
def test_jtag_never_publishes_dump_of_inexact_size(tmp_path, monkeypatch, size) -> None:
    settings = make_settings(tmp_path, all_caps_policy())
    ensure_workspace(settings)
    output = settings.dumps_dir / "inexact.bin"
    with pytest.raises(IndeterminateHardwareError, match=f"{size} bytes; expected {len(DUMP)}"):
        call_dump("jtag", settings, output, monkeypatch, lambda path: path.write_bytes(b"\xaa" * size))
    assert not list(settings.dumps_dir.iterdir())


def test_jtag_never_publishes_missing_dump(tmp_path, monkeypatch) -> None:
    settings = make_settings(tmp_path, all_caps_policy())
    ensure_workspace(settings)
    output = settings.dumps_dir / "missing.bin"
    with pytest.raises(IndeterminateHardwareError, match="contained 0 bytes"):
        call_dump("jtag", settings, output, monkeypatch, lambda path: None)
    assert not list(settings.dumps_dir.iterdir())


@pytest.mark.parametrize("backend", ["spi", "jtag"])
@pytest.mark.parametrize("replacement", ["directory", "symlink"])
def test_dump_rolls_back_in_original_directory_after_path_swap(tmp_path, monkeypatch, backend, replacement):
    settings = make_settings(tmp_path, all_caps_policy())
    ensure_workspace(settings)
    output = settings.dumps_dir / "swap.bin"
    moved = settings.workspace / "detached"
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / output.name).write_bytes(b"outside")
    real_sync = PinnedDirectory.sync

    def sync(directory):
        real_sync(directory)
        if moved.exists():
            return
        assert output.read_bytes() == DUMP
        settings.dumps_dir.rename(moved)
        if replacement == "symlink":
            settings.dumps_dir.symlink_to(outside, target_is_directory=True)
        else:
            settings.dumps_dir.mkdir()
        if replacement == "directory":
            output.write_bytes(b"replacement")

    monkeypatch.setattr(PinnedDirectory, "sync", sync)
    with pytest.raises(IndeterminateHardwareError, match="artifact directory .* changed"):
        call_dump(backend, settings, output, monkeypatch, lambda path: path.write_bytes(DUMP))
    assert not list(moved.iterdir())
    assert list(outside.iterdir()) == [outside / output.name]
    assert output.read_bytes() == (b"outside" if replacement == "symlink" else b"replacement")


def test_spi_detects_workspace_swap_during_final_directory_walk(tmp_path, monkeypatch):
    settings = make_settings(tmp_path, all_caps_policy())
    ensure_workspace(settings)
    output = settings.dumps_dir / "swap.bin"
    moved = tmp_path / "detached"
    outside = tmp_path / "outside"
    (outside / "dumps").mkdir(parents=True)
    (outside / "dumps" / output.name).write_bytes(b"outside")
    real_open = os.open

    def swap_before_open(name, flags, mode=0o777, *, dir_fd=None):
        if name == "dumps" and not moved.exists() and output.is_file():
            assert dir_fd is not None
            settings.workspace.rename(moved)
            settings.workspace.symlink_to(outside, target_is_directory=True)
        return real_open(name, flags, mode, dir_fd=dir_fd)

    monkeypatch.setattr(os, "open", swap_before_open)
    with pytest.raises(IndeterminateHardwareError, match="artifact directory .* changed"):
        call_dump("spi", settings, output, monkeypatch, lambda path: path.write_bytes(DUMP))
    assert not list((moved / "dumps").iterdir())
    assert output.read_bytes() == b"outside"


@pytest.mark.parametrize("entry", ["data", "metadata"])
def test_spi_rejects_replaced_public_artifact_and_preserves_replacement(tmp_path, monkeypatch, entry):
    settings = make_settings(tmp_path, all_caps_policy())
    ensure_workspace(settings)
    output = settings.dumps_dir / "swap.bin"
    record = flashrom_reader.verification_record_path(output)
    replaced = output if entry == "data" else record
    real_sync = PinnedDirectory.sync
    moved = False

    def sync(directory):
        nonlocal moved
        real_sync(directory)
        if record.exists() and not moved:
            moved = True
            replaced.unlink()
            replaced.write_bytes(b"concurrent replacement")

    monkeypatch.setattr(PinnedDirectory, "sync", sync)
    with pytest.raises(IndeterminateHardwareError, match="artifact .* changed"):
        call_dump("spi", settings, output, monkeypatch, lambda path: path.write_bytes(DUMP))
    assert list(settings.dumps_dir.iterdir()) == [replaced]
    assert replaced.read_bytes() == b"concurrent replacement"


@pytest.mark.parametrize("backend", ["spi", "jtag"])
def test_dump_never_publishes_unlinked_temp_or_its_replacement(tmp_path, monkeypatch, backend):
    settings = make_settings(tmp_path, all_caps_policy())
    ensure_workspace(settings)
    output = settings.dumps_dir / "swap.bin"
    replacement = None

    def write_stage(path):
        nonlocal replacement
        if replacement is None:
            replacement = path.readlink()
            replacement.unlink()
            replacement.write_bytes(b"not backend output")
        path.write_bytes(DUMP)
        assert path.read_bytes() == DUMP

    with pytest.raises(IndeterminateHardwareError, match="artifact .* changed"):
        call_dump(backend, settings, output, monkeypatch, write_stage)
    assert replacement is not None
    assert list(settings.dumps_dir.iterdir()) == [replacement]
    assert replacement.read_bytes() == b"not backend output"


@pytest.mark.parametrize("backend", ["spi", "jtag"])
@pytest.mark.parametrize("directory_name", ["workspace", "dumps_dir"])
@pytest.mark.parametrize("after_link", [False, True])
def test_dump_rejects_permission_drift_at_publication(tmp_path, monkeypatch, backend, directory_name, after_link):
    settings = make_settings(tmp_path, all_caps_policy())
    ensure_workspace(settings)
    drifted = getattr(settings, directory_name)
    output = settings.dumps_dir / "drift.bin"

    def write_stage(path):
        path.write_bytes(DUMP)
        if not after_link:
            drifted.chmod(0o755)

    if after_link:
        real_sync = PinnedDirectory.sync

        def sync(directory):
            real_sync(directory)
            if output.exists():
                drifted.chmod(0o755)

        monkeypatch.setattr(PinnedDirectory, "sync", sync)

    with pytest.raises(IndeterminateHardwareError, match="artifact directory .* changed: .*must have mode 0700"):
        call_dump(backend, settings, output, monkeypatch, write_stage)
    assert drifted.stat().st_mode & 0o777 == 0o755
    assert not list(settings.dumps_dir.iterdir())
