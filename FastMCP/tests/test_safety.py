from __future__ import annotations

import contextlib
import errno
import fcntl
import os
import stat
import time
from io import BytesIO
from types import SimpleNamespace

import pytest

from waveshare_bench_mcp import safety
from waveshare_bench_mcp.errors import StartupError, ToolInputError, WorkspaceViolation
from waveshare_bench_mcp.safety import (
    PinnedArtifact,
    artifact_tag,
    bytes_sha256,
    ensure_workspace,
    make_dir_private,
    open_dump_directory,
    open_new_workspace_file,
    open_workspace_directory,
    open_workspace_input,
    require_chip_name,
    require_filename,
    stage_file,
)
from waveshare_bench_mcp.settings import load_settings

from .conftest import make_settings


def _report_foreign_owner(path, monkeypatch) -> None:
    metadata = path.stat()
    real_fstat = os.fstat

    def foreign_fstat(fd):
        entry = real_fstat(fd)
        if os.path.samestat(entry, metadata):
            fields = list(entry)
            fields[4] = os.geteuid() + 1
            return os.stat_result(fields)
        return entry

    monkeypatch.setattr(os, "fstat", foreign_fstat)


def test_state_file_open_preserves_the_file_created_by_a_concurrent_writer(tmp_path, monkeypatch) -> None:
    name = "ledger"
    path = tmp_path / name
    open_fd = os.open

    def create_first(file, flags, *args, **kwargs):
        if file == name and flags & os.O_EXCL:
            with path.open("xb") as contender:
                os.fchmod(contender.fileno(), 0o600)
                contender.write(b"first\n")
        return open_fd(file, flags, *args, **kwargs)

    monkeypatch.setattr(os, "open", create_first)
    directory = open_fd(tmp_path, os.O_PATH | os.O_DIRECTORY)
    try:
        fd = safety.open_private_state_file_fd(name, dir_fd=directory, append=True)
        with os.fdopen(fd, "r+b", buffering=0) as ledger:
            ledger.write(b"second\n")
            assert os.path.samestat(os.fstat(ledger.fileno()), path.stat())
    finally:
        os.close(directory)
    assert path.read_bytes() == b"first\nsecond\n"


@pytest.mark.parametrize("mode", [0o711, 0o111])
def test_workspace_traverses_search_only_ancestors_and_creates_nested_paths(tmp_path, monkeypatch, mode) -> None:
    search = tmp_path / "search_only"
    writable = search / "writable"
    writable.mkdir(parents=True)
    search.chmod(mode)
    real_open = os.open
    real_fsync = os.fsync
    synced_inodes = set()

    def require_search_open(path, flags, mode=0o777, *, dir_fd=None):
        if path in (search.name, "incoming"):
            assert flags & os.O_PATH
            assert flags & os.O_NOFOLLOW
        return real_open(path, flags, mode, dir_fd=dir_fd)

    def record_sync(fd):
        metadata = os.fstat(fd)
        synced_inodes.add((metadata.st_dev, metadata.st_ino))
        real_fsync(fd)

    monkeypatch.setattr(os, "open", require_search_open)
    monkeypatch.setattr(os, "fsync", record_sync)
    try:
        settings = make_settings(writable / "missing" / "nested")
        assert ensure_workspace(settings) == settings.workspace
        for path in (writable / "missing", writable / "missing" / "nested", settings.workspace, settings.dumps_dir):
            assert path.stat().st_mode & 0o777 == 0o700
            metadata = path.stat()
            assert (metadata.st_dev, metadata.st_ino) in synced_inodes
        metadata = writable.stat()
        assert (metadata.st_dev, metadata.st_ino) in synced_inodes
        with open_dump_directory(settings) as dumps:
            assert not fcntl.fcntl(dumps.fd, fcntl.F_GETFL) & os.O_PATH
            dumps.require_current()
            dumps.sync()
        with open_new_workspace_file(settings.workspace, "capture.log") as handle:
            handle.write("capture\n")

        source = settings.workspace / "incoming"
        source.mkdir()
        (source / "artifact.bin").write_bytes(b"contents")
        source.chmod(0o111)
        try:
            with open_workspace_input(settings.workspace, "incoming/artifact.bin") as handle:
                assert handle.read() == b"contents"
        finally:
            source.chmod(0o700)
    finally:
        search.chmod(0o700)


@pytest.mark.parametrize("mode", [0o775, 0o777])
@pytest.mark.parametrize("nested", [False, True])
def test_private_workspace_rejects_renameable_ancestors(tmp_path, mode, nested) -> None:
    unsafe = tmp_path / "unsafe"
    parent = unsafe / "safe_looking" if nested else unsafe
    parent.mkdir(parents=True)
    unsafe.chmod(mode)
    settings = make_settings(parent)
    settings.workspace.mkdir()
    settings.workspace.chmod(0o755)

    with pytest.raises(WorkspaceViolation, match="unsafe workspace ancestor"):
        ensure_workspace(settings)

    assert settings.workspace.stat().st_mode & 0o777 == 0o755
    assert not list(settings.workspace.iterdir())


def test_private_workspace_accepts_trusted_sticky_parent(tmp_path) -> None:
    sticky = tmp_path / "sticky"
    sticky.mkdir()
    sticky.chmod(0o1777)
    settings = make_settings(sticky)

    assert ensure_workspace(settings) == sticky / "workspace"
    assert settings.dumps_dir.is_dir()


def test_sticky_parent_does_not_make_foreign_child_trusted(tmp_path, monkeypatch) -> None:
    sticky = tmp_path / "sticky"
    foreign = sticky / "foreign"
    foreign.mkdir(parents=True)
    sticky.chmod(0o1777)
    _report_foreign_owner(foreign, monkeypatch)
    settings = make_settings(foreign)

    with pytest.raises(WorkspaceViolation, match="unsafe workspace ancestor"):
        ensure_workspace(settings)
    assert not settings.workspace.exists()


@pytest.mark.parametrize(
    ("change", "message"),
    [
        ("workspace-mode", "must have mode 0700"),
        ("workspace-owner", "must be owned by the server UID"),
        ("ancestor-mode", "unsafe workspace ancestor"),
    ],
)
def test_runtime_workspace_access_rejects_permission_drift(tmp_path, monkeypatch, change, message) -> None:
    parent = tmp_path / "parent"
    settings = make_settings(parent)
    workspace = ensure_workspace(settings)
    (workspace / "bus.dbc").write_bytes(b"original")
    if change == "workspace-mode":
        workspace.chmod(0o755)
    elif change == "workspace-owner":
        _report_foreign_owner(workspace, monkeypatch)
    else:
        parent.chmod(0o777)

    with pytest.raises(PermissionError, match=message), open_new_workspace_file(workspace, "capture.log"):
        pytest.fail("created an artifact in an unsafe workspace")
    with pytest.raises(WorkspaceViolation, match=message), open_workspace_input(workspace, "bus.dbc"):
        pytest.fail("opened an input in an unsafe workspace")
    for open_directory in (open_workspace_directory, open_dump_directory):
        with pytest.raises(WorkspaceViolation, match=message), open_directory(settings):
            pytest.fail("pinned an unsafe workspace")
    assert stat.S_IMODE(workspace.stat().st_mode) == (0o755 if change == "workspace-mode" else 0o700)
    assert stat.S_IMODE(parent.stat().st_mode) == (0o777 if change == "ancestor-mode" else 0o700)
    assert not (workspace / "capture.log").exists()


def test_runtime_workspace_access_does_not_create_missing_workspace(tmp_path) -> None:
    settings = make_settings(tmp_path / "parent")
    workspace = ensure_workspace(settings)
    workspace.rename(tmp_path / "old-workspace")

    with pytest.raises(FileNotFoundError), open_new_workspace_file(workspace, "capture.log"):
        pytest.fail("recreated a missing workspace")
    with pytest.raises(WorkspaceViolation, match="cannot open workspace"), open_workspace_input(workspace, "bus.dbc"):
        pytest.fail("opened an input in a missing workspace")
    for open_directory in (open_workspace_directory, open_dump_directory):
        with pytest.raises(WorkspaceViolation, match="cannot open private workspace"), open_directory(settings):
            pytest.fail("recreated a missing workspace")
    assert not workspace.exists()


@pytest.mark.parametrize("change", ["mode", "owner", "missing"])
def test_runtime_dump_access_rejects_permission_drift(tmp_path, monkeypatch, change) -> None:
    settings = make_settings(tmp_path)
    ensure_workspace(settings)
    dumps = settings.dumps_dir
    if change == "mode":
        dumps.chmod(0o755)
        message = "must have mode 0700"
    elif change == "owner":
        _report_foreign_owner(dumps, monkeypatch)
        message = "must be owned by the server UID"
    else:
        dumps.rename(settings.workspace / "old-dumps")
        message = "cannot open private dump directory"

    with pytest.raises(WorkspaceViolation, match=message), open_dump_directory(settings):
        pytest.fail("pinned an unsafe dump directory")
    if change == "missing":
        assert not dumps.exists()
    else:
        assert stat.S_IMODE(dumps.stat().st_mode) == (0o755 if change == "mode" else 0o700)


@pytest.mark.parametrize("mode", [0o000, 0o755])
def test_workspace_startup_repairs_owned_private_directory_modes(tmp_path, mode) -> None:
    settings = make_settings(tmp_path)
    settings.dumps_dir.mkdir(parents=True)
    for directory in (settings.dumps_dir, settings.workspace):
        directory.chmod(mode)

    assert ensure_workspace(settings) == settings.workspace
    for directory in (settings.workspace, settings.dumps_dir):
        assert stat.S_IMODE(directory.stat().st_mode) == 0o700


def test_workspace_provisions_new_private_directories_under_all_masked_umask(tmp_path) -> None:
    settings = make_settings(tmp_path / "new-parent")
    previous = os.umask(0o777)
    try:
        ensure_workspace(settings)
    finally:
        os.umask(previous)
    for directory in (settings.workspace.parent, settings.workspace, settings.dumps_dir):
        assert stat.S_IMODE(directory.stat().st_mode) == 0o700


@pytest.mark.parametrize("absolute_link", [False, True])
def test_direct_settings_canonicalize_trusted_linked_ancestors(tmp_path, absolute_link) -> None:
    real = tmp_path / "real"
    real.mkdir()
    aliases = tmp_path / "aliases"
    aliases.mkdir()
    alias = aliases / "alias"
    alias.symlink_to(real if absolute_link else "../real", target_is_directory=True)
    settings = make_settings(alias / "missing")

    alias.unlink()
    alias.symlink_to(tmp_path / "unrelated", target_is_directory=True)

    assert settings.workspace == real / "missing" / "workspace"
    assert ensure_workspace(settings) == settings.workspace
    assert settings.dumps_dir.is_dir()
    assert not (tmp_path / "unrelated").exists()


def test_workspace_rejects_linked_ancestor_in_unsafe_parent(tmp_path) -> None:
    real = tmp_path / "real"
    real.mkdir()
    unsafe = tmp_path / "unsafe"
    unsafe.mkdir()
    unsafe.chmod(0o777)
    alias = unsafe / "alias"
    alias.symlink_to(real, target_is_directory=True)
    settings = make_settings(alias)

    with pytest.raises(WorkspaceViolation, match="unsafe workspace ancestor"):
        ensure_workspace(settings)

    assert not list(real.iterdir())


@pytest.mark.parametrize("from_cli", [False, True])
def test_workspace_settings_do_not_resolve_linked_leaf(tmp_path, from_cli) -> None:
    outside = tmp_path / "outside"
    outside.mkdir()
    outside.chmod(0o755)
    workspace = tmp_path / "workspace"
    workspace.symlink_to(outside, target_is_directory=True)
    settings = load_settings(["--workspace", str(workspace)], env={}) if from_cli else make_settings(tmp_path)

    assert settings.workspace == workspace
    with pytest.raises(WorkspaceViolation):
        ensure_workspace(settings)

    assert outside.stat().st_mode & 0o777 == 0o755
    assert not list(outside.iterdir())


def test_relative_devices_path_is_made_absolute_at_startup(tmp_path, monkeypatch) -> None:
    target = tmp_path / "actual.yaml"
    target.write_text("devices: []", encoding="utf-8")
    monkeypatch.chdir(tmp_path)
    settings = load_settings([], env={"HWBENCH_DEVICES": target.name})
    monkeypatch.chdir(tmp_path.parent)

    assert settings.devices_path == target
    assert settings.devices_path.read_text(encoding="utf-8") == "devices: []"


@pytest.mark.parametrize("argv", [[], ["--resolve-indeterminate"]])
def test_startup_validates_resolve_indeterminate_environment_even_with_cli_override(argv) -> None:
    with pytest.raises(StartupError, match="HWBENCH_RESOLVE_INDETERMINATE"):
        load_settings(argv, env={"HWBENCH_RESOLVE_INDETERMINATE": "treu"})


def test_resolve_indeterminate_cli_wins_over_valid_environment() -> None:
    settings = load_settings(["--resolve-indeterminate"], env={"HWBENCH_RESOLVE_INDETERMINATE": "false"})
    assert settings.resolve_indeterminate


@pytest.mark.parametrize("name", ["25LC010A", "W25Q128.V(1)/+:X-2_A"])
def test_chip_name_allows_alphanumeric_initial(name) -> None:
    assert require_chip_name(name) == name


@pytest.mark.parametrize("name", ["", "-W25Q128", "+W25", ".W25", "/W25", "_W25", "W25..Q", "W25\n"])
def test_chip_name_rejects_non_alphanumeric_initial_and_unsafe_suffix(name) -> None:
    with pytest.raises(ToolInputError):
        require_chip_name(name)


@pytest.mark.parametrize(("require", "limit"), [(require_chip_name, 128), (require_filename, 241)])
def test_untrusted_artifact_fields_require_bounded_ascii(require, limit) -> None:
    valid = "a" * limit
    assert require(valid) == valid
    oversized = valid + "a"
    with pytest.raises(ToolInputError, match=f"at most {limit} ASCII characters") as error:
        require(oversized)
    assert oversized not in str(error.value)
    with pytest.raises(ToolInputError):
        require(valid[:-1] + "é")


def test_artifact_tag_uses_utc_and_distinguishes_repeated_clock_values(monkeypatch) -> None:
    samples = iter([999_999_999, 1_000_012_001, 1_000_012_999])
    monkeypatch.setattr(time, "time_ns", lambda: next(samples))
    monkeypatch.setattr(time, "localtime", lambda *_: pytest.fail("filename timestamps must use UTC"))

    before, first, second = (artifact_tag() for _ in range(3))
    assert before.startswith("19700101T000000_999999_")
    assert first.startswith("19700101T000001_000012_")
    assert second.startswith("19700101T000001_000012_")
    assert first != second


def test_workspace_containment(tmp_path) -> None:
    settings = make_settings(tmp_path)
    settings.workspace.mkdir(mode=0o700)
    (settings.workspace / "ok.bin").write_bytes(b"x")
    with open_workspace_input(settings.workspace, "ok.bin") as handle:
        assert handle.read() == b"x"
    for value in ("../escape.bin", "/etc/passwd"):
        with pytest.raises(WorkspaceViolation), open_workspace_input(settings.workspace, value):
            pytest.fail("opened an input outside the workspace")


def test_symlink_workspace_escape_is_rejected(tmp_path) -> None:
    settings = make_settings(tmp_path)
    settings.workspace.mkdir(mode=0o700)
    outside = tmp_path / "outside.bin"
    outside.write_bytes(b"x")
    (settings.workspace / "link.bin").symlink_to(outside)
    with pytest.raises(WorkspaceViolation, match="cannot open workspace input"), open_workspace_input(
        settings.workspace, "link.bin"
    ):
        pytest.fail("opened an input through a symlink")


@pytest.mark.parametrize("unsafe_mode", [0o775, 0o1777, None], ids=["writable", "sticky-writable", "foreign-owner"])
def test_workspace_input_rejects_unsafe_nested_directories(tmp_path, monkeypatch, unsafe_mode) -> None:
    workspace = ensure_workspace(make_settings(tmp_path))
    incoming = workspace / "incoming"
    nested = incoming / "nested"
    nested.mkdir(parents=True, mode=0o700)
    (nested / "bus.dbc").write_bytes(b"dbc")
    if unsafe_mode is None:
        _report_foreign_owner(incoming, monkeypatch)
    else:
        incoming.chmod(unsafe_mode)
    real_open = os.open

    def assert_no_descent(name, flags, mode=0o777, *, dir_fd=None):
        assert name not in ("nested", "bus.dbc"), "traversed an untrusted input directory"
        return real_open(name, flags, mode, dir_fd=dir_fd)

    monkeypatch.setattr(os, "open", assert_no_descent)
    with pytest.raises(WorkspaceViolation, match="unsafe workspace ancestor"), open_workspace_input(
        workspace, "incoming/nested/bus.dbc"
    ):
        pytest.fail("opened an input through an unsafe directory")
    if unsafe_mode is not None:
        assert stat.S_IMODE(incoming.stat().st_mode) == unsafe_mode


def test_workspace_input_allows_regular_leaf_without_private_ownership_or_mode(tmp_path, monkeypatch) -> None:
    workspace = ensure_workspace(make_settings(tmp_path))
    source = workspace / "bus.dbc"
    source.write_bytes(b"dbc")
    source.chmod(0o664)
    _report_foreign_owner(source, monkeypatch)

    with open_workspace_input(workspace, source) as handle:
        assert handle.read() == b"dbc"


def test_workspace_input_reads_pinned_inode_after_leaf_replacement(tmp_path, monkeypatch) -> None:
    workspace = ensure_workspace(make_settings(tmp_path))
    source = workspace / "bus.dbc"
    source.write_bytes(b"approved")
    replacement = workspace / "replacement"
    replacement.write_bytes(b"not this")
    real_open = os.open

    def replace_after_pin(path, flags, mode=0o777, *, dir_fd=None):
        fd = real_open(path, flags, mode, dir_fd=dir_fd)
        if path == source.name and flags & os.O_PATH:
            replacement.replace(source)
        return fd

    monkeypatch.setattr(os, "open", replace_after_pin)
    with open_workspace_input(workspace, source) as handle:
        assert handle.read() == b"approved"
    assert source.read_bytes() == b"not this"


@pytest.mark.parametrize("reopen_errno", [errno.EACCES, errno.ENOENT])
def test_workspace_input_fails_closed_if_pinned_reopen_fails(tmp_path, monkeypatch, reopen_errno) -> None:
    workspace = ensure_workspace(make_settings(tmp_path))
    source = workspace / "bus.dbc"
    source.write_bytes(b"dbc")
    metadata = source.stat()
    real_open = os.open
    pinned_fd = None

    def refuse_reopen(path, flags, mode=0o777, *, dir_fd=None):
        nonlocal pinned_fd
        if path == source.name:
            assert pinned_fd is None
            assert flags & os.O_PATH
            pinned_fd = real_open(path, flags, mode, dir_fd=dir_fd)
            return pinned_fd
        if pinned_fd is not None and path == f"/proc/self/fd/{pinned_fd}":
            assert flags & (os.O_PATH | os.O_ACCMODE) == os.O_RDONLY
            assert os.path.samestat(os.fstat(pinned_fd), metadata)
            raise OSError(reopen_errno, os.strerror(reopen_errno), path)
        return real_open(path, flags, mode, dir_fd=dir_fd)

    monkeypatch.setattr(os, "open", refuse_reopen)
    with pytest.raises(WorkspaceViolation, match="cannot open workspace input") as failure:
        with open_workspace_input(workspace, source):
            pytest.fail("fell back after the pinned inode could not be opened")
    assert failure.value.__cause__.errno == reopen_errno
    assert pinned_fd is not None
    with pytest.raises(OSError) as closed:
        os.fstat(pinned_fd)
    assert closed.value.errno == errno.EBADF


def test_staging_pins_input_directory_before_open(tmp_path, monkeypatch) -> None:
    settings = make_settings(tmp_path)
    ensure_workspace(settings)
    source = settings.workspace / "incoming"
    source.mkdir()
    (source / "firmware.bin").write_bytes(b"approved")
    other = tmp_path / "other"
    other.mkdir()
    (other / "firmware.bin").write_bytes(b"not this")
    open_fd = os.open

    def move_directory(name, flags, mode=0o777, *, dir_fd=None):
        if name == "firmware.bin":
            source.rename(settings.workspace / "renamed")
            source.symlink_to(other, target_is_directory=True)
        return open_fd(name, flags, mode, dir_fd=dir_fd)

    monkeypatch.setattr(os, "open", move_directory)
    staged, digest = stage_file(settings, "incoming/firmware.bin", max_bytes=128)
    with staged:
        assert digest == bytes_sha256(b"approved")
        assert os.pread(staged.fd, 128, 0) == b"approved"
        assert os.fstat(staged.fd).st_nlink == 0
        assert stat.S_IMODE(os.fstat(staged.fd).st_mode) == 0o400
        if os.geteuid() != 0:
            with pytest.raises(PermissionError):
                os.close(os.open(staged.backend_path, os.O_WRONLY))
        assert fcntl.fcntl(staged.fd, fcntl.F_GETFL) & os.O_ACCMODE == os.O_RDONLY
        assert not staged.path.exists()
        staged.path.write_bytes(b"replacement")
        assert os.pread(staged.fd, 128, 0) == b"approved"
    assert staged.path.read_bytes() == b"replacement"
    with pytest.raises(OSError):
        os.fstat(staged.fd)


@pytest.mark.parametrize("change", ["grow", "truncate"])
def test_stage_image_bounds_reads_when_source_size_changes(tmp_path, monkeypatch, change) -> None:
    settings = make_settings(tmp_path)
    workspace = ensure_workspace(settings)
    source = workspace / "firmware.bin"
    block = 1024 * 1024
    original_size = 2 * block + 7
    grown = change == "grow"
    new_size = original_size + 3 * block if grown else original_size - block
    open_input = safety._open_workspace_input
    consumed = None

    with source.open("w+b") as writer:
        writer.truncate(original_size)
        resized = False

        @contextlib.contextmanager
        def resize_during_copy(*args, **kwargs):
            nonlocal consumed
            with open_input(*args, **kwargs) as handle:
                def readinto(buffer):
                    nonlocal resized
                    count = handle.readinto(buffer)
                    if not resized:
                        writer.truncate(new_size)
                        resized = True
                    return count

                try:
                    yield SimpleNamespace(fileno=handle.fileno, readinto=readinto, read=handle.read)
                finally:
                    # The kernel offset also counts bytes prefetched by buffered I/O.
                    consumed = os.lseek(handle.fileno(), 0, os.SEEK_CUR)

        monkeypatch.setattr(safety, "_open_workspace_input", resize_during_copy)
        message = "grew" if grown else "changed"
        with pytest.raises(ToolInputError, match=f"source image {message} while being staged"):
            stage_file(settings, source.name, max_bytes=4 * block)

    assert consumed == (original_size + 1 if grown else new_size)
    assert not list(workspace.glob(".image_*.tmp"))


def test_stage_image_rejects_ctime_change_even_when_size_and_mtime_match(tmp_path, monkeypatch) -> None:
    settings = make_settings(tmp_path)
    workspace = ensure_workspace(settings)
    source = workspace / "firmware.bin"
    source.write_bytes(b"firmware")
    before = source.stat()
    fstat = os.fstat

    def changed_after_copy(fd):
        info = fstat(fd)
        if (
            os.path.samestat(info, before)
            and not fcntl.fcntl(fd, fcntl.F_GETFL) & os.O_PATH
            and os.lseek(fd, 0, os.SEEK_CUR)
        ):
            return SimpleNamespace(
                st_dev=info.st_dev,
                st_ino=info.st_ino,
                st_size=info.st_size,
                st_mtime_ns=info.st_mtime_ns,
                st_ctime_ns=info.st_ctime_ns + 1,
                st_uid=info.st_uid,
                st_gid=info.st_gid,
                st_mode=info.st_mode,
            )
        return info

    monkeypatch.setattr(os, "fstat", changed_after_copy)
    with pytest.raises(ToolInputError, match="source image changed"):
        stage_file(settings, source.name, max_bytes=64)
    assert not list(workspace.glob(".image_*.tmp"))


@pytest.mark.parametrize("kind", ["fifo", "directory"])
def test_workspace_inputs_must_be_regular(tmp_path, monkeypatch, kind) -> None:
    source = tmp_path / "input"
    if kind == "fifo":
        os.mkfifo(source)
    else:
        source.mkdir()
    real_open = os.open
    pinned = []

    def pin_without_io(path, flags, mode=0o777, *, dir_fd=None):
        assert not os.fspath(path).startswith("/proc/self/fd/")
        if path == source.name:
            assert dir_fd is not None
            assert flags & os.O_PATH and flags & os.O_NOFOLLOW
            pinned.append(path)
        return real_open(path, flags, mode, dir_fd=dir_fd)

    monkeypatch.setattr(os, "open", pin_without_io)
    with pytest.raises(WorkspaceViolation, match="must be a regular file"), open_workspace_input(tmp_path, "input"):
        pytest.fail("accepted a non-regular input")
    assert pinned == [source.name]


def test_dumps_symlink_does_not_chmod_outside_directory(tmp_path) -> None:
    settings = make_settings(tmp_path)
    settings.workspace.mkdir()
    outside = tmp_path / "outside"
    outside.mkdir()
    outside.chmod(0o755)
    settings.dumps_dir.symlink_to(outside, target_is_directory=True)

    with pytest.raises(WorkspaceViolation):
        ensure_workspace(settings)

    assert (outside.stat().st_mode & 0o777) == 0o755


def test_private_directory_helper_rejects_symlink_components(tmp_path) -> None:
    settings = make_settings(tmp_path)
    settings.workspace.mkdir()
    outside = tmp_path / "outside"
    outside.mkdir()
    outside.chmod(0o755)
    locks_dir = settings.workspace / ".locks"
    locks_dir.symlink_to(outside, target_is_directory=True)

    with pytest.raises(OSError):
        make_dir_private(locks_dir)
    with pytest.raises(OSError):
        make_dir_private(locks_dir / "child")

    assert (outside.stat().st_mode & 0o777) == 0o755
    assert not list(outside.iterdir())


@pytest.mark.parametrize("name", ["", ".", "..", "../out", "sub/out", "name\n", "/absolute"])
def test_workspace_artifact_requires_bare_name(tmp_path, name) -> None:
    with pytest.raises(ToolInputError), open_new_workspace_file(tmp_path, name):
        pytest.fail("created an artifact without a bare name")
    assert not list(tmp_path.iterdir())


def test_workspace_artifact_is_private_and_exclusive(tmp_path) -> None:
    raw = tmp_path / ("a" * 251 + ".bin")  # Generic workspace files need no sidecar space.
    with open_new_workspace_file(tmp_path, raw.name, binary=True) as handle:
        handle.write(b"\x00\xff")
    with open_new_workspace_file(tmp_path, "capture.log") as handle:
        handle.write("capture \N{CHECK MARK}\n")
    text = tmp_path / "capture.log"
    assert raw.read_bytes() == b"\x00\xff"
    assert text.read_text(encoding="utf-8") == "capture \N{CHECK MARK}\n"
    assert (raw.stat().st_mode & 0o777) == (text.stat().st_mode & 0o777) == 0o600
    with pytest.raises(FileExistsError), open_new_workspace_file(tmp_path, text.name):
        pytest.fail("created a file over a previous capture")
    assert text.read_text(encoding="utf-8") == "capture \N{CHECK MARK}\n"


@pytest.mark.parametrize("binary", [False, True], ids=["text", "binary"])
@pytest.mark.parametrize(
    ("change", "reason"),
    [("mode", "mode 0600"), ("link", "singly linked"), ("truncate", "size is 0 bytes"), ("owner", "owned by UID")],
)
def test_workspace_artifact_rejects_same_inode_changes(tmp_path, monkeypatch, binary, change, reason) -> None:
    artifact = tmp_path / "capture.log"
    extra_link = tmp_path / "extra.log"
    text = "capture \N{CHECK MARK}\n"
    data = text.encode("utf-8")
    with (
        pytest.raises(WorkspaceViolation, match=reason),
        open_new_workspace_file(tmp_path, artifact.name, binary=binary) as handle,
    ):
        handle.write(data if binary else text)
        handle.flush()
        if change == "mode":
            artifact.chmod(0o644)
        elif change == "link":
            os.link(artifact, extra_link)
        elif change == "truncate":
            os.truncate(artifact, 0)
        else:
            _report_foreign_owner(artifact, monkeypatch)

    assert artifact.read_bytes() == (b"" if change == "truncate" else data)
    if change == "mode":
        assert stat.S_IMODE(artifact.stat().st_mode) == 0o644
    if change == "link":
        assert extra_link.samefile(artifact)


def test_workspace_artifact_never_follows_file_symlink(tmp_path) -> None:
    settings = make_settings(tmp_path)
    settings.workspace.mkdir(mode=0o700)
    outside = tmp_path / "outside.log"
    (settings.workspace / "capture.log").symlink_to(outside)

    with pytest.raises(FileExistsError), open_new_workspace_file(settings.workspace, "capture.log"):
        pytest.fail("created an artifact through a symlink")

    assert not outside.exists()


def test_workspace_artifact_uses_pinned_directory(tmp_path, monkeypatch) -> None:
    settings = make_settings(tmp_path)
    settings.workspace.mkdir(mode=0o700)
    original = tmp_path / "original"
    outside = tmp_path / "outside"
    outside.mkdir()
    open_fd = os.open

    def replace_workspace(path, flags, mode=0o777, *, dir_fd=None):
        if path == "capture.log":
            assert dir_fd is not None
            settings.workspace.rename(original)
            settings.workspace.symlink_to(outside, target_is_directory=True)
        return open_fd(path, flags, mode, dir_fd=dir_fd)

    monkeypatch.setattr(os, "open", replace_workspace)
    with (
        pytest.raises(WorkspaceViolation, match="artifact directory .* changed"),
        open_new_workspace_file(settings.workspace, "capture.log") as handle,
    ):
        handle.write("captured")

    assert (original / "capture.log").read_text(encoding="utf-8") == "captured"
    assert not list(outside.iterdir())


def test_workspace_artifact_rejects_replacement_workspace(tmp_path) -> None:
    workspace = ensure_workspace(make_settings(tmp_path))
    original = tmp_path / "original"
    name = "capture.log"
    with (
        pytest.raises(WorkspaceViolation, match="artifact directory .* changed"),
        open_new_workspace_file(workspace, name) as handle,
    ):
        handle.write("captured")
        workspace.rename(original)
        workspace.mkdir(mode=0o700)
        (workspace / name).write_bytes(b"replacement sentinel")

    assert (original / name).read_text(encoding="utf-8") == "captured"
    assert (workspace / name).read_bytes() == b"replacement sentinel"


def test_workspace_artifact_rejects_replacement_file(tmp_path) -> None:
    name = "capture.log"
    artifact = tmp_path / name
    original = tmp_path / "original.log"
    with (
        pytest.raises(WorkspaceViolation, match=r"artifact .*capture\.log changed"),
        open_new_workspace_file(tmp_path, name) as handle,
    ):
        handle.write("captured")
        artifact.rename(original)
        artifact.write_bytes(b"replacement sentinel")

    assert original.read_text(encoding="utf-8") == "captured"
    assert artifact.read_bytes() == b"replacement sentinel"


def test_exact_copy_does_not_return_a_digest_for_a_short_destination_write() -> None:
    class ShortWriter(BytesIO):
        def write(self, data):
            return super().write(data[:1])

    source, destination = BytesIO(b"data"), ShortWriter()
    with pytest.raises(OSError, match="short write"):
        safety.bounded_file_sha256(source, 4, destination=destination)
    assert destination.getvalue() == b"d"


def test_stage_file_refuses_same_size_destination_changed_before_freeze(tmp_path, monkeypatch) -> None:
    settings = make_settings(tmp_path)
    workspace = ensure_workspace(settings)
    (workspace / "image.bin").write_bytes(b"good")
    freeze = PinnedArtifact.freeze

    def change_copy(artifact, **kwargs):
        os.pwrite(artifact.fd, b"bad!", 0)
        freeze(artifact, **kwargs)

    monkeypatch.setattr(PinnedArtifact, "freeze", change_copy)
    with pytest.raises(WorkspaceViolation, match="does not match the copied image SHA-256"):
        stage_file(settings, "image.bin", max_bytes=4)
    assert (workspace / "image.bin").read_bytes() == b"good"
    assert not list(workspace.glob(".image_*.tmp"))


@pytest.mark.parametrize("actual_size", [3, 5])
def test_pinned_artifact_hash_rejects_initial_size_mismatch(tmp_path, actual_size) -> None:
    settings = make_settings(tmp_path)
    ensure_workspace(settings)
    with open_dump_directory(settings) as dumps, PinnedArtifact(dumps, "read") as artifact:
        os.ftruncate(artifact.fd, actual_size)
        with pytest.raises(WorkspaceViolation, match=rf"contained {actual_size} bytes; expected 4"):
            artifact.sha256(4)


@pytest.mark.parametrize("change", ["grow", "truncate", "rewrite"])
def test_pinned_artifact_hash_rejects_changes_during_read(tmp_path, monkeypatch, change) -> None:
    settings = make_settings(tmp_path)
    ensure_workspace(settings)
    bounded_file_sha256 = safety.bounded_file_sha256
    with open_dump_directory(settings) as dumps, PinnedArtifact(dumps, "read") as artifact:
        os.write(artifact.fd, b"data")
        os.utime(artifact.fd, ns=(1_000_000_000, 1_000_000_000))

        def mutate_then_hash(handle, expected_size):
            assert handle.tell() == 0
            if change == "rewrite":
                os.pwrite(artifact.fd, b"X", 0)
            else:
                os.ftruncate(artifact.fd, 5 if change == "grow" else 3)
            digest = bounded_file_sha256(handle, expected_size)
            assert (digest is None) == (change != "rewrite")
            return digest

        monkeypatch.setattr(safety, "bounded_file_sha256", mutate_then_hash)
        with pytest.raises(WorkspaceViolation, match=r"artifact .*\.tmp changed while hashing"):
            artifact.sha256(4)
        assert os.lseek(artifact.fd, 0, os.SEEK_CUR) == 4


def test_pinned_artifact_publish_checks_hash_stamp_after_fsync(tmp_path, monkeypatch) -> None:
    settings = make_settings(tmp_path)
    ensure_workspace(settings)
    fsync = os.fsync
    with open_dump_directory(settings) as dumps, PinnedArtifact(dumps, "read", publishable=True) as artifact:
        os.write(artifact.fd, b"data")
        os.utime(artifact.fd, ns=(1_000_000_000, 1_000_000_000))
        digest, verified = artifact.sha256(4)
        assert digest == bytes_sha256(b"data")

        def mutate_during_sync(fd):
            if fd == artifact.fd:
                os.pwrite(fd, b"X", 0)
            fsync(fd)

        monkeypatch.setattr(os, "fsync", mutate_during_sync)
        with pytest.raises(WorkspaceViolation, match=r"artifact .*\.tmp changed before publication"):
            artifact.publish(dumps, "dump.bin", verified)
        assert not (dumps.path / "dump.bin").exists()
