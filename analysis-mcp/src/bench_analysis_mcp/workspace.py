"""Strict O_NOFOLLOW descriptor-based read-only workspace access and bounded cache management."""

from __future__ import annotations

import ctypes
import errno
import fnmatch
import hashlib
import os
import re
import stat
import tempfile
from codecs import utf_8_decode
from collections.abc import Callable, Generator, Iterator
from contextlib import ExitStack, closing, contextmanager, suppress
from dataclasses import dataclass, field
from datetime import UTC, datetime
from functools import cache
from heapq import nsmallest
from pathlib import Path
from typing import Any, BinaryIO

from .errors import ToolInputError, WorkspaceViolation

# Ghidra 12+ rejects any project path segment starting with '.'
# (IllegalArgumentException: Path element starting with '.' is not permitted),
# so the private analysis cache uses a non-dotted directory name.
CACHE_DIR_NAME = "analysis_cache"
BLOCKED_SEGMENTS = frozenset({".audit", ".panel", "devices.yaml"})
MAX_READ_FILE_BYTES = 128 * 1024 * 1024  # 128 MiB hard cap for firmware images
MAX_TEXT_SLICE_BYTES = 65536
MAX_LIST_FILES_LIMIT = 500
# Depth 10 reaches nested unpacked archives under analysis_cache/extracted/<sha>/<digest>/...
_MAX_LIST_DEPTH = 10
_MAX_LIST_SCAN_ENTRIES = 8192
_SAFE_TAG_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
_DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
_RENAME_NOREPLACE = 1


def canonical_workspace(workspace: Path | str) -> Path:
    ws = Path(workspace).expanduser()
    if ws.is_symlink():
        raise WorkspaceViolation(f"workspace root {ws} must not be a symlink")
    return ws.resolve()


def _open_workspace_directory(workspace: Path) -> int:
    try:
        return os.open(workspace, _DIR_FLAGS)
    except OSError as exc:
        raise WorkspaceViolation(f"cannot open workspace directory {workspace}: {exc}") from exc


@dataclass(frozen=True, slots=True)
class _WorkspaceRoot:
    path: Path
    fd: int

    def require_current(self) -> os.stat_result:
        try:
            observed = os.fstat(self.fd)
            bound = os.path.samestat(self.path.lstat(), observed)
        except OSError as exc:
            raise WorkspaceViolation(f"workspace directory changed: {self.path}") from exc
        if not bound:
            raise WorkspaceViolation(f"workspace directory changed: {self.path}")
        return observed


@contextmanager
def _pin_workspace_root(workspace: Path | _WorkspaceRoot) -> Iterator[_WorkspaceRoot]:
    if isinstance(workspace, _WorkspaceRoot):
        yield workspace
        return
    path = canonical_workspace(workspace)
    fd = _open_workspace_directory(path)
    try:
        yield _WorkspaceRoot(path, fd)
    finally:
        os.close(fd)


def _normalize_relative_parts(workspace: Path, raw_path: str) -> tuple[str, ...]:
    if not isinstance(raw_path, str) or not raw_path.strip():
        raise ToolInputError("path must be a nonempty workspace-relative path")
    try:
        invalid = (
            "\0" in raw_path
            or len(raw_path) > 4095
            or (not raw_path.isascii() and len(raw_path.encode("utf-8")) > 4095)
        )
    except UnicodeEncodeError:
        invalid = True
    if invalid:
        raise ToolInputError("path must be valid UTF-8 without NUL and at most 4095 bytes")

    candidate = Path(raw_path)
    if candidate.is_absolute():
        # Allow absolute paths only when strictly inside workspace without '..'
        if ".." in candidate.parts:
            raise WorkspaceViolation(f"path traversal refused: {raw_path!r}")
        try:
            rel = candidate.relative_to(workspace)
        except ValueError as exc:
            raise WorkspaceViolation(f"path {raw_path!r} is outside workspace {workspace}") from exc
    else:
        rel = candidate

    parts: list[str] = []
    for part in rel.parts:
        if part in ("", "."):
            continue
        if part == "..":
            raise WorkspaceViolation(f"path traversal refused: {raw_path!r}")
        if part in BLOCKED_SEGMENTS:
            raise WorkspaceViolation(f"access to protected bench path {part!r} is forbidden")
        parts.append(part)

    if not parts:
        raise WorkspaceViolation("path must name a file inside workspace, not the workspace root")
    return tuple(parts)


def open_workspace_fd_ro(
    workspace: Path | _WorkspaceRoot,
    raw_path: str,
    *,
    max_bytes: int = MAX_READ_FILE_BYTES,
) -> tuple[int, os.stat_result, str]:
    """Open a regular file inside workspace read-only via segment-by-segment O_NOFOLLOW traversal."""
    if isinstance(workspace, _WorkspaceRoot):
        parts = _normalize_relative_parts(workspace.path, raw_path)
        fd, st = _open_workspace_fd_at(workspace.fd, parts, max_bytes=max_bytes)
        return fd, st, "/".join(parts)
    workspace = canonical_workspace(workspace)
    parts = _normalize_relative_parts(workspace, raw_path)
    root_fd = _open_workspace_directory(workspace)
    try:
        fd, st = _open_workspace_fd_at(root_fd, parts, max_bytes=max_bytes)
        return fd, st, "/".join(parts)
    finally:
        os.close(root_fd)


def _open_workspace_fd_at(
    root_fd: int, parts: tuple[str, ...], *, max_bytes: int = MAX_READ_FILE_BYTES,
) -> tuple[int, os.stat_result]:
    """Open an already-normalized input without reopening or consuming the root descriptor."""

    cur_fd = root_fd
    # Refuse FIFOs after fstat without waiting for a writer during open.
    file_flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC

    try:
        for segment in parts[:-1]:
            try:
                next_fd = os.open(segment, _DIR_FLAGS, dir_fd=cur_fd)
            except OSError as exc:
                raise WorkspaceViolation(f"cannot traverse workspace directory segment {segment!r}: {exc}") from exc
            if cur_fd != root_fd:
                os.close(cur_fd)
            cur_fd = next_fd

        leaf = parts[-1]
        try:
            file_fd = os.open(leaf, file_flags, dir_fd=cur_fd)
        except OSError as exc:
            raise WorkspaceViolation(f"cannot open workspace file {'/'.join(parts)!r}: {exc}") from exc
    finally:
        if cur_fd != root_fd:
            os.close(cur_fd)

    try:
        st = os.fstat(file_fd)
        if not stat.S_ISREG(st.st_mode):
            raise WorkspaceViolation(f"workspace path {'/'.join(parts)!r} is not a regular file")
        if st.st_size > max_bytes:
            raise WorkspaceViolation(
                f"workspace file {'/'.join(parts)!r} is {st.st_size} bytes, exceeding limit of {max_bytes} bytes"
            )
    except BaseException:
        os.close(file_fd)
        raise

    return file_fd, st


@contextmanager
def open_workspace_ro(
    workspace: Path | _WorkspaceRoot,
    raw_path: str,
    *,
    max_bytes: int = MAX_READ_FILE_BYTES,
) -> Iterator[tuple[BinaryIO, os.stat_result, str]]:
    """Context manager yielding (binary_file_handle, stat_result, clean_rel_path)."""
    fd, st, clean_rel = open_workspace_fd_ro(workspace, raw_path, max_bytes=max_bytes)
    with _workspace_stream(fd) as fh:
        yield fh, st, clean_rel


@contextmanager
def _workspace_stream(fd: int) -> Iterator[BinaryIO]:
    try:
        fh = os.fdopen(fd, "rb", closefd=True)
    except BaseException:
        os.close(fd)
        raise
    with fh:
        yield fh


@dataclass(frozen=True, slots=True)
class ArtifactFingerprint:
    sha256: str
    size_bytes: int
    rel_path: str


def _file_version(st: os.stat_result) -> tuple[int, int, int, int, int]:
    return st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns


def _require_current_workspace_file(root: _WorkspaceRoot, path: str, expected: os.stat_result) -> None:
    """Recheck a path against its opened version without following symlinks."""
    try:
        fd, current, _ = open_workspace_fd_ro(root, path)
    except WorkspaceViolation as exc:
        raise WorkspaceViolation(f"file {path!r} changed while being read") from exc
    os.close(fd)
    if _file_version(current) != _file_version(expected):
        raise WorkspaceViolation(f"file {path!r} changed while being read")


def _assert_unchanged_file(fd: int, st: os.stat_result, clean_rel: str) -> None:
    after = os.fstat(fd)
    if (after.st_size, after.st_mtime_ns, after.st_ctime_ns) != (st.st_size, st.st_mtime_ns, st.st_ctime_ns):
        raise WorkspaceViolation(f"file {clean_rel!r} changed while being read")


def _short_read(clean_rel: str) -> WorkspaceViolation:
    return WorkspaceViolation(f"file {clean_rel!r} changed while being read (short read)")


def _read_exact(fh: BinaryIO, size: int, clean_rel: str) -> bytes:
    data = fh.read(size)
    if len(data) != size:
        raise _short_read(clean_rel)
    return data


def _read_workspace_bytes(workspace: Path | _WorkspaceRoot, path: str, *, max_bytes: int) -> tuple[bytes, str]:
    """Read the whole opened file within its size limit and reject concurrent changes."""
    with open_workspace_ro(workspace, path, max_bytes=max_bytes) as (fh, st, clean_rel):
        data = _read_exact(fh, st.st_size, clean_rel)
        _assert_unchanged_file(fh.fileno(), st, clean_rel)
        return data, clean_rel


def _read_exact_into(fh: BinaryIO, target: memoryview, clean_rel: str) -> None:
    while target:
        n = fh.readinto(target)
        if n == len(target):
            return
        if not n:
            raise _short_read(clean_rel)
        target = target[n:]


def _pread_exact(fd: int, size: int, offset: int, clean_rel: str) -> bytes:
    data = os.pread(fd, size, offset)
    if len(data) == size:
        return data
    chunks: list[bytes] = []
    while data:
        chunks.append(data)
        offset += len(data)
        size -= len(data)
        if not size:
            return b"".join(chunks)
        data = os.pread(fd, size, offset)
    raise _short_read(clean_rel)


def _read_stable_file(
    fh: BinaryIO,
    st: os.stat_result,
    clean_rel: str,
    consume: Callable[[memoryview], object],
    *,
    consumed: int = 0,
    checkpoint: Callable[[], None] | None = None,
) -> None:
    remaining = st.st_size - consumed
    if remaining:
        buffer = memoryview(bytearray(min(remaining, 256 * 1024)))
        while remaining:
            if checkpoint is not None:
                checkpoint()
            target = buffer if remaining >= len(buffer) else buffer[:remaining]
            _read_exact_into(fh, target, clean_rel)
            consume(target)
            remaining -= len(target)
    _assert_unchanged_file(fh.fileno(), st, clean_rel)


def _hash_open_file(
    fh: BinaryIO,
    st: os.stat_result,
    clean_rel: str,
    destination: BinaryIO | None = None,
    *,
    prefix: bytes | bytearray = b"",
    checkpoint: Callable[[], None] | None = None,
) -> str:
    """Hash the already-read prefix and the rest of the opened file, optionally copying both."""
    digest = hashlib.sha256(prefix)
    if destination is None:
        _read_stable_file(fh, st, clean_rel, digest.update, consumed=len(prefix), checkpoint=checkpoint)
    else:
        write = destination.write
        if prefix:
            write(prefix)

        def copy_and_hash(chunk: memoryview) -> None:
            write(chunk)
            digest.update(chunk)

        _read_stable_file(fh, st, clean_rel, copy_and_hash, consumed=len(prefix), checkpoint=checkpoint)
    return digest.hexdigest()


@cache
def _renameat2() -> Callable[[int, bytes, int, bytes, int], int]:
    try:
        rename = ctypes.CDLL(None, use_errno=True).renameat2
    except AttributeError as exc:
        raise OSError(errno.ENOSYS, "atomic no-replace directory publication requires renameat2") from exc
    rename.argtypes = (ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint)
    rename.restype = ctypes.c_int
    return rename


def _rename_noreplace(dir_fd: int, source: str, destination: str) -> None:
    if _renameat2()(dir_fd, os.fsencode(source), dir_fd, os.fsencode(destination), _RENAME_NOREPLACE):
        error = ctypes.get_errno()
        raise OSError(error, os.strerror(error), source, None, destination)


def _named_directory_matches(dir_fd: int | None, name: str | Path, expected: os.stat_result) -> bool:
    try:
        current = os.stat(name, dir_fd=dir_fd, follow_symlinks=False)
    except FileNotFoundError:
        return False
    return os.path.samestat(expected, current)


@dataclass(frozen=True, slots=True)
class _CacheDirectory:
    path: Path
    bindings: list[tuple[str | Path, int, os.stat_result]]

    @property
    def fd(self) -> int:
        return self.bindings[-1][1]

    def require_current(self) -> None:
        # lstat on the final path would follow replaced intermediate components.
        try:
            for index in range(len(self.bindings) - 1, -1, -1):
                name, _, expected = self.bindings[index]
                parent_fd = self.bindings[index - 1][1] if index else None
                if not _named_directory_matches(parent_fd, name, expected):
                    raise WorkspaceViolation(f"output cache directory changed: {self.path}")
        except OSError as exc:
            raise WorkspaceViolation(f"output cache directory changed: {self.path}") from exc


def _validate_generation_name(name: str) -> None:
    if not _SAFE_TAG_RE.fullmatch(name) or name.startswith("."):
        raise ValueError(f"invalid output generation name: {name!r}")


@dataclass(frozen=True, slots=True)
class _PendingOutput:
    path: Path
    _cache: _CacheDirectory
    _name: str
    _info: os.stat_result

    def publish(self, name: str, *, before_rename: Callable[[], None] | None = None) -> Path:
        """Publish to a new basename, never replacing even an empty directory."""
        _validate_generation_name(name)
        self._cache.require_current()
        fd = self._cache.fd
        if not _named_directory_matches(fd, self._name, self._info):
            raise WorkspaceViolation("pending output directory changed before publication")
        if before_rename is not None:
            before_rename()
        try:
            _rename_noreplace(fd, self._name, name)
            if not _named_directory_matches(fd, name, self._info):
                raise WorkspaceViolation("published output directory changed during publication")
        finally:
            self._cache.require_current()
        return self._cache.path / name

    @contextmanager
    def existing_generation(self, name: str) -> Iterator[tuple[int, Path]]:
        """Borrow the original cache descriptor for a no-replace collision check."""
        _validate_generation_name(name)
        self._cache.require_current()
        yield self._cache.fd, self._cache.path / name
        self._cache.require_current()


def _rmtree_dir_fd(parent_fd: int, name: str) -> None:
    """Remove a directory tree relative to parent_fd without following symlinks (Python 3.11+ safe)."""
    child_fd = os.open(name, _DIR_FLAGS, dir_fd=parent_fd)
    try:
        with os.scandir(child_fd) as entries:
            items = [(entry.name, entry.is_dir(follow_symlinks=False)) for entry in entries]
        for entry_name, is_dir in items:
            if is_dir:
                _rmtree_dir_fd(child_fd, entry_name)
            else:
                os.unlink(entry_name, dir_fd=child_fd)
    finally:
        os.close(child_fd)
    os.rmdir(name, dir_fd=parent_fd)


@contextmanager
def _pending_output_dir(workspace: Path | _WorkspaceRoot, *subparts: str) -> Iterator[_PendingOutput]:
    """Stage and clean up relative to the original cache directory."""
    with _open_cache_directory(workspace, *subparts) as cache_dir:
        cache_fd = cache_dir.fd
        name = Path(tempfile.mkdtemp(prefix=".pending-", dir=f"/proc/self/fd/{cache_fd}")).name
        info = os.stat(name, dir_fd=cache_fd, follow_symlinks=False)
        fd = None
        try:
            fd = os.open(name, _DIR_FLAGS, dir_fd=cache_fd)
            if not os.path.samestat(os.fstat(fd), info):
                raise WorkspaceViolation("pending output directory changed during creation")
            yield _PendingOutput(Path(f"/proc/self/fd/{fd}"), cache_dir, name, info)
        finally:
            try:
                if _named_directory_matches(cache_fd, name, info):
                    with suppress(FileNotFoundError):
                        if fd is None:
                            os.rmdir(name, dir_fd=cache_fd)
                        else:
                            _rmtree_dir_fd(cache_fd, name)
            finally:
                if fd is not None:
                    os.close(fd)


def _copy_open_workspace_file(fh: BinaryIO, st: os.stat_result, clean_rel: str, snapshot: Path) -> None:
    """Copy an already validated open input to a private read-only file."""
    with snapshot.open("xb") as destination:
        _read_stable_file(fh, st, clean_rel, destination.write)
        os.fchmod(destination.fileno(), 0o444)


def file_sha256_ro(workspace: Path, raw_path: str) -> ArtifactFingerprint:
    """Fingerprint a stable opened artifact without copying its contents."""
    with open_workspace_ro(workspace, raw_path) as (fh, st, clean_rel):
        return ArtifactFingerprint(_hash_open_file(fh, st, clean_rel), st.st_size, clean_rel)


def snapshot_workspace_file(
    workspace: Path | _WorkspaceRoot,
    raw_path: str,
    staging_dir: Path,
    *,
    checkpoint: Callable[[], None] | None = None,
) -> tuple[Path, ArtifactFingerprint]:
    """Write a read-only snapshot into the caller's private staging directory."""
    with open_workspace_ro(workspace, raw_path) as (fh, st, clean_rel):
        # Ghidra 12+ rejects dot-prefixed file/path elements during importProgram(); normalize leading dots.
        leaf = Path(clean_rel).name
        if leaf.startswith("."):
            leaf = "_" + (leaf.lstrip(".") or "input.bin")
        snapshot = staging_dir / leaf
        with snapshot.open("xb") as destination:
            digest = _hash_open_file(fh, st, clean_rel, destination, checkpoint=checkpoint)
            os.fchmod(destination.fileno(), 0o444)
    return snapshot, ArtifactFingerprint(digest, st.st_size, clean_rel)


@contextmanager
def _open_cache_directory(workspace: Path | _WorkspaceRoot, *subparts: str) -> Iterator[_CacheDirectory]:
    for part in subparts:
        if not _SAFE_TAG_RE.match(part) or part in (".", "..") or part in BLOCKED_SEGMENTS:
            raise ToolInputError(f"invalid cache subdirectory name: {part!r}")

    # Traverse segment-by-segment with dir_fd + O_NOFOLLOW so pre-existing symlinks or TOCTOU
    # swaps cannot redirect cache creation outside workspace, and enforce 0700 via fchmod.
    with _pin_workspace_root(workspace) as root, ExitStack() as descriptors:
        cur_fd = root.fd
        bindings: list[tuple[str | Path, int, os.stat_result]] = [(root.path, cur_fd, root.require_current())]
        for seg in (CACHE_DIR_NAME, *subparts):
            try:
                os.mkdir(seg, 0o700, dir_fd=cur_fd)
            except FileExistsError:
                pass
            except OSError as exc:
                raise WorkspaceViolation(f"cannot create cache directory {seg!r}: {exc}") from exc
            try:
                next_fd = os.open(seg, _DIR_FLAGS, dir_fd=cur_fd)
            except OSError as exc:
                if exc.errno in (errno.ELOOP, errno.ENOTDIR):
                    raise WorkspaceViolation(f"refusing symlinked cache directory segment {seg!r}") from exc
                raise WorkspaceViolation(f"cannot open cache directory {seg!r}: {exc}") from exc
            descriptors.callback(os.close, next_fd)
            st = os.fstat(next_fd)
            if (st.st_mode & 0o777) != 0o700:
                with suppress(PermissionError):
                    os.fchmod(next_fd, 0o700)
            bindings.append((seg, next_fd, st))
            cur_fd = next_fd
        yield _CacheDirectory(root.path.joinpath(CACHE_DIR_NAME, *subparts), bindings)


def ensure_cache_dir(workspace: Path, *subparts: str) -> Path:
    """Create and return a private 0700 directory inside workspace/analysis_cache/ via O_NOFOLLOW."""
    with _open_cache_directory(workspace, *subparts) as cache_dir:
        return cache_dir.path


def _is_excluded_cache_parts(rel_parts: tuple[str, ...], *, include_cache: bool) -> bool:
    """Enforce cache, internal Ghidra DB, and dot-staging exclusions on both prefixes and tree walks."""
    if not rel_parts or rel_parts[0] != CACHE_DIR_NAME:
        return False
    if not include_cache:
        return True
    if len(rel_parts) >= 2 and rel_parts[1] == "ghidra":
        return True
    return any(part.startswith(".") for part in rel_parts[1:])


def _normalize_optional_prefix(prefix: str) -> tuple[str, ...]:
    if not isinstance(prefix, str):
        raise ToolInputError("prefix must be a string")
    if not prefix or prefix in (".", "./"):
        return ()
    if "\0" in prefix or len(prefix) > 1024:
        raise ToolInputError("prefix must be valid UTF-8 without NUL and at most 1024 characters")
    try:
        prefix.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise ToolInputError("prefix must be valid UTF-8") from exc
    candidate = Path(prefix)
    if candidate.is_absolute():
        raise WorkspaceViolation(f"prefix must be workspace-relative: {prefix!r}")
    parts: list[str] = []
    for part in candidate.parts:
        if part in ("", "."):
            continue
        if part == "..":
            raise WorkspaceViolation(f"path traversal refused in prefix: {prefix!r}")
        if part in BLOCKED_SEGMENTS:
            raise WorkspaceViolation(f"access to protected bench path {part!r} is forbidden")
        parts.append(part)
    return tuple(parts)


@dataclass(slots=True)
class _ListedDirectory:
    info: os.stat_result
    children: list[tuple[str, _ListedDirectory]] = field(default_factory=list)


def _same_listed_directory(expected: os.stat_result, current: os.stat_result) -> bool:
    # Visited descendants are closed between the scan and the final check. Include ctime
    # so a removed directory cannot masquerade as the original via inode reuse.
    return os.path.samestat(expected, current) and expected.st_ctime_ns == current.st_ctime_ns


def _verify_listed_directories(parent_fd: int, children: list[tuple[str, _ListedDirectory]]) -> None:
    for name, directory in children:
        try:
            if not directory.children:
                current = os.stat(name, dir_fd=parent_fd, follow_symlinks=False)
                if not _same_listed_directory(directory.info, current):
                    raise WorkspaceViolation(f"workspace directory changed during listing: {name!r}")
                continue
            fd = os.open(name, _DIR_FLAGS, dir_fd=parent_fd)
            try:
                if not _same_listed_directory(directory.info, os.fstat(fd)):
                    raise WorkspaceViolation(f"workspace directory changed during listing: {name!r}")
                _verify_listed_directories(fd, directory.children)
            finally:
                os.close(fd)
        except OSError as exc:
            raise WorkspaceViolation(f"cannot verify workspace directory during listing: {name!r}") from exc


def list_workspace_files(
    workspace: Path,
    *,
    prefix: str = "",
    glob: str = "*",
    limit: int = 200,
    include_cache: bool = False,
) -> dict[str, Any]:
    """List regular workspace artifacts safely via pinned O_NOFOLLOW directory descriptors."""
    if type(limit) is not int or not 1 <= limit <= MAX_LIST_FILES_LIMIT:
        raise ToolInputError(f"limit must be an integer in 1..{MAX_LIST_FILES_LIMIT}")
    if not isinstance(glob, str) or not glob or len(glob) > 256 or "\0" in glob:
        raise ToolInputError("glob must be a nonempty pattern of at most 256 characters")

    prefix_parts = _normalize_optional_prefix(prefix)
    match = re.compile(fnmatch.translate(glob)).match if glob != "*" else None
    scan_truncated = False
    entries_left = _MAX_LIST_SCAN_ENTRIES
    entry_limit_hit = False

    def walk(
        dir_fd: int,
        rel_prefix: tuple[str, ...],
        depth: int,
        observed: list[tuple[str, _ListedDirectory]],
    ) -> Generator[tuple[int, str, int], None, None]:
        nonlocal entries_left, entry_limit_hit, scan_truncated
        dirs: list[tuple[str, os.stat_result]] = []
        in_cache = bool(rel_prefix and rel_prefix[0] == CACHE_DIR_NAME)
        rel_base = "/".join(rel_prefix) + "/" if rel_prefix else ""
        try:
            with os.scandir(dir_fd) as it:
                for entry in it:
                    if entries_left == 0:
                        entry_limit_hit = scan_truncated = True
                        return
                    entries_left -= 1
                    name = entry.name
                    if name in BLOCKED_SEGMENTS:
                        continue
                    if not name.isascii():
                        try:
                            name.encode("utf-8")
                        except UnicodeEncodeError:
                            # The read tools cannot address POSIX names that are not UTF-8.
                            continue
                    if (in_cache or (not rel_prefix and name == CACHE_DIR_NAME)) and _is_excluded_cache_parts(
                        (*rel_prefix, name), include_cache=include_cache,
                    ):
                        continue
                    try:
                        if entry.is_dir(follow_symlinks=False):
                            if depth == _MAX_LIST_DEPTH:
                                scan_truncated = True
                            else:
                                info = entry.stat(follow_symlinks=False)
                                dirs.append((name, info))
                            continue
                        rel_path = rel_base + name
                        # Test the glob before stat so nonmatching files need no metadata lookup.
                        if match is not None and not (match(name) or (rel_base and match(rel_path))):
                            continue
                        info = entry.stat(follow_symlinks=False)
                    except OSError:
                        scan_truncated = True
                        continue
                    if stat.S_ISREG(info.st_mode):
                        yield -info.st_mtime_ns, rel_path, info.st_size
        except OSError:
            scan_truncated = True

        dirs.sort(key=lambda item: item[0])
        for name, info in dirs:
            if entry_limit_hit:
                break
            try:
                child_fd = os.open(name, _DIR_FLAGS, dir_fd=dir_fd)
            except OSError as exc:
                if exc.errno in (errno.ENOENT, errno.ENOTDIR, errno.ELOOP):
                    raise WorkspaceViolation(f"workspace directory changed during listing: {name!r}") from exc
                scan_truncated = True
                continue
            try:
                opened = os.fstat(child_fd)
                if not os.path.samestat(info, opened):
                    raise WorkspaceViolation(f"workspace directory changed during listing: {name!r}")
                child = _ListedDirectory(opened)
                observed.append((name, child))
                yield from walk(child_fd, (*rel_prefix, name), depth + 1, child.children)
            finally:
                os.close(child_fd)

    with _pin_workspace_root(workspace) as root, ExitStack() as descriptors:
        ws_resolved = root.path
        if _is_excluded_cache_parts(prefix_parts, include_cache=include_cache):
            ranked = []
        else:
            cur_fd = root.fd
            prefix_links: list[tuple[int, str, os.stat_result]] = []
            for name in prefix_parts:
                try:
                    child_fd = os.open(name, _DIR_FLAGS, dir_fd=cur_fd)
                except OSError as exc:
                    raise WorkspaceViolation(f"cannot open workspace subdirectory {name!r}: {exc}") from exc
                descriptors.callback(os.close, child_fd)
                prefix_links.append((cur_fd, name, os.fstat(child_fd)))
                cur_fd = child_fd

            observed: list[tuple[str, _ListedDirectory]] = []
            with closing(walk(cur_fd, prefix_parts, 0, observed)) as entries:
                ranked = nsmallest(limit + 1, entries)
            _verify_listed_directories(cur_fd, observed)
            for parent_fd, name, info in reversed(prefix_links):
                try:
                    bound = _named_directory_matches(parent_fd, name, info)
                except OSError as exc:
                    raise WorkspaceViolation(f"cannot verify workspace prefix during listing: {name!r}") from exc
                if not bound:
                    raise WorkspaceViolation(f"workspace prefix changed during listing: {name!r}")
        root.require_current()

    def _safe_mtime_iso(mtime_ns: int) -> str:
        try:
            return datetime.fromtimestamp(mtime_ns / 1e9, tz=UTC).isoformat()
        except (OSError, OverflowError, ValueError):
            return datetime.fromtimestamp(0, tz=UTC).isoformat()

    has_more = len(ranked) > limit or scan_truncated
    if len(ranked) > limit:
        ranked.pop()
    files = [
        {
            "rel_path": rel_str,
            "size_bytes": size_bytes,
            "mtime_iso": _safe_mtime_iso(-neg_mtime_ns),
        }
        for neg_mtime_ns, rel_str, size_bytes in ranked
    ]
    return {
        "workspace_dir": str(ws_resolved),
        "prefix": "/".join(prefix_parts),
        "glob": glob,
        "returned": len(files),
        "has_more": has_more,
        "scan_truncated": scan_truncated,
        "files": files,
    }


def _read_utf8_page(fd: int, offset: int, count: int, remaining: int, path: str) -> tuple[str, int]:
    raw = _pread_exact(fd, count, offset, path)
    text, consumed = utf_8_decode(raw, "replace", count == remaining)
    if consumed:
        return text, consumed

    # A 1–3 byte budget can be smaller than the first UTF-8 character.
    # Read just that candidate and consume either the character or its invalid prefix.
    lead = raw[0]
    width = 4 if lead >= 0xF0 else 3 if lead >= 0xE0 else 2
    candidate = _pread_exact(fd, min(width, remaining), offset, path)
    try:
        return candidate.decode("utf-8"), len(candidate)
    except UnicodeDecodeError as exc:
        return "\ufffd", exc.end


def read_workspace_text(
    workspace: Path,
    path: str,
    *,
    offset: int = 0,
    max_bytes: int = 32768,
    revision: str | None = None,
) -> dict[str, Any]:
    """Read a bounded UTF-8 page of an opened workspace file."""
    if type(offset) is not int or offset < 0:
        raise ToolInputError("offset must be a non-negative integer")
    if type(max_bytes) is not int or not 1 <= max_bytes <= MAX_TEXT_SLICE_BYTES:
        raise ToolInputError(f"max_bytes must be an integer in 1..{MAX_TEXT_SLICE_BYTES}")

    fd, st, clean_rel = open_workspace_fd_ro(workspace, path)
    try:
        current_revision = hashlib.sha256(repr(_file_version(st)).encode("ascii")).hexdigest()
        if revision is not None and revision != current_revision:
            raise WorkspaceViolation(f"file {clean_rel!r} changed between text pages; restart without a revision")
        total_size = st.st_size
        if offset >= total_size:
            text, length = "", 0
        else:
            remaining = total_size - offset
            text, length = _read_utf8_page(fd, offset, min(max_bytes, remaining), remaining, clean_rel)
        _assert_unchanged_file(fd, st, clean_rel)
    finally:
        os.close(fd)

    next_offset = offset + length
    return {
        "path": clean_rel,
        "revision": current_revision,
        "offset": offset,
        "length": length,
        "next_offset": next_offset,
        "total_size": total_size,
        "has_more": next_offset < total_size,
        "text": text,
    }
