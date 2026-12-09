"""Strict O_NOFOLLOW descriptor-based read-only workspace access and bounded cache management."""

from __future__ import annotations

import errno
import fnmatch
import hashlib
import os
import re
import stat
import tempfile
from collections.abc import Callable, Iterator
from contextlib import contextmanager, suppress
from dataclasses import dataclass
from datetime import UTC, datetime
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


def canonical_workspace(workspace: Path | str) -> Path:
    ws = Path(workspace).expanduser()
    if ws.is_symlink():
        raise WorkspaceViolation(f"workspace root {ws} must not be a symlink")
    return ws.resolve()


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
    workspace: Path,
    raw_path: str,
    *,
    max_bytes: int = MAX_READ_FILE_BYTES,
) -> tuple[int, os.stat_result, str]:
    """Open a regular file inside workspace read-only via segment-by-segment O_NOFOLLOW traversal."""
    workspace = canonical_workspace(workspace)
    parts = _normalize_relative_parts(workspace, raw_path)

    dir_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    # Refuse FIFOs after fstat without waiting for a writer during open.
    file_flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC

    try:
        cur_fd = os.open(workspace, dir_flags)
    except OSError as exc:
        raise WorkspaceViolation(f"cannot open workspace directory {workspace}: {exc}") from exc

    try:
        for segment in parts[:-1]:
            try:
                next_fd = os.open(segment, dir_flags, dir_fd=cur_fd)
            except OSError as exc:
                raise WorkspaceViolation(f"cannot traverse workspace directory segment {segment!r}: {exc}") from exc
            os.close(cur_fd)
            cur_fd = next_fd

        leaf = parts[-1]
        try:
            file_fd = os.open(leaf, file_flags, dir_fd=cur_fd)
        except OSError as exc:
            raise WorkspaceViolation(f"cannot open workspace file {raw_path!r}: {exc}") from exc
    finally:
        os.close(cur_fd)

    try:
        st = os.fstat(file_fd)
        if not stat.S_ISREG(st.st_mode):
            raise WorkspaceViolation(f"workspace path {raw_path!r} is not a regular file")
        if st.st_size > max_bytes:
            raise WorkspaceViolation(
                f"workspace file {raw_path!r} is {st.st_size} bytes, exceeding limit of {max_bytes} bytes"
            )
    except BaseException:
        os.close(file_fd)
        raise

    return file_fd, st, "/".join(parts)


@contextmanager
def open_workspace_ro(
    workspace: Path,
    raw_path: str,
    *,
    max_bytes: int = MAX_READ_FILE_BYTES,
) -> Iterator[tuple[BinaryIO, os.stat_result, str]]:
    """Context manager yielding (binary_file_handle, stat_result, clean_rel_path)."""
    fd, st, clean_rel = open_workspace_fd_ro(workspace, raw_path, max_bytes=max_bytes)
    try:
        fh = os.fdopen(fd, "rb", closefd=True)
    except BaseException:
        os.close(fd)
        raise
    with fh:
        yield fh, st, clean_rel


@dataclass(frozen=True, slots=True)
class ArtifactFingerprint:
    sha256: str
    size_bytes: int
    rel_path: str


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
    fh: BinaryIO, st: os.stat_result, clean_rel: str, consume: Callable[[memoryview], object], *, consumed: int = 0
) -> None:
    remaining = st.st_size - consumed
    if remaining:
        buffer = memoryview(bytearray(min(remaining, 256 * 1024)))
        while remaining:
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
) -> str:
    """Hash the already-read prefix and the rest of the opened file, optionally copying both."""
    digest = hashlib.sha256(prefix)
    if destination is None:
        _read_stable_file(fh, st, clean_rel, digest.update, consumed=len(prefix))
    else:
        write = destination.write
        if prefix:
            write(prefix)

        def copy_and_hash(chunk: memoryview) -> None:
            write(chunk)
            digest.update(chunk)

        _read_stable_file(fh, st, clean_rel, copy_and_hash, consumed=len(prefix))
    return digest.hexdigest()


@contextmanager
def _pending_output_dir(cache_root: Path) -> Iterator[Path]:
    """Keep files private on the destination filesystem until a single rename."""
    with tempfile.TemporaryDirectory(prefix=".pending-", dir=cache_root) as pending:
        files = Path(pending) / "files"
        files.mkdir(mode=0o700)
        yield files


def _copy_open_workspace_file(fh: BinaryIO, st: os.stat_result, clean_rel: str, snapshot: Path) -> None:
    """Copy an already validated open input to a private read-only file."""
    with snapshot.open("xb") as destination:
        _read_stable_file(fh, st, clean_rel, destination.write)
        os.fchmod(destination.fileno(), 0o444)


def file_sha256_ro(workspace: Path, raw_path: str) -> ArtifactFingerprint:
    """Fingerprint a stable opened artifact without copying its contents."""
    with open_workspace_ro(workspace, raw_path) as (fh, st, clean_rel):
        return ArtifactFingerprint(_hash_open_file(fh, st, clean_rel), st.st_size, clean_rel)


def snapshot_workspace_file(workspace: Path, raw_path: str, staging_dir: Path) -> tuple[Path, ArtifactFingerprint]:
    """Write a read-only snapshot into the caller's private staging directory."""
    with open_workspace_ro(workspace, raw_path) as (fh, st, clean_rel):
        # Ghidra 12+ rejects dot-prefixed file/path elements during importProgram(); normalize leading dots.
        leaf = Path(clean_rel).name
        if leaf.startswith("."):
            leaf = "_" + (leaf.lstrip(".") or "input.bin")
        snapshot = staging_dir / leaf
        with snapshot.open("xb") as destination:
            digest = _hash_open_file(fh, st, clean_rel, destination)
            os.fchmod(destination.fileno(), 0o444)
    return snapshot, ArtifactFingerprint(digest, st.st_size, clean_rel)


def ensure_cache_dir(workspace: Path, *subparts: str) -> Path:
    """Create and return a private 0700 directory inside workspace/analysis_cache/ via O_NOFOLLOW."""
    ws_resolved = canonical_workspace(workspace)
    for part in subparts:
        if not _SAFE_TAG_RE.match(part) or part in (".", "..") or part in BLOCKED_SEGMENTS:
            raise ToolInputError(f"invalid cache subdirectory name: {part!r}")

    dir_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    try:
        cur_fd = os.open(ws_resolved, dir_flags)
    except OSError as exc:
        raise WorkspaceViolation(f"workspace directory does not exist or is invalid: {ws_resolved}: {exc}") from exc

    # Traverse segment-by-segment with dir_fd + O_NOFOLLOW so pre-existing symlinks or TOCTOU
    # swaps cannot redirect cache creation outside workspace, and enforce 0700 via fchmod.
    try:
        for seg in (CACHE_DIR_NAME, *subparts):
            try:
                os.mkdir(seg, 0o700, dir_fd=cur_fd)
            except FileExistsError:
                pass
            except OSError as exc:
                raise WorkspaceViolation(f"cannot create cache directory {seg!r}: {exc}") from exc
            try:
                next_fd = os.open(seg, dir_flags, dir_fd=cur_fd)
            except OSError as exc:
                if exc.errno in (errno.ELOOP, errno.ENOTDIR):
                    raise WorkspaceViolation(f"refusing symlinked cache directory segment {seg!r}") from exc
                raise WorkspaceViolation(f"cannot open cache directory {seg!r}: {exc}") from exc
            try:
                st = os.fstat(next_fd)
                if not stat.S_ISDIR(st.st_mode):
                    raise WorkspaceViolation(f"cache path {seg!r} is not a directory")
                if (st.st_mode & 0o777) != 0o700:
                    with suppress(PermissionError):
                        os.fchmod(next_fd, 0o700)
            except BaseException:
                os.close(next_fd)
                raise
            os.close(cur_fd)
            cur_fd = next_fd
    finally:
        os.close(cur_fd)

    return ws_resolved.joinpath(CACHE_DIR_NAME, *subparts)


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

    ws_resolved = canonical_workspace(workspace)
    prefix_parts = _normalize_optional_prefix(prefix)
    dir_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC

    try:
        root_fd = os.open(ws_resolved, dir_flags)
    except OSError as exc:
        raise WorkspaceViolation(f"cannot open workspace directory {ws_resolved}: {exc}") from exc

    if _is_excluded_cache_parts(prefix_parts, include_cache=include_cache):
        os.close(root_fd)
        return {
            "workspace_dir": str(ws_resolved),
            "prefix": "/".join(prefix_parts),
            "glob": glob,
            "returned": 0,
            "has_more": False,
            "scan_truncated": False,
            "files": [],
        }

    cur_fd = root_fd
    try:
        for seg in prefix_parts:
            try:
                next_fd = os.open(seg, dir_flags, dir_fd=cur_fd)
            except OSError as exc:
                raise WorkspaceViolation(f"cannot open workspace subdirectory {seg!r}: {exc}") from exc
            os.close(cur_fd)
            cur_fd = next_fd

        rows: list[tuple[int, str, int]] = []
        scanned = 0
        scan_truncated = False

        def walk(dir_fd: int, rel_prefix: tuple[str, ...], depth: int) -> None:
            nonlocal scanned, scan_truncated
            if depth > _MAX_LIST_DEPTH or scan_truncated:
                return
            dirs: list[tuple[str, tuple[str, ...]]] = []
            try:
                with os.scandir(dir_fd) as it:
                    for entry in it:
                        if scanned >= _MAX_LIST_SCAN_ENTRIES:
                            scan_truncated = True
                            return
                        scanned += 1
                        name = entry.name
                        if name in BLOCKED_SEGMENTS:
                            continue
                        child_rel = (*rel_prefix, name)
                        if _is_excluded_cache_parts(child_rel, include_cache=include_cache):
                            continue
                        try:
                            if entry.is_symlink():
                                continue
                            is_dir = entry.is_dir(follow_symlinks=False)
                        except OSError:
                            continue
                        if is_dir:
                            if depth < _MAX_LIST_DEPTH:
                                dirs.append((name, child_rel))
                            continue
                        rel_str = "/".join(child_rel)
                        # Check glob match BEFORE stat() so non-matching files skip syscalls.
                        if not (fnmatch.fnmatchcase(name, glob) or fnmatch.fnmatchcase(rel_str, glob)):
                            continue
                        try:
                            st = entry.stat(follow_symlinks=False)
                        except OSError:
                            continue
                        if stat.S_ISREG(st.st_mode):
                            rows.append((st.st_mtime_ns, rel_str, st.st_size))
            except OSError:
                return
            dirs.sort(key=lambda item: item[0])
            for name, child_rel in dirs:
                if scan_truncated:
                    return
                try:
                    sub_fd = os.open(name, dir_flags, dir_fd=dir_fd)
                except OSError:
                    continue
                try:
                    walk(sub_fd, child_rel, depth + 1)
                finally:
                    os.close(sub_fd)

        walk(cur_fd, prefix_parts, 0)
    finally:
        os.close(cur_fd)

    def _safe_mtime_iso(mtime_ns: int) -> str:
        try:
            return datetime.fromtimestamp(mtime_ns / 1e9, tz=UTC).isoformat()
        except (OSError, OverflowError, ValueError):
            return datetime.fromtimestamp(0, tz=UTC).isoformat()

    rows.sort(key=lambda item: (-item[0], item[1]))
    has_more = len(rows) > limit or scan_truncated
    selected = rows[:limit]
    files = [
        {
            "rel_path": rel_str,
            "size_bytes": size_bytes,
            "mtime_iso": _safe_mtime_iso(mtime_ns),
        }
        for mtime_ns, rel_str, size_bytes in selected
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


def _trim_incomplete_utf8_tail(raw: bytes) -> bytes:
    """Trim 1..3 trailing bytes of a split multibyte UTF-8 sequence at a page boundary."""
    n = len(raw)
    if n == 0 or raw[-1] < 0x80:
        return raw
    # Walk back up to 3 bytes to locate the leading byte of the final UTF-8 sequence.
    start = max(0, n - 3)
    for i in range(n - 1, start - 1, -1):
        b = raw[i]
        if (b & 0xC0) != 0x80:
            expected = 2 if (b & 0xE0) == 0xC0 else 3 if (b & 0xF0) == 0xE0 else 4 if (b & 0xF8) == 0xF0 else 1
            if n - i < expected:
                return raw[:i]
            return raw
    return raw


def read_workspace_text(
    workspace: Path,
    path: str,
    *,
    offset: int = 0,
    max_bytes: int = 32768,
) -> dict[str, Any]:
    """Read a bounded UTF-8 text slice from a workspace file (ideal for paging large UART logs)."""
    if type(offset) is not int or offset < 0:
        raise ToolInputError("offset must be a non-negative integer")
    if type(max_bytes) is not int or not 1 <= max_bytes <= MAX_TEXT_SLICE_BYTES:
        raise ToolInputError(f"max_bytes must be an integer in 1..{MAX_TEXT_SLICE_BYTES}")

    fd, st, clean_rel = open_workspace_fd_ro(workspace, path)
    try:
        total_size = st.st_size
        if offset >= total_size:
            raw = b""
        else:
            to_read = min(max_bytes, total_size - offset)
            raw = _pread_exact(fd, to_read, offset, clean_rel)
            if offset + len(raw) < total_size:
                trimmed = _trim_incomplete_utf8_tail(raw)
                if trimmed:
                    raw = trimmed
        _assert_unchanged_file(fd, st, clean_rel)
    finally:
        os.close(fd)

    next_offset = offset + len(raw)
    return {
        "path": clean_rel,
        "offset": offset,
        "length": len(raw),
        "next_offset": next_offset,
        "total_size": total_size,
        "has_more": next_offset < total_size,
        "text": raw.decode("utf-8", errors="replace"),
    }
