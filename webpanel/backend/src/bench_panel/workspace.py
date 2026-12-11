"""Safe, symlink-refusing workspace artifact browser, hex slicer, CAN log reader, and upload handler."""

from __future__ import annotations

import errno
import functools
import hashlib
import heapq
import json
import logging
import math
import os
import re
import stat
import sys
import threading
from collections import OrderedDict
from collections.abc import Callable, Generator, Iterator
from concurrent.futures import Future
from contextlib import ExitStack, closing, contextmanager
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, BinaryIO, TypeVar, cast
from uuid import uuid4

import cantools
import yaml
from cantools.database.errors import UnsupportedDatabaseFormatError

from .wire_json import SURROGATE_RE, _unique_object, decode_wire_json

logger = logging.getLogger(__name__)

MAX_HEX_SLICE_BYTES = 65536
MAX_STRINGS_SCAN_BYTES = 16 * 1024 * 1024
MAX_UPLOAD_DBC_BYTES = 1 * 1024 * 1024
# Raised to 64 MiB to accommodate full unpacked MCU/switch images (e.g., 40 MiB Cisco IOS).
MAX_UPLOAD_BIN_BYTES = 64 * 1024 * 1024
_MAX_CACHE_ARTIFACTS = 256
_MAX_CACHE_SCAN_ENTRIES = 4096
_MAX_CACHE_DEPTH = 6
_CACHE_ARTIFACT_BUCKETS = ("scripts", "extracted")
MAX_SIDECAR_BYTES = 16 * 1024
MAX_DEVICES_YAML_BYTES = 256 * 1024
MAX_CAN_LINE_BYTES = 256 * 1024
_STRINGS_CHUNK_BYTES = 256 * 1024
_ASCII_UNIT = rb"[\x20-\x7e]"
_ASCII_UNITS = re.compile(_ASCII_UNIT + rb"++")
_ASCII_TAIL_DELIMITER = re.compile(rb".*[^\x20-\x7e]", re.DOTALL)
_MAX_STRING_DISPLAY_LEN = 256
_DBC_CACHE_MAX = 8
_MAX_SAFE_JSON_INTEGER = (1 << 53) - 1
_CAN_INDEX_CACHE_MAX = 8
_CAN_INDEX_STRIDE = 32
_CAN_INDEX_CHECKPOINTS = 1024
_MAX_CAN_LOG_BYTES = 128 * 1024 * 1024
_MAX_CAN_LOG_RECORD_READS = 1_000_000
_CAN_LOG_RECORD_LIMIT_ERROR = "CAN log exceeds the pagination record-read limit"
_VERIFIED_SUFFIX = ".verified.json"
_VERIFIED_DIGEST = re.compile(r"[0-9a-f]{64}")
_SAFE_FILENAME_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,199}")
_UPLOAD_STAGE_PREFIX = ".panel-upload-"
_READ_LEAF_FLAGS = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
_DIR_READ_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
_CAN_STD_LOG_ID = re.compile(r"0[xX][0-7][0-9A-Fa-f]{2}")
_CAN_EXT_LOG_ID = re.compile(r"0[xX][01][0-9A-Fa-f]{7}")
_CAN_LOG_DATA = re.compile(r"(?:[0-9A-Fa-f]{2}){0,8}")
_CAN_LOG_JSON_DECODER = json.JSONDecoder(object_pairs_hook=_unique_object)

_FileVersion = tuple[int, int, int, int, int]
_dbc_cache_lock = threading.Lock()
_dbc_cache: OrderedDict[_FileVersion, cantools.database.Database] = OrderedDict()
_dbc_loading: dict[_FileVersion, Future[cantools.database.Database]] = {}

_devices_cache_lock = threading.Lock()
_devices_cache_key: _FileVersion | None = None
_devices_cache_val: list[dict[str, Any]] = []


class WorkspaceAccessError(ValueError):
    """Raised when a workspace path or upload violates containment or safety bounds."""

    def __init__(self, message: str, *, status_code: int = 400) -> None:
        super().__init__(message)
        self.message = message
        self.status_code = status_code


class _WorkspaceFileUnavailable(WorkspaceAccessError):
    """A validated path can no longer be opened as a regular file."""

    def revision_conflict(self, label: str) -> WorkspaceAccessError:
        return WorkspaceAccessError(f"{label} is no longer available as the same regular file", status_code=409)


class FileReadCancelled(Exception):
    """The request no longer needs this workspace read."""


def _check_file_read_cancelled(stop: threading.Event | None) -> None:
    if stop is not None and stop.is_set():
        raise FileReadCancelled


@dataclass(frozen=True, slots=True)
class WorkspaceRoot:
    """A held workspace directory, or an observed absence, for multi-source reads."""

    path: Path
    fd: int | None

    def require_current(self) -> None:
        try:
            current = self.path.lstat()
            if self.fd is not None and os.path.samestat(current, os.fstat(self.fd)):
                return
        except FileNotFoundError:
            if self.fd is None:
                return
        except OSError as exc:
            raise WorkspaceAccessError("Workspace directory changed; retry", status_code=409) from exc
        raise WorkspaceAccessError("Workspace directory changed; retry", status_code=409)


def open_workspace_root(workspace: Path, root: WorkspaceRoot | None = None) -> int:
    if root is None:
        return os.open(workspace, _DIR_READ_FLAGS)
    if root.fd is None:
        raise FileNotFoundError(errno.ENOENT, "Workspace was absent", root.path)
    return os.dup(root.fd)


@contextmanager
def pin_workspace_root(workspace: Path) -> Iterator[WorkspaceRoot]:
    try:
        fd = open_workspace_root(workspace)
    except FileNotFoundError:
        yield WorkspaceRoot(workspace, None)
        return
    except OSError as exc:
        raise _workspace_file_open_error("Unable to open workspace directory", exc) from exc
    try:
        yield WorkspaceRoot(workspace, fd)
    finally:
        os.close(fd)


def _validate_rel_parts(rel_path: str) -> tuple[str, ...]:
    if not rel_path or "\0" in rel_path or rel_path.startswith("/") or "\\" in rel_path:
        raise WorkspaceAccessError("Invalid relative workspace path")
    parts = tuple(p for p in rel_path.split("/") if p != "")
    if not parts or any(p in (".", "..") for p in parts):
        raise WorkspaceAccessError("Path traversal is not permitted")
    if parts[0] == ".audit" or any(p.startswith(".write_audit") for p in parts):
        raise WorkspaceAccessError("Audit ledger is only accessible via /api/audit", status_code=403)
    if parts[0] == ".panel":
        raise WorkspaceAccessError("Panel session journal is only accessible via /api/session/*", status_code=403)
    if parts[0].startswith(_UPLOAD_STAGE_PREFIX):
        raise WorkspaceAccessError("Upload has not been published", status_code=403)
    if parts[0] == "analysis_cache" and len(parts) > 1 and (
        parts[1] == "ghidra" or any(p.startswith(".") for p in parts[1:])
    ):
        raise WorkspaceAccessError(
            "Internal Ghidra/staging cache files are not accessible via webpanel",
            status_code=403,
        )
    return parts


def _workspace_file_open_error(message: str, exc: OSError) -> WorkspaceAccessError:
    if exc.errno == errno.ENOENT:
        return _WorkspaceFileUnavailable(message, status_code=404)
    if exc.errno in (errno.ENOTDIR, errno.EISDIR, errno.ELOOP, errno.ENXIO, errno.ENODEV):
        return _WorkspaceFileUnavailable(message, status_code=403)
    return WorkspaceAccessError(message, status_code=403)


@contextmanager
def _workspace_file_parent(workspace: Path, parts: tuple[str, ...], root: WorkspaceRoot | None) -> Iterator[int]:
    borrowed = root.fd if root is not None else None
    try:
        cur_fd = borrowed if borrowed is not None else open_workspace_root(workspace, root)
    except OSError as exc:
        raise _WorkspaceFileUnavailable(f"Workspace unavailable: {exc.strerror}", status_code=404) from exc
    try:
        for segment in parts[:-1]:
            try:
                next_fd = os.open(segment, _DIR_READ_FLAGS, dir_fd=cur_fd)
            except OSError as exc:
                raise _workspace_file_open_error(f"Cannot enter {segment!r}: {exc.strerror}", exc) from exc
            if cur_fd != borrowed:
                os.close(cur_fd)
            cur_fd = next_fd

        yield cur_fd
    finally:
        if cur_fd != borrowed:
            os.close(cur_fd)


def open_workspace_file_ro(
    workspace: Path, rel_path: str, *, root: WorkspaceRoot | None = None,
) -> tuple[int, os.stat_result, str]:
    """Open a regular file inside workspace without following symlinks on any path component."""
    parts = _validate_rel_parts(rel_path)
    with _workspace_file_parent(workspace, parts, root) as cur_fd:
        try:
            file_fd = os.open(parts[-1], _READ_LEAF_FLAGS, dir_fd=cur_fd)
        except OSError as exc:
            raise _workspace_file_open_error(f"Cannot open {rel_path!r}: {exc.strerror}", exc) from exc

    try:
        st = os.fstat(file_fd)
        if not stat.S_ISREG(st.st_mode):
            raise _WorkspaceFileUnavailable("Target is not a regular file")
        return file_fd, st, "/".join(parts)
    except BaseException:
        os.close(file_fd)
        raise


def _classify_artifact(name: str, *, in_dumps: bool, has_verified: bool) -> str:
    lower = name.lower()
    if lower.endswith(".dbc"):
        return "dbc"
    if lower.endswith(".jsonl"):
        return "can_log" if ("can" in lower or "frame" in lower or "uds" in lower) else "jsonl_log"
    if in_dumps and lower.endswith(".bin"):
        if has_verified or "spi" in lower or "pre_write" in lower:
            return "spi_dump"
        if "jtag" in lower or "swd" in lower:
            return "jtag_dump"
        return "dump_bin"
    if lower.startswith("serial_") and lower.endswith(".bin"):
        return "serial_raw"
    if lower.startswith("serial_") and lower.endswith((".log", ".txt")):
        return "serial_preview"
    if lower.endswith(".bin"):
        return "binary_image"
    if lower.endswith((".log", ".txt")):
        return "text_log"
    return "other"


def _is_visible_artifact_name(name: str) -> bool:
    return not name.startswith(".") and "\\" not in name and SURROGATE_RE.search(name) is None


def is_artifact_listing_path(rel_path: str) -> bool:
    """Whether a workspace-relative change can affect the artifact listing."""
    parts = rel_path.split("/")
    root = parts[0]
    if len(parts) == 1:
        return bool(root) and _is_visible_artifact_name(root)
    if root == "dumps":
        return len(parts) == 2 and _is_visible_artifact_name(parts[1])
    return (
        root == "analysis_cache"
        and parts[1] in _CACHE_ARTIFACT_BUCKETS
        and len(parts) <= _MAX_CACHE_DEPTH + 3
        and all(_is_visible_artifact_name(part) for part in parts[2:])
    )


def _entry_is_current(dir_fd: int, name: str, observed: os.stat_result) -> bool:
    try:
        current = os.stat(name, dir_fd=dir_fd, follow_symlinks=False)
    except OSError:
        return False
    return _file_version(current) == _file_version(observed)


def _read_sidecar_json(dir_fd: int, filename: str, observed: os.stat_result) -> dict[str, Any] | None:
    if observed.st_size > MAX_SIDECAR_BYTES:
        return None
    try:
        fd = os.open(filename, _READ_LEAF_FLAGS, dir_fd=dir_fd)
    except OSError:
        return None
    try:
        version = _file_version(observed)
        if _file_version(os.fstat(fd)) != version:
            return None
        parsed = decode_wire_json(_read_file_version(fd, version))
        if isinstance(parsed, dict) and _entry_is_current(dir_fd, filename, observed):
            return parsed
        return None
    except (OSError, RecursionError, ValueError):
        return None
    finally:
        os.close(fd)


def _matches_dump_receipt(record: dict[str, Any], name: str, size: int, directories: tuple[Path, ...]) -> bool:
    digest = record.get("sha256")
    chip_name = record.get("chip_name")
    size_bytes = record.get("size_bytes")
    recorded_path = record.get("path")
    return (
        record.get("tool") == "dump_spi_flash_verified"
        and isinstance(digest, str)
        and _VERIFIED_DIGEST.fullmatch(digest) is not None
        and isinstance(chip_name, str)
        and bool(chip_name.strip())
        and type(size_bytes) is int
        and size == size_bytes > 0
        and any(recorded_path == str(directory / name) for directory in directories)
    )


def list_artifacts(workspace: Path, *, root: WorkspaceRoot | None = None) -> dict[str, Any]:
    """List visible workspace artifacts without publishing entries from detached directories."""
    items: list[dict[str, Any]] = []
    verified_backups: list[dict[str, Any]] = []
    dbc_files: list[str] = []
    binary_images: list[dict[str, Any]] = []

    dir_flags = _DIR_READ_FLAGS
    try:
        ws_fd = open_workspace_root(workspace, root)
    except OSError:
        return {
            "workspace_dir": str(workspace),
            "workspace_exists": False,
            "artifacts": [],
            "verified_backups": [],
            "dbc_files": [],
            "binary_images": [],
        }

    # Keep these descriptors alive until their path bindings are checked together.
    directories: list[tuple[Path | str, int | None, int]] = [(workspace, None, ws_fd)]

    def open_listed_directory(parent_fd: int, name: str) -> int | None:
        try:
            fd = os.open(name, dir_flags, dir_fd=parent_fd)
        except OSError:
            return None
        directories.append((name, parent_fd, fd))
        return fd

    def scan_directory(dir_fd: int, prefix: str, *, in_dumps: bool) -> None:
        raw_entries: dict[str, os.stat_result] = {}
        try:
            with os.scandir(dir_fd) as it:
                for entry in it:
                    if not _is_visible_artifact_name(entry.name):
                        continue
                    try:
                        if not entry.is_file(follow_symlinks=False):
                            continue
                        st = entry.stat(follow_symlinks=False)
                    except OSError:
                        continue
                    if stat.S_ISREG(st.st_mode):
                        raw_entries[entry.name] = st
        except OSError:
            return

        sidecar_names = {n for n in raw_entries if n.endswith(_VERIFIED_SUFFIX)}
        paired_sidecars: set[str] = set()
        receipt_directories: tuple[Path, ...] = ()
        if in_dumps and sidecar_names:
            root = workspace.absolute()
            # FastMCP can resolve trusted ancestor aliases before recording a dump's path.
            canonical_root = Path(os.path.realpath(root.parent)) / root.name
            receipt_directories = (root / prefix, canonical_root / prefix)

        for name, st in raw_entries.items():
            if name in sidecar_names:
                continue
            rel = f"{prefix}/{name}" if prefix else name
            verification: dict[str, Any] | None = None
            if receipt_directories and (sidecar_name := name + _VERIFIED_SUFFIX) in sidecar_names:
                record = _read_sidecar_json(dir_fd, sidecar_name, raw_entries[sidecar_name])
                if (
                    record is not None
                    and _matches_dump_receipt(record, name, st.st_size, receipt_directories)
                    and _entry_is_current(dir_fd, name, st)
                ):
                    verification = record
                paired_sidecars.add(sidecar_name)

            kind = _classify_artifact(name, in_dumps=in_dumps, has_verified=verification is not None)
            mtime_iso = datetime.fromtimestamp(st.st_mtime, tz=UTC).isoformat()
            entry_dict: dict[str, Any] = {
                "path": rel,
                "name": name,
                "directory": prefix or ".",
                "kind": kind,
                "size_bytes": st.st_size,
                "mtime": mtime_iso,
                "verification": verification,
            }
            items.append(entry_dict)

            if kind == "dbc":
                dbc_files.append(rel)
            if name.lower().endswith(".bin") and kind != "serial_raw":
                # Never list UART serial_*.bin / serial_tx_*.bin logs in SPI/JTAG flash selectors.
                binary_images.append(
                    {
                        "path": rel,
                        "name": name,
                        "size_bytes": st.st_size,
                        "mtime": mtime_iso,
                        "verified": verification is not None,
                    }
                )
            if verification is not None:
                vendor = verification.get("vendor")
                verified_backups.append(
                    {
                        "path": rel,
                        "name": name,
                        "size_bytes": st.st_size,
                        "mtime": mtime_iso,
                        "chip_name": verification["chip_name"],
                        "vendor": vendor if isinstance(vendor, str) else None,
                        "sha256": verification["sha256"],
                        "verification": verification,
                    }
                )

        # A standalone sidecar is inspectable metadata, not a verified artifact.
        for orphan in sorted(sidecar_names - paired_sidecars):
            st = raw_entries[orphan]
            rel = f"{prefix}/{orphan}" if prefix else orphan
            items.append(
                {
                    "path": rel,
                    "name": orphan,
                    "directory": prefix or ".",
                    "kind": "verification_sidecar",
                    "size_bytes": st.st_size,
                    "mtime": datetime.fromtimestamp(st.st_mtime, tz=UTC).isoformat(),
                    "verification": None,
                }
            )

    def scan_cache_bucket(root_fd: int, prefix: str) -> None:
        # Keep the newest visible files encountered within a bounded directory walk.
        scanned = 0

        def walk_cache(dir_fd: int, rel_prefix: str, depth: int) -> Generator[tuple[int, str, str, int], None, None]:
            nonlocal scanned
            if scanned >= _MAX_CACHE_SCAN_ENTRIES:
                return
            try:
                with os.scandir(dir_fd) as it:
                    while scanned < _MAX_CACHE_SCAN_ENTRIES and (entry := next(it, None)) is not None:
                        scanned += 1
                        name = entry.name
                        if not _is_visible_artifact_name(name):
                            continue
                        try:
                            st = entry.stat(follow_symlinks=False)
                        except OSError:
                            continue
                        if stat.S_ISDIR(st.st_mode) and depth < _MAX_CACHE_DEPTH:
                            try:
                                sub_fd = os.open(name, dir_flags, dir_fd=dir_fd)
                            except OSError:
                                continue
                            try:
                                yield from walk_cache(sub_fd, f"{rel_prefix}/{name}", depth + 1)
                            finally:
                                os.close(sub_fd)
                        elif stat.S_ISREG(st.st_mode):
                            yield st.st_mtime_ns, rel_prefix, name, st.st_size
            except OSError:
                return

        with closing(walk_cache(root_fd, prefix, 0)) as files:
            newest = heapq.nlargest(_MAX_CACHE_ARTIFACTS, files)
        for mtime_ns, rel_prefix, name, size in newest:
            mtime_iso = datetime.fromtimestamp(mtime_ns / 1_000_000_000, tz=UTC).isoformat()
            kind = _classify_artifact(name, in_dumps=False, has_verified=False)
            items.append(
                {
                    "path": f"{rel_prefix}/{name}",
                    "name": name,
                    "directory": rel_prefix,
                    "kind": kind,
                    "size_bytes": size,
                    "mtime": mtime_iso,
                    "verification": None,
                }
            )

    try:
        scan_directory(ws_fd, "", in_dumps=False)
        dumps_fd = open_listed_directory(ws_fd, "dumps")
        if dumps_fd is not None:
            scan_directory(dumps_fd, "dumps", in_dumps=True)
        cache_fd = open_listed_directory(ws_fd, "analysis_cache")
        if cache_fd is not None:
            for bucket in _CACHE_ARTIFACT_BUCKETS:
                bucket_fd = open_listed_directory(cache_fd, bucket)
                if bucket_fd is not None:
                    scan_cache_bucket(bucket_fd, f"analysis_cache/{bucket}")

        items.sort(key=lambda x: x["mtime"], reverse=True)
        verified_backups.sort(key=lambda x: x["mtime"], reverse=True)
        binary_images.sort(key=lambda x: x["mtime"], reverse=True)
        dbc_files.sort()
        for name, parent_fd, fd in reversed(directories):
            try:
                current = os.stat(name, dir_fd=parent_fd, follow_symlinks=False)
                still_bound = os.path.samestat(current, os.fstat(fd))
            except OSError as exc:
                raise WorkspaceAccessError("Artifact directory changed during listing; retry", status_code=409) from exc
            if not still_bound:
                raise WorkspaceAccessError("Artifact directory changed during listing; retry", status_code=409)
    finally:
        for _, _, fd in reversed(directories):
            os.close(fd)
    return {
        "workspace_dir": str(workspace),
        "workspace_exists": True,
        "artifacts": items,
        "verified_backups": verified_backups,
        "dbc_files": dbc_files,
        "binary_images": binary_images,
    }


def _pread_exact(fd: int, count: int, offset: int, label: str) -> bytes:
    if count <= 0:
        return b""
    data = os.pread(fd, count, offset)
    if len(data) == count:
        return data
    chunks = [data]
    read = len(data)
    while read < count:
        if not data:
            raise WorkspaceAccessError(f"{label} shortened while reading", status_code=409)
        data = os.pread(fd, count - read, offset + read)
        chunks.append(data)
        read += len(data)
    return b"".join(chunks)


def _check_stable(fd: int, initial_st: os.stat_result, label: str) -> None:
    if _file_version(os.fstat(fd)) != _file_version(initial_st):
        raise WorkspaceAccessError(f"{label} changed while being read", status_code=409)


@dataclass(frozen=True, slots=True)
class _ArtifactSnapshot:
    root: WorkspaceRoot
    fd: int
    stat: os.stat_result
    path: str

    def require_current(self) -> None:
        _require_current_workspace_file(self.root, self.path, self.stat)
        self.root.require_current()


@contextmanager
def _open_artifact_snapshot(
    workspace: Path, rel_path: str, *, revision_pinned: bool = False,
) -> Iterator[_ArtifactSnapshot]:
    try:
        with pin_workspace_root(workspace) as root:
            fd, info, path = open_workspace_file_ro(workspace, rel_path, root=root)
            try:
                yield _ArtifactSnapshot(root, fd, info, path)
            finally:
                os.close(fd)
    except _WorkspaceFileUnavailable as exc:
        if revision_pinned:
            raise exc.revision_conflict("Artifact") from exc
        raise


def _require_artifact_revision(st: os.stat_result, revision: str | None) -> str:
    current = hashlib.sha256(repr(_file_version(st)).encode("ascii")).hexdigest()
    if revision is not None and revision != current:
        raise WorkspaceAccessError("Artifact changed between requests", status_code=409)
    return current


def read_hex_slice(
    workspace: Path,
    rel_path: str,
    *,
    offset: int = 0,
    length: int = 4096,
    revision: str | None = None,
    stop: threading.Event | None = None,
) -> dict[str, Any]:
    if offset < 0:
        raise WorkspaceAccessError("offset must be >= 0")
    clamped_len = max(1, min(int(length), MAX_HEX_SLICE_BYTES))
    _check_file_read_cancelled(stop)
    with _open_artifact_snapshot(workspace, rel_path, revision_pinned=revision is not None) as snapshot:
        current_revision = _require_artifact_revision(snapshot.stat, revision)
        total = snapshot.stat.st_size
        count = min(clamped_len, max(0, total - offset))
        data = _pread_exact(snapshot.fd, count, offset, snapshot.path)
        _check_file_read_cancelled(stop)
        snapshot.require_current()
    return {
        "path": snapshot.path,
        "revision": current_revision,
        "total_size": total,
        "offset": offset,
        "length": len(data),
        "bytes": list(data),
        "slice_sha256": hashlib.sha256(data).hexdigest(),
    }


@functools.lru_cache(maxsize=64)
def _ascii_run_regex(min_len: int) -> re.Pattern[bytes]:
    rest = b"{" + str(min_len - 1).encode("ascii") + b",}+"
    return re.compile(_ASCII_UNIT + b"(?<!" + _ASCII_UNIT + _ASCII_UNIT + b")" + _ASCII_UNIT + rest)


def _ascii_tail_start(buf: bytes, start: int, split: int) -> int:
    end = split
    while split > start and 0x20 <= buf[split - 1] <= 0x7E:
        split -= 1
        if end - split == 8 and split > start:
            while split - 256 >= start and _ASCII_UNITS.fullmatch(buf, split - 256, split):
                split -= 256
            # Greedy matching leaves the last nonprintable byte at match.end() - 1.
            base = max(start, split - 256)
            delimiter = _ASCII_TAIL_DELIMITER.match(buf, base, split)
            return delimiter.end() if delimiter is not None else base
    return split


def extract_strings(
    workspace: Path,
    rel_path: str,
    *,
    min_len: int = 4,
    query: str = "",
    limit: int = 200,
    revision: str | None = None,
    stop: threading.Event | None = None,
) -> dict[str, Any]:
    """C-accelerated streaming ASCII string extractor with chunk-boundary carry-over."""
    min_len = max(3, min(int(min_len), 64))
    limit = max(1, min(int(limit), 500))
    can_match = not query or (query.isascii() and query.isprintable())
    needle_bytes = query.lower().encode("ascii") if can_match else b""
    matches: list[dict[str, Any]] = []
    scanned = 0
    truncated = False
    _check_file_read_cancelled(stop)
    with _open_artifact_snapshot(workspace, rel_path, revision_pinned=revision is not None) as snapshot:
        current_revision = _require_artifact_revision(snapshot.stat, revision)
        cap = min(snapshot.stat.st_size, MAX_STRINGS_SCAN_BYTES)
        min_chars = max(min_len, len(needle_bytes))
        if can_match and min_chars <= cap:
            pattern = None if needle_bytes else _ascii_run_regex(min_len)
            needle_len = len(needle_bytes)
            overlap = needle_len - 1
            run_start = 0
            run_size = 0
            preview = b""
            suffix = b""
            needle_found = not needle_bytes

            def extend(chunk: bytes, lo: int, hi: int) -> None:
                nonlocal run_size, preview, suffix, needle_found, lower
                run_size += hi - lo
                if len(preview) < _MAX_STRING_DISPLAY_LEN:
                    preview += chunk[lo : min(hi, lo + _MAX_STRING_DISPLAY_LEN - len(preview))]
                if needle_found:
                    return
                if lower is None:
                    lower = chunk.lower()
                if lower.find(needle_bytes, lo, hi) != -1:
                    needle_found = True
                    suffix = b""
                    return
                if overlap:
                    if suffix:
                        boundary = suffix + lower[lo : min(hi, lo + overlap)]
                        if needle_bytes in boundary:
                            needle_found = True
                            suffix = b""
                            return
                        if hi - lo < overlap:
                            suffix = boundary[-overlap:]
                            return
                    suffix = lower[max(lo, hi - overlap) : hi]

            while True:
                _check_file_read_cancelled(stop)
                base = scanned
                requested = min(_STRINGS_CHUNK_BYTES, cap - base)
                chunk = _pread_exact(snapshot.fd, requested, base, snapshot.path)
                scanned += len(chunk)
                final = scanned == cap
                lower: bytes | None = None
                start = 0

                if run_size:
                    leading = _ASCII_UNITS.match(chunk)
                    if leading:
                        start = leading.end()
                        extend(chunk, 0, start)
                    if start == len(chunk) and not final:
                        continue
                    if run_size >= min_chars and needle_found:
                        if len(matches) == limit:
                            truncated = True
                            scanned = base + start
                            break
                        matches.append({"offset": run_start, "text": preview.decode("ascii")})
                    run_size = 0
                    preview = suffix = b""
                    needle_found = not needle_bytes

                split = len(chunk) if final else _ascii_tail_start(chunk, start, len(chunk))
                if start < split:
                    if pattern is not None:
                        for match in pattern.finditer(chunk, start, split):
                            lo, hi = match.span()
                            if len(matches) == limit:
                                truncated = True
                                scanned = base + hi
                                break
                            text = chunk[lo : min(hi, lo + _MAX_STRING_DISPLAY_LEN)].decode("ascii")
                            matches.append({"offset": base + lo, "text": text})
                    else:
                        # Jump directly to needle occurrences in C rather than matching every ASCII run.
                        if lower is None:
                            lower = chunk.lower()
                        cursor = start
                        while (hit := lower.find(needle_bytes, cursor, split)) >= 0:
                            lo = _ascii_tail_start(chunk, cursor, hit)
                            hi = hit + needle_len
                            if hi < split and (suffix_m := _ASCII_UNITS.match(chunk, hi, split)):
                                hi = suffix_m.end()
                            if hi - lo >= min_chars:
                                if len(matches) == limit:
                                    truncated = True
                                    scanned = base + hi
                                    break
                                text = chunk[lo : min(hi, lo + _MAX_STRING_DISPLAY_LEN)].decode("ascii")
                                matches.append({"offset": base + lo, "text": text})
                            cursor = hi
                if truncated or final:
                    break
                if split < len(chunk):
                    run_start = base + split
                    extend(chunk, split, len(chunk))
        _check_file_read_cancelled(stop)
        snapshot.require_current()
    truncated |= snapshot.stat.st_size > cap

    return {
        "path": snapshot.path,
        "revision": current_revision,
        "total_size": snapshot.stat.st_size,
        "scanned_bytes": scanned,
        "min_len": min_len,
        "query": query,
        "matches": matches,
        "truncated": truncated,
    }


def _file_version(st: os.stat_result) -> _FileVersion:
    return st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns


def _require_current_workspace_file(root: WorkspaceRoot, path: str, expected: os.stat_result) -> None:
    try:
        # The path is the normalized name returned by open_workspace_file_ro.
        parts = tuple(path.split("/"))
        with _workspace_file_parent(root.path, parts, root) as parent:
            current = os.stat(parts[-1], dir_fd=parent, follow_symlinks=False)
    except (OSError, WorkspaceAccessError) as exc:
        raise WorkspaceAccessError(f"{path!r} changed while being read; retry", status_code=409) from exc
    if _file_version(current) != _file_version(expected):
        raise WorkspaceAccessError(f"{path!r} changed while being read; retry", status_code=409)


def _read_file_version(fd: int, version: _FileVersion) -> bytes:
    size = version[2]
    try:
        with os.fdopen(fd, "rb", closefd=False) as fh:
            data = fh.read(size + 1)
        after = _file_version(os.fstat(fd))
    except OSError as exc:
        raise WorkspaceAccessError(f"Unable to read workspace file: {exc.strerror}") from exc
    if len(data) != size or after != version:
        raise WorkspaceAccessError("File changed while being read", status_code=409)
    return data


def _parse_dbc(data: bytes | bytearray) -> cantools.database.Database:
    try:
        text = data.decode("cp1252", errors="replace")
        db = cast(cantools.database.Database, cantools.database.load_string(text, database_format="dbc"))
    except (UnsupportedDatabaseFormatError, cantools.database.errors.Error, ValueError, KeyError, IndexError) as exc:
        raise WorkspaceAccessError(f"Invalid DBC file: {exc}") from exc

    seen: set[tuple[bool, int]] = set()
    for msg in db.messages:
        key = (msg.is_extended_frame, msg.frame_id)
        if key in seen:
            frame_format = "extended" if msg.is_extended_frame else "standard"
            raise WorkspaceAccessError(f"Duplicate {frame_format} CAN frame ID {msg.frame_id:#x} in DBC file")
        seen.add(key)
    return db


_CanResult = TypeVar("_CanResult")


def _wait_for_can_read(flight: Future[_CanResult], stop: threading.Event | None) -> _CanResult:
    if stop is None:
        return flight.result()
    while True:
        _check_file_read_cancelled(stop)
        try:
            return flight.result(timeout=0.05)
        except TimeoutError:
            if flight.done():
                return flight.result()  # Preserve a TimeoutError from the owner.


def _load_dbc(fd: int, version: _FileVersion, stop: threading.Event | None) -> cantools.database.Database:
    if version[2] > MAX_UPLOAD_DBC_BYTES:
        raise WorkspaceAccessError("DBC file exceeds 1 MiB limit")
    with _dbc_cache_lock:
        cached = _dbc_cache.get(version)
        if cached is not None:
            _dbc_cache.move_to_end(version)
            return cached
        flight = _dbc_loading.get(version)
        owner = flight is None
        if flight is None:
            flight = _dbc_loading[version] = Future()
    if not owner:
        return _wait_for_can_read(flight, stop)
    try:
        db = _parse_dbc(_read_file_version(fd, version))
        with _dbc_cache_lock:
            _dbc_cache[version] = db
            if len(_dbc_cache) > _DBC_CACHE_MAX:
                _dbc_cache.popitem(last=False)
    except BaseException as exc:
        flight.set_exception(exc)
        raise
    else:
        flight.set_result(db)
        return db
    finally:
        with _dbc_cache_lock:
            del _dbc_loading[version]


def _decode_can_with_dbc(
    db: cantools.database.Database, arb_id: str, extended: bool, payload: bytes
) -> dict[str, Any] | None:
    try:
        msg = db.get_message_by_frame_id(int(arb_id, 16), force_extended_id=extended)
    except KeyError:
        return None
    if msg.is_fd or len(payload) != msg.length:
        return None
    try:
        decoded = cast("dict[str, Any]", msg.decode_simple(payload))
    except (cantools.database.DecodeError, OverflowError, ValueError):
        return None
    for key, value in decoded.items():
        if type(value) is int:
            if not -_MAX_SAFE_JSON_INTEGER <= value <= _MAX_SAFE_JSON_INTEGER:
                decoded[key] = str(value) if -sys.float_info.max <= value <= sys.float_info.max else None
        elif type(value) is float:
            if not math.isfinite(value):
                decoded[key] = None
        elif not isinstance(value, str):
            decoded[key] = str(value)  # cantools named choice
    return decoded


@dataclass(frozen=True, slots=True)
class _CanLogIndex:
    total_frames: int
    total_matched: int
    unique_ids: tuple[str, ...]
    stride: int
    # Absolute byte offset of a matched row and its zero-based index among all valid rows.
    checkpoints: tuple[tuple[int, int], ...]


_CanLogRow = tuple[int, str, bool, bool, int, str, int | float | None]
_CanIndexKey = tuple[_FileVersion, str, str]
_can_index_lock = threading.Lock()
_can_indexes: OrderedDict[_CanIndexKey, _CanLogIndex] = OrderedDict()
# A string is a deterministic scan-limit rejection, None is a failed owner that may be retried.
_can_index_loading: dict[_CanIndexKey, Future[_CanLogIndex | str | None]] = {}


def _passive_can_capture_required(path: str) -> WorkspaceAccessError:
    return WorkspaceAccessError(f"CAN diffs require passive captures; {path!r} is a transmit log or UDS transcript")


def _iter_can_log_rows(
    fh: BinaryIO,
    position: int,
    end: int,
    *,
    capture_path: str | None = None,
    allow_read: Callable[[], bool] | None = None,
) -> Iterator[_CanLogRow]:
    """Read CAN log rows, optionally requiring passive capture evidence for a diff."""
    discarding = False
    max_timestamp = sys.float_info.max
    while position < end:
        if allow_read is not None and not allow_read():
            return
        start = position
        raw_line = fh.readline(min(end - position, MAX_CAN_LINE_BYTES + 1))
        if not raw_line:
            raise WorkspaceAccessError("CAN log shortened while being read", status_code=409)
        position += len(raw_line)
        if discarding or len(raw_line) > MAX_CAN_LINE_BYTES:
            discarding = not raw_line.endswith(b"\n")
            continue
        if not raw_line.startswith(b"{") and not raw_line.lstrip(b" \t\r\n").startswith(b"{"):
            continue
        try:
            rec = _CAN_LOG_JSON_DECODER.decode(raw_line.decode("utf-8"))
        except (RecursionError, ValueError):
            continue
        if capture_path is not None and ("submitted" in rec or "submission_indeterminate" in rec or "dir" in rec):
            raise _passive_can_capture_required(capture_path)
        aid = rec.get("id")
        extended = rec.get("extended")
        rtr = rec.get("rtr", False)  # UDS transcripts contain data frames only.
        data = rec.get("data")
        if not isinstance(aid, str) or type(extended) is not bool or type(rtr) is not bool:
            continue
        if not (_CAN_EXT_LOG_ID if extended else _CAN_STD_LOG_ID).fullmatch(aid):
            continue
        if not isinstance(data, str) or not _CAN_LOG_DATA.fullmatch(data) or (rtr and data):
            continue
        payload_size = len(data) // 2
        dlc = rec.get("dlc", payload_size)
        if type(dlc) is not int or not 0 <= dlc <= 8 or (not rtr and dlc != payload_size):
            continue
        timestamp = rec.get("ts")
        if "ts" in rec and (type(timestamp) not in (int, float) or not -max_timestamp <= timestamp <= max_timestamp):
            continue
        yield start, aid, extended, rtr, dlc, data, timestamp


def _scan_can_page(
    fh: BinaryIO,
    size: int,
    offset: int,
    limit: int,
    arb_filter: str,
    data_filter: str,
    db: cantools.database.Database | None,
    cached: _CanLogIndex | None,
    stop: threading.Event | None,
) -> tuple[list[dict[str, Any]], _CanLogIndex]:
    frames: list[dict[str, Any]] = []
    if cached is not None:
        if offset >= cached.total_matched:
            return frames, cached
        slot = offset // cached.stride
        position, total_frames = cached.checkpoints[slot]
        matched = slot * cached.stride
        fh.seek(position)
    else:
        position = total_frames = matched = 0
        unique_ids: dict[str, str] = {}
        stride = _CAN_INDEX_STRIDE
        checkpoints: list[tuple[int, int]] = []

    remaining = _MAX_CAN_LOG_RECORD_READS
    cancelled = stop.is_set if stop is not None else None

    def allow_read() -> bool:
        nonlocal remaining
        if cancelled is not None and cancelled():
            raise FileReadCancelled
        if remaining == 0:
            raise WorkspaceAccessError(_CAN_LOG_RECORD_LIMIT_ERROR, status_code=413)
        remaining -= 1
        return True

    decode_cache: dict[tuple[str, bool, bytes], dict[str, Any] | None] | None = None
    for start, aid, extended, rtr, dlc, data, timestamp in _iter_can_log_rows(
        fh, position, size, allow_read=allow_read,
    ):
        row_index = total_frames
        total_frames += 1
        if cached is None and len(unique_ids) < 512:
            aid_key = aid.lower()
            unique_ids.setdefault(aid_key, aid)
        else:
            aid_key = aid.lower() if arb_filter else ""
        if arb_filter and arb_filter not in aid_key:
            continue
        if data_filter and data_filter not in data.lower():
            continue
        if cached is None and matched % stride == 0:
            if len(checkpoints) == _CAN_INDEX_CHECKPOINTS:
                # Keep every other checkpoint to bound memory even for very large logs.
                del checkpoints[1::2]
                stride *= 2
            if matched % stride == 0:
                checkpoints.append((start, row_index))
        if matched >= offset and len(frames) < limit:
            payload = bytes.fromhex(data)
            decoded = None
            if db is not None and not rtr:
                if decode_cache is None:
                    decode_cache = {}
                cache_key = (aid_key or aid.lower(), extended, payload)
                if cache_key not in decode_cache:
                    decode_cache[cache_key] = _decode_can_with_dbc(db, aid, extended, payload)
                decoded = decode_cache[cache_key]
            frames.append(
                {
                    "index": row_index,
                    "timestamp": timestamp,
                    "arbitration_id": aid,
                    "extended": extended,
                    "rtr": rtr,
                    "dlc": dlc,
                    "data_hex": payload.hex(" ").upper(),
                    "decoded": decoded,
                }
            )
            if cached is not None and len(frames) == limit:
                break
        matched += 1

    if cached is None:
        cached = _CanLogIndex(total_frames, matched, tuple(unique_ids.values()), stride, tuple(checkpoints))
    return frames, cached


def _read_can_page(
    fh: BinaryIO,
    st: os.stat_result,
    clean_rel: str,
    key: _CanIndexKey,
    *,
    offset: int,
    limit: int,
    db: cantools.database.Database | None,
    stop: threading.Event | None,
) -> tuple[list[dict[str, Any]], _CanLogIndex]:
    _, arb_filter, data_filter = key
    fd = fh.fileno()
    loader: Future[_CanLogIndex | str | None] | None = None
    while True:
        _check_file_read_cancelled(stop)
        with _can_index_lock:
            cached = _can_indexes.get(key)
            if cached is not None:
                _can_indexes.move_to_end(key)
                break
            waiting = _can_index_loading.get(key)
            if waiting is None:
                loader = _can_index_loading[key] = Future()
                break
        outcome = _wait_for_can_read(waiting, stop)
        if isinstance(outcome, str):
            raise WorkspaceAccessError(outcome, status_code=413)
        if outcome is not None:
            cached = outcome
            break
        # Retry transient failures on a stable descriptor, with a single replacement owner.
        _check_stable(fd, st, clean_rel)

    published: _CanLogIndex | str | None = None
    try:
        frames, index = _scan_can_page(fh, st.st_size, offset, limit, arb_filter, data_filter, db, cached, stop)
        _check_stable(fd, st, clean_rel)
        published = index
        return frames, index
    except WorkspaceAccessError as exc:
        if exc.status_code == 413:
            _check_stable(fd, st, clean_rel)
            published = _CAN_LOG_RECORD_LIMIT_ERROR
        raise
    finally:
        if loader is not None:
            with _can_index_lock:
                if isinstance(published, _CanLogIndex):
                    _can_indexes[key] = published
                    if len(_can_indexes) > _CAN_INDEX_CACHE_MAX:
                        _can_indexes.popitem(last=False)
                del _can_index_loading[key]
            loader.set_result(published)


def read_can_log(
    workspace: Path,
    rel_path: str,
    *,
    offset: int = 0,
    limit: int = 200,
    arb_id: str | None = None,
    data_query: str | None = None,
    dbc_rel_path: str | None = None,
    revision: str | None = None,
    stop: threading.Event | None = None,
) -> dict[str, Any]:
    """Read CAN rows pinned to a log, filters and optional DBC snapshot."""
    offset = max(0, int(offset))
    limit = max(1, min(int(limit), 500))
    arb_filter = arb_id.strip().lower() if arb_id else ""
    data_filter = re.sub(r"[\s:_-]+", "", data_query.strip()).lower() if data_query else ""

    _check_file_read_cancelled(stop)
    try:
        with pin_workspace_root(workspace) as root, ExitStack() as files:
            try:
                fd, st, clean_rel = open_workspace_file_ro(workspace, rel_path, root=root)
            except _WorkspaceFileUnavailable as exc:
                if revision is not None:
                    raise exc.revision_conflict("CAN log") from exc
                raise
            files.callback(os.close, fd)
            key = (_file_version(st), arb_filter, data_filter)
            dbc_file = None
            dbc_version = None
            if dbc_rel_path:
                if Path(dbc_rel_path).suffix.lower() != ".dbc":
                    raise WorkspaceAccessError("DBC path must name a .dbc file")
                try:
                    dbc_file = open_workspace_file_ro(workspace, dbc_rel_path, root=root)
                except _WorkspaceFileUnavailable as exc:
                    if revision is not None:
                        raise exc.revision_conflict("DBC") from exc
                    raise
                files.callback(os.close, dbc_file[0])
                dbc_version = _file_version(dbc_file[1])
            current_revision = hashlib.sha256(repr((key, dbc_version)).encode()).hexdigest()
            if revision is not None and revision != current_revision:
                raise WorkspaceAccessError("CAN log, filters or DBC changed between pages", status_code=409)
            if st.st_size > _MAX_CAN_LOG_BYTES:
                raise WorkspaceAccessError("CAN log exceeds the 128 MiB pagination limit", status_code=413)
            _check_file_read_cancelled(stop)
            db = _load_dbc(dbc_file[0], dbc_version, stop) if dbc_file is not None and dbc_version is not None else None
            with os.fdopen(fd, "rb", closefd=False) as fh:
                frames, index = _read_can_page(
                    fh, st, clean_rel, key=key, offset=offset, limit=limit, db=db, stop=stop
                )
            _check_file_read_cancelled(stop)
            _require_current_workspace_file(root, clean_rel, st)
            if dbc_file is not None:
                _require_current_workspace_file(root, dbc_file[2], dbc_file[1])
            root.require_current()
    except _WorkspaceFileUnavailable as exc:
        if revision is not None:
            raise exc.revision_conflict("CAN log") from exc
        raise
    except OSError as exc:
        raise WorkspaceAccessError(f"Failed reading CAN log: {exc}") from exc

    return {
        "path": clean_rel,
        "size_bytes": st.st_size,
        "revision": current_revision,
        "total_frames": index.total_frames,
        "total_matched": index.total_matched,
        "offset": offset,
        "limit": limit,
        "unique_arbitration_ids": list(index.unique_ids),
        "frames": frames,
        "dbc_applied": dbc_rel_path,
    }


def _upload_limit(filename: str) -> tuple[int, bool]:
    if not _SAFE_FILENAME_RE.fullmatch(filename):
        raise WorkspaceAccessError(
            "Filename must be bare ASCII (letters, digits, '.', '_', '-'), max 200 chars"
        )
    lower = filename.lower()
    if lower.endswith(".dbc"):
        return MAX_UPLOAD_DBC_BYTES, True
    if lower.endswith(".bin"):
        return MAX_UPLOAD_BIN_BYTES, False
    raise WorkspaceAccessError("Only .dbc and .bin uploads are permitted")


def _write_all_fd(fd: int, data: bytes | bytearray) -> None:
    remaining: bytes | bytearray | memoryview = data
    while remaining:
        n = os.write(fd, remaining)
        if n == len(remaining):
            return
        if n <= 0:
            raise OSError(errno.EIO, "short upload write")
        remaining = memoryview(remaining)[n:]


def _require_upload_workspace(workspace: Path, observed: os.stat_result) -> None:
    try:
        current = workspace.lstat()
    except OSError as exc:
        raise WorkspaceAccessError("Workspace directory changed during upload", status_code=409) from exc
    if not os.path.samestat(current, observed):
        raise WorkspaceAccessError("Workspace directory changed during upload", status_code=409)


def _unlink_upload_entry(dir_fd: int, name: str, fd: int) -> bool:
    """Remove this upload's link, not a different inode now using the name."""
    try:
        entry = os.stat(name, dir_fd=dir_fd, follow_symlinks=False)
        if os.path.samestat(entry, os.fstat(fd)):
            os.unlink(name, dir_fd=dir_fd)
            return True
    except FileNotFoundError:
        pass
    return False


def save_uploaded_stream(workspace: Path, filename: str, stream: BinaryIO) -> dict[str, Any]:
    """Publish a complete, validated upload without exposing partial content or overwriting an artifact."""
    max_bytes, is_dbc = _upload_limit(filename)

    dir_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        ws_fd = os.open(os.fspath(workspace), dir_flags)
    except OSError as exc:
        raise WorkspaceAccessError(
            f"Workspace directory does not exist or is not accessible: {exc.strerror}",
            status_code=400,
        ) from exc

    try:
        ws_info = os.fstat(ws_fd)
        # Fail an existing-name upload before parsing or copying it. The link below
        # also refuses a name claimed after this check.
        try:
            os.stat(filename, dir_fd=ws_fd, follow_symlinks=False)
        except FileNotFoundError:
            pass
        else:
            raise FileExistsError(errno.EEXIST, os.strerror(errno.EEXIST), filename)

        dbc_data = bytearray() if is_dbc else None
        draft = f"{_UPLOAD_STAGE_PREFIX}{uuid4().hex}"
        file_fd = os.open(draft, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=ws_fd)
        published = False
        try:
            try:
                os.fchmod(file_fd, 0o600)
                total = 0
                digest = hashlib.sha256()
                while True:
                    chunk = stream.read(min(65536, max_bytes - total + 1))
                    if chunk == b"":
                        break
                    total += len(chunk)
                    if total > max_bytes:
                        raise WorkspaceAccessError(
                            f"File exceeds {max_bytes // (1024 * 1024)} MiB upload limit", status_code=413
                        )
                    if dbc_data is not None:
                        dbc_data.extend(chunk)
                    else:
                        _write_all_fd(file_fd, chunk)
                    digest.update(chunk)
                if total == 0:
                    raise WorkspaceAccessError("Uploaded file is empty")
                if dbc_data is not None:
                    _parse_dbc(dbc_data)
                    _write_all_fd(file_fd, dbc_data)
                os.fsync(file_fd)
                _require_upload_workspace(workspace, ws_info)
                # Publish the synced descriptor, not whatever now names the draft.
                os.link(f"/proc/self/fd/{file_fd}", filename, dst_dir_fd=ws_fd, follow_symlinks=True)
                published = True
            finally:
                try:
                    _unlink_upload_entry(ws_fd, draft, file_fd)
                except OSError:
                    logger.warning("Could not remove upload draft %s (published=%s)", draft, published, exc_info=True)
            os.fsync(ws_fd)
            if not _entry_is_current(ws_fd, filename, os.fstat(file_fd)):
                raise WorkspaceAccessError(f"Published upload {filename!r} changed", status_code=409)
            _require_upload_workspace(workspace, ws_info)
        except BaseException as exc:
            if published:
                try:
                    if _unlink_upload_entry(ws_fd, filename, file_fd):
                        os.fsync(ws_fd)
                except OSError as rollback_error:
                    exc.add_note(f"Could not roll back upload {filename!r}: {rollback_error}")
                    logger.warning("Could not roll back upload %s", filename, exc_info=True)
            raise
        finally:
            try:
                os.close(file_fd)
            except OSError:
                logger.warning("Could not close upload draft %s (published=%s)", draft, published, exc_info=True)
    except FileExistsError as exc:
        raise WorkspaceAccessError(
            f"File {filename!r} already exists; refusing to overwrite existing workspace artifacts", status_code=409
        ) from exc
    except OSError as exc:
        status_code = 507 if exc.errno in (errno.ENOSPC, errno.EDQUOT) else 400
        raise WorkspaceAccessError(f"Failed saving upload: {exc.strerror}", status_code=status_code) from exc
    finally:
        os.close(ws_fd)

    return {
        "path": filename,
        "name": filename,
        "size_bytes": total,
        "sha256": digest.hexdigest(),
    }


class _DevicesPreviewLoader(yaml.SafeLoader):
    def compose_node(self, parent, index):
        if self.check_event(yaml.AliasEvent):
            raise yaml.YAMLError("YAML aliases are not allowed in the devices map")
        return super().compose_node(parent, index)

    def construct_scalar(self, node):
        value = super().construct_scalar(node)
        if SURROGATE_RE.search(value):
            raise yaml.YAMLError("Devices map text must contain valid Unicode")
        return value

    def construct_mapping(self, node, deep=False):
        if not isinstance(node, yaml.MappingNode):
            return super().construct_mapping(node, deep=deep)
        mapping = {}
        for key_node, value_node in node.value:
            key = self.construct_object(key_node, deep=deep)
            if not isinstance(key, str) or key in mapping:
                raise yaml.YAMLError("Devices map keys must be unique strings")
            mapping[key] = self.construct_object(value_node, deep=deep)
        return mapping


def load_devices_yaml_preview(devices_path: Path | None) -> list[dict[str, Any]]:
    """Cached, bounded read-only view of configured devices.yaml (useful in Observer Mode)."""
    global _devices_cache_key, _devices_cache_val
    if devices_path is None:
        return []
    try:
        fd = os.open(os.fspath(devices_path), _READ_LEAF_FLAGS)
    except OSError:
        return []
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_size > MAX_DEVICES_YAML_BYTES:
            return []
        key = _file_version(st)
        with _devices_cache_lock:
            if _devices_cache_key == key:
                return list(_devices_cache_val)
        parsed = yaml.load(_read_file_version(fd, key).decode("utf-8"), Loader=_DevicesPreviewLoader)
        rows = parsed.get("devices") if isinstance(parsed, dict) else None
        if not isinstance(rows, list) or any(
            not isinstance(row, dict)
            or any(value is not None and type(value) not in (str, int, bool) for value in row.values())
            for row in rows
        ):
            return []
        with _devices_cache_lock:
            _devices_cache_key = key
            _devices_cache_val = rows
        return list(rows)
    except (OSError, ValueError, OverflowError, RecursionError, yaml.YAMLError):
        return []
    finally:
        os.close(fd)
