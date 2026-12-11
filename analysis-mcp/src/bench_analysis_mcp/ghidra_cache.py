"""Recovery metadata published by the worker that owns a saved Ghidra project."""

from __future__ import annotations

import errno
import json
import os
from contextlib import suppress
from stat import S_ISREG

from .errors import GhidraError

METADATA_FILENAME = "meta.json"
MAX_METADATA_BYTES = 32768
_PENDING_METADATA = "meta-tmp"


def rmtree_dir_fd(parent_fd: int, name: str) -> None:
    """Remove a directory tree relative to parent_fd without following symlinks (Python 3.11+ safe)."""
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    child_fd = os.open(name, flags, dir_fd=parent_fd)
    try:
        with os.scandir(child_fd) as entries:
            items = [(entry.name, entry.is_dir(follow_symlinks=False)) for entry in entries]
        for entry_name, is_dir in items:
            if is_dir:
                rmtree_dir_fd(child_fd, entry_name)
            else:
                os.unlink(entry_name, dir_fd=child_fd)
    finally:
        os.close(child_fd)
    os.rmdir(name, dir_fd=parent_fd)


def _matches(dir_fd: int, payload: bytes) -> bool:
    try:
        fd = os.open(METADATA_FILENAME, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=dir_fd)
    except OSError as exc:
        if exc.errno in (errno.ENOENT, errno.ELOOP):
            return False
        raise
    try:
        info = os.fstat(fd)
        return S_ISREG(info.st_mode) and info.st_size == len(payload) and os.read(fd, len(payload) + 1) == payload
    finally:
        os.close(fd)


def publish_project_metadata(
    dir_fd: int, program_id: str, rel_path: str, language_id: str | None, base_address: str | None,
) -> None:
    """Publish a bounded record while holding the worker's exclusive project-directory lock."""
    payload = json.dumps({
        "program_id": program_id,
        "rel_path": rel_path,
        "language_id": language_id,
        "base_address": base_address,
    }).encode("ascii")
    if len(payload) > MAX_METADATA_BYTES:
        raise GhidraError(f"Ghidra project metadata exceeds {MAX_METADATA_BYTES} bytes")
    try:
        # A previous worker may have stopped before publishing its staged record.
        with suppress(FileNotFoundError):
            os.unlink(_PENDING_METADATA, dir_fd=dir_fd)
        if _matches(dir_fd, payload):
            return
        fd = os.open(_PENDING_METADATA, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC, 0o600, dir_fd=dir_fd)
        try:
            with os.fdopen(fd, "wb") as out:
                out.write(payload)
            os.replace(_PENDING_METADATA, METADATA_FILENAME, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
        except BaseException:
            with suppress(OSError):
                os.unlink(_PENDING_METADATA, dir_fd=dir_fd)
            raise
    except OSError as exc:
        raise GhidraError(f"Cannot save Ghidra project metadata: {exc}") from exc
