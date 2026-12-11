"""Workspace containment, device identity, locks, and input validation."""

from __future__ import annotations

import contextlib
import errno
import fcntl
import hashlib
import json
import logging
import math
import os
import re
import stat
import time
import uuid
from collections import deque
from collections.abc import Iterable, Iterator
from contextvars import ContextVar
from pathlib import Path
from threading import Lock
from typing import TYPE_CHECKING, Any, BinaryIO

from .errors import (
    AdapterBusyError,
    AdapterPermissionError,
    ToolInputError,
    WorkspaceViolation,
)

if TYPE_CHECKING:
    from .settings import Settings

HEX_ADDRESS = re.compile(r"^0x[0-9a-fA-F]{1,16}$")
CHIP_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:()/+\-]*$")
SAFE_FILENAME = re.compile(r"^[A-Za-z0-9._-]+$")
_MAX_CHIP_NAME_CHARS = 128
_MAX_FILENAME_CHARS = 241  # Reserve 14 bytes for .verified.json within a 255-byte basename.
MAX_CAPTURE_SECONDS = 60.0
# The lowest enabled CPython conversion limit; persisted JSON uses it regardless of runtime settings.
JSON_INTEGER_DIGITS = 640
# Count only containers, with a root array or object at depth one.
JSON_MAX_DEPTH = 64
_JSON_NON_BRACKETS = bytes(octet for octet in range(256) if octet not in b"{}[]")
_DEVICE_LOCK_PARENT = Path("/tmp")
_DIRECTORY_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
_SEARCH_DIRECTORY_FLAGS = os.O_PATH | os.O_DIRECTORY | os.O_NOFOLLOW


def decode_strict_json(data: bytes) -> Any:
    """Decode UTF-8 JSON with unique keys, finite numbers, and bounded integers and depth."""
    # The raw count can overestimate depth, but never underestimate it.
    if data.count(b"{") + data.count(b"[") > JSON_MAX_DEPTH:
        _check_json_depth(data)
    return json.loads(
        data.decode("utf-8"),
        object_pairs_hook=_unique_json_object,
        parse_constant=_finite_json_float,
        parse_float=_finite_json_float,
        parse_int=_bounded_json_int,
    )


def _check_json_depth(data: bytes) -> None:
    """Scan ASCII delimiters outside quoted strings; leave syntax to json.loads."""
    if b"\\" in data:
        # Remove paired backslashes left-to-right, then escaped quotes so every
        # remaining quote toggles string state accurately for valid JSON prefixes.
        data = data.replace(b"\\\\", b"").replace(b'\\"', b"")
    outside = b"".join(data.split(b'"')[::2])
    brackets = outside.translate(None, _JSON_NON_BRACKETS)
    if brackets.count(b"{") + brackets.count(b"[") <= JSON_MAX_DEPTH:
        return
    depth = 0
    for octet in brackets:
        if octet == 123 or octet == 91:  # { or [
            depth += 1
            if depth > JSON_MAX_DEPTH:
                raise ValueError(f"JSON container depth exceeds {JSON_MAX_DEPTH}")
        else:
            if depth == 0:
                return  # json.loads will reject the unmatched closer.
            depth -= 1


def _bounded_json_int(text: str) -> int:
    length = len(text)
    if length > JSON_INTEGER_DIGITS and (length != JSON_INTEGER_DIGITS + 1 or text[0] != "-"):
        raise ValueError(f"JSON integer exceeds {JSON_INTEGER_DIGITS} digits")
    return int(text)


def _finite_json_float(text: str) -> float:
    number = float(text)
    if not math.isfinite(number):
        raise ValueError("non-finite JSON number")
    return number


def _unique_json_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    record = dict(pairs)
    if len(record) != len(pairs):
        raise ValueError("duplicate JSON key")
    return record


def require_hex_address(value: str) -> str:
    if not HEX_ADDRESS.fullmatch(value):
        raise ToolInputError(f"{value!r} is not a hex address like 0x08000000")
    return value.lower()


def require_chip_name(value: str) -> str:
    if len(value) > _MAX_CHIP_NAME_CHARS:
        raise ToolInputError(f"flashrom chip name must be at most {_MAX_CHIP_NAME_CHARS} ASCII characters")
    if not CHIP_NAME.fullmatch(value) or ".." in value:
        raise ToolInputError("invalid flashrom chip name")
    return value


def artifact_tag() -> str:
    """Timestamp a generated artifact without relying on the wall clock for uniqueness."""
    seconds, nanoseconds = divmod(time.time_ns(), 1_000_000_000)
    utc = time.strftime("%Y%m%dT%H%M%S", time.gmtime(seconds))
    return f"{utc}_{nanoseconds // 1000:06d}_{uuid.uuid4().hex}"


def require_bounded_seconds(value: float, field: str, maximum: float) -> None:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ToolInputError(f"{field} must be between 0 and {maximum:g} seconds")
    if 0 <= value <= maximum:
        return
    if not isinstance(value, int) and not math.isfinite(value):
        raise ToolInputError(f"{field} must be finite")
    raise ToolInputError(f"{field} must be between 0 and {maximum:g} seconds")


def require_filename(value: str) -> str:
    """Validate a caller-supplied artifact basename with room for a sidecar."""
    if len(value) > _MAX_FILENAME_CHARS:
        raise ToolInputError(f"filename must be at most {_MAX_FILENAME_CHARS} ASCII characters")
    return _require_bare_filename(value)


def _require_bare_filename(value: str) -> str:
    if not SAFE_FILENAME.fullmatch(value) or value in {".", ".."}:
        raise ToolInputError("expected a bare filename containing only ASCII letters, digits, dot, dash, underscore")
    return value


def ensure_workspace(settings: Settings) -> Path:
    """Provision the private workspace and its dump directory at startup."""
    with _open_dump_directory(settings, create=True):
        return settings.workspace


def open_regular_file_fd(name: str, *, dir_fd: int) -> int:
    """Open a regular basename in a pinned directory; the caller owns the returned FD."""
    return _open_regular_file_fd(name, dir_fd=dir_fd, state_flags=None)


def open_private_state_file_fd(name: str, *, dir_fd: int, append: bool = False) -> int:
    """Open or exclusively create an owned single-link state file; caller owns the FD."""
    flags = os.O_RDWR | (os.O_APPEND if append else 0)
    return _open_regular_file_fd(name, dir_fd=dir_fd, state_flags=flags)


def _open_regular_file_fd(name: str, *, dir_fd: int, state_flags: int | None) -> int:
    if name in {"", ".", ".."} or "/" in name or "\x00" in name:
        raise ValueError("expected a file basename")
    pin_flags = os.O_PATH | os.O_NOFOLLOW
    try:
        path_fd = os.open(name, pin_flags, dir_fd=dir_fd)
    except FileNotFoundError:
        if state_flags is None:
            raise
        try:
            fd = os.open(name, state_flags | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=dir_fd)
        except FileExistsError:
            # Another process created the entry. Validate it like any existing file.
            path_fd = os.open(name, pin_flags, dir_fd=dir_fd)
        else:
            try:
                os.fchmod(fd, 0o600)
            except BaseException:
                os.close(fd)
                raise
            return fd
    try:
        metadata = os.fstat(path_fd)
        mode = metadata.st_mode
        if stat.S_ISLNK(mode):
            # O_PATH | O_NOFOLLOW pins a symlink instead of returning ELOOP.
            raise OSError(errno.ELOOP, os.strerror(errno.ELOOP), name)
        if not stat.S_ISREG(mode):
            raise WorkspaceViolation(f"entry {name!r} must be a regular file")
        if state_flags is not None:
            uid = os.geteuid()
            if metadata.st_uid != uid:
                raise WorkspaceViolation(f"entry {name!r} must be owned by the server UID {uid}")
            if metadata.st_nlink != 1:
                raise WorkspaceViolation(f"entry {name!r} must be singly linked")
        # Reopen the checked inode, never the original basename.
        return os.open(f"/proc/self/fd/{path_fd}", os.O_RDONLY if state_flags is None else state_flags)
    finally:
        os.close(path_fd)


@contextlib.contextmanager
def open_workspace_input(workspace: Path, value: str | Path) -> Iterator[BinaryIO]:
    """Read a regular input through a checked descriptor; never reopen a caller path."""
    try:
        root_fd = _open_private_path(workspace, create=False)
    except OSError as exc:
        raise WorkspaceViolation(f"cannot open workspace {workspace}: {exc}") from exc
    try:
        with _open_workspace_input(workspace, root_fd, value) as handle:
            yield handle
    finally:
        os.close(root_fd)


@contextlib.contextmanager
def _open_workspace_input(
    workspace: Path, root_fd: int, value: str | Path, *, buffering: int = -1
) -> Iterator[BinaryIO]:
    path = Path(value)
    if "\x00" in os.fspath(path) or ".." in path.parts:
        raise WorkspaceViolation("input path contains a NUL or '..' component")
    root = workspace.absolute()
    candidate = path if path.is_absolute() else root / path
    if candidate == root or not candidate.is_relative_to(root):
        raise WorkspaceViolation(f"input {value!r} must be strictly inside the workspace")
    try:
        parent_fd = _walk_directory(root_fd, candidate.parent.relative_to(root).parts)
        try:
            # The input's ownership and mode need not match the workspace's.
            fd = open_regular_file_fd(candidate.name, dir_fd=parent_fd)
        finally:
            os.close(parent_fd)
    except WorkspaceViolation as exc:
        raise WorkspaceViolation(f"workspace input {value!r} must be a regular file") from exc
    except OSError as exc:
        raise WorkspaceViolation(f"cannot open workspace input {value!r} without following links: {exc}") from exc
    with os.fdopen(fd, "rb", buffering=buffering) as handle:
        yield handle


class PinnedDirectory:
    """A private directory; its path is for receipts, never for artifact I/O."""

    def __init__(self, path: Path, fd: int, *, private_parent: bool = False) -> None:
        self.path = path.absolute()
        self.fd = fd
        self._private_parent = private_parent

    def _require_open(self) -> int:
        if self.fd < 0:
            raise WorkspaceViolation(f"artifact directory {self.path} is closed")
        return self.fd

    def require_current(self) -> None:
        pinned_fd = self._require_open()
        try:
            with contextlib.ExitStack() as lifetime:
                current_fd = os.open(self.path.anchor, _SEARCH_DIRECTORY_FLAGS)
                lifetime.callback(os.close, current_fd)
                uid = os.geteuid()
                _require_safe_directory(os.fstat(current_fd), uid, self.path.anchor)
                ancestry = []
                for name in self.path.parts[1:]:
                    child_fd = os.open(name, _SEARCH_DIRECTORY_FLAGS, dir_fd=current_fd)
                    lifetime.callback(os.close, child_fd)
                    ancestry.append((current_fd, name, child_fd))
                    current_fd = child_fd
                if os.path.samestat(os.fstat(pinned_fd), os.fstat(current_fd)):
                    # Retain and recheck each parent link from leaf to root. A
                    # single pinned walk might end inside a renamed ancestor.
                    for index, (parent_fd, name, child_fd) in enumerate(reversed(ancestry)):
                        entry = os.stat(name, dir_fd=parent_fd, follow_symlinks=False)
                        if not os.path.samestat(entry, os.fstat(child_fd)):
                            break
                        if index == 0 or (index == 1 and self._private_parent):
                            _require_private_directory(entry, uid, name)
                        else:
                            _require_safe_directory(entry, uid, name)
                    else:
                        return
        except OSError as exc:
            raise WorkspaceViolation(f"artifact directory {self.path} changed: {exc}") from exc
        raise WorkspaceViolation(f"artifact directory {self.path} changed")

    def stat_entry(self, name: str) -> os.stat_result:
        return os.stat(name, dir_fd=self._require_open(), follow_symlinks=False)

    def require_absent(self, name: str) -> None:
        try:
            self.stat_entry(name)
        except FileNotFoundError:
            return
        raise WorkspaceViolation(f"artifact path {self.path / name} already exists; choose a new filename")

    def require_entry(self, name: str, fd: int) -> os.stat_result:
        try:
            entry = self.stat_entry(name)
            metadata = os.fstat(fd)
            if os.path.samestat(entry, metadata):
                return metadata
        except FileNotFoundError:
            pass
        raise WorkspaceViolation(f"artifact {self.path / name} changed")

    def sync(self) -> None:
        os.fsync(self._require_open())


@contextlib.contextmanager
def pin_private_directory(path: Path) -> Iterator[PinnedDirectory]:
    """Keep an existing private directory pinned for a group of artifact operations."""
    fd = _open_private_path(path, create=False)
    directory = PinnedDirectory(path, fd)
    try:
        yield directory
    finally:
        directory.fd = -1
        os.close(fd)


def open_workspace_directory(settings: Settings) -> contextlib.AbstractContextManager[PinnedDirectory]:
    """Pin the existing private workspace without repairing or creating it."""
    return _open_workspace_directory(settings, create=False)


@contextlib.contextmanager
def _open_workspace_directory(settings: Settings, *, create: bool) -> Iterator[PinnedDirectory]:
    try:
        fd = open_private_directory(settings.workspace, create=create)
    except OSError as exc:
        action = "prepare" if create else "open"
        raise WorkspaceViolation(f"cannot {action} private workspace {settings.workspace}: {exc}") from exc
    directory = PinnedDirectory(settings.workspace, fd)
    try:
        yield directory
    finally:
        directory.fd = -1
        os.close(fd)


def open_dump_directory(settings: Settings) -> contextlib.AbstractContextManager[PinnedDirectory]:
    """Pin the existing private dumps directory under the private workspace."""
    return _open_dump_directory(settings, create=False)


@contextlib.contextmanager
def _open_dump_directory(settings: Settings, *, create: bool) -> Iterator[PinnedDirectory]:
    with _open_workspace_directory(settings, create=create) as workspace:
        try:
            fd = open_private_directory(settings.dumps_dir.name, parent_fd=workspace.fd, create=create)
        except OSError as exc:
            action = "prepare" if create else "open"
            raise WorkspaceViolation(f"cannot {action} private dump directory {settings.dumps_dir}: {exc}") from exc
        directory = PinnedDirectory(settings.dumps_dir, fd, private_parent=True)
        try:
            yield directory
        finally:
            directory.fd = -1
            os.close(fd)


class PinnedArtifact:
    """An anonymous scratch file or a publishable temp, pinned by descriptor.

    A backend opens only the proc-fd path, with this descriptor passed at
    spawn. Only artifacts intended for publication retain a private link.
    """

    def __init__(self, directory: PinnedDirectory, label: str, *, publishable: bool = False) -> None:
        self.path = directory.path / f".{label}_{uuid.uuid4().hex}.tmp"
        self._parent: PinnedDirectory | None = None
        self._closed = False
        self._frozen_image: tuple[str, os.stat_result] | None = None
        self.fd = os.open(
            self.path.name, os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
            0o600, dir_fd=directory._require_open(),
        )
        try:
            os.fchmod(self.fd, 0o600)
            if publishable:
                self._parent = PinnedDirectory(
                    directory.path, os.dup(directory.fd), private_parent=directory._private_parent,
                )
            else:
                directory.require_entry(self.path.name, self.fd)
                os.unlink(self.path.name, dir_fd=directory.fd)
                if os.fstat(self.fd).st_nlink != 0:
                    raise WorkspaceViolation(f"scratch artifact {self.path} still has a filesystem link")
        except BaseException:
            self._unlink_private(directory)
            self.close()
            raise

    def _require_open(self) -> int:
        if self._closed or self.fd < 0:
            raise WorkspaceViolation(f"artifact {self.path} is closed")
        return self.fd

    @property
    def backend_path(self) -> str:
        return f"/proc/self/fd/{self._require_open()}"

    def __enter__(self) -> PinnedArtifact:
        return self

    def __exit__(self, exc_type, exc, traceback) -> None:
        self.close()

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        self.remove_private_link()
        fd, self.fd = self.fd, -1
        if fd >= 0:
            self._close_fd(fd)

    def remove_private_link(self) -> None:
        """Drop the staging name without closing a now-published inode."""
        if self._parent is not None:
            parent = self._parent
            self._unlink_private(parent)
            self._parent = None
            parent_fd, parent.fd = parent.fd, -1
            if parent_fd >= 0:
                self._close_fd(parent_fd)

    def _close_fd(self, fd: int) -> None:
        try:
            os.close(fd)
        except OSError:
            logging.getLogger(__name__).warning("Could not close private artifact %s", self.path, exc_info=True)

    def _unlink_private(self, directory: PinnedDirectory) -> None:
        # Never remove a replacement or mask a hardware classification.
        try:
            if os.path.samestat(directory.stat_entry(self.path.name), os.fstat(self.fd)):
                os.unlink(self.path.name, dir_fd=directory.fd)
        except FileNotFoundError:
            pass
        except OSError:
            logging.getLogger(__name__).warning("Could not remove private artifact %s", self.path, exc_info=True)

    def freeze(self, *, image_sha256: str | None = None, expected_size: int | None = None) -> None:
        """Drop write access and optionally bind an image producer's digest to the inode."""
        if (image_sha256 is None) != (expected_size is None):
            raise ValueError("image_sha256 and expected_size must be supplied together")
        original = self._require_open()
        before = os.fstat(original)
        if before.st_nlink != 0:
            raise ValueError("only anonymous artifacts may be frozen")
        if expected_size is not None and before.st_size != expected_size:
            raise WorkspaceViolation(f"artifact {self.path} contained {before.st_size} bytes; expected {expected_size}")
        # Backends reopen the proc-fd path. chmod intentionally changes mode
        # and ctime, but must not hide changes to size or modification time.
        os.fchmod(original, 0o400)
        after_chmod = os.fstat(original)
        if (
            after_chmod.st_nlink != 0
            or after_chmod.st_mode != (stat.S_IFREG | 0o400)
            or not os.path.samestat(before, after_chmod)
            or before.st_size != after_chmod.st_size
            or before.st_mtime_ns != after_chmod.st_mtime_ns
            or before.st_uid != after_chmod.st_uid
            or before.st_gid != after_chmod.st_gid
        ):
            raise WorkspaceViolation(f"artifact {self.path} changed while freezing")
        os.fsync(original)
        frozen_fd = os.open(self.backend_path, os.O_RDONLY)
        try:
            frozen = os.fstat(frozen_fd)
            if frozen.st_nlink != 0 or not same_file_contents(after_chmod, frozen):
                raise WorkspaceViolation(f"artifact {self.path} changed while freezing")
            if image_sha256 is not None and expected_size is not None:
                # A write before the first freeze stat may already look
                # stable. Verify the destination, not just the copy's input.
                with os.fdopen(frozen_fd, "rb", buffering=0, closefd=False) as handle:
                    digest = bounded_file_sha256(handle, expected_size)
                current = os.fstat(frozen_fd)
                if digest != image_sha256 or current.st_nlink != 0 or not same_file_contents(frozen, current):
                    raise WorkspaceViolation(f"artifact {self.path} does not match the copied image SHA-256")
                os.lseek(frozen_fd, 0, os.SEEK_SET)
        except BaseException:
            os.close(frozen_fd)
            raise
        self.fd = frozen_fd
        os.close(original)
        self._frozen_image = (image_sha256, frozen) if image_sha256 is not None else None

    def require_frozen_image(self, expected_sha: str) -> os.stat_result:
        """Verify that the read-only image still matches its producer's digest and stamp."""
        if self._closed or self._frozen_image is None:
            raise WorkspaceViolation(f"artifact {self.path} is not a frozen image")
        digest, frozen = self._frozen_image
        if digest != expected_sha:
            raise WorkspaceViolation(f"image SHA-256 does not match frozen artifact {self.path}")
        current = os.fstat(self.fd)
        if (
            current.st_nlink != 0
            or not same_file_contents(frozen, current)
            or fcntl.fcntl(self.fd, fcntl.F_GETFL) & os.O_ACCMODE != os.O_RDONLY
        ):
            raise WorkspaceViolation(f"frozen image {self.path} changed since freezing")
        return current

    def sha256(self, expected_size: int) -> tuple[str, os.stat_result]:
        """Hash the exact artifact size and return the stamp verified by the read."""
        fd = self._require_open()
        before = os.fstat(fd)
        if before.st_size != expected_size:
            raise WorkspaceViolation(f"artifact {self.path} contained {before.st_size} bytes; expected {expected_size}")
        # Reopen the pinned inode to read from offset zero without moving the
        # backend's offset or reading ahead of the bounded hash.
        with open(self.backend_path, "rb", buffering=0) as handle:
            digest = bounded_file_sha256(handle, expected_size)
        after = os.fstat(fd)
        if digest is None or not same_file_contents(before, after):
            raise WorkspaceViolation(f"artifact {self.path} changed while hashing")
        return digest, after

    def publish(self, directory: PinnedDirectory, name: str, verified_stat: os.stat_result) -> None:
        fd = self._require_open()
        if self._parent is None:
            raise ValueError("an anonymous artifact cannot be published")
        # Require the retained link; an unlinked ordinary inode cannot be
        # published via procfs. Resolve the source from the FD, not its name.
        # Sync first so the stamp check covers changes during the flush.
        os.fsync(fd)
        current = self._parent.require_entry(self.path.name, fd)
        if not is_private_regular_file(current, os.geteuid()) or not same_file_contents(verified_stat, current):
            raise WorkspaceViolation(f"artifact {self.path} changed before publication")
        try:
            os.link(self.backend_path, name, dst_dir_fd=directory.fd, follow_symlinks=True)
        except FileExistsError as exc:
            raise WorkspaceViolation(
                f"artifact path {directory.path / name} already exists; choose a new filename"
            ) from exc


def is_private_regular_file(metadata: os.stat_result, uid: int) -> bool:
    """Check for a regular file owned by uid, with exactly mode 0600 and one link."""
    return (
        stat.S_ISREG(metadata.st_mode)
        and stat.S_IMODE(metadata.st_mode) == 0o600
        and metadata.st_uid == uid
        and metadata.st_nlink == 1
    )


def same_file_contents(first: os.stat_result, second: os.stat_result, *, check_ctime: bool = True) -> bool:
    """Compare identity, content stamps and ownership/mode, but not link count."""
    return (
        os.path.samestat(first, second)
        and first.st_size == second.st_size
        and first.st_mtime_ns == second.st_mtime_ns
        and first.st_uid == second.st_uid
        and first.st_gid == second.st_gid
        and first.st_mode == second.st_mode
        and (not check_ctime or first.st_ctime_ns == second.st_ctime_ns)
    )


class ArtifactReceipt:
    """Recheck public names against snapshots from still-open evidence."""

    def __init__(self, directory: PinnedDirectory, *entries: tuple[str, os.stat_result]) -> None:
        self.directory = directory
        self.entries = entries

    @property
    def path(self) -> Path:
        return self.directory.path / self.entries[0][0]

    def require_current(self) -> None:
        uid = os.geteuid()
        for name, before in self.entries:
            try:
                current = self.directory.stat_entry(name)
            except FileNotFoundError:
                pass
            else:
                if is_private_regular_file(current, uid) and same_file_contents(current, before):
                    continue
            raise WorkspaceViolation(f"artifact {self.directory.path / name} changed")
        self.directory.require_current()


def publish_artifact_files(
    directory: PinnedDirectory | ArtifactReceipt,
    *files: tuple[str, PinnedArtifact, os.stat_result],
    reserved_name: str | None = None,
) -> ArtifactReceipt:
    """Publish durable links and roll back only the new links, retaining any prerequisite receipt."""
    published: list[tuple[str, int]] = []
    entries: list[tuple[str, os.stat_result]] = []
    directory.require_current()
    if isinstance(directory, ArtifactReceipt):
        entries.extend(directory.entries)
        directory = directory.directory
    uid = os.geteuid()
    # Reject already-invalid stamps before making any output name visible.
    for _, source, verified in files:
        if not is_private_regular_file(verified, uid):
            raise WorkspaceViolation(f"artifact {source.path} changed before publication")
    try:
        for name, source, verified in files:
            source.publish(directory, name, verified)
            published.append((name, source.fd))
            source.remove_private_link()
            # Linking and dropping our private name both change ctime, not
            # content metadata. Record the new stamp only after checking it.
            current = os.fstat(source.fd)
            if (
                not is_private_regular_file(current, uid)
                or not same_file_contents(current, verified, check_ctime=False)
            ):
                raise WorkspaceViolation(f"artifact {directory.path / name} changed during publication")
            entries.append((name, current))
            # Each entry must be durable before a following dependent entry.
            directory.sync()
        if reserved_name is not None:
            directory.require_absent(reserved_name)
        receipt = ArtifactReceipt(directory, *entries)
        receipt.require_current()
        return receipt
    except BaseException as exc:
        for name, fd in reversed(published):
            try:
                if os.path.samestat(directory.stat_entry(name), os.fstat(fd)):
                    os.unlink(name, dir_fd=directory.fd)
                    directory.sync()
            except FileNotFoundError:
                pass
            except OSError as cleanup_error:
                exc.add_note(f"could not roll back artifact path {directory.path / name}: {cleanup_error}")
        raise


def publish_workspace_file(workspace: Path, name: str, chunks: Iterable[bytes | bytearray]) -> str:
    """Stage, verify and exclusively publish one file; return its SHA-256."""
    name = _require_bare_filename(name)
    expected = hashlib.sha256()
    with (
        pin_private_directory(workspace) as directory,
        PinnedArtifact(directory, "wire_log", publishable=True) as stage,
    ):
        with os.fdopen(stage.fd, "wb", closefd=False) as handle:
            for chunk in chunks:
                handle.write(chunk)
                expected.update(chunk)
            size = handle.tell()
        digest, verified = stage.sha256(size)
        if digest != expected.hexdigest():
            raise WorkspaceViolation(f"artifact {directory.path / name} does not match the staged bytes")
        publish_artifact_files(directory, (name, stage, verified))
    return digest


def bounded_file_sha256(
    handle: BinaryIO, expected_size: int, *, destination: BinaryIO | None = None
) -> str | None:
    """Hash and optionally copy the expected bytes, then require EOF."""
    digest = hashlib.sha256()
    block_size = 1024 * 1024 if destination is not None else 256 * 1024
    buffer = memoryview(bytearray(min(block_size, expected_size)))
    remaining = expected_size
    while remaining:
        chunk = buffer if remaining >= len(buffer) else buffer[:remaining]
        count = handle.readinto(chunk)
        if not count:
            return None
        if count != len(chunk):
            chunk = chunk[:count]
        if destination is not None and destination.write(chunk) != count:
            raise OSError("short write while copying an artifact")
        digest.update(chunk)
        remaining -= count
    return digest.hexdigest() if handle.read(1) == b"" else None


def bytes_sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def stage_file(settings: Settings, source_value: str, *, max_bytes: int) -> tuple[PinnedArtifact, str]:
    """Copy/hash one pinned input, returning an owned artifact the caller closes."""
    with open_workspace_directory(settings) as workspace:
        # Unbuffered input keeps the EOF probe from pulling in extra bytes.
        with _open_workspace_input(workspace.path, workspace.fd, source_value, buffering=0) as src:
            before = os.fstat(src.fileno())
            if not 0 < before.st_size <= max_bytes:
                raise ToolInputError(f"image is {before.st_size} bytes; expected 1..{max_bytes} bytes maximum")
            staged = PinnedArtifact(workspace, "image")
            try:
                with os.fdopen(staged.fd, "wb", closefd=False) as dst:
                    digest = bounded_file_sha256(src, before.st_size, destination=dst)
                after = os.fstat(src.fileno())
                if digest is None or not same_file_contents(before, after):
                    change = "grew" if after.st_size > before.st_size else "changed"
                    raise ToolInputError(f"source image {change} while being staged")
                staged.freeze(image_sha256=digest, expected_size=before.st_size)
            except BaseException:
                staged.close()
                raise
    return staged, digest


def require_tcl_safe_path(path: Path | str, label: str = "path") -> str:
    text = str(path)
    if any(character in text for character in "{}[]$\\\n\r"):
        raise ToolInputError(
            f"{label} contains Tcl metacharacters (braces, brackets, dollar, newline): {text!r}"
        )
    return text


def require_binary_image(image: PinnedArtifact) -> None:
    """Reject formats OpenOCD would autodetect as ELF/HEX/S-record.

    The caller supplies a destination address; silently accepting an ELF with
    embedded segment addresses would program memory the caller never named.
    """
    head = os.pread(image._require_open(), 16, 0)
    if head.startswith(b"\x7fELF"):
        raise ToolInputError("JTAG images must be raw binary, not ELF")
    if head.startswith(b":"):
        raise ToolInputError("JTAG images must be raw binary, not Intel HEX")
    if len(head) >= 2 and head[0:1] == b"S" and head[1:2].isdigit():
        raise ToolInputError("JTAG images must be raw binary, not Motorola S-record")


def _safe_directory(metadata: os.stat_result, uid: int, *, allow_sticky: bool = True) -> bool:
    # In a sticky directory only root, its owner, or the child owner can
    # rename an entry. The walk also checks each child's owner.
    return (
        stat.S_ISDIR(metadata.st_mode)
        and metadata.st_uid in (0, uid)
        and (not metadata.st_mode & 0o022 or (allow_sticky and bool(metadata.st_mode & stat.S_ISVTX)))
    )


def canonical_workspace_path(path: Path) -> Path:
    """Resolve trusted startup aliases for ancestors, never the workspace entry."""
    workspace = path.expanduser().absolute()
    if not workspace.name or ".." in workspace.parts:
        return workspace

    # Leave unusable paths alone: preparing the private workspace reports
    # the failure without ever following a symlink or changing permissions.
    try:
        return _resolve_workspace_ancestors(workspace)
    except (OSError, ValueError):
        return workspace


def _resolve_workspace_ancestors(workspace: Path) -> Path:
    root = Path("/")
    resolved = root
    pending = deque(workspace.parts[1:-1])
    uid = os.geteuid()
    link_count = 0
    fd = os.open(root, _SEARCH_DIRECTORY_FLAGS)
    try:
        if not _safe_directory(os.fstat(fd), uid):
            return workspace
        while pending:
            name = pending.popleft()
            if name == "..":
                if resolved != root:
                    parent_fd = os.open("..", _SEARCH_DIRECTORY_FLAGS, dir_fd=fd)
                    os.close(fd)
                    fd = parent_fd
                    resolved = resolved.parent
                continue
            try:
                entry_fd = os.open(name, os.O_PATH | os.O_NOFOLLOW, dir_fd=fd)
            except FileNotFoundError:
                # Missing nested directories may be created by the private walk.
                return resolved.joinpath(name, *pending, workspace.name)
            try:
                metadata = os.fstat(entry_fd)
                if stat.S_ISLNK(metadata.st_mode):
                    link_count += 1
                    if metadata.st_uid not in (0, uid) or link_count > 40:
                        return workspace
                    # Linux readlinkat with an empty path reads the pinned link.
                    target = Path(os.readlink("", dir_fd=entry_fd))
                    parts = target.parts
                    if target.is_absolute():
                        root_fd = os.open(root, _SEARCH_DIRECTORY_FLAGS)
                        os.close(fd)
                        fd = root_fd
                        resolved = root
                        parts = parts[1:]
                    pending.extendleft(reversed(parts))
                else:
                    if not _safe_directory(metadata, uid):
                        return workspace
                    fd, entry_fd = entry_fd, fd
                    resolved /= name
            finally:
                os.close(entry_fd)
        return resolved / workspace.name
    finally:
        os.close(fd)


def _require_safe_directory(
    metadata: os.stat_result, uid: int, name: Path | str, *, allow_sticky: bool = True
) -> None:
    if not _safe_directory(metadata, uid, allow_sticky=allow_sticky):
        raise PermissionError(errno.EPERM, "unsafe workspace ancestor (owner or permissions allow renames)", name)


def _require_private_directory(
    metadata: os.stat_result, uid: int, name: Path | str, *, repair_fd: int | None = None
) -> None:
    if metadata.st_uid != uid:
        raise PermissionError(errno.EPERM, "private directory must be owned by the server UID", name)
    if stat.S_IMODE(metadata.st_mode) != 0o700:
        if repair_fd is None:
            raise PermissionError(errno.EPERM, "private directory must have mode 0700", name)
        # An O_PATH pin can reach an owner-locked directory without granting
        # search or read access. Repair only that checked inode.
        os.chmod(f"/proc/self/fd/{repair_fd}", 0o700)


def _open_repairable_directory(name: str, parent_fd: int) -> int:
    path_fd = os.open(name, _SEARCH_DIRECTORY_FLAGS, dir_fd=parent_fd)
    try:
        _require_private_directory(os.fstat(path_fd), os.geteuid(), name, repair_fd=path_fd)
        return os.open(".", _DIRECTORY_FLAGS, dir_fd=path_fd)
    finally:
        os.close(path_fd)


def make_dir_private(path: Path | str, *, parent_fd: int | None = None) -> None:
    os.close(open_private_directory(path, parent_fd=parent_fd, create=True))


def open_private_directory(path: Path | str, *, parent_fd: int | None = None, create: bool = False) -> int:
    """Return a new descriptor for a private directory; the caller must close it.

    With parent_fd, path must be a bare name relative to that pinned directory.
    Opt in to creating missing directories or repairing permissions at startup.
    """
    if parent_fd is not None:
        _require_safe_directory(os.fstat(parent_fd), os.geteuid(), ".")
        return _open_directory_entry(parent_fd, _require_bare_filename(os.fspath(path)), create=create, private=True)
    return _open_private_path(Path(path), create=create)


def _open_private_path(path: Path, *, create: bool) -> int:
    """Pin the private workspace, provisioning it only when explicitly requested."""
    if "\x00" in os.fspath(path) or ".." in path.parts:
        raise OSError(errno.EINVAL, "directory path must not contain NUL or '..'", path)
    path = path.absolute()
    if not path.name:
        raise OSError(errno.EINVAL, "cannot use the filesystem root as a private directory", path)
    fd = os.open(path.anchor, _SEARCH_DIRECTORY_FLAGS)
    try:
        _require_safe_directory(os.fstat(fd), os.geteuid(), path.anchor)
        return _walk_directory(fd, path.parts[1:], workspace_path=True, create=create)
    finally:
        os.close(fd)


def _walk_directory(
    start_fd: int, parts: tuple[str, ...], *, workspace_path: bool = False, create: bool = False
) -> int:
    fd = os.dup(start_fd)
    try:
        for index, name in enumerate(parts):
            # Shared sticky parents such as /tmp may sit above the workspace.
            # Input subdirectories themselves must not be writable by other users.
            child_fd = _open_directory_entry(
                fd,
                name,
                create=create,
                private=workspace_path and index == len(parts) - 1,
                allow_sticky=workspace_path,
            )
            os.close(fd)
            fd = child_fd
        return fd
    except BaseException:
        os.close(fd)
        raise


def _open_directory_entry(
    parent_fd: int, name: str, *, create: bool, private: bool, allow_sticky: bool = True
) -> int:
    flags = _DIRECTORY_FLAGS if private else _SEARCH_DIRECTORY_FLAGS

    fd = sync_fd = None
    created = False
    try:
        try:
            if create and private:
                fd = _open_repairable_directory(name, parent_fd)
            else:
                fd = os.open(name, flags, dir_fd=parent_fd)
        except FileNotFoundError:
            if not create:
                raise
            # O_PATH descriptors cannot be synced. Acquire the readable parent
            # before creating an entry, so we can make creation durable.
            sync_fd = os.open(".", _DIRECTORY_FLAGS, dir_fd=parent_fd)
            try:
                os.mkdir(name, mode=0o700, dir_fd=parent_fd)
                created = True
            except FileExistsError:
                pass
            if created or private:
                fd = _open_repairable_directory(name, parent_fd)
            else:
                fd = os.open(name, flags, dir_fd=parent_fd)

        metadata = os.fstat(fd)
        uid = os.geteuid()
        if private or created:
            _require_private_directory(metadata, uid, name)
        else:
            _require_safe_directory(metadata, uid, name, allow_sticky=allow_sticky)
        if created and sync_fd is not None:
            os.fsync(fd)
            os.fsync(sync_fd)
        result, fd = fd, None
        return result
    finally:
        if fd is not None:
            os.close(fd)
        if sync_fd is not None:
            os.close(sync_fd)


def _open_device_lock(identity: str) -> int:
    uid = os.geteuid()
    directory = f"waveshare-bench-mcp-{uid}"
    parent_path = _DEVICE_LOCK_PARENT
    parent_fd = os.open(parent_path, _SEARCH_DIRECTORY_FLAGS)
    root_fd = fd = None
    try:
        parent = os.fstat(parent_fd)
        if not _safe_directory(parent, uid):
            raise AdapterPermissionError(f"unsafe physical adapter lock parent: {parent_path}")
        try:
            root_fd = os.open(directory, _SEARCH_DIRECTORY_FLAGS, dir_fd=parent_fd)
        except FileNotFoundError:
            try:
                os.mkdir(directory, mode=0o700, dir_fd=parent_fd)
            except FileExistsError:
                root_fd = os.open(directory, _SEARCH_DIRECTORY_FLAGS, dir_fd=parent_fd)
            else:
                root_fd = _open_repairable_directory(directory, parent_fd)

        root = os.fstat(root_fd)
        _require_private_directory(root, uid, directory)
        name = f"{hashlib.sha256(identity.encode('utf-8', 'surrogatepass')).hexdigest()}.lock"
        fd = open_private_state_file_fd(name, dir_fd=root_fd)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            raise AdapterBusyError(
                f"adapter {identity} is busy (another bench call or its backend holds the lock)"
            ) from exc
        except OSError as exc:
            raise AdapterPermissionError(f"cannot acquire physical adapter lock for {identity}: {exc}") from exc

        # Check from leaf to parent after flock: a lock on a detached inode
        # does not exclude other callers opening the current name.
        locked = os.fstat(fd)
        entry = os.stat(name, dir_fd=root_fd, follow_symlinks=False)
        if not os.path.samestat(locked, entry):
            raise AdapterPermissionError(f"physical adapter lock file for {identity} changed during acquisition")
        if (
            not stat.S_ISREG(entry.st_mode)
            or entry.st_uid != uid
            or stat.S_IMODE(entry.st_mode) != 0o600
            or entry.st_nlink != 1
        ):
            raise AdapterPermissionError(
                f"physical adapter lock file for {identity} must be a singly linked regular file owned by "
                f"UID {uid} with mode 0600"
            )
        current_root = os.stat(directory, dir_fd=parent_fd, follow_symlinks=False)
        if not os.path.samestat(root, current_root):
            raise AdapterPermissionError(
                f"physical adapter lock directory {parent_path / directory} changed during acquisition"
            )
        _require_private_directory(current_root, uid, directory)
        current_parent = os.stat(parent_path, follow_symlinks=False)
        if not os.path.samestat(parent, current_parent) or not _safe_directory(current_parent, uid):
            raise AdapterPermissionError(f"unsafe or changed physical adapter lock parent: {parent_path}")

        result, fd = fd, None
        return result
    except PermissionError as exc:
        if exc.filename == directory:
            raise PermissionError(exc.errno, exc.strerror, parent_path / directory) from exc
        raise
    finally:
        if fd is not None:
            os.close(fd)
        if root_fd is not None:
            os.close(root_fd)
        os.close(parent_fd)


class _DeviceLease:
    def __init__(self, fd: int) -> None:
        self.fd: int | None = fd
        self.guard = Lock()


_device_lease: ContextVar[_DeviceLease | None] = ContextVar("device_lease", default=None)


@contextlib.contextmanager
def backend_lock_fds() -> Iterator[tuple[int, ...]]:
    """Borrow only this operation's adapter lock descriptor through subprocess spawn."""
    lease = _device_lease.get()
    if lease is None:
        yield ()
        return
    with lease.guard:
        if lease.fd is None:
            # A copied task/thread context can outlive its lock scope. Never
            # launch with a stale descriptor number the OS might have reused.
            raise RuntimeError("physical adapter lock scope ended before backend launch")
        yield (lease.fd,)


@contextlib.contextmanager
def device_lock(identity: str) -> Iterator[None]:
    """Exclude other calls for this physical adapter across workspaces for this UID."""
    try:
        fd = _open_device_lock(identity)
    except (OSError, WorkspaceViolation) as exc:
        raise AdapterPermissionError(f"cannot open physical adapter lock for {identity}: {exc}") from exc
    try:
        lease = _DeviceLease(fd)
        token = _device_lease.set(lease)
        try:
            yield
        finally:
            with lease.guard:
                lease.fd = None
            _device_lease.reset(token)
    finally:
        # flock is tied to the open file description. Never unlock explicitly:
        # a live backend can still own a copy. Leave the entry in place so
        # other callers never race a new inode for the same physical adapter.
        os.close(fd)


def preview_text(data: bytes | bytearray, encoding: str, limit: int = 4096) -> tuple[str, bool]:
    """Render at most limit characters and report whether any were omitted."""
    if limit < 0:
        raise ValueError("preview limit must be nonnegative")
    if not limit:
        return "", bool(data)
    if encoding == "hex":
        if len(data) * 3 - 1 <= limit:
            return data.hex(" "), False
        # Include the next byte when the prefix ends on its preceding space.
        rendered = memoryview(data)[:limit // 3 + 1].hex(" ")
        return rendered[:limit], True

    # Each decoded character consumes at most four bytes; invalid bytes expand
    # into escapes. An artificial EOF at this boundary can only affect output
    # after the first limit characters, which are necessarily all present.
    end = 4 * limit
    if len(data) > end:
        rendered = str(memoryview(data)[:end], "utf-8", "backslashreplace")
        return rendered[:limit], True
    rendered = data.decode("utf-8", errors="backslashreplace")
    return rendered[:limit], len(rendered) > limit
