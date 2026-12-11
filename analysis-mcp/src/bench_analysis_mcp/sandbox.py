"""Kernel-enforced bubblewrap (bwrap) sandbox for Python analysis scripts and binwalk extraction.

Pure-Python sandboxes are NOT security boundaries. Every execution runs inside a
kernel-enforced bwrap Linux namespace sandbox and fails closed if bwrap is missing
or cannot initialize its namespaces.
"""

from __future__ import annotations

import errno
import json
import math
import os
import re
import selectors
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import time
import uuid
from collections.abc import Callable, Iterable, Iterator, Sequence
from contextlib import ExitStack, closing, contextmanager, suppress
from dataclasses import dataclass
from functools import partial
from pathlib import Path
from threading import Event
from typing import Any, BinaryIO

from .byte_stats import shannon_entropy
from .errors import (
    SandboxFailedError,
    SandboxTimeoutError,
    SandboxUnavailableError,
    ToolInputError,
    WorkspaceViolation,
)
from .lifecycle import _check_cancelled
from .workspace import (
    BLOCKED_SEGMENTS,
    _copy_open_workspace_file,
    _file_version,
    _hash_open_file,
    _normalize_relative_parts,
    _open_workspace_fd_at,
    _pending_output_dir,
    _pin_workspace_root,
    _read_exact_into,
    _workspace_stream,
    _WorkspaceRoot,
)

DEFAULT_TIMEOUT_SEC = 10.0
MAX_TIMEOUT_SEC = 30.0
MIN_TIMEOUT_SEC = 0.5
MAX_CODE_BYTES = 128 * 1024  # 128 KiB script limit
MAX_OUTPUT_STREAM_BYTES = 64 * 1024  # 64 KiB cap per stdout/stderr
# Unpacked embedded firmware images (e.g., 40 MiB Cisco IOS bzip2 payloads) routinely
# exceed 32 MiB; 128 MiB /work tmpfs, RLIMIT_FSIZE, and staged output cap allow scripts
# to decompress and save full unpacked firmware without hitting EFBIG while staying bounded.
WORK_TMPFS_BYTES = 128 * 1024 * 1024  # 128 MiB /work tmpfs
MAX_SAVED_OUTPUT_BYTES = 128 * 1024 * 1024  # 128 MiB total staged output cap
MAX_SAVED_OUTPUT_FILES = 64
# Interactive UART/CAN RE sessions regularly accumulate 20-60+ small capture files;
# 64 inputs bounded by a 128 MiB cumulative snapshot cap lets agents correlate a full
# session in one sandbox run without risking /tmp exhaustion.
MAX_INPUT_FILES = 64
MAX_INPUT_TOTAL_BYTES = 128 * 1024 * 1024

RLIMIT_AS_BYTES = 512 * 1024 * 1024  # 512 MiB
RLIMIT_FSIZE_BYTES = 128 * 1024 * 1024  # 128 MiB
RLIMIT_NOFILE = 64
RLIMIT_NPROC = 16

NOBODY_UID = 65534
NOBODY_GID = 65534

_SAFE_NAME_RE = re.compile(r"[^A-Za-z0-9._-]+")
_MAX_MOUNT_NAME_BYTES = 255
_MAX_OUTPUT_ENTRIES = 16_384
_QUOTA_CHECK_INTERVAL_SEC = 0.25
_CANCEL_CHECK_INTERVAL_SEC = 0.05
_LEADER_WAIT_FLAGS = os.WEXITED | os.WNOHANG | os.WNOWAIT
_MAX_OUTPUT_DEPTH = 32
_OUTPUT_DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
_BWRAP_NS_ERR_MARKERS = (
    "creating new namespace failed",
    "failed to make / slave",
    "setting up uid map",
    "no permissions to create new namespace",
    "operation not permitted",
    "cannot open /proc/sys/user/max_user_namespaces",
    "sysctl user.max_user_namespaces = 1",
)

# Bootstrapper executed inside the bwrap namespace; applies strict kernel RLIMITs
# before compiling/executing the caller's script read from stdin JSON payload.
_RUNNER_BOOTSTRAP = r"""
import json, math, os, resource, sys
from pathlib import Path

payload = json.loads(sys.stdin.read())
code = payload["code"]
inputs_map = payload["inputs"]
timeout_cpu = max(1, int(math.ceil(float(payload["timeout_sec"]))))

def _set_limit(res_id, limit):
    soft, hard = resource.getrlimit(res_id)
    if hard != resource.RLIM_INFINITY:
        limit = min(limit, hard)
    resource.setrlimit(res_id, (limit, limit))

_set_limit(resource.RLIMIT_CPU, timeout_cpu)
_set_limit(resource.RLIMIT_AS, int(payload["rlimit_as"]))
_set_limit(resource.RLIMIT_FSIZE, int(payload["rlimit_fsize"]))
_set_limit(resource.RLIMIT_NOFILE, int(payload["rlimit_nofile"]))
_set_limit(resource.RLIMIT_NPROC, int(payload["rlimit_nproc"]))

Path("/work/out").mkdir(parents=True, exist_ok=True)
os.chdir("/work")

INPUTS = {k: Path(v) for k, v in inputs_map.items()}
ns = {
    "__name__": "__main__",
    "__file__": "/work/analysis_script.py",
    "Path": Path,
    "INPUTS": INPUTS,
    "OUT_DIR": Path("/work/out"),
}
exec(compile(code, "/work/analysis_script.py", "exec"), ns)
"""

# Applies kernel RLIMITs before execv'ing binwalk inside bwrap so both binwalk and its
# child decompressors cannot exhaust CPU, address space, FDs, processes, or disk space.
_BINWALK_BOOTSTRAP = r"""
import json, os, resource, sys

payload = json.loads(sys.stdin.read())

def _set_limit(res_id, limit):
    soft, hard = resource.getrlimit(res_id)
    if hard != resource.RLIM_INFINITY:
        limit = min(limit, hard)
    resource.setrlimit(res_id, (limit, limit))

_set_limit(resource.RLIMIT_CPU, int(payload["timeout_cpu"]))
_set_limit(resource.RLIMIT_FSIZE, int(payload["rlimit_fsize"]))
if payload.get("rlimit_as"):
    _set_limit(resource.RLIMIT_AS, int(payload["rlimit_as"]))
if payload.get("rlimit_nofile"):
    _set_limit(resource.RLIMIT_NOFILE, int(payload["rlimit_nofile"]))
if payload.get("rlimit_nproc"):
    _set_limit(resource.RLIMIT_NPROC, int(payload["rlimit_nproc"]))
argv = payload["argv"]
os.execv(argv[0], argv)
"""


@dataclass(frozen=True)
class SandboxProbe:
    available: bool
    bwrap_path: str | None
    reason: str | None = None


def _sanitize_input_name(basename: str, used: set[str]) -> str:
    cleaned = (_SAFE_NAME_RE.sub("_", basename).strip(".") or "input.bin")[:_MAX_MOUNT_NAME_BYTES]
    candidate = cleaned
    idx = 1
    while candidate in used:
        prefix = f"{idx}_"
        candidate = prefix + cleaned[:_MAX_MOUNT_NAME_BYTES - len(prefix)]
        idx += 1
    used.add(candidate)
    return candidate


def _is_under_any(path: Path, roots: Iterable[Path]) -> bool:
    return any(path == root or path.is_relative_to(root) for root in roots)


def _collect_external_symlinks(
    paths: Iterable[Path],
    covered_dirs: tuple[Path, ...],
    seen_links: set[Path],
) -> list[tuple[str, str]]:
    """Trace kernel-style path resolution and collect (target, link) pairs outside covered_dirs."""
    symlinks: list[tuple[str, str]] = []
    for start_path in paths:
        if not start_path.is_absolute():
            continue
        remaining = list(start_path.parts[1:])
        current = Path(start_path.anchor)
        hops = 0
        while remaining and hops < 40:
            part = remaining.pop(0)
            if part in ("", "."):
                continue
            if part == "..":
                current = current.parent
                continue
            nxt = current / part
            if nxt.is_symlink():
                raw_target = os.readlink(nxt)
                if not _is_under_any(nxt, covered_dirs) and nxt not in seen_links:
                    seen_links.add(nxt)
                    symlinks.append((raw_target, str(nxt)))
                target_path = Path(raw_target)
                if target_path.is_absolute():
                    current = Path(target_path.anchor)
                    remaining = list(target_path.parts[1:]) + remaining
                else:
                    remaining = list(target_path.parts) + remaining
                hops += 1
            else:
                current = nxt
    return symlinks


def _system_mount_args() -> tuple[list[str], list[str]]:
    """Build (os_mounts, python_runtime_mounts) without exposing host home or /dev.

    Why split: emitting Python runtime binds AFTER `--tmpfs /work` ensures venvs located
    under a host `/work` directory (common in containers/CI) are never shadowed by tmpfs.
    """
    os_args: list[str] = []
    py_args: list[str] = []
    bound_dirs: list[Path] = []
    seen_links: set[Path] = set()

    usr = Path("/usr")
    if usr.is_dir():
        os_args.extend(["--ro-bind", "/usr", "/usr"])
        bound_dirs.append(usr)
    for root_entry in ("/lib", "/lib64", "/bin", "/sbin"):
        p = Path(root_entry)
        if p.is_symlink():
            os_args.extend(["--symlink", os.readlink(p), root_entry])
            seen_links.add(p)
        elif p.is_dir():
            os_args.extend(["--ro-bind", root_entry, root_entry])
            bound_dirs.append(p)

    # Bind only the resolved Python virtualenv and base interpreter directories (supports uv/pyenv/conda
    # runtimes installed outside /usr without ever mounting $HOME or parent directories).
    raw_py_prefixes = [
        Path(p)
        for p in (sys.prefix, sys.exec_prefix, sys.base_prefix, sys.base_exec_prefix)
        if p
    ]
    resolved_py_dirs: list[Path] = []
    for raw_prefix in raw_py_prefixes:
        resolved = raw_prefix.resolve()
        if resolved.is_dir() and resolved != Path("/") and resolved not in resolved_py_dirs:
            resolved_py_dirs.append(resolved)
    resolved_py_dirs.sort(key=lambda p: len(p.parts))
    for resolved in resolved_py_dirs:
        if not _is_under_any(resolved, bound_dirs):
            py_args.extend(["--ro-bind", str(resolved), str(resolved)])
            bound_dirs.append(resolved)

    covered = tuple(bound_dirs)
    exe_path = Path(sys.executable) if sys.executable else None
    if exe_path is not None:
        exe_resolved = exe_path.resolve()
        if exe_resolved.is_file() and not _is_under_any(exe_resolved, covered):
            py_args.extend(["--ro-bind", str(exe_resolved), str(exe_resolved)])

    # Recreate only the intermediate symlinks needed to resolve sys.executable and pyvenv.cfg home
    # (for example uv's minor-version symlink cpython-3.11-... -> cpython-3.11.15-...).
    trace_paths = [*raw_py_prefixes]
    if exe_path is not None:
        trace_paths.insert(0, exe_path)
    pyvenv_cfg = Path(sys.prefix) / "pyvenv.cfg"
    if pyvenv_cfg.is_file():
        try:
            for line in pyvenv_cfg.read_text(encoding="utf-8", errors="ignore").splitlines():
                key, sep, value = line.partition("=")
                if sep and key.strip().lower() == "home":
                    home_path = Path(value.strip())
                    if home_path.is_absolute():
                        trace_paths.append(home_path)
                    break
        except OSError:
            pass
    for target, link in _collect_external_symlinks(trace_paths, covered, seen_links):
        py_args.extend(["--symlink", target, link])

    # Also bind /etc/ld.so.cache if present for shared lib resolution (never /etc/passwd or host config)
    if Path("/etc/ld.so.cache").is_file():
        os_args.extend(["--ro-bind", "/etc/ld.so.cache", "/etc/ld.so.cache"])
    return os_args, py_args


def build_bwrap_base_args(
    bwrap_bin: str,
    *,
    ro_binds: list[tuple[Path, str]] | None = None,
    rw_out_dir: Path | None = None,
    work_tmpfs_bytes: int = WORK_TMPFS_BYTES,
) -> list[str]:
    """Construct the hardened bwrap argument vector enforcing namespace and privilege isolation."""
    os_mounts, py_mounts = _system_mount_args()
    cmd: list[str] = [
        bwrap_bin,
        *os_mounts,
        "--dev",
        "/dev",
        "--proc",
        "/proc",
        "--size",
        str(work_tmpfs_bytes),
        "--tmpfs",
        "/work",
        *py_mounts,
        "--dir",
        "/in",
    ]
    for host_path, guest_path in ro_binds or []:
        cmd.extend(["--ro-bind", str(host_path), guest_path])
    if rw_out_dir is not None:
        cmd.extend(["--bind", str(rw_out_dir), "/work/out"])
    cmd.extend(
        [
            "--unshare-all",
            "--unshare-user",
            "--disable-userns",
            "--uid",
            str(NOBODY_UID),
            "--gid",
            str(NOBODY_GID),
            "--die-with-parent",
            "--new-session",
            "--cap-drop",
            "ALL",
            "--clearenv",
            "--setenv",
            "PATH",
            f"{Path(sys.executable).parent}:/usr/local/bin:/usr/bin:/bin",
            "--setenv",
            "HOME",
            "/work",
            "--setenv",
            "TMPDIR",
            "/work",
            "--setenv",
            "PYTHONDONTWRITEBYTECODE",
            "1",
            "--setenv",
            "PYTHONNOUSERSITE",
            "1",
            "--chdir",
            "/work",
        ]
    )
    return cmd


@contextmanager
def _pin_staging_output(path: Path | _WorkspaceRoot) -> Iterator[_WorkspaceRoot]:
    if isinstance(path, _WorkspaceRoot):
        yield path
        return
    try:
        fd = os.open(path, _OUTPUT_DIR_FLAGS)
    except OSError as exc:
        raise SandboxFailedError(f"cannot open sandbox output root: {exc}") from exc
    try:
        yield _WorkspaceRoot(path, fd)
    finally:
        os.close(fd)


def _check_staging_quota(
    stage: _WorkspaceRoot, max_bytes: int, *, live: bool, checkpoint: Callable[[], object] | None = None,
) -> None:
    """Bound logical file bytes and verify that the original staging root is still current."""
    entries_left = _MAX_OUTPUT_ENTRIES
    total_bytes = 0
    inode_sizes: dict[tuple[int, int], int] = {}

    def walk(directory: int, depth: int, before: os.stat_result) -> None:
        nonlocal entries_left, total_bytes
        if depth > _MAX_OUTPUT_DEPTH:
            raise SandboxFailedError(f"sandbox output nesting exceeds {_MAX_OUTPUT_DEPTH} directories")
        if checkpoint is not None:
            checkpoint()
        with os.scandir(directory) as entries:
            for entry in entries:
                if not entries_left:
                    raise SandboxFailedError(f"sandbox output tree exceeds {_MAX_OUTPUT_ENTRIES} entries")
                entries_left -= 1
                if checkpoint is not None and entries_left % 64 == 0:
                    checkpoint()
                try:
                    info = entry.stat(follow_symlinks=False)
                except FileNotFoundError:
                    if live:
                        continue
                    raise
                if stat.S_ISDIR(info.st_mode):
                    try:
                        child = os.open(entry.name, _OUTPUT_DIR_FLAGS, dir_fd=directory)
                    except OSError as exc:
                        # A running tool can remove a directory or replace it with
                        # another entry type. Never follow the replacement.
                        if live and exc.errno in (errno.ENOENT, errno.ENOTDIR, errno.ELOOP):
                            continue
                        raise
                    try:
                        walk(child, depth + 1, info)
                    finally:
                        os.close(child)
                elif stat.S_ISREG(info.st_mode):
                    key = (info.st_dev, info.st_ino)
                    previous_size = inode_sizes.get(key, 0)
                    if info.st_size > previous_size:
                        inode_sizes[key] = info.st_size
                        total_bytes += info.st_size - previous_size
                        if total_bytes > max_bytes:
                            raise SandboxFailedError(f"sandbox output exceeded quota of {max_bytes} bytes")
        if not live and _file_version(os.fstat(directory)) != _file_version(before):
            raise SandboxFailedError("sandbox output directory changed during final quota check")

    try:
        walk(stage.fd, 0, stage.require_current())
        stage.require_current()
    except (OSError, WorkspaceViolation) as exc:
        raise SandboxFailedError(f"cannot verify sandbox output quota: {exc}") from exc


def _require_waitable_children() -> None:
    if signal.getsignal(signal.SIGCHLD) != signal.SIG_DFL:
        raise SandboxUnavailableError("Subprocess supervision requires default SIGCHLD handling")
    try:
        # Check syscall availability without waiting for any actual child.
        os.waitid(os.P_PID, os.getpid(), _LEADER_WAIT_FLAGS)
    except ChildProcessError:
        pass
    except OSError as exc:
        raise SandboxUnavailableError(f"Subprocess supervision requires waitid(WNOWAIT): {exc}") from exc


def _leader_exited(proc: subprocess.Popen[bytes]) -> bool:
    try:
        return os.waitid(os.P_PID, proc.pid, _LEADER_WAIT_FLAGS) is not None
    except ChildProcessError as exc:
        # Stop Popen's finalizer from attempting to wait on a released PID.
        proc._child_created = False
        raise SandboxFailedError("Lost subprocess group ownership: leader is no longer waitable") from exc


def _run_bounded_subprocess(
    cmd: list[str],
    *,
    stdin_bytes: bytes | None,
    timeout_sec: float,
    max_stream_bytes: int = MAX_OUTPUT_STREAM_BYTES,
    max_stderr_bytes: int | None = None,
    env: dict[str, str] | None = None,
    pass_fds: tuple[int, ...] = (),
    output_quota: tuple[_WorkspaceRoot, int] | None = None,
    cancel: Event | None = None,
) -> tuple[int, bytes, bytes, bool, bool, float]:
    """Bound capture and the full pipe/child lifetime without blocking on pipe cleanup."""
    started = time.monotonic()
    deadline = started + timeout_sec
    next_quota_check = deadline if output_quota is None else started + _QUOTA_CHECK_INTERVAL_SEC

    def active_time() -> float:
        _check_cancelled(cancel)
        now = time.monotonic()
        if now >= deadline:
            raise SandboxTimeoutError(f"sandbox execution exceeded wall-clock limit of {timeout_sec:.1f}s")
        return now

    def wait_budget() -> float:
        nonlocal next_quota_check
        now = active_time()
        if output_quota is not None and next_quota_check <= now:
            _check_staging_quota(*output_quota, live=True, checkpoint=active_time)
            now = active_time()
            next_quota_check = now + _QUOTA_CHECK_INTERVAL_SEC
        remaining = min(deadline, next_quota_check) - now
        return min(remaining, _CANCEL_CHECK_INTERVAL_SEC) if cancel is not None else remaining

    active_time()
    _require_waitable_children()
    if output_quota is not None:
        output_quota[0].require_current()
    proc = subprocess.Popen(
        cmd,
        stdin=subprocess.PIPE if stdin_bytes is not None else subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        bufsize=0,
        start_new_session=True,
        close_fds=True,
        env=env,
        pass_fds=pass_fds,
    )
    stdout, stderr = bytearray(), bytearray()
    caps = (max_stream_bytes, max_stream_bytes if max_stderr_bytes is None else max_stderr_bytes)
    truncated = [False, False]
    pipes = (proc.stdout, proc.stderr)
    try:
        with selectors.PollSelector() as selector:
            for index, pipe in enumerate(pipes):
                selector.register(pipe, selectors.EVENT_READ, index)
            if proc.stdin is not None:
                if stdin_bytes:
                    pending = memoryview(stdin_bytes)
                    os.set_blocking(proc.stdin.fileno(), False)
                    selector.register(proc.stdin, selectors.EVENT_WRITE)
                else:
                    proc.stdin.close()

            while selector.get_map():
                ready = selector.select(wait_budget())
                if ready:
                    active_time()
                for key, event in ready:
                    if event == selectors.EVENT_WRITE:
                        try:
                            pending = pending[os.write(key.fd, pending[:65536]):]
                        except BlockingIOError:
                            continue
                        except BrokenPipeError:
                            pass
                        else:
                            if pending:
                                continue
                    else:
                        chunk = os.read(key.fd, 65536)
                        if chunk:
                            index = key.data
                            capture = stdout if index == 0 else stderr
                            space = caps[index] - len(capture)
                            if len(chunk) <= space:
                                capture.extend(chunk)
                            else:
                                if space:
                                    capture.extend(memoryview(chunk)[:space])
                                truncated[index] = True
                            continue
                    selector.unregister(key.fd)
                    key.fileobj.close()

        # Closing all pipes doesn't imply exit. Observe without reaping so
        # the leader's PID still identifies the group during teardown.
        pause = 0.0005
        while not _leader_exited(proc):
            remaining = wait_budget()
            interval = min(remaining, pause)
            if cancel is None:
                time.sleep(interval)
            else:
                cancel.wait(interval)
            pause = min(2 * pause, 0.05)
    finally:
        try:
            if proc._child_created:
                _leader_exited(proc)
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                except PermissionError:
                    if hasattr(proc, "kill"):
                        with suppress(OSError):
                            proc.kill()
                try:
                    proc.wait(timeout=5.0)
                except subprocess.TimeoutExpired as exc:
                    raise SandboxFailedError("Could not reap subprocess leader after stopping its group") from exc
        finally:
            for pipe in (proc.stdin, *pipes):
                if pipe is not None:
                    pipe.close()

    if output_quota is not None:
        active_time()
        _check_staging_quota(*output_quota, live=False, checkpoint=active_time)
    elapsed = round(active_time() - started, 3)
    assert proc.returncode is not None
    return proc.returncode, bytes(stdout), bytes(stderr), truncated[0], truncated[1], elapsed


def _is_bwrap_namespace_error(stderr_text: str) -> bool:
    for line in stderr_text.splitlines():
        stripped = line.strip().lower()
        if stripped.startswith("bwrap:") and any(marker in stripped for marker in _BWRAP_NS_ERR_MARKERS):
            return True
    return False


def probe_bwrap(*, cancel: Event | None = None) -> SandboxProbe:
    """Check whether bubblewrap is installed and permitted by the host kernel."""
    _check_cancelled(cancel)
    bwrap_bin = shutil.which("bwrap")
    if not bwrap_bin:
        return SandboxProbe(False, None, "bwrap binary not found on PATH; install bubblewrap")
    cmd = [*build_bwrap_base_args(bwrap_bin), "--", "/bin/true"]
    try:
        rc, _out, err, _ot, _et, _el = _run_bounded_subprocess(
            cmd, stdin_bytes=None, timeout_sec=5.0, max_stream_bytes=4096, cancel=cancel,
        )
    except (OSError, SandboxTimeoutError, SandboxUnavailableError) as exc:
        return SandboxProbe(False, bwrap_bin, f"bwrap probe failed: {exc}")
    if rc == 0:
        return SandboxProbe(True, bwrap_bin, None)
    err_text = err.decode("utf-8", errors="replace").strip()
    return SandboxProbe(False, bwrap_bin, err_text or f"bwrap exited with status {rc}")


def _require_bwrap() -> str:
    bwrap_bin = shutil.which("bwrap")
    if not bwrap_bin:
        raise SandboxUnavailableError(
            "bubblewrap (bwrap) is not installed; refusing unsandboxed execution (fail-closed)"
        )
    return bwrap_bin


def _walk_output_files(root_fd: int, checkpoint: Callable[[], None] | None) -> Iterator[tuple[int, Path, str]]:
    """Walk pinned directories, pruning non-files and bounding scan work."""
    entries_left = _MAX_OUTPUT_ENTRIES

    def walk(directory_fd: int, relative: Path, depth: int) -> Iterator[tuple[int, Path, str]]:
        nonlocal entries_left
        if checkpoint is not None:
            checkpoint()
        dirs, files = [], []
        with os.scandir(directory_fd) as entries:
            for entry in entries:
                if not entries_left:
                    raise SandboxFailedError(f"sandbox output tree exceeds {_MAX_OUTPUT_ENTRIES} entries")
                entries_left -= 1
                if checkpoint is not None and entries_left % 64 == 0:
                    checkpoint()
                if entry.is_dir(follow_symlinks=False):
                    dirs.append(entry.name)
                elif entry.is_file(follow_symlinks=False):
                    files.append(entry.name)

        files.sort()
        for name in files:
            yield directory_fd, relative, name

        if dirs and depth >= _MAX_OUTPUT_DEPTH:
            raise SandboxFailedError(f"sandbox output nesting exceeds {_MAX_OUTPUT_DEPTH} directories")
        dirs.sort()
        for name in dirs:
            child = os.open(name, _OUTPUT_DIR_FLAGS, dir_fd=directory_fd)
            try:
                yield from walk(child, relative / name, depth + 1)
            finally:
                os.close(child)

    yield from walk(root_fd, Path(), 0)


def _copy_with_entropy(
    fin: BinaryIO, st: os.stat_result, rel: str, fout: BinaryIO, checkpoint: Callable[[], None] | None,
) -> tuple[str, float]:
    prefix = bytearray(min(st.st_size, 1024 * 1024))
    _read_exact_into(fin, memoryview(prefix), rel)
    digest = _hash_open_file(fin, st, rel, fout, prefix=prefix, checkpoint=checkpoint)
    return digest, shannon_entropy(prefix)


def _stage_validated_outputs(
    staging_dir: Path | _WorkspaceRoot,
    dest_dir: Path,
    *,
    max_total_bytes: int,
    max_files: int,
    measure_entropy: bool = False,
    cancel: Event | None = None,
) -> list[dict[str, Any]]:
    """Copy accepted files into a private generation and return generation-relative paths."""
    checkpoint = partial(_check_cancelled, cancel) if cancel is not None else None
    saved: list[dict[str, Any]] = []
    total_bytes = 0

    staged_dirs = {Path(): dest_dir}
    next_name_suffix: dict[tuple[Path, str], int] = {}

    def available_path(parent: Path, name: str) -> Path:
        stem = _SAFE_NAME_RE.sub("_", name).strip(".") or "item"
        if stem in BLOCKED_SEGMENTS:
            stem = f"_{stem}"
        key = (parent, stem)
        suffix = next_name_suffix.get(key, 0)
        while True:
            prefix = f"{suffix}_" if suffix else ""
            candidate = parent / (prefix + stem[: 255 - len(prefix)])
            suffix += 1
            if not os.path.lexists(candidate):
                next_name_suffix[key] = suffix
                break
        return candidate

    def output_directory(source: Path) -> Path:
        missing = []
        while source not in staged_dirs:
            missing.append(source)
            source = source.parent
        parent = staged_dirs[source]
        for source in reversed(missing):
            parent = available_path(parent, source.name)
            parent.mkdir(mode=0o700)
            staged_dirs[source] = parent
        return parent

    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
    try:
        with _pin_staging_output(staging_dir) as stage, closing(_walk_output_files(stage.fd, checkpoint)) as candidates:
            stage.require_current()
            for parent_fd, directory, name in candidates:
                _check_cancelled(cancel)
                st = os.stat(name, dir_fd=parent_fd, follow_symlinks=False)
                if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1 or total_bytes + st.st_size > max_total_bytes:
                    continue

                rel = (directory / name).as_posix()
                fd_in = os.open(name, flags, dir_fd=parent_fd)
                try:
                    opened = os.fstat(fd_in)
                    if (
                        not stat.S_ISREG(opened.st_mode)
                        or opened.st_nlink != 1
                        or (opened.st_dev, opened.st_ino, opened.st_ctime_ns, opened.st_size)
                        != (st.st_dev, st.st_ino, st.st_ctime_ns, st.st_size)
                    ):
                        raise WorkspaceViolation(f"sandbox output {rel!r} changed before copying")
                    dst = available_path(output_directory(directory), name)
                    item: dict[str, Any] = {
                        "rel_path": dst.relative_to(dest_dir).as_posix(),
                        "size_bytes": opened.st_size,
                    }
                    fd_out = os.open(dst, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC, 0o600)
                    try:
                        with (
                            os.fdopen(fd_in, "rb", buffering=0, closefd=False) as fin,
                            os.fdopen(fd_out, "wb", closefd=False) as fout,
                        ):
                            if measure_entropy:
                                item["sha256"], item["entropy"] = _copy_with_entropy(
                                    fin, opened, rel, fout, checkpoint
                                )
                            else:
                                item["sha256"] = _hash_open_file(fin, opened, rel, fout, checkpoint=checkpoint)
                    finally:
                        os.close(fd_out)
                finally:
                    os.close(fd_in)

                total_bytes += opened.st_size
                saved.append(item)
                if len(saved) == max_files:
                    break
            stage.require_current()
    except OSError as exc:
        raise SandboxFailedError(f"cannot stage sandbox outputs: {exc}") from exc
    return saved


def _publish_script_outputs(
    workspace: Path | _WorkspaceRoot, staged: Path | _WorkspaceRoot, *, cancel: Event | None = None,
) -> tuple[str | None, list[dict[str, Any]]]:
    _check_cancelled(cancel)
    with _pin_workspace_root(workspace) as root, _pending_output_dir(root, "scripts") as pending:
        saved = _stage_validated_outputs(
            staged, pending.path, max_total_bytes=MAX_SAVED_OUTPUT_BYTES, max_files=MAX_SAVED_OUTPUT_FILES,
            cancel=cancel,
        )
        if not saved:
            return None, saved
        tag = f"{time.strftime('%Y%m%dT%H%M%SZ', time.gmtime())}_{uuid.uuid4().hex}"
        try:
            before_rename = (lambda: _check_cancelled(cancel)) if cancel is not None else None
            destination = pending.publish(tag, before_rename=before_rename)
        except OSError as exc:
            raise SandboxFailedError(f"cannot publish sandbox outputs: {exc}") from exc
        output_dir = destination.relative_to(root.path).as_posix()
        for item in saved:
            item["rel_path"] = f"{output_dir}/{item['rel_path']}"
    return output_dir, saved


def _stage_workspace_inputs(
    root: _WorkspaceRoot,
    raw_inputs: list[str],
    cleanup: ExitStack,
    *,
    cancel: Event | None = None,
) -> tuple[list[tuple[Path, str]], dict[str, str], list[dict[str, str]]]:
    binds: list[tuple[Path, str]] = []
    inputs: dict[str, str] = {}
    mounted: list[dict[str, str]] = []
    if not raw_inputs:
        return binds, inputs, mounted

    with ExitStack() as opened:
        sources: dict[tuple[str, ...], tuple[BinaryIO, os.stat_result]] = {}
        total_input_bytes = 0
        for path in raw_inputs:
            _check_cancelled(cancel)
            parts = _normalize_relative_parts(root.path, path)
            if parts in sources:
                continue
            fd, st = _open_workspace_fd_at(root.fd, parts)
            source = opened.enter_context(_workspace_stream(fd))
            total_input_bytes += st.st_size
            if total_input_bytes > MAX_INPUT_TOTAL_BYTES:
                raise ToolInputError(f"total input_files size exceeds {MAX_INPUT_TOTAL_BYTES} bytes")
            sources[parts] = (source, st)

        staging = Path(cleanup.enter_context(tempfile.TemporaryDirectory(prefix="bench_py_in_")))
        used: set[str] = set()
        # Keep basename aliases only when exactly one mounted input owns them.
        aliases: dict[str, str | None] = {}
        for parts, (source, st) in sources.items():
            _check_cancelled(cancel)
            rel = "/".join(parts)
            basename = parts[-1]
            name = _sanitize_input_name(basename, used)
            snapshot = staging / name
            try:
                _copy_open_workspace_file(source, st, rel, snapshot)
            except OSError as exc:
                raise SandboxFailedError(f"cannot snapshot sandbox input {rel!r}: {exc}") from exc
            guest_path = f"/in/{name}"
            binds.append((snapshot, guest_path))
            inputs[rel] = guest_path
            aliases[basename] = None if basename in aliases else guest_path
            mounted.append({"workspace_path": rel, "sandbox_path": guest_path})

    for basename, guest_path in aliases.items():
        if guest_path is not None:
            inputs.setdefault(basename, guest_path)
    return binds, inputs, mounted


def run_analysis_python(
    workspace: Path,
    code: str,
    *,
    input_files: list[str] | None = None,
    timeout_sec: float = DEFAULT_TIMEOUT_SEC,
    allow_save_outputs: bool = False,
    cancel: Event | None = None,
) -> dict[str, Any]:
    """Execute Python analysis code inside a kernel-enforced bubblewrap sandbox."""
    _check_cancelled(cancel)
    if not isinstance(code, str) or not code.strip():
        raise ToolInputError("code must be a nonempty Python script string")
    try:
        oversized = len(code) > MAX_CODE_BYTES or (not code.isascii() and len(code.encode("utf-8")) > MAX_CODE_BYTES)
    except UnicodeEncodeError:
        raise ToolInputError("code must be valid UTF-8") from None
    if oversized:
        raise ToolInputError(f"code exceeds {MAX_CODE_BYTES} bytes")
    if (
        not isinstance(timeout_sec, (int, float))
        or isinstance(timeout_sec, bool)
        or (isinstance(timeout_sec, float) and not math.isfinite(timeout_sec))
    ):
        raise ToolInputError("timeout_sec must be a finite number")
    timeout = float(min(max(timeout_sec, MIN_TIMEOUT_SEC), MAX_TIMEOUT_SEC))

    raw_inputs = input_files or []
    if len(raw_inputs) > MAX_INPUT_FILES:
        raise ToolInputError(f"at most {MAX_INPUT_FILES} input_files may be mounted per run")

    bwrap_bin = _require_bwrap()

    saved_outputs: list[dict[str, Any]] = []
    output_dir_rel: str | None = None

    with ExitStack() as stack:
        root = stack.enter_context(_pin_workspace_root(workspace)) if raw_inputs or allow_save_outputs else None
        ro_binds, inputs_map, mounted_inputs = (
            _stage_workspace_inputs(root, raw_inputs, stack, cancel=cancel) if root is not None else ([], {}, [])
        )
        payload = json.dumps(
            {
                "code": code,
                "inputs": inputs_map,
                "timeout_sec": timeout,
                "rlimit_as": RLIMIT_AS_BYTES,
                "rlimit_fsize": RLIMIT_FSIZE_BYTES,
                "rlimit_nofile": RLIMIT_NOFILE,
                "rlimit_nproc": RLIMIT_NPROC,
            }
        ).encode("ascii")

        out_stage: _WorkspaceRoot | None = None
        if allow_save_outputs:
            tmp_root = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="bench_py_out_")))
            os.chmod(tmp_root, 0o700)
            out_path = tmp_root / "out"
            out_path.mkdir(mode=0o777)
            os.chmod(out_path, 0o777)
            out_stage = stack.enter_context(_pin_staging_output(out_path))

        # -I isolates Python from user site/env while preserving venv site-packages (capstone/Crypto).
        cmd = [
            *build_bwrap_base_args(
                bwrap_bin,
                ro_binds=ro_binds,
                rw_out_dir=out_stage.path if out_stage is not None else None,
                work_tmpfs_bytes=WORK_TMPFS_BYTES,
            ),
            "--",
            sys.executable,
            "-I",
            "-c",
            _RUNNER_BOOTSTRAP,
        ]
        if root is not None:
            root.require_current()

        rc, stdout_b, stderr_b, stdout_trunc, stderr_trunc, elapsed = _run_bounded_subprocess(
            cmd,
            stdin_bytes=payload,
            timeout_sec=timeout,
            max_stream_bytes=MAX_OUTPUT_STREAM_BYTES,
            output_quota=(out_stage, MAX_SAVED_OUTPUT_BYTES) if out_stage is not None else None,
            cancel=cancel,
        )
        _check_cancelled(cancel)

        stdout_text = stdout_b.decode("utf-8", errors="replace")
        stderr_text = stderr_b.decode("utf-8", errors="replace")

        if rc != 0 and _is_bwrap_namespace_error(stderr_text):
            raise SandboxUnavailableError(
                f"bwrap namespace initialization failed ({stderr_text.strip()}). "
                "Ensure host kernel permits user/mount namespaces (e.g. nesting=1 in LXC); "
                "refusing unsandboxed execution."
            )

        if rc == 0 and out_stage is not None:
            assert root is not None
            output_dir_rel, saved_outputs = _publish_script_outputs(root, out_stage, cancel=cancel)

    return {
        "exit_code": rc,
        "ok": rc == 0,
        "elapsed_sec": elapsed,
        "stdout": stdout_text,
        "stderr": stderr_text,
        "stdout_truncated": stdout_trunc,
        "stderr_truncated": stderr_trunc,
        "mounted_inputs": mounted_inputs,
        "saved_outputs": saved_outputs,
        "output_dir": output_dir_rel,
    }


def run_binwalk_extract_sandboxed(
    abs_input_path: Path,
    dest_dir: Path,
    *,
    max_extract_mb: int = 64,
    timeout_sec: float = 30.0,
    cancel: Event | None = None,
) -> tuple[list[dict[str, Any]], str, str]:
    """Run `binwalk --extract` in bwrap and return a manifest relative to the private destination."""
    _check_cancelled(cancel)
    bwrap_bin = _require_bwrap()
    binwalk_bin = shutil.which("binwalk")
    if not binwalk_bin:
        raise SandboxFailedError("binwalk binary is not installed on PATH")

    max_bytes = max(1, min(int(max_extract_mb), 128)) * 1024 * 1024
    bounded_timeout = min(max(timeout_sec, 5.0), 60.0)

    ro_binds: list[tuple[Path, str]] = [(abs_input_path, "/in/target.bin")]
    guest_binwalk = binwalk_bin
    binwalk_path = Path(binwalk_bin)
    resolved_bw = binwalk_path.resolve()
    system_roots = (Path("/usr"), Path("/bin"), Path("/sbin"), Path("/lib"), Path("/lib64"))
    # Support cargo/homebrew/symlinked binwalk binaries outside system roots (e.g. ~/.cargo/bin/binwalk)
    # by mounting on bwrap's writable /in tree (never inside read-only /usr) without exposing $HOME.
    if not _is_under_any(resolved_bw, system_roots) and resolved_bw.is_file():
        guest_binwalk = "/in/binwalk"
        ro_binds.append((resolved_bw, guest_binwalk))

    bw_payload = json.dumps(
        {
            "timeout_cpu": max(1, int(math.ceil(bounded_timeout))),
            "rlimit_fsize": max_bytes,
            # Rust binwalk v3 spawns worker threads and maps large buffers; keep limits generous yet bounded.
            "rlimit_as": 2 * 1024 * 1024 * 1024,
            "rlimit_nofile": 256,
            "rlimit_nproc": 64,
            "argv": [
                guest_binwalk,
                "--extract",
                "--quiet",
                "--directory",
                "/work/out",
                "/in/target.bin",
            ],
        }
    ).encode("ascii")

    with tempfile.TemporaryDirectory(prefix="bench_bw_out_") as tmp_out, ExitStack() as stack:
        tmp_root = Path(tmp_out)
        os.chmod(tmp_root, 0o700)
        out_path = tmp_root / "out"
        out_path.mkdir(mode=0o777)
        os.chmod(out_path, 0o777)
        out_stage = stack.enter_context(_pin_staging_output(out_path))

        cmd = [
            *build_bwrap_base_args(
                bwrap_bin,
                ro_binds=ro_binds,
                rw_out_dir=out_stage.path,
                work_tmpfs_bytes=WORK_TMPFS_BYTES,
            ),
            "--",
            sys.executable,
            "-I",
            "-c",
            _BINWALK_BOOTSTRAP,
        ]

        # Allow 2x headroom during live extraction so _stage_validated_outputs can soft-cap
        # slightly oversized archives cleanly while still killing runaway extraction bombs early.
        rc, stdout_b, stderr_b, _ot, _et, _el = _run_bounded_subprocess(
            cmd,
            stdin_bytes=bw_payload,
            timeout_sec=bounded_timeout,
            max_stream_bytes=MAX_OUTPUT_STREAM_BYTES,
            output_quota=(out_stage, min(max_bytes * 2, 256 * 1024 * 1024)),
            cancel=cancel,
        )
        stdout_text = stdout_b.decode("utf-8", errors="replace")
        stderr_text = stderr_b.decode("utf-8", errors="replace")

        if rc != 0 and _is_bwrap_namespace_error(stderr_text):
            raise SandboxUnavailableError(
                f"bwrap namespace initialization failed ({stderr_text.strip()}). "
                "Refusing unsandboxed binwalk extraction."
            )
        if rc != 0:
            raise SandboxFailedError(f"sandboxed binwalk exited with code {rc}: {stderr_text.strip()[:500]}")

        saved = _stage_validated_outputs(
            out_stage,
            dest_dir,
            max_total_bytes=max_bytes,
            max_files=256,
            measure_entropy=True,
            cancel=cancel,
        )
        return saved, stdout_text, stderr_text


def run_readonly_probe_sandboxed(
    argv: list[str],
    *,
    fd: int | None = None,
    ro_bind_dirs: Sequence[Path] = (),
    timeout_sec: float = 10.0,
    max_stream_bytes: int = 32 * 1024,
    cancel: Event | None = None,
) -> tuple[int, bytes, bytes]:
    """Run a read-only external probe (file/readelf/binwalk) inside bwrap."""
    _check_cancelled(cancel)
    bwrap_bin = _require_bwrap()
    if not argv:
        raise ToolInputError("probe argv must not be empty")

    ro_binds: list[tuple[Path, str]] = []
    guest_bin = argv[0]
    bin_resolved = Path(argv[0]).resolve()
    system_roots = (Path("/usr"), Path("/bin"), Path("/sbin"), Path("/lib"), Path("/lib64"))
    if not _is_under_any(bin_resolved, system_roots) and bin_resolved.is_file():
        guest_bin = "/in/probe_bin"
        ro_binds.append((bin_resolved, guest_bin))

    seen_dirs: set[Path] = set()
    for d in ro_bind_dirs:
        d_res = d.resolve()
        if d_res.is_dir() and d_res != Path("/") and d_res not in seen_dirs:
            seen_dirs.add(d_res)
            ro_binds.append((d_res, str(d_res)))

    # Keep any /proc/self/fd/<fd> path intact — bwrap inherits pass_fds=(fd,) into guest /proc.
    guest_argv = [guest_bin, *argv[1:]]
    bounded_timeout = min(max(float(timeout_sec), 1.0), 30.0)
    payload = json.dumps(
        {
            "timeout_cpu": max(1, int(math.ceil(bounded_timeout))),
            "rlimit_fsize": 0,  # Read-only probe: never write files
            "rlimit_as": 2 * 1024 * 1024 * 1024,
            "rlimit_nofile": 128,
            "rlimit_nproc": 32,
            "argv": guest_argv,
        }
    ).encode("ascii")

    cmd = [
        *build_bwrap_base_args(
            bwrap_bin,
            ro_binds=ro_binds,
            rw_out_dir=None,
            work_tmpfs_bytes=16 * 1024 * 1024,
        ),
        "--",
        sys.executable,
        "-I",
        "-c",
        _BINWALK_BOOTSTRAP,
    ]
    rc, stdout_b, stderr_b, _ot, _et, _el = _run_bounded_subprocess(
        cmd,
        stdin_bytes=payload,
        timeout_sec=bounded_timeout,
        max_stream_bytes=max_stream_bytes,
        # Namespace setup diagnostics must survive even when the requested preview is tiny.
        max_stderr_bytes=max(max_stream_bytes, 4096),
        pass_fds=(fd,) if fd is not None else (),
        cancel=cancel,
    )
    if rc != 0:
        stderr_text = stderr_b.decode("utf-8", errors="replace")
        if _is_bwrap_namespace_error(stderr_text):
            raise SandboxUnavailableError(
                f"bwrap namespace initialization failed for probe ({stderr_text.strip()})"
            )
    return rc, stdout_b, stderr_b[:max_stream_bytes]


def build_ghidra_bwrap_args(
    bwrap_bin: str,
    *,
    ghidra_dir: Path,
    ghidra_cache_dir: Path,
    env: dict[str, str],
) -> list[str]:
    """Construct bwrap confinement for ghidra_worker.py alone (avoids nested bwrap with Python/binwalk).

    Exposes no /dev hardware nodes, no network, no host $HOME, and no workspace/ (only
    workspace/analysis_cache/ghidra/ is writable so .audit/, .panel/, and devices.yaml are invisible).
    """
    os_mounts, py_mounts = _system_mount_args()
    ghidra_resolved = ghidra_dir.resolve()
    cache_resolved = ghidra_cache_dir.resolve()

    cmd: list[str] = [
        bwrap_bin,
        *os_mounts,
        "--dev",
        "/dev",
        "--proc",
        "/proc",
        "--tmpfs",
        "/tmp",
        "--tmpfs",
        "/work",
        "--tmpfs",
        "/home/ghidra",
        *py_mounts,
    ]

    # Bind this package's source tree read-only when installed in editable mode outside /usr or sys.prefix
    pkg_dir = Path(__file__).resolve().parent
    py_roots = [
        Path("/usr"),
        Path("/lib"),
        Path("/lib64"),
        *(Path(p).resolve() for p in (sys.prefix, sys.exec_prefix, sys.base_prefix, sys.base_exec_prefix) if p),
    ]
    if pkg_dir.is_dir() and not _is_under_any(pkg_dir, py_roots):
        cmd.extend(["--ro-bind", str(pkg_dir), str(pkg_dir)])

    # Bind JDK / Java config directories read-only when present on host
    for extra_ro in ("/etc/alternatives", "/etc/java", "/etc/java-21-openjdk", "/etc/java-17-openjdk"):
        p = Path(extra_ro)
        if p.is_dir():
            cmd.extend(["--ro-bind", extra_ro, extra_ro])

    # Bind Ghidra install dir read-only
    cmd.extend(["--ro-bind", str(ghidra_resolved), str(ghidra_resolved)])

    # Bind ONLY workspace/analysis_cache/ghidra/ read-write (never parent workspace/ or .audit/)
    cmd.extend(["--bind", str(cache_resolved), str(cache_resolved)])

    cmd.extend(
        [
            "--unshare-all",
            "--unshare-user",
            "--disable-userns",
            "--die-with-parent",
            "--new-session",
            "--cap-drop",
            "ALL",
            "--clearenv",
            "--setenv",
            "HOME",
            "/home/ghidra",
            "--setenv",
            "TMPDIR",
            "/tmp",
            "--setenv",
            "PATH",
            f"{Path(sys.executable).parent}:/usr/local/bin:/usr/bin:/bin",
            "--setenv",
            "GHIDRA_INSTALL_DIR",
            str(ghidra_resolved),
            "--setenv",
            "BENCH_GHIDRA_MAX_HEAP",
            env.get("BENCH_GHIDRA_MAX_HEAP", "4096m"),
            "--setenv",
            "PYTHONUNBUFFERED",
            "1",
            "--chdir",
            "/work",
        ]
    )
    if env.get("JAVA_HOME"):
        java_home = Path(env["JAVA_HOME"]).resolve()
        if java_home.is_dir() and not _is_under_any(java_home, (Path("/usr"), Path("/lib"), Path("/lib64"))):
            cmd.extend(["--ro-bind", str(java_home), str(java_home)])
        cmd.extend(["--setenv", "JAVA_HOME", str(java_home)])
    if env.get("BENCH_GHIDRA_MAX_PROGRAMS"):
        cmd.extend(["--setenv", "BENCH_GHIDRA_MAX_PROGRAMS", env["BENCH_GHIDRA_MAX_PROGRAMS"]])
    return cmd
