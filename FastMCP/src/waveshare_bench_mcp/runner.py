"""Supervised external-process execution with process-group termination."""

from __future__ import annotations

import contextlib
import errno
import math
import os
import select
import selectors
import shutil
import signal
import subprocess
import sys
import time
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Literal

from .audit import begin_process_invocation
from .errors import DependencyMissingError
from .safety import backend_lock_fds

# Inventory and profile commands emit text; flash images and dumps use artifact fds.
_MAX_OUTPUT_BYTES = 8 * 1024 * 1024
_OUTPUT_CHUNK_BYTES = 65536
_TERM_GRACE_SECONDS = 2
_TAIL_STRIP_CHUNK = 4096
_CR_TO_LF = bytes.maketrans(b"\r", b"\n")
# poll takes a signed C int in milliseconds, and PollSelector rounds up.
_MAX_POLL_SECONDS = ((1 << 31) - 1) // 1000


class BackendSupervisionError(RuntimeError):
    """A child was launched, but the host could not collect its result."""


class _BackendGroupOwnershipLost(RuntimeError):
    """The leader is no longer waitable, so its numeric group ID may have been released."""


class _OutputLimitExceeded(OverflowError):
    """Captured stdout and stderr exceeded the combined byte quota."""


@dataclass(slots=True)
class _OutputCapture:
    stdout: bytearray = field(default_factory=bytearray)
    stderr: bytearray = field(default_factory=bytearray)
    truncated: bool = False
    error: OSError | ValueError | None = None


@dataclass(frozen=True)
class RunResult:
    argv: tuple[str, ...]
    returncode: int
    stdout: str
    stderr: str
    timed_out: bool
    duration_sec: float

    @property
    def ok(self) -> bool:
        return self.returncode == 0 and not self.timed_out

    def tail(self, limit: int = 4000) -> str:
        """Return the suffix of the stripped output without joining the full capture."""
        if limit <= 0:
            return ""

        head, text = self.stdout, self.stderr
        end = _rstrip_end(text)
        if not end:
            head, text = "", head
            end = _rstrip_end(text)
            if not end:
                return ""

        start = end - limit
        if start >= 0:
            # Whitespace at the start of the suffix is only stripped if it is
            # also leading whitespace of the joined output.
            if text[start].isspace() and text[0].isspace() and (not head or head.isspace()):
                start = max(start, _lstrip_start(text, end))
            return text[start:end]

        if head:
            trim = _lstrip_start(head, len(head))
            if trim < len(head):
                # The negative start is measured from the start of text, past the separator.
                head_start = max(trim, len(head) + 1 + start)
                return "".join((head[head_start:], "\n", text[:end]))
        return text[_lstrip_start(text, end):end]

    def has_unique_marker(self, marker: str, *, prefix: str | None = None) -> bool:
        """Match one whole line in normalized LF output, optionally forbidding other prefixed lines."""
        candidate = marker if prefix is None else prefix
        after_lf = "\n" + candidate
        found = False
        for output in (self.stdout, self.stderr):
            start = 0
            while True:
                if output.startswith(candidate, start):
                    end = start + len(marker)
                    if output.startswith(marker, start) and (end == len(output) or output[end] == "\n"):
                        if found:
                            return False
                        found = True
                    elif prefix is not None:
                        return False
                newline = output.find(after_lf, start)
                if newline < 0:
                    break
                start = newline + 1
        return found


def _rstrip_end(text: str) -> int:
    if not text or not text[-1].isspace():
        return len(text)
    # Use the Unicode strip implementation without copying the entire capture.
    for end in range(len(text), 0, -_TAIL_STRIP_CHUNK):
        start = max(0, end - _TAIL_STRIP_CHUNK)
        size = len(text[start:end].rstrip())
        if size:
            return start + size
    return 0


def _lstrip_start(text: str, end: int) -> int:
    if not end or not text[0].isspace():
        return 0
    for start in range(0, end, _TAIL_STRIP_CHUNK):
        stop = min(start + _TAIL_STRIP_CHUNK, end)
        size = len(text[start:stop].lstrip())
        if size:
            return stop - size
    return end


def which(binary: str) -> str | None:
    """Return an absolute path to a binary looked up from the server cwd."""
    path = shutil.which(binary)
    # Joining without normalization preserves ".." after a symlink.
    return path if path is None or os.path.isabs(path) else os.path.join(os.getcwd(), path)


def require_binary(binary: str) -> str:
    path = which(binary)
    if not path:
        raise DependencyMissingError(
            f"{binary!r} is not installed or not on PATH. Install it before using this tool."
        )
    return path


def run(
    argv: Sequence[str],
    *,
    timeout: float,
    cwd: Path | str | None = None,
    env: Mapping[str, str] | None = None,
    binary: str | None = None,
    pass_fds: tuple[int, ...] = (),
    executable_fd: int | None = None,
) -> RunResult:
    """Run argv without a shell in a separate session and supervise its result.

    The timeout must be finite and nonnegative; zero still launches the child
    but times out immediately. Both output EOFs and pidfd readiness must be
    observed before the deadline, and the leader's exit status must be collected.
    On timeout the whole process group is signalled; the result is a failure,
    never a partial success. Exceeding the combined 8 MiB quota before timeout
    makes the outcome unknown even if the backend exits successfully. During
    cleanup after timeout or overflow, drain pipes so the TERM handler can finish.

    A foreground hardware backend inherits the current adapter lock, if any.
    If the server dies, the lock stays held while the backend retains the fd;
    the runner cannot terminate an orphaned backend.
    Callers may explicitly lend artifact descriptors for this child only.
    A caller lending a pinned executable descriptor keeps ownership of it;
    argv still names the logical command in the child and in the audit.
    """
    if isinstance(timeout, bool) or not 0 <= timeout <= sys.float_info.max:
        raise ValueError("timeout must be between zero and the largest finite float")

    argv = tuple(argv)
    if not argv:
        raise ValueError("argv must not be empty")
    executable = None
    if executable_fd is not None:
        executable = f"/proc/self/fd/{executable_fd}"
        pass_fds = (*pass_fds, executable_fd)
    elif binary:
        argv = (require_binary(binary), *argv[1:])
    elif os.sep not in argv[0]:
        argv = (require_binary(argv[0]), *argv[1:])

    # Probe the actual syscalls before launch, including this worker's sandbox
    # restrictions. Keep the self pidfd open for waitid, but not across spawn.
    probe_fd = _open_pidfd(os.getpid())
    try:
        _require_waitable_children(probe_fd)
    finally:
        os.close(probe_fd)
    invocation = begin_process_invocation(argv)

    started = time.monotonic()
    deadline = started + timeout
    proc = None
    pidfd = None
    pidfd_attempted = False
    cleanup_attempted = False
    timed_out = False
    try:
        with backend_lock_fds() as lock_fds:
            proc = subprocess.Popen(
                argv,
                executable=executable,
                cwd=str(cwd) if cwd else None,
                env=dict(env) if env is not None else None,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                bufsize=0,
                start_new_session=True,
                close_fds=True,
                pass_fds=(*lock_fds, *pass_fds),
            )

        output = _OutputCapture()
        # Process creation cannot be interrupted here; check its elapsed time
        # before attempting to observe completion.
        timed_out = time.monotonic() >= deadline
        pidfd_attempted = True
        pidfd = _open_pidfd(proc.pid)
        if not timed_out:
            timed_out = not _drain_output(proc, output, deadline, pidfd)
        if timed_out:
            cleanup_attempted = True
            _kill_group(proc, pidfd=pidfd, output=output)
            # Read only immediately available bytes: an escaped descendant may
            # keep a write end open. The same byte quota applies.
            drain_deadline = time.monotonic() + 5
            try:
                _drain_output(proc, output, drain_deadline, mode="ready")
            except (OSError, ValueError) as exc:
                if output.error is None:
                    output.error = exc
        else:
            # The pidfd was ready and both pipes reached EOF before the
            # deadline. Consuming waitid on that fd proves ownership and
            # collects the status; timeout cleanup instead needs the unreaped
            # leader to pin the group ID until all signals have been sent.
            _reap_backend(proc, pidfd=pidfd)
        returncode = proc.returncode
        if returncode is None:
            raise RuntimeError("Backend exit status was not collected")
        stdout = _decode_output(output.stdout)
        output.stdout.clear()  # Do not retain raw stdout while decoding stderr.
        stderr = _decode_output(output.stderr)
        output.stderr.clear()
        if timed_out:
            parts = [stderr]
            if output.truncated:
                parts.append("\n[runner] timeout diagnostics truncated at the combined output limit")
            if output.error is not None:
                parts.append(f"\n[runner] could not finish reading timeout diagnostics: {output.error}")
            parts.append(f"\n[runner] timed out after {timeout}s; process group signalled")
            stderr = "".join(parts)
    except BaseException as exc:
        if proc is None:
            raise
        cleanup_note = None
        ownership_lost = isinstance(exc, _BackendGroupOwnershipLost) or isinstance(
            exc.__cause__, _BackendGroupOwnershipLost
        )
        if proc.returncode is None and not ownership_lost:
            try:
                if not cleanup_attempted:
                    if not pidfd_attempted:
                        # An interruption after spawn can precede pidfd setup.
                        # Try to obtain the fd before using the numeric fallback.
                        with contextlib.suppress(DependencyMissingError):
                            pidfd = _open_pidfd(proc.pid)
                    # Overflow does not make the pipes unreadable. Keep draining
                    # them during TERM grace; the primary failure still stands.
                    overflow = output if isinstance(exc, _OutputLimitExceeded) else None
                    _kill_group(proc, pidfd=pidfd, output=overflow)
                elif pidfd is not None and not isinstance(exc, Exception):
                    # A final waitid or signal can itself be interrupted.
                    # Prove ownership through the original pidfd, not a
                    # numeric PID that may now refer to a different child.
                    _kill_and_reap(proc, pidfd=pidfd)
            except BaseException as cleanup:
                # A second interrupt during cleanup must not replace the original.
                detail = str(cleanup) or type(cleanup).__name__
                if proc.returncode is None:
                    cleanup_note = f"Could not confirm process termination: {detail}"
                else:
                    cleanup_note = f"Backend cleanup reported an error but collected exit status: {detail}"
        if not isinstance(exc, Exception):
            if cleanup_note is not None:
                exc.add_note(cleanup_note)
            raise
        message = f"{argv[0]} was launched but its result is unknown: {exc}"
        if cleanup_note is not None:
            message += f"; {cleanup_note}"
        raise BackendSupervisionError(message) from exc
    finally:
        if pidfd is not None:
            with contextlib.suppress(OSError):
                os.close(pidfd)
        if proc is not None:
            if invocation is not None:
                invocation["exit_code"] = proc.returncode
                invocation["timed_out"] = timed_out
            for pipe in (proc.stdout, proc.stderr):
                if pipe is not None and not pipe.closed:
                    with contextlib.suppress(OSError):
                        pipe.close()
    duration = time.monotonic() - started
    return RunResult(
        argv=argv,
        returncode=returncode,
        stdout=stdout,
        stderr=stderr,
        timed_out=timed_out,
        duration_sec=duration,
    )


def _open_pidfd(pid: int) -> int:
    opener = getattr(os, "pidfd_open", None)
    if opener is None:
        raise DependencyMissingError("External backend supervision requires Linux pidfd_open support")
    try:
        return opener(pid)
    except OSError as exc:
        raise DependencyMissingError(
            f"External backend supervision could not open a pidfd (pidfd_open): {exc}"
        ) from exc


def _drain_output(
    proc: subprocess.Popen[bytes],
    output: _OutputCapture,
    deadline: float,
    pidfd: int | None = None,
    *,
    mode: Literal["run", "grace", "ready"] = "run",
) -> bool:
    """Capture until EOF/exit, drain for TERM grace, or read available diagnostics."""
    remaining = _MAX_OUTPUT_BYTES - len(output.stdout) - len(output.stderr)
    grace = mode == "grace"
    ready_only = mode == "ready"
    with selectors.PollSelector() as selector:
        if pidfd is not None:
            selector.register(pidfd, selectors.EVENT_READ)
        for pipe, captured in ((proc.stdout, output.stdout), (proc.stderr, output.stderr)):
            if pipe is not None and not pipe.closed:
                selector.register(pipe, selectors.EVENT_READ, (pipe, captured))
        while selector.get_map():
            seconds_left = deadline - time.monotonic()
            if seconds_left <= 0:
                return False
            ready = selector.select(0 if ready_only else min(seconds_left, _MAX_POLL_SECONDS))
            if time.monotonic() >= deadline:
                return False
            if not ready and ready_only:
                return False
            for key, _ in ready:
                if key.fd == pidfd:
                    if grace:
                        return True
                    selector.unregister(key.fd)
                    continue
                pipe, captured = key.data
                # No competing reader can consume readiness. In TERM grace
                # keep draining over-budget bytes so the handler can exit.
                read_size = _OUTPUT_CHUNK_BYTES if grace else min(_OUTPUT_CHUNK_BYTES, remaining + 1)
                try:
                    chunk = os.read(key.fd, read_size)
                except OSError as exc:
                    if mode == "run":
                        raise
                    if output.error is None:
                        output.error = exc
                    chunk = b""
                if len(chunk) > remaining:
                    if mode == "run":
                        raise _OutputLimitExceeded(
                            f"combined stdout/stderr exceeded the {_MAX_OUTPUT_BYTES}-byte limit"
                        )
                    output.truncated = True
                    if remaining:
                        captured.extend(memoryview(chunk)[:remaining])
                    remaining = 0
                    if ready_only:
                        return False
                elif chunk:
                    captured.extend(chunk)
                    remaining -= len(chunk)
                else:
                    selector.unregister(key.fd)
                    pipe.close()
    return time.monotonic() < deadline


def _decode_output(output: bytearray) -> str:
    # CR and LF are ASCII UTF-8 boundaries. Replacing CRLF with LF leaves
    # a boundary in place, so malformed sequences are still replaced identically.
    has_cr = b"\r" in output
    if has_cr and b"\r\n" in output:
        output = output.replace(b"\r\n", b"\n")
        has_cr = b"\r" in output
    if has_cr:
        output = output.translate(_CR_TO_LF)
    return output.decode("utf-8", errors="replace")


def _require_waitable_children(probe_fd: int) -> None:
    # Explicit SIG_IGN may auto-reap children. A custom handler may reap
    # them independently. We rely on stable SIGCHLD and exclusive reaping.
    if signal.getsignal(signal.SIGCHLD) != signal.SIG_DFL:
        raise DependencyMissingError("External backend supervision requires the default SIGCHLD disposition")
    pid = os.getpid()
    # Waiting on this process cannot consume any of its children's statuses.
    # Probe both flag sets: a syscall filter may allow only one of them.
    for keep_status, operation in (
        (True, "waitid(WNOWAIT)"),
        (False, "waitid(WEXITED|WNOHANG)"),
    ):
        for mode, ident in (("P_PID", pid), ("P_PIDFD", probe_fd)):
            try:
                flags = os.WEXITED | os.WNOHANG
                if keep_status:
                    flags |= os.WNOWAIT
                os.waitid(getattr(os, mode), ident, flags)
            except (AttributeError, OSError) as exc:
                if isinstance(exc, OSError) and exc.errno == errno.ECHILD:
                    continue
                raise DependencyMissingError(
                    f"External backend supervision requires usable {operation} with {mode}: {exc}"
                ) from exc
            raise DependencyMissingError(
                f"External backend supervision expected {operation} with {mode} to report ECHILD for itself"
            )


def _waitid_nowait(pid: int, *, pidfd: int | None = None) -> os.waitid_result | None:
    flags = os.WEXITED | os.WNOHANG | os.WNOWAIT
    if pidfd is not None:
        return os.waitid(os.P_PIDFD, pidfd, flags)
    return os.waitid(os.P_PID, pid, flags)


def _leader_exited(proc: subprocess.Popen[bytes], *, pidfd: int | None) -> bool:
    try:
        return _waitid_nowait(proc.pid, pidfd=pidfd) is not None
    except ChildProcessError as exc:
        raise _lost_group_ownership(proc) from exc


def _lost_group_ownership(proc: subprocess.Popen[bytes]) -> _BackendGroupOwnershipLost:
    # ECHILD leaves no status to collect. Disarm CPython's Popen destructor
    # so it cannot try waitpid on a numeric PID that may have been reused.
    if getattr(proc, "_child_created", False):
        proc._child_created = False
    return _BackendGroupOwnershipLost(
        "Could not confirm ownership of the backend process group: leader is no longer waitable"
    )


def _reap_backend(
    proc: subprocess.Popen[bytes], *, pidfd: int | None, timeout: float = 0
) -> None:
    idtype, ident = (os.P_PIDFD, pidfd) if pidfd is not None else (os.P_PID, proc.pid)
    flags = os.WEXITED | os.WNOHANG
    deadline = time.monotonic() + timeout if timeout > 0 else None
    while True:
        try:
            status = os.waitid(idtype, ident, flags)
        except ChildProcessError as exc:
            raise _lost_group_ownership(proc) from exc
        if status is not None or deadline is None:
            break
        seconds_left = deadline - time.monotonic()
        if seconds_left <= 0:
            break
        if pidfd is None:
            # Opening the child pidfd failed; check the numeric child again
            # without spinning or blocking past the cleanup deadline.
            time.sleep(min(0.01, seconds_left))
        else:
            # Do not depend on the output selector, whose pidfd registration
            # may be what caused cleanup. Readiness itself is not a status.
            poller = select.poll()
            poller.register(pidfd, select.POLLIN)
            poller.poll(math.ceil(seconds_left * 1000))
            deadline = None
    if status is None:
        if timeout == 0:
            raise RuntimeError("Backend exit status was unavailable after pidfd readiness")
        raise subprocess.TimeoutExpired(proc.args, timeout)
    if status.si_code == os.CLD_EXITED:
        proc.returncode = status.si_status
    elif status.si_code in (os.CLD_KILLED, os.CLD_DUMPED):
        proc.returncode = -status.si_status
    else:
        raise RuntimeError(f"waitid returned unexpected backend exit code {status.si_code}")


def _kill_group(
    proc: subprocess.Popen[bytes], *, pidfd: int | None, output: _OutputCapture | None = None
) -> None:
    if proc.returncode is not None:
        return
    # Even an exited leader must pin the numeric group ID until after the
    # final signal to any descendants.
    exited = _leader_exited(proc, pidfd=pidfd)
    try:
        with contextlib.suppress(ProcessLookupError):
            os.killpg(proc.pid, signal.SIGTERM)
        if pidfd is not None and not exited:
            # If polling fails, force cleanup; escalation still needs fresh proof.
            try:
                _wait_for_leader_exit(proc, pidfd, output)
            except (OSError, ValueError) as exc:
                if output is not None and output.error is None:
                    output.error = exc
    except _BackendGroupOwnershipLost:
        raise  # The ID may already have been released; do not escalate.
    except BaseException as exc:
        # Still escalate if interrupted during the grace period. Preserve the
        # interrupt, but tell the caller not to retry if ownership was lost.
        try:
            _kill_and_reap(proc, pidfd=pidfd)
        except _BackendGroupOwnershipLost as lost:
            raise exc from lost
        except BaseException:
            pass
        raise
    _kill_and_reap(proc, pidfd=pidfd)


def _wait_for_leader_exit(
    proc: subprocess.Popen[bytes], pidfd: int, output: _OutputCapture | None
) -> None:
    if output is not None:
        _drain_output(proc, output, time.monotonic() + _TERM_GRACE_SECONDS, pidfd, mode="grace")
        return
    with selectors.PollSelector() as selector:
        selector.register(pidfd, selectors.EVENT_READ)
        selector.select(_TERM_GRACE_SECONDS)


def _kill_and_reap(proc: subprocess.Popen[bytes], *, pidfd: int | None) -> None:
    # Neither pidfd readiness nor a failed grace wait proves that the
    # unreaped leader still pins the numeric group ID.
    _leader_exited(proc, pidfd=pidfd)
    with contextlib.suppress(ProcessLookupError):
        os.killpg(proc.pid, signal.SIGKILL)
    _reap_backend(proc, pidfd=pidfd, timeout=2)
