from __future__ import annotations

import asyncio
import errno
import fcntl
import os
import signal
import stat
import subprocess
import sys
import time
from contextvars import copy_context
from functools import partial
from types import SimpleNamespace

import anyio
import pytest

from waveshare_bench_mcp import audit, runner, safety
from waveshare_bench_mcp.drivers.openocd_reader import parse_tap_ids
from waveshare_bench_mcp.errors import AdapterBusyError, AdapterPermissionError, DependencyMissingError
from waveshare_bench_mcp.server import build_server

from .conftest import REPO, make_settings


@pytest.mark.parametrize("close_pipes", [False, True], ids=["open-pipes", "early-eof"])
def test_timeout_kills_process_group(tmp_path, monkeypatch, close_pipes) -> None:
    monkeypatch.setattr(safety, "_DEVICE_LOCK_PARENT", tmp_path)
    backend = "import time; time.sleep(30)"
    if close_pipes:
        backend = "import os; os.close(1); os.close(2); " + backend
    started = time.monotonic()
    with safety.device_lock("timed backend"):
        result = runner.run(
            [sys.executable, "-c", backend],
            timeout=0.4,
        )
    assert result.timed_out
    assert not result.ok
    assert time.monotonic() - started < 8
    assert "process group signalled" in result.stderr
    with safety.device_lock("timed backend"):
        assert result.returncode < 0


@pytest.mark.parametrize(
    ("extra", "fail_read"),
    [(0, False), (1, False), (1, True)],
    ids=["exact-limit", "over-limit", "read-error"],
)
def test_timeout_drains_buffered_stderr_without_waiting_for_retained_writer(
    monkeypatch, extra, fail_read,
) -> None:
    now = 0.0
    child = None
    stderr_read_started = False
    popen = subprocess.Popen
    read = os.read
    stderr_read, stderr_write = os.pipe()
    payload = "stderr before timeout 😀\r\n".encode() + b"truncated UTF-8: \xf0\x9f\r"
    read_error = OSError(errno.EIO, "injected stderr read failure")

    class SimulatedDrainSelector(runner.selectors.PollSelector):
        def select(self, timeout=None):
            nonlocal now
            if stderr_read not in self.get_map():
                # Keep pidfd polling during real process cleanup unchanged.
                return super().select(timeout)
            ready = super().select(0)
            if not ready:
                # The test still owns the writer, so an idle pipe cannot
                # become ready. Charge any requested wait to the fake clock.
                assert timeout is not None
                now += timeout
            return ready

    def launch(*args, **kwargs):
        nonlocal child
        kwargs["stderr"] = stderr_write
        child = popen(*args, **kwargs)
        child.stderr = stderr
        os.waitid(os.P_PID, child.pid, os.WEXITED | os.WNOWAIT)
        return child

    def read_stderr_with_error(fd, size):
        nonlocal stderr_read_started
        if fd != stderr_read:
            return read(fd, size)
        assert child is not None and child.returncode is not None
        if stderr_read_started:
            raise read_error
        stderr_read_started = True
        # Leave one byte ready so the next optional stderr read fails.
        return read(fd, min(size, len(payload)))

    try:
        with os.fdopen(stderr_read, "rb", buffering=0) as stderr:
            os.write(stderr_write, payload + b"x" * extra)
            monkeypatch.setattr(runner, "_MAX_OUTPUT_BYTES", len(payload) + int(fail_read))
            monkeypatch.setattr(runner, "time", SimpleNamespace(monotonic=lambda: now))
            monkeypatch.setattr(runner.selectors, "PollSelector", SimulatedDrainSelector)
            monkeypatch.setattr(runner.subprocess, "Popen", launch)
            if fail_read:
                monkeypatch.setattr(runner.os, "read", read_stderr_with_error)
            argv = [sys.executable, "-c", "raise SystemExit(37)"]
            with audit.capture_invocations() as trace:
                result = runner.run(argv, timeout=0)
    finally:
        os.close(stderr_write)

    diagnostic = ""
    if fail_read:
        diagnostic = f"\n[runner] could not finish reading timeout diagnostics: {read_error}"
    elif extra:
        diagnostic = "\n[runner] timeout diagnostics truncated at the combined output limit"
    assert result.timed_out and not result.ok
    assert result.stderr == (
        "stderr before timeout 😀\ntruncated UTF-8: \ufffd\n"
        f"{diagnostic}\n[runner] timed out after 0s; process group signalled"
    )
    assert child is not None
    assert result.returncode == child.returncode
    assert result.returncode == 37
    assert trace == [{"argv": argv, "exit_code": result.returncode, "timed_out": True}]
    assert result.duration_sec == 0.0


@pytest.mark.parametrize(
    ("limit", "overflow_before_term"),
    [(128 * 1024, False), (8 * 1024, False), (8 * 1024, True)],
    ids=["capture-all", "discard-over-limit", "overflow-before-timeout"],
)
def test_runner_drains_pipes_while_backend_handles_sigterm(monkeypatch, limit, overflow_before_term) -> None:
    """Even a full pipe must not turn graceful backend cleanup into SIGKILL."""
    popen = subprocess.Popen

    def launch(*args, **kwargs):
        child = popen(*args, **kwargs)
        try:
            fcntl.fcntl(child.stderr.fileno(), fcntl.F_SETPIPE_SZ, 4096)
            with runner.selectors.PollSelector() as selector:
                selector.register(child.stdout, runner.selectors.EVENT_READ)
                assert selector.select(3)
            assert os.read(child.stdout.fileno(), 1) == b"!"
        except BaseException:
            child.kill()
            child.wait(timeout=3)
            raise
        return child

    monkeypatch.setattr(runner.subprocess, "Popen", launch)
    monkeypatch.setattr(runner, "_MAX_OUTPUT_BYTES", limit)
    backend = """
import os, signal, sys
def cleanup(signum, frame):
    sys.stderr.buffer.write(b'e' * (64 * 1024))
    sys.stderr.buffer.flush()
    os._exit(37)
signal.signal(signal.SIGTERM, cleanup)
os.write(1, b'!')
if sys.argv[1] == '1':
    os.write(1, b'o' * (64 * 1024))
signal.pause()
"""
    argv = [sys.executable, "-c", backend, str(int(overflow_before_term))]
    with audit.capture_invocations() as trace:
        if overflow_before_term:
            with pytest.raises(runner.BackendSupervisionError, match="combined stdout/stderr exceeded"):
                runner.run(argv, timeout=3)
        else:
            result = runner.run(argv, timeout=0)
            diagnostics, _, notice = result.stderr.partition("\n[runner]")
            assert diagnostics == "e" * min(limit, 64 * 1024)
            assert ("diagnostics truncated" in notice) is (limit < 64 * 1024)
            assert "timed out after 0s" in notice
            assert result.timed_out and not result.ok and result.returncode == 37
    assert trace == [{"argv": argv, "exit_code": 37, "timed_out": not overflow_before_term}]


@pytest.mark.parametrize("elapsed", [0.019, 0.02, 0.021], ids=["on-time", "at-deadline", "late"])
def test_runner_observes_exit_after_both_pipes_close(monkeypatch, elapsed) -> None:
    # Close both output pipes in a real child, but don't let it exit until the
    # selector is waiting solely for the pidfd. Control the observation clock
    # independently of the local scheduler and child startup time.
    now = 0.0
    leader_fd = None
    pidfd_open = os.pidfd_open
    waitid = os.waitid
    killpg = os.killpg
    signals = []

    def open_pidfd(pid):
        nonlocal leader_fd
        fd = pidfd_open(pid)
        if pid != os.getpid():
            leader_fd = fd
        return fd

    class ScheduledSelector(runner.selectors.PollSelector):
        def select(self, timeout=None):
            nonlocal now
            registered = self.get_map()
            awaiting_exit = len(registered) == 1 and leader_fd in registered
            if awaiting_exit:
                os.write(release_child, b"x")
            ready = super().select(5)
            assert ready
            if awaiting_exit:
                now = elapsed
            return ready

    def record_signal(group_id, signum):
        status = waitid(os.P_PID, group_id, os.WEXITED | os.WNOHANG | os.WNOWAIT)
        assert status is not None and status.si_code == os.CLD_EXITED
        signals.append(signum)
        killpg(group_id, signum)

    monkeypatch.setattr(runner, "time", SimpleNamespace(monotonic=lambda: now))
    monkeypatch.setattr(runner.os, "pidfd_open", open_pidfd)
    monkeypatch.setattr(runner.os, "killpg", record_signal)
    monkeypatch.setattr(runner.selectors, "PollSelector", ScheduledSelector)
    gate, release_child = os.pipe()
    backend = "import os, sys; os.close(1); os.close(2); os.read(int(sys.argv[1]), 1)"
    argv = [sys.executable, "-c", backend, str(gate)]
    try:
        with audit.capture_invocations() as trace:
            result = runner.run(argv, timeout=0.02, pass_fds=(gate,))
    finally:
        os.close(gate)
        os.close(release_child)
    timed_out = elapsed >= 0.02
    assert result.timed_out is timed_out
    assert result.ok == (not timed_out)
    assert result.returncode == 0
    assert signals == ([signal.SIGTERM, signal.SIGKILL] if timed_out else [])
    assert trace == [{"argv": argv, "exit_code": 0, "timed_out": timed_out}]
    assert leader_fd is not None
    with pytest.raises(OSError) as error:
        os.fstat(leader_fd)
    assert error.value.errno == errno.EBADF


@pytest.mark.parametrize("elapsed", [0.02, 0.021])
def test_runner_times_out_if_pipe_eof_is_observed_at_or_after_deadline(monkeypatch, elapsed) -> None:
    now = 0.0
    stdout_fd = None
    popen = subprocess.Popen
    read = os.read

    def launch(*args, **kwargs):
        nonlocal stdout_fd
        proc = popen(*args, **kwargs)
        os.waitid(os.P_PID, proc.pid, os.WEXITED | os.WNOWAIT)
        stdout_fd = proc.stdout.fileno()
        return proc

    def read_with_clock(fd, size):
        nonlocal now
        data = read(fd, size)
        if fd == stdout_fd and not data:
            now = elapsed
        return data

    monkeypatch.setattr(runner, "time", SimpleNamespace(monotonic=lambda: now))
    monkeypatch.setattr(runner.subprocess, "Popen", launch)
    monkeypatch.setattr(runner.os, "read", read_with_clock)
    argv = [sys.executable, "-c", "print('stdout before EOF')"]
    with audit.capture_invocations() as trace:
        result = runner.run(argv, timeout=0.02)
    assert result.timed_out and not result.ok
    assert result.returncode == 0
    assert result.stdout == "stdout before EOF\n"
    assert trace == [{"argv": argv, "exit_code": 0, "timed_out": True}]


@pytest.mark.parametrize("elapsed", [0.125, 0.25, 0.375], ids=["on-time", "at-deadline", "late"])
def test_runner_counts_process_launch_toward_timeout(monkeypatch, elapsed) -> None:
    started = now = 4.0
    timeout = 0.25
    pid = None
    popen = subprocess.Popen

    def launch(*args, **kwargs):
        nonlocal now, pid
        proc = popen(*args, **kwargs)
        pid = proc.pid
        # Hold the launch return until the real child exits, without reaping it.
        os.waitid(os.P_PID, pid, os.WEXITED | os.WNOWAIT)
        now = started + elapsed
        return proc

    monkeypatch.setattr(runner, "time", SimpleNamespace(monotonic=lambda: now))
    monkeypatch.setattr(runner.subprocess, "Popen", launch)
    argv = [sys.executable, "-c", "print('stdout before launch returns')"]
    with audit.capture_invocations() as trace:
        result = runner.run(argv, timeout=timeout)

    timed_out = elapsed >= timeout
    assert result.timed_out is timed_out
    assert result.ok == (not timed_out)
    assert result.returncode == 0
    assert result.duration_sec == elapsed
    assert result.stdout == "stdout before launch returns\n"
    assert ("process group signalled" in result.stderr) is timed_out
    assert trace == [{"argv": argv, "exit_code": 0, "timed_out": timed_out}]
    assert pid is not None
    with pytest.raises(ChildProcessError):
        os.waitpid(pid, os.WNOHANG)


@pytest.mark.parametrize(
    "timeout", [float("nan"), float("inf"), float("-inf"), -1.0, 10**400],
    ids=["nan", "positive-infinity", "negative-infinity", "negative", "integer-out-of-range"],
)
def test_runner_rejects_invalid_timeout_before_preflight_or_launch(monkeypatch, timeout) -> None:
    def unexpected(*args, **kwargs):
        pytest.fail("invalid timeout reached preflight, invocation audit, or launch")

    monkeypatch.setattr(runner, "_open_pidfd", unexpected)
    monkeypatch.setattr(runner, "begin_process_invocation", unexpected)
    monkeypatch.setattr(runner.subprocess, "Popen", unexpected)
    with pytest.raises(ValueError):
        runner.run([sys.executable, "-c", "pass"], timeout=timeout)


def test_runner_accepts_huge_finite_timeout(monkeypatch) -> None:
    now = 0.0
    first_wait = True

    class ExpiringPollSelector(runner.selectors.PollSelector):
        def select(self, timeout=None):
            nonlocal now, first_wait
            # PollSelector rounds up to signed 32-bit milliseconds.
            assert timeout is not None and 0 < timeout < 2_147_483.647
            if first_wait:
                first_wait = False
                now += timeout
                return []
            return super().select(timeout)

    monkeypatch.setattr(runner, "time", SimpleNamespace(monotonic=lambda: now))
    monkeypatch.setattr(runner.selectors, "PollSelector", ExpiringPollSelector)
    argv = [sys.executable, "-c", "print('backend completed')"]
    result = runner.run(argv, timeout=sys.float_info.max)
    assert result.ok
    assert result.stdout == "backend completed\n"


def test_runner_preserves_nonzero_exit_status(monkeypatch) -> None:
    popen = subprocess.Popen
    waitid = os.waitid
    spawned = False
    child_waits = []

    def launch(*args, **kwargs):
        nonlocal spawned
        proc = popen(*args, **kwargs)
        spawned = True
        return proc

    def record_waitid(idtype, ident, flags):
        if spawned:
            child_waits.append((idtype, flags))
        return waitid(idtype, ident, flags)

    monkeypatch.setattr(runner.subprocess, "Popen", launch)
    monkeypatch.setattr(runner.os, "waitid", record_waitid)
    argv = [sys.executable, "-c", "raise SystemExit(37)"]
    with audit.capture_invocations() as trace:
        result = runner.run(argv, timeout=5)

    assert not result.ok and not result.timed_out
    assert result.returncode == 37
    assert trace == [{"argv": argv, "exit_code": 37, "timed_out": False}]
    assert child_waits == [(os.P_PIDFD, os.WEXITED | os.WNOHANG)]


@pytest.mark.parametrize("open_error", [None, errno.ENOSYS, errno.EPERM, errno.EMFILE])
def test_runner_requires_usable_pidfds_before_spawning(monkeypatch, open_error) -> None:
    def unavailable(pid):
        assert pid == os.getpid()
        raise OSError(open_error, os.strerror(open_error))

    def unexpected_launch(*args, **kwargs):
        pytest.fail("launched a backend without a usable pidfd")

    if open_error is None:
        monkeypatch.delattr(runner.os, "pidfd_open")
    else:
        monkeypatch.setattr(runner.os, "pidfd_open", unavailable)
    monkeypatch.setattr(runner.subprocess, "Popen", unexpected_launch)
    with audit.capture_invocations() as trace, pytest.raises(DependencyMissingError, match="pidfd_open"):
        runner.run([sys.executable, "-c", "pass"], timeout=5)
    assert trace == []


@pytest.mark.parametrize(
    ("wait_type", "wait_error", "consuming"),
    [
        pytest.param(os.P_PID, None, False, id="missing"),
        pytest.param(os.P_PID, errno.EPERM, False, id="denied"),
        pytest.param(os.P_PID, errno.EINVAL, False, id="flags"),
        pytest.param(os.P_PID, 0, False, id="unexpected-success"),
        pytest.param(os.P_PIDFD, errno.EINVAL, False, id="pidfd-unsupported"),
        pytest.param(os.P_PID, errno.EPERM, True, id="consume-pid-denied"),
        pytest.param(os.P_PIDFD, errno.EPERM, True, id="consume-pidfd-denied"),
    ],
)
def test_runner_requires_usable_waitid_before_spawning(monkeypatch, wait_type, wait_error, consuming) -> None:
    pidfd_open = os.pidfd_open
    probe_fd = None
    probes = []
    consume_flags = os.WEXITED | os.WNOHANG
    observe_flags = consume_flags | os.WNOWAIT
    failing_probe = (wait_type, consume_flags if consuming else observe_flags)

    def open_probe(pid):
        nonlocal probe_fd
        assert pid == os.getpid()
        probe_fd = pidfd_open(pid)
        return probe_fd

    def probe(idtype, ident, flags):
        assert flags in {observe_flags, consume_flags}
        if idtype == os.P_PID:
            assert ident == os.getpid()
        else:
            assert idtype == os.P_PIDFD and ident == probe_fd
            os.fstat(ident)
        probes.append((idtype, flags))
        if (idtype, flags) != failing_probe:
            raise ChildProcessError(errno.ECHILD, os.strerror(errno.ECHILD))
        if wait_error:
            raise OSError(wait_error, os.strerror(wait_error))
        return None

    def unexpected_launch(*args, **kwargs):
        pytest.fail("launched a backend without usable waitid")

    monkeypatch.setattr(runner.os, "pidfd_open", open_probe)
    if wait_error is None:
        monkeypatch.delattr(runner.os, "waitid")
    else:
        monkeypatch.setattr(runner.os, "waitid", probe)
    monkeypatch.setattr(runner.subprocess, "Popen", unexpected_launch)
    match = r"waitid\(WEXITED\|WNOHANG\)" if consuming else r"waitid\(WNOWAIT\)"
    with audit.capture_invocations() as trace, pytest.raises(DependencyMissingError, match=match):
        runner.run([sys.executable, "-c", "import time; time.sleep(30)"], timeout=5)
    assert trace == []
    expected = [
        (os.P_PID, observe_flags),
        (os.P_PIDFD, observe_flags),
        (os.P_PID, consume_flags),
        (os.P_PIDFD, consume_flags),
    ]
    assert probes == (expected[:expected.index(failing_probe) + 1] if wait_error is not None else [])
    assert probe_fd is not None
    with pytest.raises(OSError) as error:
        os.fstat(probe_fd)
    assert error.value.errno == errno.EBADF


@pytest.mark.parametrize("disposition", [signal.SIG_IGN, lambda *_: None], ids=["ignored", "custom-handler"])
def test_runner_requires_default_sigchld_before_spawning(monkeypatch, disposition) -> None:
    def getsignal(signum):
        assert signum == signal.SIGCHLD
        return disposition

    def unexpected_launch(*args, **kwargs):
        pytest.fail("launched a backend without default SIGCHLD handling")

    monkeypatch.setattr(runner.signal, "getsignal", getsignal)
    monkeypatch.setattr(runner.subprocess, "Popen", unexpected_launch)
    with audit.capture_invocations() as trace, pytest.raises(DependencyMissingError, match="SIGCHLD"):
        runner.run([sys.executable, "-c", "pass"], timeout=5)
    assert trace == []


@pytest.mark.parametrize("failure_point", ["open", "register"])
def test_runner_reaps_child_if_pidfd_setup_fails_after_launch(monkeypatch, failure_point) -> None:
    pidfd_open = os.pidfd_open
    probe_fd = None
    leader_pid = None
    leader_fd = None

    def open_pidfd(pid):
        nonlocal probe_fd, leader_pid, leader_fd
        if pid == os.getpid():
            probe_fd = pidfd_open(pid)
            return probe_fd
        leader_pid = pid
        if failure_point == "open":
            raise OSError(errno.EMFILE, os.strerror(errno.EMFILE))
        leader_fd = pidfd_open(pid)
        return leader_fd

    class BrokenSelector(runner.selectors.PollSelector):
        def register(self, fileobj, events, data=None):
            if fileobj == leader_fd:
                raise OSError("pidfd registration failed")
            return super().register(fileobj, events, data)

    popen = subprocess.Popen

    def launch(*args, **kwargs):
        assert probe_fd is not None
        with pytest.raises(OSError) as error:
            os.fstat(probe_fd)
        assert error.value.errno == errno.EBADF
        return popen(*args, **kwargs)

    monkeypatch.setattr(runner.os, "pidfd_open", open_pidfd)
    monkeypatch.setattr(runner.selectors, "PollSelector", BrokenSelector)
    monkeypatch.setattr(runner.subprocess, "Popen", launch)
    argv = [sys.executable, "-c", "import time; time.sleep(30)"]
    with audit.capture_invocations() as trace, pytest.raises(runner.BackendSupervisionError, match="pidfd"):
        runner.run(argv, timeout=5)
    assert leader_pid is not None
    with pytest.raises(ChildProcessError):
        os.waitpid(leader_pid, os.WNOHANG)
    if failure_point == "register":
        assert leader_fd is not None
        with pytest.raises(OSError) as error:
            os.fstat(leader_fd)
        assert error.value.errno == errno.EBADF
    exit_code = trace[0]["exit_code"]
    assert exit_code in {-signal.SIGTERM, -signal.SIGKILL}
    assert trace == [{"argv": argv, "exit_code": exit_code, "timed_out": False}]


@pytest.mark.parametrize("extra", [0, 1])
def test_runner_captures_both_pipes_up_to_combined_limit(monkeypatch, extra) -> None:
    half = 512 * 1024
    monkeypatch.setattr(runner, "_MAX_OUTPUT_BYTES", 2 * half)
    backend = r"""
import sys
from threading import Thread

half, extra = map(int, sys.argv[1:])

def emit(pipe, fill, trailer, size):
    pipe.write(fill * (size - len(trailer)) + trailer)
    pipe.flush()

diagnostics = Thread(target=emit, args=(sys.stderr.buffer, b"e", b"\xff\rstderr marker\r\n", half + extra))
diagnostics.start()
emit(sys.stdout.buffer, b"o", b"\r\nstdout marker \xc3\xa9\r\n", half)
diagnostics.join()
"""
    argv = [sys.executable, "-c", backend, str(half), str(extra)]
    if extra:
        with pytest.raises(runner.BackendSupervisionError, match="combined stdout/stderr exceeded"):
            runner.run(argv, timeout=5)
        return
    result = runner.run(argv, timeout=5)
    assert result.ok
    assert result.stdout == "o" * (half - len(b"\r\nstdout marker \xc3\xa9\r\n")) + "\nstdout marker é\n"
    assert result.stderr == "e" * (half - len(b"\xff\rstderr marker\r\n")) + "\ufffd\nstderr marker\n"
    suffix = "\ufffd\nstderr marker"
    assert result.tail() == "e" * (4000 - len(suffix)) + suffix
    assert result.has_unique_marker("stdout marker é")
    assert result.has_unique_marker("stderr marker")


@pytest.mark.parametrize(
    ("stdout", "stderr"),
    [
        ("", ""),
        ("\u2003\t\n", "\v\f"),
        (" \nout \t", ""),
        ("", "\u2003err\fline  "),
        (" \nout \t", " \u2003 "),
        (" \u2003 ", "\u2003err\fline  "),
        (" \nout \t\n", "\n  err \u2003line  "),
    ],
)
def test_diagnostic_tail_preserves_stripped_join(stdout, stderr) -> None:
    result = runner.RunResult(("example",), 0, stdout, stderr, False, 0)
    joined = "\n".join(part for part in (stdout, stderr) if part).strip()
    assert result.tail(0) == ""
    for limit in range(1, len(joined) + 3):
        assert result.tail(limit) == joined[-limit:]


@pytest.mark.parametrize(
    "padding_size",
    [
        runner._TAIL_STRIP_CHUNK - 1,
        runner._TAIL_STRIP_CHUNK,
        runner._TAIL_STRIP_CHUNK + 1,
        2 * runner._TAIL_STRIP_CHUNK + 1,
    ],
)
def test_diagnostic_tail_strips_across_unicode_chunks(padding_size) -> None:
    whitespace = "\u2003\xa0\u202f\t\x1c\n"
    pad = (whitespace * (padding_size // len(whitespace) + 1))[:padding_size]
    stdout, stderr = pad + "𝛂é" + pad, pad + "🧪Ω" + pad
    for streams in ((pad, pad), (stdout, pad), (pad, stderr), (stdout, stderr)):
        result = runner.RunResult(("example",), 0, *streams, False, 0)
        joined = "\n".join(streams).strip()
        for limit in (1, 2, 3, padding_size + 2, padding_size + 3, len(joined) + 1):
            assert result.tail(limit) == joined[-limit:]


@pytest.mark.parametrize("close_pipes", [False, True], ids=["open-pipes", "early-eof"])
def test_runner_reaps_child_and_reraises_original_interrupt(monkeypatch, close_pipes) -> None:
    interrupted = KeyboardInterrupt("interrupted during supervision")
    proc = None
    popen = subprocess.Popen

    def launch(*args, **kwargs):
        nonlocal proc
        proc = popen(*args, **kwargs)
        return proc

    class InterruptedSelector(runner.selectors.PollSelector):
        def select(self, timeout=None):
            if not close_pipes or len(self.get_map()) == 1:
                raise interrupted
            return super().select(timeout)

    monkeypatch.setattr(runner.subprocess, "Popen", launch)
    monkeypatch.setattr(runner.selectors, "PollSelector", InterruptedSelector)
    backend = "import time; time.sleep(30)"
    if close_pipes:
        backend = "import os; os.close(1); os.close(2); " + backend
    with pytest.raises(KeyboardInterrupt) as error:
        runner.run([sys.executable, "-c", backend], timeout=5)
    assert error.value is interrupted
    assert proc is not None and proc.stdout.closed and proc.stderr.closed
    with pytest.raises(ChildProcessError):
        os.waitpid(proc.pid, os.WNOHANG)


@pytest.mark.parametrize(
    "grace_outcome", ["exited", "grace-expired", "no-pidfd", "poll-error", "interrupted-after-reap"]
)
def test_runner_group_cleanup_uses_one_pidfd_grace_wait(monkeypatch, grace_outcome) -> None:
    proc = SimpleNamespace(pid=123, returncode=None)
    events = []
    status = None
    interrupted = KeyboardInterrupt("interrupted during termination grace")

    def observe(pid, *, pidfd=None):
        assert (pid, pidfd) == (proc.pid, leader_fd)
        events.append("waitid")
        if grace_outcome == "interrupted-after-reap" and "select" in events:
            raise ChildProcessError
        return status

    def signal_group(pid, signum):
        assert pid == proc.pid
        events.append(signum)

    class GraceSelector(runner.selectors.PollSelector):
        def select(self, timeout=None):
            nonlocal status
            assert 0 < timeout <= 2
            assert list(self.get_map()) == [leader_fd]
            key = self.get_key(leader_fd)
            assert key.events == runner.selectors.EVENT_READ
            events.append("select")
            if grace_outcome == "poll-error":
                raise OSError("pidfd poll failed")
            if grace_outcome == "interrupted-after-reap":
                raise interrupted
            if grace_outcome == "grace-expired":
                return []
            status = object()
            return [(key, runner.selectors.EVENT_READ)]

    def reap(child, *, pidfd, timeout=0):
        assert child is proc and pidfd == leader_fd
        assert timeout == 2
        events.append("reap")
        child.returncode = -signal.SIGKILL

    def unexpected_sleep(seconds):
        pytest.fail(f"cleanup slept for {seconds}s instead of waiting on the pidfd")

    monkeypatch.setattr(runner, "_reap_backend", reap)
    monkeypatch.setattr(runner, "_waitid_nowait", observe)
    monkeypatch.setattr(runner.os, "killpg", signal_group)
    monkeypatch.setattr(runner.selectors, "PollSelector", GraceSelector)
    monkeypatch.setattr(runner.time, "sleep", unexpected_sleep)

    leader_fd = None if grace_outcome == "no-pidfd" else os.pidfd_open(os.getpid())
    expected = ["waitid", signal.SIGTERM]
    if leader_fd is not None:
        expected.append("select")
    expected.append("waitid")
    try:
        if grace_outcome == "interrupted-after-reap":
            with pytest.raises(KeyboardInterrupt) as error:
                runner._kill_group(proc, pidfd=leader_fd)
            assert error.value is interrupted
        else:
            runner._kill_group(proc, pidfd=leader_fd)
            expected += [signal.SIGKILL, "reap"]
        assert events == expected
        if leader_fd is not None:
            os.fstat(leader_fd)  # The caller still owns the descriptor.
    finally:
        if leader_fd is not None:
            os.close(leader_fd)


def test_runner_does_not_signal_or_reap_if_only_numeric_pid_is_waitable(monkeypatch) -> None:
    proc = SimpleNamespace(pid=123, returncode=None)
    events = []
    pidfd = os.pidfd_open(os.getpid())

    def observe(idtype, ident, flags):
        assert flags == os.WEXITED | os.WNOHANG | os.WNOWAIT
        events.append(("waitid", idtype, ident))
        if (idtype, ident) == (os.P_PID, proc.pid):
            # Reuse can make the old numeric PID appear to be our child again.
            return SimpleNamespace(si_pid=ident, si_code=os.CLD_EXITED)
        assert (idtype, ident) == (os.P_PIDFD, pidfd)
        raise ChildProcessError(errno.ECHILD, os.strerror(errno.ECHILD))

    def reap(child, *, pidfd, timeout=0):
        events.append(("reap", child, pidfd, timeout))

    try:
        monkeypatch.setattr(runner, "_reap_backend", reap)
        monkeypatch.setattr(runner.os, "waitid", observe)
        monkeypatch.setattr(runner.os, "killpg", lambda pid, sig: events.append(("signal", pid, sig)))
        with pytest.raises(runner._BackendGroupOwnershipLost, match="leader is no longer waitable"):
            runner._kill_group(proc, pidfd=pidfd)
        assert events == [("waitid", os.P_PIDFD, pidfd)]
        os.fstat(pidfd)  # Ownership of the descriptor stays with the caller.
    finally:
        os.close(pidfd)


@pytest.mark.parametrize("ownership_lost", [False, True], ids=["owned", "reaped"])
@pytest.mark.parametrize("boundary", ["grace", "escalation"])
def test_interrupted_timeout_escalates_only_for_the_original_waitable_child(
    monkeypatch, ownership_lost, boundary,
) -> None:
    interrupted = KeyboardInterrupt(f"interrupted during {boundary}")
    popen = subprocess.Popen
    waitid_nowait = runner._waitid_nowait
    killpg = os.killpg
    proc = None
    checks = 0
    signals = []

    def launch(*args, **kwargs):
        nonlocal proc
        proc = popen(*args, **kwargs)
        with runner.selectors.PollSelector() as selector:
            selector.register(proc.stdout, runner.selectors.EVENT_READ)
            assert selector.select(5)
        assert os.read(proc.stdout.fileno(), 1) == b"x"
        return proc

    def interrupt_child():
        if ownership_lost:
            os.kill(proc.pid, signal.SIGKILL)
            os.waitpid(proc.pid, 0)
        raise interrupted

    def wait_for_leader(child, pidfd, output):
        if boundary == "grace":
            interrupt_child()

    def interrupt_before_kill(pid, *, pidfd=None):
        nonlocal checks
        if proc is not None and pid == proc.pid:
            assert pidfd is not None
            checks += 1
            if boundary == "escalation" and checks == 2:
                interrupt_child()
        return waitid_nowait(pid, pidfd=pidfd)

    def record_signal(group, signum):
        signals.append(signum)
        killpg(group, signum)

    monkeypatch.setattr(runner.subprocess, "Popen", launch)
    monkeypatch.setattr(runner, "_wait_for_leader_exit", wait_for_leader)
    monkeypatch.setattr(runner, "_waitid_nowait", interrupt_before_kill)
    monkeypatch.setattr(runner.os, "killpg", record_signal)
    backend = (
        "import os, signal, time; signal.signal(signal.SIGTERM, signal.SIG_IGN); os.write(1, b'x'); time.sleep(30)"
    )
    argv = [sys.executable, "-c", backend]
    try:
        with audit.capture_invocations() as trace, pytest.raises(KeyboardInterrupt) as caught:
            runner.run(argv, timeout=0)
        assert caught.value is interrupted
        assert checks == (2 if boundary == "grace" else 3)
        assert signals == ([signal.SIGTERM] if ownership_lost else [signal.SIGTERM, signal.SIGKILL])
        exit_code = None if ownership_lost else -signal.SIGKILL
        assert trace == [{"argv": argv, "exit_code": exit_code, "timed_out": True}]
        with pytest.raises(ChildProcessError):
            waitid_nowait(proc.pid)
    finally:
        if proc is not None:
            try:
                waitid_nowait(proc.pid)
            except ChildProcessError:
                pass
            else:
                killpg(proc.pid, signal.SIGKILL)
                proc.wait(timeout=2)


def test_runner_signals_descendants_before_reaping_exited_leader(monkeypatch) -> None:
    killpg = os.killpg
    observed = []

    def confirm_leader_pins_group(group_id, signum):
        flags = os.WEXITED | os.WNOHANG | os.WNOWAIT
        observed.append((signum, os.waitid(os.P_PID, group_id, flags)))
        killpg(group_id, signum)

    monkeypatch.setattr(runner.os, "killpg", confirm_leader_pins_group)
    backend = r"""
import os
import signal
import time

if os.fork():
    os._exit(0)
signal.signal(signal.SIGTERM, signal.SIG_IGN)
os.write(1, b"descendant ready\r\n")
time.sleep(5)
"""
    result = runner.run([sys.executable, "-c", backend], timeout=1)
    assert result.timed_out
    assert not result.ok
    assert result.returncode == 0
    assert result.stdout == "descendant ready\n"
    assert [signum for signum, _ in observed] == [signal.SIGTERM, signal.SIGKILL]
    assert all(status is not None and status.si_code == os.CLD_EXITED for _, status in observed)


@pytest.mark.parametrize("lose_during_grace", [False, True], ids=["before-signal", "during-grace"])
def test_timeout_reports_lost_group_ownership_without_signalling_again(monkeypatch, lose_during_grace) -> None:
    waitid = os.waitid
    killpg = os.killpg
    pidfd_open = os.pidfd_open
    probe_fd = leader_fd = leader_pid = None
    leader_waits = []
    signals = []

    def open_pidfd(pid):
        nonlocal probe_fd, leader_fd, leader_pid
        fd = pidfd_open(pid)
        if pid == os.getpid():
            probe_fd = fd
        else:
            leader_pid, leader_fd = pid, fd
        return fd

    def reap_leader(idtype, ident, flags):
        observe_flags = os.WEXITED | os.WNOHANG | os.WNOWAIT
        if leader_fd is None:
            assert flags in {observe_flags, observe_flags & ~os.WNOWAIT}
            assert (idtype, ident) in {(os.P_PID, os.getpid()), (os.P_PIDFD, probe_fd)}
            return waitid(idtype, ident, flags)  # Neither preflight target is a child.
        assert flags == observe_flags
        assert (idtype, ident) == (os.P_PIDFD, leader_fd)
        leader_waits.append(ident)
        if signals or not lose_during_grace:
            os.waitpid(leader_pid, 0)
        return waitid(idtype, ident, flags)

    def record_signal(group_id, signum):
        assert lose_during_grace and signum == signal.SIGTERM and not signals
        killpg(group_id, signum)
        signals.append(signum)

    monkeypatch.setattr(runner.os, "pidfd_open", open_pidfd)
    monkeypatch.setattr(runner.os, "waitid", reap_leader)
    monkeypatch.setattr(runner.os, "killpg", record_signal)
    backend = "import time; time.sleep(30)" if lose_during_grace else "pass"
    argv = [sys.executable, "-c", backend]
    with (
        audit.capture_invocations() as trace,
        pytest.raises(runner.BackendSupervisionError, match="Could not confirm ownership of the backend process group"),
    ):
        runner.run(argv, timeout=0)
    assert len(leader_waits) == (2 if lose_during_grace else 1)
    assert signals == ([signal.SIGTERM] if lose_during_grace else [])
    assert trace == [{"argv": argv, "exit_code": None, "timed_out": True}]


@pytest.mark.parametrize("timed_out", [False, True], ids=["normal-exit", "timeout"])
def test_runner_reports_exit_status_consumed_at_final_wait(monkeypatch, timed_out) -> None:
    popen = subprocess.Popen
    waitid = os.waitid
    waitpid = os.waitpid
    killpg = os.killpg
    flags = os.WEXITED | os.WNOHANG
    proc = consumed = None
    events = []

    def launch(*args, **kwargs):
        nonlocal proc
        proc = popen(*args, **kwargs)
        # Both branches start supervision with a terminal but unreaped child.
        # In particular, the zero deadline cannot cause SIGTERM to win the race.
        waitid(os.P_PID, proc.pid, os.WEXITED | os.WNOWAIT)
        return proc

    def competing_waitid(idtype, ident, options):
        nonlocal consumed
        if proc is None:
            return waitid(idtype, ident, options)  # Parent-process preflight.
        events.append(("waitid", idtype, options))
        assert idtype == os.P_PIDFD and consumed is None
        if not options & os.WNOWAIT:
            consumed = waitid(idtype, ident, options)
            assert consumed is not None
            assert (consumed.si_pid, consumed.si_code, consumed.si_status) == (proc.pid, os.CLD_EXITED, 37)
        return waitid(idtype, ident, options)  # The runner's consuming wait now sees ECHILD.

    def record_waitpid(pid, options):
        events.append(("waitpid", pid, options))
        assert consumed is None
        return waitpid(pid, options)

    def record_signal(group_id, signum):
        events.append(("signal", signum))
        assert group_id == proc.pid and consumed is None
        killpg(group_id, signum)

    def record_internal_poll(*args, **kwargs):
        events.append(("internal_poll",))
        return consumed.si_status

    monkeypatch.setattr(runner.subprocess, "Popen", launch)
    monkeypatch.setattr(runner.os, "waitid", competing_waitid)
    monkeypatch.setattr(runner.os, "waitpid", record_waitpid)
    monkeypatch.setattr(runner.os, "killpg", record_signal)
    argv = [sys.executable, "-c", "raise SystemExit(37)"]
    try:
        with (
            audit.capture_invocations() as trace,
            pytest.raises(
                runner.BackendSupervisionError,
                match="was launched but its result is unknown: .*leader is no longer waitable",
            ),
        ):
            runner.run(argv, timeout=0 if timed_out else 5)

        assert consumed is not None and proc.returncode is None
        with monkeypatch.context() as destructor:
            destructor.setattr(proc, "_internal_poll", record_internal_poll)
            proc.__del__()

        proof = ("waitid", os.P_PIDFD, flags | os.WNOWAIT)
        expected = []
        if timed_out:
            expected.extend([proof, ("signal", signal.SIGTERM), proof, ("signal", signal.SIGKILL)])
        assert events == [*expected, ("waitid", os.P_PIDFD, flags)]
        assert trace == [{"argv": argv, "exit_code": None, "timed_out": timed_out}]
    except BaseException:
        if proc is not None and proc.returncode is None:
            if consumed is not None:
                # The test's other waiter owns the status; avoid Popen's destructor polling it.
                proc.returncode = consumed.si_status
            else:
                proc.wait(timeout=2)
        raise


@pytest.mark.parametrize("replace_directory", [False, True], ids=["file", "directory"])
def test_device_lock_rejects_replacement_during_flock(tmp_path, monkeypatch, replace_directory) -> None:
    monkeypatch.setattr(safety, "_DEVICE_LOCK_PARENT", tmp_path)
    identity = "replaced device lock"
    with safety.device_lock(identity):
        pass
    (directory,) = tmp_path.iterdir()
    (lock_file,) = directory.iterdir()
    flock = safety.fcntl.flock

    def replace_then_lock(fd, operation):
        assert operation == safety.fcntl.LOCK_EX | safety.fcntl.LOCK_NB
        assert os.path.samestat(os.fstat(fd), lock_file.stat())
        if replace_directory:
            directory.rename(tmp_path / "detached")
            directory.mkdir(mode=0o700)
        else:
            lock_file.rename(directory / "detached")
        lock_file.touch(mode=0o600)
        flock(fd, operation)

    monkeypatch.setattr(safety.fcntl, "flock", replace_then_lock)
    with pytest.raises(AdapterPermissionError, match="changed during acquisition"), safety.device_lock(identity):
        pytest.fail("acquired a lock that no longer protects the current name")


def test_device_lock_never_opens_fifo_for_data(tmp_path, monkeypatch) -> None:
    monkeypatch.setattr(safety, "_DEVICE_LOCK_PARENT", tmp_path)
    identity = "FIFO device lock"
    with safety.device_lock(identity):
        pass
    (lock_file,) = tmp_path.glob("waveshare-bench-mcp-*/*.lock")
    lock_file.unlink()
    os.mkfifo(lock_file)
    fifo_stat = lock_file.stat()
    open_fd = os.open

    def reject_data_open(name, flags, *args, **kwargs):
        if name == lock_file.name or name == lock_file:
            assert flags & os.O_PATH, "opened the lock FIFO for data before checking its type"
        if isinstance(name, str) and name.startswith("/proc/self/fd/"):
            pinned = os.fstat(int(name.rsplit("/", 1)[-1]))
            assert not os.path.samestat(fifo_stat, pinned), "reopened the pinned lock FIFO for data"
        return open_fd(name, flags, *args, **kwargs)

    monkeypatch.setattr(os, "open", reject_data_open)
    with pytest.raises(AdapterPermissionError, match="regular file"), safety.device_lock(identity):
        pytest.fail("acquired a lock on a FIFO")


@pytest.mark.parametrize("directory_exists", [False, True], ids=["fresh-directory", "existing-directory"])
def test_device_lock_creates_private_state_under_all_masked_umask(tmp_path, monkeypatch, directory_exists) -> None:
    monkeypatch.setattr(safety, "_DEVICE_LOCK_PARENT", tmp_path)
    directory = tmp_path / f"waveshare-bench-mcp-{os.geteuid()}"
    if directory_exists:
        directory.mkdir(mode=0o700)

    old_umask = os.umask(0o777)
    try:
        with safety.device_lock("masked device lock"):
            assert stat.S_IMODE(directory.stat().st_mode) == 0o700
            (lock_file,) = directory.iterdir()
            assert stat.S_IMODE(lock_file.stat().st_mode) == 0o600
    finally:
        os.umask(old_umask)


def test_orphaned_backend_excludes_contenders_until_it_exits(tmp_path, monkeypatch) -> None:
    monkeypatch.setattr(safety, "_DEVICE_LOCK_PARENT", tmp_path)
    ready = tmp_path / "backend.ready"
    stop = tmp_path / "backend.stop"
    identity = "orphaned backend"
    backend = """
import sys
import time
from pathlib import Path

root = Path(sys.argv[1])
(root / "backend.ready").touch()
deadline = time.monotonic() + 30
while not (root / "backend.stop").exists() and time.monotonic() < deadline:
    time.sleep(0.01)
"""
    holder = """
import sys
from pathlib import Path

from waveshare_bench_mcp import runner, safety

root, identity, backend = sys.argv[1:]
safety._DEVICE_LOCK_PARENT = Path(root)
with safety.device_lock(identity):
    runner.run([sys.executable, "-c", backend, root], timeout=40)
"""
    with subprocess.Popen([sys.executable, "-c", holder, str(tmp_path), identity, backend], cwd=REPO) as server:
        try:
            deadline = time.monotonic() + 10
            while not ready.exists():
                assert server.poll() is None, "lock-owning server exited before the backend started"
                assert time.monotonic() < deadline, "backend did not start"
                time.sleep(0.01)

            server.kill()
            assert server.wait(timeout=5) == -signal.SIGKILL
            with pytest.raises(AdapterBusyError), safety.device_lock(identity):
                pytest.fail("competing call acquired the still-running backend's adapter")
            with safety.device_lock("unrelated adapter"):
                pass

            stop.touch()
            deadline = time.monotonic() + 5
            while True:
                try:
                    with safety.device_lock(identity):
                        break
                except AdapterBusyError:
                    if time.monotonic() >= deadline:
                        raise
                    time.sleep(0.01)
        finally:
            stop.touch()
            if server.poll() is None:
                server.kill()


@pytest.mark.asyncio
async def test_lock_and_artifact_fds_are_scoped_to_backend_worker(tmp_path, monkeypatch, staged_artifact) -> None:
    monkeypatch.setattr(safety, "_DEVICE_LOCK_PARENT", tmp_path)
    root = tmp_path.resolve()
    settings = make_settings(root)
    safety.ensure_workspace(settings)
    image = settings.workspace / "image.bin"
    image.write_bytes(b"backend input")
    staged, _ = staged_artifact(settings, image)
    sibling, _ = staged_artifact(settings, image)
    probe_descriptors = """
import sys
from pathlib import Path

root = Path(sys.argv[1])
if len(sys.argv) > 2:
    print(Path(sys.argv[2]).read_text())
for fd in Path("/proc/self/fd").iterdir():
    try:
        target = fd.readlink()
    except FileNotFoundError:
        continue
    if target.is_relative_to(root):
        print(target)
"""
    inventory_done = anyio.Event()

    async def descriptor_targets(backend_path: str | None = None) -> set[str]:
        argv = [sys.executable, "-c", probe_descriptors, str(root)]
        pass_fds = ()
        if backend_path is not None:
            argv.append(backend_path)
            pass_fds = (staged.fd,)
        result = await anyio.to_thread.run_sync(
            partial(runner.run, argv, timeout=10, pass_fds=pass_fds)
        )
        assert result.ok, result.stderr
        return set(result.stdout.splitlines())

    async def hardware_backend(*, task_status) -> None:
        with safety.device_lock("scoped backend"):
            (lock_file,) = root.glob("waveshare-bench-mcp-*/*.lock")
            task_status.started()
            assert await descriptor_targets(staged.backend_path) == {
                str(lock_file), f"{staged.path} (deleted)", "backend input",
            }
            await inventory_done.wait()

    with (root / "unrelated").open("w") as unrelated:
        os.set_inheritable(unrelated.fileno(), True)
        async with anyio.create_task_group() as tasks:
            await tasks.start(hardware_backend)
            assert not await descriptor_targets()
            inventory_done.set()
        assert os.fstat(sibling.fd).st_nlink == 0


def test_runner_refuses_launch_from_an_expired_device_lock_context(tmp_path, monkeypatch) -> None:
    monkeypatch.setattr(safety, "_DEVICE_LOCK_PARENT", tmp_path)
    with safety.device_lock("expired backend"):
        stale = copy_context()
    with pytest.raises(RuntimeError, match="physical adapter lock scope ended"):
        stale.run(runner.run, [sys.executable, "-c", "pass"], timeout=10)


def test_missing_binary_is_structured() -> None:
    with pytest.raises(DependencyMissingError):
        runner.run(["definitely-not-a-real-binary"], timeout=1)


def test_parse_scan_chain_taps() -> None:
    output = """
   TapName             Enabled  IdCode     Expected   IrLen IrCap IrMask
-- ------------------- -------- ---------- ---------- ----- ----- ------
 0 stm32f4x.cpu            Y     0x2BA01477 0x2ba01477     4 0x01  0x03
 1 malformed.cpu          N     0x123456789
 2 malformed.cpu          Y     0x12not-hex
 3 split-row.cpu           Y
                                 0x12345678
 4 split-stream.cpu        Y
"""
    assert parse_tap_ids(output, "0x12345678") == (["0x2ba01477"], False)


def test_server_lists_hardware_without_error(tmp_path) -> None:
    settings = make_settings(tmp_path)
    server = build_server(settings)
    result = asyncio.run(server.call_tool("list_hardware", {}))
    text = repr(result)
    assert "workspace" in text or "devices" in text


def test_can_tx_requires_operator_acknowledgement(write_context) -> None:
    from mcp.server.fastmcp.exceptions import ToolError

    from waveshare_bench_mcp.server import build_server

    server = build_server(context=write_context)
    with pytest.raises(ToolError, match="HWBENCH_ALLOW_UNCONFIRMED_CAN_TX"):
        asyncio.run(
            server.call_tool(
                "send_can_frames",
                {"can_bitrate": 500000, "frames": [{"id": "0x123", "data_hex": "00"}]},
            )
        )


def test_read_only_server_rejects_unregistered_write_tool(read_only_context) -> None:
    from waveshare_bench_mcp.server import build_server

    server = build_server(context=read_only_context)
    try:
        result = asyncio.run(
            server.call_tool(
                "write_serial",
                {"device_alias_or_port": "/dev/ttyUSB0", "baudrate": 115200, "payload": "x"},
            )
        )
    except Exception as exc:
        assert "write_serial" in str(exc) or "unknown" in str(exc).lower()
    else:
        assert result.isError
