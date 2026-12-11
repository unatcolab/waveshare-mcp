from __future__ import annotations

import hashlib
import json
import os
import re
import signal
import subprocess
import sys
from functools import partial
from pathlib import Path

import anyio
import pytest
from mcp.server.fastmcp.exceptions import ToolError

from waveshare_bench_mcp import audit, runner
from waveshare_bench_mcp import server as server_module
from waveshare_bench_mcp.audit import AuditLog
from waveshare_bench_mcp.drivers import openocd_reader

from .conftest import jtag_census, make_qualified_openocd


@pytest.mark.asyncio
async def test_capture_collects_resolved_commands_in_anyio_workers(monkeypatch) -> None:
    monkeypatch.setattr(runner, "which", lambda name: sys.executable if name == "backend" else None)
    success = ["backend", "-c", "print('backend output')"]
    failure = ["unresolved", "-c", "raise SystemExit(7)"]
    with audit.capture_invocations() as trace:
        result = await anyio.to_thread.run_sync(partial(runner.run, success, timeout=10))
        assert result.ok
        result = await anyio.to_thread.run_sync(partial(runner.run, failure, timeout=10, binary="backend"))
        assert not result.ok
    await anyio.to_thread.run_sync(partial(runner.run, success, timeout=10))
    assert trace == [
        {"argv": [sys.executable, *success[1:]], "exit_code": 0, "timed_out": False},
        {"argv": [sys.executable, *failure[1:]], "exit_code": 7, "timed_out": False},
    ]


@pytest.mark.parametrize("host_path", ["", "tools", "link/.."], ids=["empty", "relative", "symlink-parent"])
@pytest.mark.parametrize("explicit_binary", [False, True], ids=["implicit", "binary-kwarg"])
def test_trace_anchors_host_path_lookup_before_changing_cwd(tmp_path, monkeypatch, host_path, explicit_binary) -> None:
    nested = tmp_path / "tools" / "nested"
    nested.mkdir(parents=True)
    (tmp_path / "link").symlink_to(nested, target_is_directory=True)
    backend = tmp_path / host_path / "backend"
    backend.symlink_to(sys.executable)
    child_cwd = tmp_path / "child"
    child_cwd.mkdir()
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("PATH", f"{host_path}{os.pathsep}{child_cwd}")

    argv = ["logical-backend" if explicit_binary else "backend", "-c", "import os; print(os.getcwd())"]
    with audit.capture_invocations() as trace:
        result = runner.run(
            argv,
            timeout=10,
            binary="backend" if explicit_binary else None,
            cwd=child_cwd,
            env={"PATH": str(child_cwd)},
        )

    assert result.ok
    assert result.stdout == f"{child_cwd}\n"
    assert trace == [{"argv": [str(backend), *argv[1:]], "exit_code": 0, "timed_out": False}]


def test_trace_preserves_direct_path_relative_to_child_cwd(tmp_path, monkeypatch) -> None:
    child_cwd = tmp_path / "child"
    child_cwd.mkdir()
    (child_cwd / "backend").symlink_to(sys.executable)
    monkeypatch.chdir(tmp_path)
    argv = ["./backend", "-c", "pass"]
    with audit.capture_invocations() as trace:
        result = runner.run(argv, timeout=10, cwd=child_cwd)

    assert result.ok
    assert trace == [{"argv": argv, "exit_code": 0, "timed_out": False}]


def test_run_preserves_launched_command_when_caller_mutates_argv(monkeypatch) -> None:
    command = (sys.executable, "-c", "import sys; print(sys.argv[1])", "original argument")
    argv = list(command)
    popen = subprocess.Popen

    def launch(child_argv, **kwargs):
        child = popen(child_argv, **kwargs)
        argv[-1] = "changed argument"
        return child

    monkeypatch.setattr(runner.subprocess, "Popen", launch)
    with audit.capture_invocations() as trace:
        result = runner.run(argv, timeout=10)

    assert result.ok
    assert result.stdout == "original argument\n"
    assert result.argv == command
    assert trace == [{"argv": list(command), "exit_code": 0, "timed_out": False}]


def test_capture_preserves_timeout_and_launch_failure(tmp_path) -> None:
    timeout_argv = [sys.executable, "-c", "import time; time.sleep(30)"]
    missing_argv = [str(tmp_path / "missing-backend")]
    with audit.capture_invocations() as trace:
        result = runner.run(timeout_argv, timeout=0.05)
        assert result.timed_out
        with pytest.raises(FileNotFoundError):
            runner.run(missing_argv, timeout=10)
    assert trace == [
        {"argv": timeout_argv, "exit_code": result.returncode, "timed_out": True},
        {"argv": missing_argv, "exit_code": None, "timed_out": False},
    ]


def test_supervision_error_after_launch_reaps_child_and_preserves_status(monkeypatch):
    def lost_output(*args):
        raise OSError("pipe read failed")

    monkeypatch.setattr(runner, "_drain_output", lost_output)
    with audit.capture_invocations() as trace, pytest.raises(runner.BackendSupervisionError, match="pipe read failed"):
        runner.run([sys.executable, "-c", "import time; time.sleep(30)"], timeout=5)
    assert trace[0]["exit_code"] < 0


@pytest.mark.asyncio
async def test_concurrent_captures_are_isolated() -> None:
    traced = {}

    async def capture(index: int) -> None:
        command = [sys.executable, "-c", f"raise SystemExit({index})"]
        with audit.capture_invocations() as trace:
            await anyio.to_thread.run_sync(partial(runner.run, command, timeout=10))
        traced[index] = trace

    async with anyio.create_task_group() as tasks:
        tasks.start_soon(capture, 1)
        tasks.start_soon(capture, 2)
    assert set(traced) == {1, 2}
    for index, trace in traced.items():
        assert [call["exit_code"] for call in trace] == [index]


@pytest.mark.parametrize(("result", "accepted"), [(0, 0), (2, 2), (3, 3), (-1, None), (4, None), (True, None)])
def test_serial_write_trace_preserves_result_and_only_valid_counts(result, accepted) -> None:
    payload = b"\x00\xaa\xff"

    class Port:
        def write(self, data):
            assert data is payload
            return result

    with audit.capture_invocations() as trace:
        assert audit.record_serial_write(Port(), payload, operation="uart_payload") is result

    assert trace == [
        {
            "kind": "serial_write",
            "operation": "uart_payload",
            "requested_bytes": len(payload),
            "sha256": hashlib.sha256(payload).hexdigest(),
            "accepted_bytes": accepted,
            "error_type": None,
        },
    ]


def test_serial_trace_retains_exception_type_but_not_message() -> None:
    payload = b"private serial payload"
    write_error = OSError(payload.decode())
    drain_error = ValueError(payload.decode())
    deadline = 4.0

    class Port:
        def write(self, data):
            raise write_error

    port = Port()

    def drain(ser, until):
        assert ser is port
        assert until == deadline
        raise drain_error

    with audit.capture_invocations() as trace:
        with pytest.raises(OSError) as write_failure:
            audit.record_serial_write(port, payload, operation="uart_payload")
        with pytest.raises(ValueError) as drain_failure:
            audit.record_serial_drain(port, deadline, operation="uart_payload", drain=drain)

    assert write_failure.value is write_error
    assert drain_failure.value is drain_error
    assert trace == [
        {
            "kind": "serial_write",
            "operation": "uart_payload",
            "requested_bytes": len(payload),
            "sha256": hashlib.sha256(payload).hexdigest(),
            "accepted_bytes": None,
            "error_type": "OSError",
        },
        {
            "kind": "serial_drain",
            "operation": "uart_payload",
            "completed": False,
            "error_type": "ValueError",
        },
    ]


@pytest.mark.asyncio
@pytest.mark.parametrize("drained", [True, False])
async def test_worker_serial_drain_does_not_change_process_exit_code(drained) -> None:
    command = [sys.executable, "-c", "raise SystemExit(7)"]
    port = object()

    def drain(ser, deadline):
        assert ser is port
        assert deadline == 4.0
        return drained

    with audit.capture_invocations() as trace:
        await anyio.to_thread.run_sync(partial(runner.run, command, timeout=10))
        observed = await anyio.to_thread.run_sync(
            partial(audit.record_serial_drain, port, 4.0, operation="uart_payload", drain=drain),
        )

    assert observed is drained
    assert trace == [
        {"argv": command, "exit_code": 7, "timed_out": False},
        {"kind": "serial_drain", "operation": "uart_payload", "completed": drained, "error_type": None},
    ]
    assert audit.last_process_exit_code(trace) == 7


class _InterruptedBackend(BaseException):
    __slots__ = ("__notes__",)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "outcome",
    [
        "completed", "timed_out", "lost_status", "missing_dispatch", "split_receipts", "script_drift",
        "cleanup_failed", "cleanup_reaped", "interrupted_cleanup_failed",
    ],
)
async def test_jtag_audits_actual_command_and_exit_status(write_context, tmp_path, monkeypatch, outcome) -> None:
    write_context.detected_override = jtag_census()
    scripts = tmp_path / "scripts"
    (scripts / "target").mkdir(parents=True)
    (scripts / "target" / "stm32f4x.cfg").touch()
    monkeypatch.setenv("OPENOCD_SCRIPTS", str(scripts))
    executable = tmp_path / "openocd"
    executable.touch()

    def qualified_config(**params):
        return make_qualified_openocd(
            executable, openocd_reader.OpenOcdRequest(**params),
            text=openocd_reader.config_text(**params), scripts=scripts,
        )

    monkeypatch.setattr(openocd_reader, "qualify_target", qualified_config)
    monkeypatch.setattr(runner, "which", lambda _: str(executable))
    launched = []
    child = None
    timed_out = outcome == "timed_out"
    lost_status = outcome == "lost_status"
    missing_dispatch = outcome == "missing_dispatch"
    split_receipts = outcome == "split_receipts"
    interrupt = _InterruptedBackend("pipe read interrupted") if outcome == "interrupted_cleanup_failed" else None
    if interrupt is not None:
        # Exception notes are mutable even though add_note() only accepts strings.
        interrupt.__notes__ = [None]
    cleanup_failed = outcome == "cleanup_failed" or interrupt is not None
    cleanup_error = cleanup_failed or outcome == "cleanup_reaped"
    uncertain = outcome != "completed"
    exit_code = {
        "timed_out": -signal.SIGTERM,
        "lost_status": None,
        "cleanup_failed": None,
        "cleanup_reaped": -signal.SIGKILL,
        "interrupted_cleanup_failed": None,
    }.get(outcome, 0)

    popen = subprocess.Popen
    run = runner.run
    waitid = os.waitid

    def consume_exit_early(idtype, ident, flags):
        if child is not None and idtype == os.P_PIDFD and not flags & os.WNOWAIT:
            consumed = waitid(os.P_PID, child.pid, flags)
            assert (consumed.si_code, consumed.si_status) == (os.CLD_EXITED, 37)
        return waitid(idtype, ident, flags)

    def run_with_test_timeout(*args, **kwargs):
        if timed_out:
            kwargs["timeout"] = 0.05
        return run(*args, **kwargs)

    def launch_openocd(argv, **kwargs):
        nonlocal child
        assert not list(Path(kwargs["cwd"]).iterdir())
        assert kwargs["env"].keys() == {"LC_ALL", "PATH"}
        executable_path = Path(kwargs.pop("executable"))
        assert executable_path.parent == Path("/proc/self/fd")
        pin = int(executable_path.name)
        assert pin in kwargs["pass_fds"]
        assert os.path.samestat(os.fstat(pin), executable.stat())
        assert "-s" not in argv
        config = Path(argv[argv.index("-f") + 1])
        assert config.parent == Path("/proc/self/fd")
        assert int(config.name) in kwargs["pass_fds"]
        text = config.read_text(encoding="utf-8")
        assert f"set ::hwbench_scripts {{{scripts}}}" in text
        assert f"source {{{scripts / 'target' / 'stm32f4x.cfg'}}}" in text
        launched.append(list(argv))
        if timed_out or cleanup_error:
            code = "import time; time.sleep(30)"
        else:
            dispatch = re.search(r"HWBENCH_OPENOCD_DISPATCHED_[0-9a-f]{32}", argv[-1])
            complete = re.search(r"HWBENCH_OPENOCD_COMPLETE_[0-9a-f]{32}", argv[-1])
            assert dispatch is not None and complete is not None
            if split_receipts:
                code = f"import sys; print({complete[0]!r}); print({dispatch[0]!r}, file=sys.stderr)"
            else:
                code = "" if missing_dispatch else f"print({dispatch[0]!r}); "
                code += f"print({complete[0]!r})"
            if lost_status:
                code += "; raise SystemExit(37)"
            if outcome == "script_drift":
                path = str(scripts / "target" / "stm32f4x.cfg")
                code += f"; from pathlib import Path; Path({path!r}).write_text('changed after launch')"
        child = popen([sys.executable, "-c", code], **kwargs)
        return child

    monkeypatch.setattr(runner, "run", run_with_test_timeout)
    monkeypatch.setattr(runner.subprocess, "Popen", launch_openocd)
    if lost_status:
        monkeypatch.setattr(runner.os, "waitid", consume_exit_early)
    if cleanup_error:
        killpg = os.killpg

        def lost_output(*args):
            if interrupt is not None:
                raise interrupt
            raise OSError("pipe read failed")

        def signal_group(group, signum):
            if child is not None and group == child.pid and (cleanup_failed or signum == signal.SIGTERM):
                raise PermissionError("process group signal refused")
            killpg(group, signum)

        monkeypatch.setattr(runner, "_drain_output", lost_output)
        monkeypatch.setattr(runner.os, "killpg", signal_group)
    server = server_module.build_server(context=write_context)
    audit = write_context.audit
    arguments = {"action": "reset", "target_cfg": "target/stm32f4x.cfg"}

    def assert_cleanup_diagnostic(message):
        text = message.lower()
        assert "pipe read failed" in text
        assert "process group signal refused" in text
        assert ("could not confirm process termination" in text) is cleanup_failed

    try:
        if interrupt is not None:
            with pytest.raises(_InterruptedBackend) as interrupted:
                await server.call_tool("control_jtag_target", arguments)
            assert interrupted.value is interrupt
        elif uncertain:
            message = (
                "indeterminate_hardware.*did not confirm target dispatch"
                if missing_dispatch or split_receipts else "indeterminate_hardware"
            )
            if outcome == "script_drift":
                message = "indeterminate_hardware.*script evidence changed during execution"
            with pytest.raises(ToolError, match=message) as failure:
                await server.call_tool("control_jtag_target", arguments)
            if cleanup_error:
                assert_cleanup_diagnostic(str(failure.value))
        else:
            await server.call_tool("control_jtag_target", arguments)
        if uncertain:
            with pytest.raises(ToolError, match="indeterminate_audit"):
                await server.call_tool("control_jtag_target", arguments)

        data = [json.loads(line) for line in audit.path.read_text().splitlines()]
        assert [record["phase"] for record in data] == (
            ["started", "latched", "failed"] if uncertain else ["started", "completed"]
        )
        assert len(launched) == 1
        assert launched[0][0] == str(executable)
        assert "reset run" in launched[0][-1]
        assert data[-1]["invocations"] == [{"argv": launched[0], "exit_code": exit_code, "timed_out": timed_out}]
        assert data[-1]["exit_code"] == exit_code
        if interrupt is not None:
            cleanup_note = "Could not confirm process termination: process group signal refused"
            assert interrupt.__notes__ == [None, cleanup_note]
            assert data[-1]["error"] == "_InterruptedBackend: pipe read interrupted"
            assert data[-1]["note"] == cleanup_note
        elif cleanup_error:
            assert_cleanup_diagnostic(data[-1]["error"])
            assert data[-1]["note"] is None
        if outcome == "completed":
            assert data[-1]["outcome"] == {"action": "reset"}
    finally:
        try:
            if cleanup_error and child is not None and child.returncode is None:
                child.kill()
                child.wait(timeout=5)
        finally:
            audit.close()

    reopened = AuditLog(write_context.settings)
    try:
        assert reopened.blocked is uncertain
        assert json.loads(reopened.path.read_text().splitlines()[-1]) == data[-1]
    finally:
        reopened.close()
