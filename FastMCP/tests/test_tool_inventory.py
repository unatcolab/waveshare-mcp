from __future__ import annotations

import asyncio
import json
import shlex
from concurrent.futures import ThreadPoolExecutor
from contextvars import ContextVar
from dataclasses import replace
from pathlib import Path
from threading import Event

import anyio
import pytest

from waveshare_bench_mcp import runner, server
from waveshare_bench_mcp.drivers import discovery
from waveshare_bench_mcp.drivers.serial_endpoint import SerialEndpoint

from .conftest import uart

FLASHROM_LIST = (
    "Supported programmers:\n"
    "internal, dummy, ch341a_spi,\n"
    "ch347_spi, digilent_spi\n\n"
    "Supported USB devices for the ch347_spi programmer:\n"
)
OPENOCD_MARKER = "HWBENCH_CH347_DRIVER_AVAILABLE"


def _write_executable(path: Path, script: str) -> None:
    path.write_text(script, encoding="utf-8")
    path.chmod(0o700)


def _flashrom(
    path: Path, listing: str = FLASHROM_LIST, *, redirect: str = "", exit_code: int = 0,
    version_command: str = "printf '%s\\n' flashrom-test",
) -> None:
    _write_executable(
        path,
        "#!/bin/sh\n"
        '[ ! -e ambient.cfg ] && [ -z "$HWBENCH_TEST_AMBIENT" ] || exit 8\n'
        'case "$*" in\n'
        f"  --version) {version_command} ;;\n"
        f"  -L) printf '%s' {shlex.quote(listing)} {redirect}; exit {exit_code} ;;\n"
        "  *) exit 9 ;;\n"
        "esac\n",
    )


def _openocd(
    path: Path, output: str = OPENOCD_MARKER, *, exit_code: int = 0, generic_usb: bool = True,
    version_command: str = "printf '%s\\n' openocd-test >&2",
) -> None:
    reject_generic_usb = (
        "" if generic_usb else '    case "$2" in *"adapter usb vid_pid"*) exit 7 ;; esac\n'
    )
    _write_executable(
        path,
        "#!/bin/sh\n"
        'case "$1" in\n'
        f"  --version) {version_command} ;;\n"
        "  -c)\n"
        f"{reject_generic_usb}"
        f"    printf '%s\\n' {shlex.quote(output)} >&2; exit {exit_code} ;;\n"
        "  *) exit 9 ;;\n"
        "esac\n",
    )


def test_inventory_uses_path_entry_with_symlink_then_parent(tmp_path, monkeypatch) -> None:
    tools = tmp_path / "tools"
    (tools / "nested").mkdir(parents=True)
    (tmp_path / "link").symlink_to("tools/nested", target_is_directory=True)
    _flashrom(tools / "flashrom")
    _openocd(tools / "openocd")
    monkeypatch.chdir(tmp_path)
    # link/.. resolves to tools, not the server's current directory.
    monkeypatch.setenv("PATH", "link/..")

    available, detail = discovery.tool_inventory()

    assert available.flashrom and detail.flashrom_installed and detail.flashrom_ch347_spi
    assert available.openocd and detail.openocd_installed and detail.openocd_ch347
    assert detail.flashrom_version == "flashrom-test"
    assert detail.openocd_version == "openocd-test"


@pytest.mark.parametrize(
    ("listing", "redirect", "exit_code", "supported"),
    [
        pytest.param(FLASHROM_LIST, "", 0, True, id="stdout"),
        pytest.param(FLASHROM_LIST, ">&2", 0, True, id="stderr"),
        pytest.param(
            "Supported programmers: \t\r\n\tinternal,\t\r\n  ch347_spi,\tdummy \t\r\n",
            "", 0, True, id="wrapped-crlf",
        ),
        pytest.param(
            "Supported programmers:\r\n\tother-ch347_spi,\r\n\tch347_spi-other\r\n",
            "", 0, False, id="hyphens-are-name-characters",
        ),
        pytest.param(
            "Supported programmers: dummy\n" + FLASHROM_LIST, "", 0, False, id="first-valid-section-wins"
        ),
        pytest.param(FLASHROM_LIST, "", 1, False, id="failed-listing"),
        pytest.param(
            FLASHROM_LIST.replace("ch347_spi,", "ch347_spi_other,"), "", 0, False, id="not-an-exact-list-token"
        ),
        pytest.param("Error: unknown programmer ch347_spi\n", ">&2", 0, False, id="only-an-error-message"),
        pytest.param(
            "Supported programmers:\nch341a_spi,\nError: unknown programmer ch347_spi\n",
            "",
            0,
            False,
            id="error-in-list",
        ),
    ],
)
def test_flashrom_availability_requires_successful_programmer_list(
    tmp_path, monkeypatch, listing, redirect, exit_code, supported
) -> None:
    monkeypatch.setenv("PATH", str(tmp_path))
    monkeypatch.setenv("HWBENCH_TEST_AMBIENT", "ambient.cfg")
    monkeypatch.chdir(tmp_path)
    (tmp_path / "ambient.cfg").touch()
    _flashrom(tmp_path / "flashrom", listing, redirect=redirect, exit_code=exit_code)
    _openocd(tmp_path / "openocd")

    available, detail = discovery.tool_inventory()

    assert available.model_dump() == {"flashrom": supported, "openocd": True}
    assert detail.model_dump() == {
        "flashrom_installed": True,
        "flashrom_version": "flashrom-test",
        "flashrom_ch347_spi": supported,
        "openocd_installed": True,
        "openocd_version": "openocd-test",
        "openocd_ch347": True,
    }


@pytest.mark.parametrize(
    ("suffix", "supported"),
    [
        pytest.param("dummy\n", True, id="complete"),
        pytest.param("dummy!\n", False, id="late-malformed"),
    ],
)
def test_flashrom_long_programmer_list_requires_a_complete_match(suffix: str, supported: bool) -> None:
    listing = "Supported programmers:\nch347_spi, " + "dummy, " * 100_000 + suffix
    assert discovery._flashrom_lists_ch347(listing) is supported


@pytest.mark.parametrize(("output", "exit_code"), [
    pytest.param(f"Error: {OPENOCD_MARKER}", 0, id="partial-line"),
    pytest.param(f"diagnostic\v{OPENOCD_MARKER}\u2028diagnostic", 0, id="not-lf-delimited"),
    pytest.param(f"{OPENOCD_MARKER}\n{OPENOCD_MARKER}", 0, id="duplicate-marker"),
    pytest.param(OPENOCD_MARKER, 1, id="failed-probe"),
])
def test_openocd_availability_requires_success_and_driver_marker(tmp_path, monkeypatch, output, exit_code) -> None:
    monkeypatch.setenv("PATH", str(tmp_path))
    _flashrom(tmp_path / "flashrom")
    _openocd(tmp_path / "openocd", output, exit_code=exit_code)

    available, detail = discovery.tool_inventory()

    assert available.flashrom and detail.flashrom_ch347_spi
    assert not available.openocd and not detail.openocd_ch347
    assert detail.openocd_installed and detail.openocd_version == "openocd-test"


def test_openocd_rejects_explicit_executable_that_would_need_path_lookup(tmp_path, monkeypatch) -> None:
    monkeypatch.setenv("PATH", str(tmp_path))
    _openocd(tmp_path / "openocd")

    with pytest.raises(ValueError, match="must be an absolute path"):
        discovery.run_openocd(["--version"], timeout=5, executable="openocd")


def test_openocd_with_only_legacy_ch347_driver_is_not_available(tmp_path, monkeypatch) -> None:
    monkeypatch.setenv("PATH", str(tmp_path))
    _openocd(tmp_path / "openocd", generic_usb=False)

    available, detail = discovery.tool_inventory()

    assert not available.openocd and not detail.openocd_ch347
    assert detail.openocd_installed and detail.openocd_version == "openocd-test"


@pytest.mark.parametrize("binary", ["flashrom", "openocd"])
@pytest.mark.parametrize("failure", ["missing", "exec", "supervision", "timeout"])
def test_one_broken_backend_does_not_break_inventory(tmp_path, monkeypatch, binary, failure) -> None:
    monkeypatch.setenv("PATH", str(tmp_path))
    other, make_other = ("openocd", _openocd) if binary == "flashrom" else ("flashrom", _flashrom)
    make_other(tmp_path / other)
    if failure == "exec":
        _write_executable(tmp_path / binary, "#!/no-such-hwbench-test-interpreter\n")
    elif failure in {"supervision", "timeout"}:
        make_broken = _flashrom if binary == "flashrom" else _openocd
        make_broken(tmp_path / binary)

        def report_failure(*args, **kwargs):
            if failure == "supervision":
                raise runner.BackendSupervisionError("could not collect child output")
            output = FLASHROM_LIST if binary == "flashrom" else OPENOCD_MARKER
            return runner.RunResult((), 0, output, "", True, 0.0)

        probe = "run" if binary == "flashrom" else "run_openocd"
        monkeypatch.setattr(discovery, probe, report_failure)

    available, detail = discovery.tool_inventory()

    assert not getattr(available, binary)
    assert getattr(detail, f"{binary}_installed") is (failure != "missing")
    assert getattr(detail, f"{binary}_version") is None
    assert getattr(available, other)
    assert getattr(detail, f"{other}_installed")


async def test_list_hardware_returns_bounded_first_version_lines(read_only_context, tmp_path, monkeypatch) -> None:
    monkeypatch.setenv("PATH", str(tmp_path))
    prefix = "flashrom v1.2.3 "
    _flashrom(
        tmp_path / "flashrom",
        version_command=(
            rf"printf 'ignored stderr\n' >&2; printf '\r\n\t%s' {shlex.quote(prefix)}; "
            r"head -c 1048576 /dev/zero | tr '\000' x; printf '\r\nignored stdout\n'"
        ),
    )
    _openocd(
        tmp_path / "openocd",
        version_command=r"printf ' \t\r\n'; printf '\r\n\tOpenOCD v4.5.6 \r\nlicense text\r\n' >&2",
    )

    app = server.build_server(context=read_only_context)
    _, inventory = await app.call_tool("list_hardware", {})

    assert inventory["tools_available"] == {"flashrom": True, "openocd": True}
    versions = inventory["tools_detail"]
    assert versions["flashrom_version"] == prefix + "x" * (256 - len(prefix))
    assert versions["openocd_version"] == "OpenOCD v4.5.6 "


async def test_inventory_exposes_startup_auto_clear_without_enabling_writes(read_only_context, monkeypatch) -> None:
    settings = replace(read_only_context.settings, resolve_indeterminate=True)
    read_only_context.settings = settings
    monkeypatch.setattr(server, "tool_inventory", lambda: (discovery.ToolsAvailable(), discovery.ToolsDetail()))
    app = server.build_server(context=read_only_context)
    _, inventory = await app.call_tool("list_hardware", {})
    assert inventory["resolve_indeterminate_on_startup"] is True
    assert inventory["effective_writes_enabled"] is False
    adapter = next(row for row in inventory["devices"] if row["alias"] == "ch347_spi")
    assert adapter["device_class"] == "ch347"
    assert adapter["uart_available"] is True
    assert adapter["serial_port"] is None


@pytest.fixture
def single_bench_worker(monkeypatch):
    lane = server._WorkerLane("test-bench", 1)
    with lane.executor:
        monkeypatch.setattr(server, "_BENCH_WORKERS", lane)
        yield lane


@pytest.fixture
def single_audit_worker(monkeypatch):
    lane = server._WorkerLane("test-audit", 1)
    with lane.executor:
        monkeypatch.setattr(server, "_AUDIT_WORKERS", lane)
        yield lane


@pytest.fixture
def single_probe_worker(monkeypatch):
    lane = server._WorkerLane("test-probe", 1)
    with lane.executor:
        monkeypatch.setattr(server, "_PROBE_WORKERS", lane)
        yield lane


@pytest.mark.parametrize("cancel_with_anyio", [False, True])
async def test_inventory_cancellation_joins_live_discovery_but_discards_queued_discovery(
    read_only_context, monkeypatch, single_probe_worker, cancel_with_anyio,
) -> None:
    loop = asyncio.get_running_loop()
    entered = asyncio.Event()
    finished = Event()
    release = Event()
    devices = read_only_context.inventory()
    request_context = ContextVar("request_context", default="")
    calls = 0

    def detect():
        nonlocal calls
        assert request_context.get() == "inventory"
        calls += 1
        if calls == 1:
            loop.call_soon_threadsafe(entered.set)
            assert release.wait(timeout=10), "inventory discovery was not released"
            finished.set()
        return devices

    monkeypatch.setattr(read_only_context, "inventory", detect)
    monkeypatch.setattr(server, "tool_inventory", lambda: (discovery.ToolsAvailable(), discovery.ToolsDetail()))
    app = server.build_server(context=read_only_context)
    queued_scope = anyio.CancelScope()

    async def queued_inventory():
        with queued_scope:
            return await app.call_tool("list_hardware", {})

    original_tasks = asyncio.all_tasks()
    token = request_context.set("inventory")
    tasks = [asyncio.create_task(app.call_tool("list_hardware", {}))]
    try:
        with anyio.fail_after(5):
            await entered.wait()
            # Like asyncio.run shutdown, cancel the request and every new
            # task, not just the request's shielded await.
            shutdown_tasks = asyncio.all_tasks() - original_tasks
            assert tasks[0] in shutdown_tasks
            for task in shutdown_tasks:
                task.cancel("shutdown")
            await anyio.wait_all_tasks_blocked()
            tasks.append(asyncio.create_task(queued_inventory()))
            await anyio.wait_all_tasks_blocked()
            assert not tasks[0].done()
            assert not finished.is_set()
            assert single_probe_worker._available == 0
            assert len(single_probe_worker._waiters) == 1
            if cancel_with_anyio:
                queued_scope.cancel()
                assert await tasks[1] is None
            else:
                tasks[1].cancel()
                with pytest.raises(asyncio.CancelledError):
                    await tasks[1]
            assert not single_probe_worker._waiters

            tasks.append(asyncio.create_task(app.call_tool("list_hardware", {})))
            await anyio.wait_all_tasks_blocked()
            assert len(single_probe_worker._waiters) == 1
            assert calls == 1
    finally:
        release.set()
        results = await asyncio.gather(*tasks, return_exceptions=True)
        request_context.reset(token)

    assert isinstance(results[0], asyncio.CancelledError)
    if not cancel_with_anyio:
        assert isinstance(results[1], asyncio.CancelledError)
    assert not isinstance(results[2], BaseException)
    assert finished.is_set()
    assert calls == 2


async def test_shutdown_before_admission_cannot_dispatch_owned_operation() -> None:
    loop = asyncio.get_running_loop()
    ready = loop.create_future()
    original_tasks = asyncio.all_tasks()
    scans = []
    writes = []
    finished = Event()

    def cancel_before_grant() -> None:
        # If admission ever relies on a helper Task again, cancel that
        # helper alone first; a ready gate must not confer permission.
        children = asyncio.all_tasks() - original_tasks - {request}
        for task in children or {request}:
            task.cancel("shutdown before admission")
        ready.set_result(None)

    gate = server._WriteGate(lambda: loop.call_soon_threadsafe(cancel_before_grant))

    def scan() -> None:
        scans.append(True)

    def operation() -> None:
        try:
            gate.admit(scan)
            writes.append(True)
        finally:
            finished.set()

    request = asyncio.create_task(server._run_thread(server._BENCH_WORKERS, operation, admission=(ready, gate)))
    try:
        with anyio.fail_after(5), pytest.raises(asyncio.CancelledError, match="shutdown before admission"):
            await request
        assert finished.is_set()
        assert scans == []
        assert not gate.admitted
        assert writes == []
    finally:
        gate.cancel()
        await asyncio.gather(request, return_exceptions=True)


async def test_owned_operation_uses_post_grant_endpoint_and_refreshes_each_guard(monkeypatch) -> None:
    before_grant = SerialEndpoint.from_device(uart())
    first = replace(before_grant, port="/dev/ttyUSB1")
    second = replace(before_grant, port="/dev/ttyUSB2")
    observed = before_grant
    scans = []
    dispatched = []
    grant = server._WriteGate.grant

    def update_at_grant(gate):
        nonlocal observed
        assert scans == []
        observed = first
        grant(gate)

    def operation(gate):
        nonlocal observed

        def revalidate():
            assert gate.admitted
            scans.append(observed)
            return observed

        dispatched.append(gate.admit(revalidate))
        observed = second
        dispatched.append(gate.admit(revalidate))

    monkeypatch.setattr(server._WriteGate, "grant", update_at_grant)
    with anyio.fail_after(5):
        await server._run_owned_operation(operation)

    assert scans == [first, second]
    assert dispatched == [first, second]


async def test_cancelled_executor_queue_entry_holds_capacity_until_discarded(monkeypatch, single_bench_worker) -> None:
    loop = asyncio.get_running_loop()
    run_in_executor = loop.run_in_executor
    release = Event()
    submitted = asyncio.Event()
    invoked = Event()

    def occupy_worker() -> None:
        assert release.wait(timeout=10), "executor worker was not released"

    def submit(pool, fn, *args):
        assert pool is single_bench_worker.executor
        future = run_in_executor(pool, fn, *args)
        submitted.set()
        return future

    monkeypatch.setattr(loop, "run_in_executor", submit)
    occupying = run_in_executor(single_bench_worker.executor, occupy_worker)
    request = asyncio.create_task(server._offload(invoked.set))
    try:
        with anyio.fail_after(5):
            await submitted.wait()
            request.cancel("queued work discarded")
            await anyio.wait_all_tasks_blocked()
            assert not request.done()
            assert single_bench_worker._available == 0
            assert not invoked.is_set()
            release.set()
            with pytest.raises(asyncio.CancelledError, match="queued work discarded"):
                await request
            assert single_bench_worker._available == 1
            assert not invoked.is_set()
    finally:
        release.set()
        await asyncio.gather(request, return_exceptions=True)
        await occupying


async def test_inventory_and_denial_bypass_saturated_bench_and_default_executor(
    read_only_context, single_bench_worker, monkeypatch,
) -> None:
    monkeypatch.setattr(server, "tool_inventory", lambda: (discovery.ToolsAvailable(), discovery.ToolsDetail()))
    app = server.build_server(context=read_only_context)
    loop = asyncio.get_running_loop()
    loop.set_default_executor(ThreadPoolExecutor(max_workers=1))
    default_entered = asyncio.Event()
    bench_entered = asyncio.Event()
    release = Event()

    def occupy(entered: asyncio.Event) -> None:
        loop.call_soon_threadsafe(entered.set)
        assert release.wait(timeout=10), "blocked worker was not released"

    default_work = loop.run_in_executor(None, occupy, default_entered)
    bench_work = asyncio.create_task(server._offload(occupy, bench_entered))
    tasks = [default_work, bench_work]
    try:
        with anyio.fail_after(5):
            await default_entered.wait()
            await bench_entered.wait()
            assert single_bench_worker._available == 0
            queued = asyncio.create_task(server._offload(pytest.fail, "cancelled bench work reached its worker"))
            tasks.append(queued)
            await anyio.wait_all_tasks_blocked()
            assert len(single_bench_worker._waiters) == 1
            queued.cancel("queued hardware cancelled")
            with pytest.raises(asyncio.CancelledError, match="queued hardware cancelled"):
                await queued
            assert not single_bench_worker._waiters

            denial = asyncio.create_task(
                server._deny(read_only_context, tool="probe_spi_flash", capability=None, reason="adapter is absent")
            )
            tasks.append(denial)
            await asyncio.shield(denial)
            _, inventory = await app.call_tool("list_hardware", {})
            assert inventory["devices"]
            assert inventory["effective_writes_enabled"] is False
            assert not default_work.done()
            assert not bench_work.done()
            assert json.loads(read_only_context.audit.path.read_bytes())["phase"] == "denied"
    finally:
        release.set()
        await asyncio.gather(*tasks, return_exceptions=True)


async def test_worker_capacity_is_shared_across_event_loops(single_bench_worker) -> None:
    loop = asyncio.get_running_loop()
    waiting = asyncio.Event()

    def request_from_second_loop() -> int:
        async def request() -> int:
            with anyio.fail_after(5):
                task = asyncio.create_task(server._offload(lambda: 42))
                await anyio.wait_all_tasks_blocked()
                loop.call_soon_threadsafe(waiting.set)
                return await task

        return asyncio.run(request())

    await single_bench_worker.acquire()
    request = asyncio.create_task(asyncio.to_thread(request_from_second_loop))
    try:
        with anyio.fail_after(5):
            await waiting.wait()
            with single_bench_worker._lock:
                assert len(single_bench_worker._waiters) == 1
    finally:
        single_bench_worker.release()
        result = await request
    assert result == 42


@pytest.mark.parametrize("live_waiter", [False, True])
async def test_closed_loop_waiter_does_not_lose_worker_capacity(single_bench_worker, live_waiter) -> None:
    lane = single_bench_worker
    await lane.acquire()
    abandoned_loop = asyncio.new_event_loop()
    try:
        # Model a queued reservation without abandoning a pending asyncio Task.
        lane._waiters[abandoned_loop.create_future()] = None
    finally:
        abandoned_loop.close()

    result = []

    async def request() -> None:
        result.append(await server._offload(lambda: 42))

    with anyio.fail_after(5):
        async with anyio.create_task_group() as tasks:
            if live_waiter:
                tasks.start_soon(request)
                await anyio.wait_all_tasks_blocked()
            lane.release()
            if not live_waiter:
                tasks.start_soon(request)
    assert result == [42]


async def test_cancelled_denial_stays_queued_until_it_is_durable(read_only_context, single_audit_worker) -> None:
    audit_path = read_only_context.audit.path
    lane = single_audit_worker
    await lane.acquire()
    reserved = True
    denial = asyncio.create_task(
        server._deny(read_only_context, tool="probe_spi_flash", capability=None, reason="adapter is absent")
    )
    try:
        with anyio.fail_after(5):
            await anyio.wait_all_tasks_blocked()
            assert len(lane._waiters) == 1
            for reason in ("original denial cancellation", "repeated cancellation"):
                denial.cancel(reason)
                await anyio.wait_all_tasks_blocked()
                assert not denial.done()
                assert len(lane._waiters) == 1
            assert audit_path.read_bytes() == b""
            lane.release()
            reserved = False
            with pytest.raises(asyncio.CancelledError, match="original denial cancellation"):
                await denial
        record = json.loads(audit_path.read_text(encoding="utf-8"))
        assert (record["tool"], record["phase"], record["error"]) == (
            "probe_spi_flash", "denied", "adapter is absent",
        )
    finally:
        if reserved:
            lane.release()
        await asyncio.gather(denial, return_exceptions=True)
