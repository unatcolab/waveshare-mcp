from __future__ import annotations

import asyncio
import os
import shutil
import stat
import subprocess
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path

import pytest
from mcp.types import CallToolResult, ListToolsResult, Tool

from bench_panel import upstream
from bench_panel.analysis_bridge import AnalysisBridge
from bench_panel.audit_tail import ReadOnlyAuditTailer
from bench_panel.bridge import McpBridge
from bench_panel.config import McpCommandSpec, PanelConfig, parse_config
from bench_panel.events import EventHub


class _Session:
    async def initialize(self) -> None:
        pass

    async def list_tools(self) -> ListToolsResult:
        return ListToolsResult(tools=[Tool(name="fixture", inputSchema={"type": "object"})])


def _make_bridge(config: PanelConfig, channel: str) -> McpBridge | AnalysisBridge:
    events = EventHub()
    if channel == "hardware":
        return McpBridge(config, events, ReadOnlyAuditTailer(config.workspace))
    return AnalysisBridge(config, events)


async def test_missing_hardware_at_startup_does_not_save_clearance(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    config = PanelConfig(
        workspace=tmp_path,
        mcp_cmd="simulated-hardware",
        resolve_indeterminate=True,
        extra_env={"HWBENCH_RESOLVE_INDETERMINATE": "1"},
    )
    available = False
    resolve = PanelConfig.resolve_mcp_command

    def resolve_when_available(
        self: PanelConfig, *, allow_resolve_indeterminate: bool = True
    ) -> McpCommandSpec | None:
        if not available:
            return None
        return resolve(self, allow_resolve_indeterminate=allow_resolve_indeterminate)

    launches: list[McpCommandSpec] = []

    @asynccontextmanager
    async def launch(spec: McpCommandSpec, _stop: asyncio.Event, _closing: asyncio.Event) -> AsyncIterator[_Session]:
        launches.append(spec)
        yield _Session()

    monkeypatch.setattr(PanelConfig, "resolve_mcp_command", resolve_when_available)
    monkeypatch.setattr("bench_panel.bridge.open_upstream", launch)
    bridge = _make_bridge(config, "hardware")
    try:
        async with asyncio.timeout(2):
            await bridge.start()
            assert not bridge.connected
            available = True
            assert (await bridge.try_reconnect())["connected"]
            spec, = launches
            assert "--no-resolve-indeterminate" in spec.args
            assert "--resolve-indeterminate" not in spec.args
            assert "HWBENCH_RESOLVE_INDETERMINATE" not in spec.env
    finally:
        await bridge.stop()


@pytest.mark.parametrize(("channel", "module"), [("hardware", "bridge"), ("analysis", "analysis_bridge")])
async def test_reconnect_preserves_live_transport_but_replaces_closing_one(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, channel: str, module: str
) -> None:
    stops: list[asyncio.Event] = []
    first_closed = asyncio.Event()

    @asynccontextmanager
    async def launch(_spec: McpCommandSpec, stop: asyncio.Event, _closing: asyncio.Event) -> AsyncIterator[_Session]:
        first = not stops
        if not first:
            assert first_closed.is_set(), "reconnect overlapped with a closing transport"
        stops.append(stop)
        try:
            yield _Session()
        finally:
            if first:
                first_closed.set()

    monkeypatch.setattr(f"bench_panel.{module}.open_upstream", launch)
    config = PanelConfig(workspace=tmp_path, mcp_cmd="simulated-hardware", analysis_cmd="simulated-analysis")
    bridge = _make_bridge(config, channel)
    try:
        async with asyncio.timeout(2):
            await bridge.start()
            assert (await bridge.try_reconnect())["connected"]
            assert not first_closed.is_set()

            # Request a reconnect as soon as EOF is observed, before the runner can detach.
            assert bridge.has_tool("fixture")
            stops[0].set()
            assert not bridge.connected and not bridge.has_tool("fixture")
            assert bridge.tool_descriptors() == [] and bridge.registered_tool_names() == []
            status = await bridge.call_tool("fixture")
            assert status.panel["error_code"] == ("observer_mode" if channel == "hardware" else "analysis_error")
            assert (await bridge.try_reconnect())["connected"]
            assert first_closed.is_set()
            assert not stops[-1].is_set()
    finally:
        await bridge.stop()


@pytest.mark.parametrize(("channel", "module"), [("hardware", "bridge"), ("analysis", "analysis_bridge")])
async def test_cancelled_stop_can_still_join_the_closing_transport(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, channel: str, module: str
) -> None:
    closing, release = asyncio.Event(), asyncio.Event()

    @asynccontextmanager
    async def launch(_spec: McpCommandSpec, _stop: asyncio.Event, phase: asyncio.Event) -> AsyncIterator[_Session]:
        try:
            yield _Session()
        finally:
            phase.set()
            closing.set()
            await release.wait()

    monkeypatch.setattr(f"bench_panel.{module}.open_upstream", launch)
    config = PanelConfig(workspace=tmp_path, mcp_cmd="simulated-hardware", analysis_cmd="simulated-analysis")
    bridge = _make_bridge(config, channel)
    try:
        async with asyncio.timeout(2):
            await bridge.start()
            interrupted_stop = asyncio.create_task(bridge.stop())
            await closing.wait()
            interrupted_stop.cancel()
            with pytest.raises(asyncio.CancelledError):
                await interrupted_stop
            stop = asyncio.create_task(bridge.stop())
            await asyncio.sleep(0)
            assert not stop.done(), "stop returned before the old transport closed"
            release.set()
            await stop
    finally:
        release.set()
        await bridge.stop()


@pytest.mark.parametrize(("channel", "module"), [("hardware", "bridge"), ("analysis", "analysis_bridge")])
async def test_reconnect_waits_for_old_requests_after_transport_closes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, channel: str, module: str
) -> None:
    entered, closed, cancelled, release = (asyncio.Event() for _ in range(4))
    launches = 0

    class SlowRequest(_Session):
        async def call_tool(self, _name: str, _arguments: dict[str, object]) -> CallToolResult:
            entered.set()
            try:
                await asyncio.Event().wait()
            except asyncio.CancelledError:
                cancelled.set()
                await release.wait()
                raise

    @asynccontextmanager
    async def launch(_spec: McpCommandSpec, _stop: asyncio.Event, _closing: asyncio.Event) -> AsyncIterator[_Session]:
        nonlocal launches
        launches += 1
        if launches > 1:
            yield _Session()
            return
        try:
            yield SlowRequest()
        finally:
            closed.set()

    monkeypatch.setattr(upstream, "_REQUEST_CANCEL_SECONDS", 0.01)
    monkeypatch.setattr(f"bench_panel.{module}.open_upstream", launch)
    config = PanelConfig(workspace=tmp_path, mcp_cmd="simulated-hardware", analysis_cmd="simulated-analysis")
    bridge = _make_bridge(config, channel)
    async with asyncio.timeout(2):
        try:
            await bridge.start()
            call = asyncio.create_task(bridge.call_tool("fixture"))
            await entered.wait()
            await bridge.stop()
            assert closed.is_set() and cancelled.is_set() and not call.done()

            refused = await bridge.try_reconnect()
            assert not refused["connected"] and launches == 1
            assert "still closing" in (refused.get("bridge_error") or refused["error"])
            assert not call.done(), "reconnect interrupted the request's cancellation cleanup"

            release.set()
            with pytest.raises(asyncio.CancelledError):
                await call
            assert (await bridge.try_reconnect())["connected"] and launches == 2
        finally:
            release.set()
            await bridge.stop()


@pytest.mark.parametrize(("channel", "module"), [("hardware", "bridge"), ("analysis", "analysis_bridge")])
async def test_reconnect_uses_current_request_state_after_runner_join(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, channel: str, module: str
) -> None:
    entered, release, request_finished = (asyncio.Event() for _ in range(3))
    stops: list[asyncio.Event] = []

    class DrainingRequest(_Session):
        async def call_tool(self, _name: str, _arguments: dict[str, object]) -> CallToolResult:
            entered.set()
            try:
                await asyncio.Event().wait()
            finally:
                await release.wait()
                request_finished.set()
            raise AssertionError("expected cancellation")

    @asynccontextmanager
    async def launch(_spec: McpCommandSpec, stop: asyncio.Event, closing: asyncio.Event) -> AsyncIterator[_Session]:
        stops.append(stop)
        if len(stops) != 1:
            yield _Session()
            return
        try:
            yield DrainingRequest()
        finally:
            closing.set()
            await request_finished.wait()

    original_cancel = upstream.UpstreamRequests.cancel_all

    async def cancel_all(requests: upstream.UpstreamRequests) -> None:
        await original_cancel(requests)
        if entered.is_set() and not release.is_set():
            assert not requests.drained
            release.set()

    monkeypatch.setattr(upstream, "_REQUEST_CANCEL_SECONDS", 0.01)
    monkeypatch.setattr(upstream.UpstreamRequests, "cancel_all", cancel_all)
    monkeypatch.setattr(f"bench_panel.{module}.open_upstream", launch)
    config = PanelConfig(workspace=tmp_path, mcp_cmd="simulated-hardware", analysis_cmd="simulated-analysis")
    bridge = _make_bridge(config, channel)
    async with asyncio.timeout(2):
        try:
            await bridge.start()
            call = asyncio.create_task(bridge.call_tool("fixture"))
            await entered.wait()
            stops[0].set()
            status = await bridge.try_reconnect()
            assert status["connected"] and len(stops) == 2 and request_finished.is_set()
            with pytest.raises(asyncio.CancelledError):
                await call
        finally:
            release.set()
            await bridge.stop()


async def test_reconnect_reaps_runner_that_failed_during_disconnect_reporting(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    runners: list[tuple[asyncio.Event, asyncio.Task[None]]] = []
    fail_status = False

    @asynccontextmanager
    async def launch(_spec: McpCommandSpec, stop: asyncio.Event, _closing: asyncio.Event) -> AsyncIterator[_Session]:
        runner = asyncio.current_task()
        assert runner is not None
        runners.append((stop, runner))
        yield _Session()

    monkeypatch.setattr("bench_panel.analysis_bridge.open_upstream", launch)
    config = PanelConfig(workspace=tmp_path, analysis_cmd="simulated-analysis")
    bridge = AnalysisBridge(config, EventHub())
    publish_status = bridge._publish_status

    def report_status() -> None:
        if fail_status:
            raise OSError("status snapshot unavailable")
        publish_status()

    monkeypatch.setattr(bridge, "_publish_status", report_status)
    async with asyncio.timeout(2):
        try:
            await bridge.start()
            stop, old_runner = runners[0]
            fail_status = True
            stop.set()
            await asyncio.wait((old_runner,))
            fail_status = False
            assert not bridge.connected
            assert (await bridge.try_reconnect())["connected"] and len(runners) == 2
            assert "runner exited with an error" in caplog.text
        finally:
            fail_status = False
            await bridge.stop()


@pytest.mark.parametrize("channel", ["hardware", "analysis"])
@pytest.mark.parametrize("stage", ["connected", "initialize", "discovery", "timeout", "discovery_cleanup_error"])
async def test_reconnect_does_not_cancel_sdk_exit(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, channel: str, stage: str,
) -> None:
    closing, release, reaped = (asyncio.Event() for _ in range(3))
    launches = 0
    first_runner: asyncio.Task | None = None

    class SdkSession(_Session):
        def __init__(self, _reader, _writer) -> None:
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *_exc) -> None:
            pass

        async def initialize(self) -> None:
            if launches != 1:
                return
            if stage == "initialize":
                raise ConnectionError("initialization failed")
            if stage == "timeout":
                await asyncio.Event().wait()

        async def list_tools(self) -> ListToolsResult:
            if launches == 1 and stage.startswith("discovery"):
                raise ValueError("catalog discovery failed")
            return await super().list_tools()

    @asynccontextmanager
    async def stdio(_params):
        nonlocal launches, first_runner
        launches += 1
        first = launches == 1
        owner = asyncio.current_task()
        if first:
            first_runner = owner
        else:
            assert reaped.is_set()
        try:
            yield None, None
        finally:
            assert asyncio.current_task() is owner
            if first:
                closing.set()
                await release.wait()
                reaped.set()
                if stage == "discovery_cleanup_error":
                    raise OSError("stdio exit failed")

    monkeypatch.setattr(upstream, "stdio_client", stdio)
    monkeypatch.setattr(upstream, "ClientSession", SdkSession)
    if stage == "timeout":
        module = "bridge" if channel == "hardware" else "analysis_bridge"
        monkeypatch.setattr(f"bench_panel.{module}.STDIO_START_TIMEOUT", 0.02)
        monkeypatch.setattr(upstream, "_RUNNER_CANCEL_SECONDS", 0.02)
    else:
        monkeypatch.setattr(upstream, "_RUNNER_GRACE_SECONDS", 0.02)
    config = PanelConfig(workspace=tmp_path, mcp_cmd="simulated-hardware", analysis_cmd="simulated-analysis")
    bridge = _make_bridge(config, channel)
    async with asyncio.timeout(2):
        try:
            await bridge.start()
            if stage == "connected":
                assert bridge.connected
                await bridge.stop()
            await closing.wait()
            assert not bridge.connected and not reaped.is_set()

            async def startup_error() -> str | None:
                if isinstance(bridge, McpBridge):
                    return (await bridge.status_snapshot())["bridge_error"]
                return bridge.error

            if stage == "timeout":
                # Without cancelling on the startup deadline, the default stop grace
                # would outlast this test while the handshake remained blocked.
                assert "Timed out starting" in (await startup_error() or "")
                assert "still closing" in (await startup_error() or "")
                monkeypatch.setattr(upstream, "_RUNNER_GRACE_SECONDS", 0.02)
            elif stage == "initialize":
                assert "MCP initialization: stdio stream closed" in (await startup_error() or "")
            elif stage.startswith("discovery"):
                assert "catalog discovery: ValueError" in (await startup_error() or "")

            if stage == "discovery_cleanup_error":
                assert first_runner is not None
                release.set()
                await first_runner
                assert "catalog discovery: ValueError" in (await startup_error() or "")
            else:
                refused = await bridge.try_reconnect()
                assert not refused["connected"] and launches == 1 and not reaped.is_set()
                assert "still closing" in (refused.get("bridge_error") or refused["error"])
                release.set()
            assert (await bridge.try_reconnect())["connected"]
            assert launches == 2 and reaped.is_set()
        finally:
            release.set()
            await bridge.stop()


@pytest.mark.parametrize("report_failure", [False, True], ids=["pending", "failed"])
async def test_hardware_disconnect_reporting_does_not_block_reaping(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture, report_failure: bool
) -> None:
    stops: list[asyncio.Event] = []
    transport_closed, reporting, cancelled = (asyncio.Event() for _ in range(3))

    @asynccontextmanager
    async def launch(_spec: McpCommandSpec, stop: asyncio.Event, closing: asyncio.Event) -> AsyncIterator[_Session]:
        stops.append(stop)
        try:
            yield _Session()
        finally:
            closing.set()
            transport_closed.set()

    monkeypatch.setattr("bench_panel.bridge.open_upstream", launch)
    config = PanelConfig(workspace=tmp_path, mcp_cmd="simulated-hardware")
    hub = EventHub()
    bridge = McpBridge(config, hub, ReadOnlyAuditTailer(tmp_path))
    snapshot = bridge.status_snapshot

    async def slow_first_snapshot():
        if not reporting.is_set():
            reporting.set()
            if report_failure:
                raise OSError("audit summary unavailable")
            try:
                await asyncio.Event().wait()
            finally:
                cancelled.set()
        return await snapshot()

    async with asyncio.timeout(2):
        queue = hub.subscribe()
        try:
            await bridge.start()
            monkeypatch.setattr(bridge, "status_snapshot", slow_first_snapshot)
            stops[0].set()
            await reporting.wait()
            await transport_closed.wait()
            assert (await bridge.try_reconnect())["connected"] and len(stops) == 2
            if report_failure:
                assert "Failed to publish hardware disconnect status" in caplog.text
            else:
                assert cancelled.is_set()
        finally:
            hub.unsubscribe(queue)
            await bridge.stop()


def test_cli_preserves_paths_without_lexical_normalization(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)
    config = parse_config(["--workspace", "alias/../workspace", "--devices", "alias/../devices.yaml"])
    assert config.workspace == tmp_path / "alias/../workspace"
    assert config.devices == tmp_path / "alias/../devices.yaml"


def test_child_commands_keep_panel_auth_and_hardware_policy_separate(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("BENCH_PANEL_AUTH_TOKEN", "panel-only")
    monkeypatch.setenv("HWBENCH_RAM_START", "0x20000000")
    config = PanelConfig(
        workspace=tmp_path,
        mcp_cmd="simulated-hardware",
        analysis_cmd="simulated-analysis",
        extra_env={"BENCH_PANEL_AUTH_TOKEN": "also-panel-only"},
    )
    hardware = config.resolve_mcp_command()
    analysis = config.resolve_analysis_command()
    assert hardware is not None and analysis is not None
    assert "BENCH_PANEL_AUTH_TOKEN" not in hardware.env
    assert "BENCH_PANEL_AUTH_TOKEN" not in analysis.env
    assert hardware.env["HWBENCH_RAM_START"] == "0x20000000"
    assert "HWBENCH_RAM_START" not in analysis.env
    assert analysis.env["HWBENCH_WORKSPACE"] == str(tmp_path)


@pytest.mark.parametrize(("provider", "project", "executable"), [
    ("mcp", "FastMCP", "waveshare-bench-mcp"),
    ("analysis", "analysis-mcp", "bench-analysis-mcp"),
])
def test_cli_provider_selection_overrides_the_environment_pair(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, provider: str, project: str, executable: str,
) -> None:
    env_prefix = f"BENCH_PANEL_{provider.upper()}"
    monkeypatch.setenv(f"{env_prefix}_CMD", "env-command --env-option")
    monkeypatch.setenv(f"{env_prefix}_DIR", str(tmp_path / "env-checkout"))
    checkout = tmp_path / "cli-checkout"
    binary = checkout / project / ".venv" / "bin" / executable
    binary.parent.mkdir(parents=True)
    binary.write_text("#!/bin/sh\n", encoding="utf-8")
    binary.chmod(0o700)
    resolve = f"resolve_{provider}_command"

    directory_only = getattr(parse_config([f"--{provider}-dir", str(checkout)]), resolve)()
    assert directory_only.command == str(binary)
    assert directory_only.cwd == binary.parents[2]

    command = [f"--{provider}-cmd", 'cli-command --option "two words"']
    command_only = getattr(parse_config(command), resolve)()
    assert command_only.command == "cli-command" and command_only.cwd is None
    assert command_only.args[:2] == ("--option", "two words")

    both = getattr(parse_config([*command, f"--{provider}-dir", str(checkout)]), resolve)()
    assert both.command == "cli-command" and both.cwd == checkout
    from_env = getattr(parse_config([]), resolve)()
    assert from_env.command == "env-command" and from_env.cwd == tmp_path / "env-checkout"


@pytest.mark.parametrize(("provider", "executable"), [
    ("mcp", "waveshare-bench-mcp"),
    ("analysis", "bench-analysis-mcp"),
])
def test_explicit_provider_checkout_cannot_fall_back_to_path(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, provider: str, executable: str,
) -> None:
    wrong = tmp_path / executable
    wrong.write_text("#!/bin/sh\n", encoding="utf-8")
    wrong.chmod(0o700)
    monkeypatch.setenv("PATH", str(tmp_path))
    cfg = parse_config([f"--{provider}-dir", str(tmp_path / "missing")])
    assert getattr(cfg, f"resolve_{provider}_command")() is None


def test_cold_checkout_uv_runs_its_local_entrypoint(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    path_bin = tmp_path / "bin"
    path_bin.mkdir()
    wrong = path_bin / "waveshare-bench-mcp"
    wrong.write_text("#!/bin/sh\nexit 99\n", encoding="utf-8")
    wrong.chmod(0o700)
    uv = path_bin / "uv"
    uv.write_text(
        '#!/bin/sh\nset -eu\n'
        '[ "$1 $2 $3" = "run --locked --directory" ] && [ "$PWD" = "$4" ] || exit 1\n'
        'entry="$UV_PROJECT_ENVIRONMENT/bin/waveshare-bench-mcp"\n'
        'mkdir -p "${entry%/*}"\n'
        'printf \'#!/bin/sh\\nprintf "%%s\\\\n" "$@"\\n\' > "$entry"\n'
        'chmod 700 "$entry"\n'
        'shift 4\nexec "$@"\n',
        encoding="utf-8",
    )
    uv.chmod(0o700)
    checkout = tmp_path / "checkout"
    project = checkout / "FastMCP"
    project.mkdir(parents=True)
    (checkout / "pyproject.toml").touch()
    (project / "pyproject.toml").touch()
    monkeypatch.setenv("PATH", f"{path_bin}{os.pathsep}{os.defpath}")
    monkeypatch.setenv("UV_PROJECT_ENVIRONMENT", str(tmp_path / "ambient-env"))
    cfg = parse_config(["--mcp-dir", str(checkout), "--workspace", str(tmp_path)])
    spec = cfg.resolve_mcp_command()
    assert spec is not None
    cold = subprocess.run(
        [spec.command, *spec.args], cwd=spec.cwd, env=spec.env, capture_output=True, text=True, check=True, timeout=3,
    )
    assert cold.stdout.splitlines() == ["--workspace", str(tmp_path)]
    assert not (tmp_path / "ambient-env").exists()
    warm = cfg.resolve_mcp_command()
    assert warm is not None and warm.command == str(project / ".venv" / "bin" / wrong.name)


@pytest.mark.parametrize(("args", "env_var", "env_value", "option"), [
    (["--mcp-cmd", "unterminated '"], "BENCH_PANEL_MCP_CMD", "", "--mcp-cmd"),
    (["--analysis-cmd", "''"], "BENCH_PANEL_ANALYSIS_CMD", "", "--analysis-cmd"),
    ([], "BENCH_PANEL_ANALYSIS_CMD", "'", "--analysis-cmd"),
    (["--mcp-dir="], "BENCH_PANEL_MCP_DIR", "", "--mcp-dir"),
    ([], "BENCH_PANEL_PORT", "nonnumeric", "--port"),
    ([], "BENCH_PANEL_PORT", "65536", "--port"),
])
def test_invalid_launch_options_fail_before_startup(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
    args: list[str], env_var: str, env_value: str, option: str,
) -> None:
    for key in ("BENCH_PANEL_MCP_CMD", "BENCH_PANEL_ANALYSIS_CMD", "BENCH_PANEL_DISABLE_ANALYSIS", "BENCH_PANEL_PORT"):
        monkeypatch.delenv(key, raising=False)
    monkeypatch.setenv(env_var, env_value)
    with pytest.raises(SystemExit) as exc:
        parse_config(args)
    assert exc.value.code == 2
    assert option in capsys.readouterr().err.splitlines()[-1]


def test_cli_port_overrides_invalid_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("BENCH_PANEL_PORT", "not-a-port")
    assert parse_config(["--port=9300"]).port == 9300


@pytest.mark.parametrize(
    ("args", "overrides", "synced", "default_workspace"),
    [
        ([], {}, ["FastMCP", "analysis-mcp"], True),
        (["--disable-analysis"], {}, ["FastMCP"], True),
        (
            ["--observe-only"],
            {"BENCH_PANEL_DISABLE_ANALYSIS": " YeS ", "HWBENCH_WORKSPACE": "~/operator"},
            [],
            False,
        ),
        (["--mcp-dir", "external checkout", "--analysis-cmd=external-analysis", "--workspace=other"], {}, [], False),
        (["--help"], {}, [], False),
    ],
)
def test_launcher_prepares_only_selected_bundled_defaults(
    tmp_path: Path, args: list[str], overrides: dict[str, str], synced: list[str], *, default_workspace: bool
) -> None:
    root = tmp_path / "checkout"
    root.mkdir()
    script = root / "run-panel.sh"
    shutil.copyfile(Path(__file__).resolve().parents[3] / script.name, script)
    for companion in ("FastMCP", "analysis-mcp"):
        project = root / companion / "pyproject.toml"
        project.parent.mkdir()
        project.touch()
    panel = root / "webpanel/.venv/bin/bench-panel"
    panel.parent.mkdir(parents=True)
    panel.write_text('#!/bin/sh\nprintf "workspace:%s\\n" "${HWBENCH_WORKSPACE:-}"\n', encoding="utf-8")
    panel.chmod(0o700)
    uv = tmp_path / "uv"
    uv.write_text(
        '#!/bin/sh\n[ "$UV_PROJECT_ENVIRONMENT" = "$4/.venv" ] || exit 3\nprintf "sync:%s\\n" "${4##*/}"\n',
        encoding="utf-8",
    )
    uv.chmod(0o700)
    result = subprocess.run(
        ["bash", str(script), *args],
        cwd=tmp_path,
        env={
            "PATH": f"{tmp_path}{os.pathsep}{os.defpath}",
            "HOME": str(tmp_path),
            "UV_PROJECT_ENVIRONMENT": str(tmp_path / "ambient-env"),
            **overrides,
        },
        capture_output=True,
        text=True,
        check=True,
        timeout=3,
    )
    workspace = root / "workspace"
    reported = str(workspace) if default_workspace else overrides.get("HWBENCH_WORKSPACE", "")
    assert result.stdout.splitlines() == [*(f"sync:{item}" for item in synced), f"workspace:{reported}"]
    if default_workspace:
        assert stat.S_IMODE(workspace.stat().st_mode) == 0o700
    else:
        assert not workspace.exists()
    assert not (tmp_path / "~").exists()
    assert not (tmp_path / "operator").exists()
