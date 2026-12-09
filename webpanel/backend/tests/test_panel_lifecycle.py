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
    async def launch(spec: McpCommandSpec, _stop: asyncio.Event) -> AsyncIterator[_Session]:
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
    async def launch(_spec: McpCommandSpec, stop: asyncio.Event) -> AsyncIterator[_Session]:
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
            stops[0].set()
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
    async def launch(_spec: McpCommandSpec, _stop: asyncio.Event) -> AsyncIterator[_Session]:
        try:
            yield _Session()
        finally:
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
    async def launch(_spec: McpCommandSpec, _stop: asyncio.Event) -> AsyncIterator[_Session]:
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
    uv.write_text('#!/bin/sh\nprintf "sync:%s\\n" "${4##*/}"\n', encoding="utf-8")
    uv.chmod(0o700)
    result = subprocess.run(
        ["bash", str(script), *args],
        cwd=tmp_path,
        env={"PATH": f"{tmp_path}{os.pathsep}{os.defpath}", "HOME": str(tmp_path), **overrides},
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
