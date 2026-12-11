from __future__ import annotations

import asyncio
import json
import sys
from contextlib import closing
from dataclasses import replace
from pathlib import Path
from threading import Event, get_ident

import anyio
import pytest
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client
from mcp.shared.memory import create_client_server_memory_streams, create_connected_server_and_client_session

from waveshare_bench_mcp import server
from waveshare_bench_mcp.audit import AuditLog
from waveshare_bench_mcp.errors import StartupError
from waveshare_bench_mcp.models import ToolsAvailable, ToolsDetail

from .conftest import all_caps_policy, make_settings
from .test_write_gating import READ_TOOLS, WRITE_TOOLS


async def _session(env_extra: dict[str, str], tmp_path: Path, *argv: str):
    env = {
        "HWBENCH_WORKSPACE": str(tmp_path / "workspace"),
        **env_extra,
    }
    return stdio_client(
        StdioServerParameters(
            command=sys.executable,
            args=["-m", "waveshare_bench_mcp", *argv],
            env=env,
        )
    )


@pytest.mark.asyncio
async def test_stdio_read_only_and_write_matrix(tmp_path) -> None:
    async with await _session({}, tmp_path) as (read, write):
        async with ClientSession(read, write) as session:
            await session.initialize()
            tools = await session.list_tools()
            assert {tool.name for tool in tools.tools} == READ_TOOLS
            denied = await session.call_tool("dump_spi_flash_verified", {"output_filename": "x.bin"})
            assert denied.isError
            assert "Unknown tool" in denied.content[0].text
            result = await session.call_tool("list_hardware", {})
            payload = json.loads(result.content[0].text)
            assert payload["writes_enabled"] is False

    async with await _session(
        {"HWBENCH_ALLOW_WRITES": "1", "HWBENCH_WRITE_CAPABILITIES": "all"}, tmp_path
    ) as (read, write):
        async with ClientSession(read, write) as session:
            await session.initialize()
            tools = await session.list_tools()
            assert {tool.name for tool in tools.tools} == READ_TOOLS | WRITE_TOOLS
            result = await session.call_tool("list_hardware", {})
            payload = json.loads(result.content[0].text)
            assert payload["writes_enabled"] is True
            assert "spi_program" in payload["write_capabilities"]
            assert "spi_acquire" in payload["write_capabilities"]

    async with await _session({"HWBENCH_ALLOW_WRITES": "1"}, tmp_path) as (read, write):
        async with ClientSession(read, write) as session:
            await session.initialize()
            tools = await session.list_tools()
            assert {tool.name for tool in tools.tools} == READ_TOOLS
            result = await session.call_tool("list_hardware", {})
            payload = json.loads(result.content[0].text)
            assert payload["writes_enabled"] is True
            assert payload["write_capabilities"] == []

    async with await _session(
        {"HWBENCH_ALLOW_WRITES": "1", "HWBENCH_WRITE_CAPABILITIES": "spi_acquire"}, tmp_path
    ) as (read, write):
        async with ClientSession(read, write) as session:
            await session.initialize()
            tools = await session.list_tools()
            assert {tool.name for tool in tools.tools} == READ_TOOLS | {"dump_spi_flash_verified"}


@pytest.mark.parametrize(("flag", "env_value", "extra_tools"), [
    ("--allow-writes", "0", {"write_serial", "modbus_rtu_poll"}),
    ("--no-allow-writes", "1", set()),
])
async def test_stdio_cli_write_toggle_overrides_environment(tmp_path, flag, env_value, extra_tools) -> None:
    env = {"HWBENCH_ALLOW_WRITES": env_value, "HWBENCH_WRITE_CAPABILITIES": "serial_tx"}
    async with await _session(env, tmp_path, flag) as (read, write):
        async with ClientSession(read, write) as session:
            await session.initialize()
            tools = await session.list_tools()
            assert {tool.name for tool in tools.tools} == READ_TOOLS | extra_tools


async def test_memory_transport_owns_audit_lease(tmp_path, monkeypatch) -> None:
    monkeypatch.setattr(server.BenchContext, "inventory", lambda self: [])
    monkeypatch.setattr(server, "tool_inventory", lambda: (ToolsAvailable(), ToolsDetail()))
    settings = make_settings(tmp_path, all_caps_policy())
    app = server.build_server(settings)
    assert {tool.name for tool in await app.list_tools()} == READ_TOOLS | WRITE_TOOLS
    assert not settings.audit_dir.exists()

    probe = AuditLog(settings)
    try:
        # Schema construction must work even if another owner holds the ledger.
        other = server.build_server(settings)
    finally:
        probe.close()

    async with create_connected_server_and_client_session(app) as session:
        for contender, message in (
            (app, "already has an active transport"),
            (other, "another bench process holds the audit log"),
        ):
            with pytest.raises(ExceptionGroup) as error:
                async with create_connected_server_and_client_session(contender):
                    pytest.fail("a second transport served while the audit was leased")
            assert error.group_contains(StartupError, match=message)

        inventory = await session.call_tool("list_hardware", {})
        assert not inventory.isError
        payload = json.loads(inventory.content[0].text)
        assert payload["write_audit_latched"] is False
        assert "serial_tx" in payload["effective_write_capabilities"]

    # Both the same app and the rejected independent app can start again.
    for restarted in (other, app):
        async with create_connected_server_and_client_session(restarted) as session:
            tools = await session.list_tools()
            assert {tool.name for tool in tools.tools} == READ_TOOLS | WRITE_TOOLS
    AuditLog(settings).close()


@pytest.mark.parametrize("initially_pending", [False, True])
async def test_memory_transport_does_not_repeat_startup_clearance(tmp_path, monkeypatch, initially_pending) -> None:
    monkeypatch.setattr(server.BenchContext, "inventory", lambda self: [])
    monkeypatch.setattr(server, "tool_inventory", lambda: (ToolsAvailable(), ToolsDetail()))
    settings = make_settings(tmp_path, all_caps_policy())
    args = {"tool": "fixture", "capability": "serial_tx", "target": {}, "invocations": [], "input_sha256": None}
    if initially_pending:
        with closing(AuditLog(settings)) as prior:
            prior.started(**args)
    app = server.build_server(replace(settings, resolve_indeterminate=True))
    async with create_connected_server_and_client_session(app) as session:
        inventory = json.loads((await session.call_tool("list_hardware", {})).content[0].text)
        assert not inventory["write_audit_latched"] and "serial_tx" in inventory["effective_write_capabilities"]

    with closing(AuditLog(settings)) as other:
        active_id = other.started(**args)
        marker = other.directory / f".write_audit.outstanding.{active_id}"
        history = other.path.read_bytes()

    async with create_connected_server_and_client_session(app) as session:
        inventory = json.loads((await session.call_tool("list_hardware", {})).content[0].text)
        assert inventory["write_audit_latched"] and not inventory["effective_writes_enabled"]
        assert marker.exists()
        assert (settings.audit_dir / "write_audit.jsonl").read_bytes() == history


async def test_memory_transport_cancellation_joins_audit_replay(settings, monkeypatch) -> None:
    app = server.build_server(settings)
    other = server.build_server(settings)
    seed = AuditLog(settings)
    try:
        seed.deny(tool="write_serial", capability="serial_tx", reason="disabled")
    finally:
        seed.close()

    loop = asyncio.get_running_loop()
    loop_thread = get_ident()
    replay_entered = asyncio.Event()
    resume_replay = Event()
    replay = AuditLog._replay

    def pause_replay(audit, fd):
        loop.call_soon_threadsafe(replay_entered.set)
        assert get_ident() != loop_thread, "audit replay ran on the event-loop thread"
        assert resume_replay.wait(timeout=10), "test did not release audit replay"
        return replay(audit, fd)

    monkeypatch.setattr(AuditLog, "_replay", pause_replay)
    # Run the same low-level server as the session helper, but retain the
    # actual startup task so cancellation is native rather than scope-based.
    low_level = app._mcp_server
    async with create_client_server_memory_streams() as (_, (read, write)):
        startup = asyncio.create_task(low_level.run(read, write, low_level.create_initialization_options()))
        try:
            with anyio.fail_after(5):
                await replay_entered.wait()
                if startup.done():
                    startup.result()
                assert startup.cancel("cancel during audit replay")
                await anyio.wait_all_tasks_blocked()
                assert not startup.done()

                # The event loop can serve unrelated startup work, but
                # neither the app transport nor its workspace can be reused.
                for contender, message in (
                    (app, "already has an active transport"),
                    (other, "another bench process holds the audit log"),
                ):
                    with pytest.raises(ExceptionGroup) as error:
                        async with create_connected_server_and_client_session(contender):
                            pytest.fail("a second transport served during cancelled audit replay")
                    assert error.group_contains(StartupError, match=message)
                assert not startup.done()
        finally:
            resume_replay.set()
            if not startup.cancelling():
                startup.cancel()
            with anyio.fail_after(5):
                (result,) = await asyncio.gather(startup, return_exceptions=True)

    assert isinstance(result, asyncio.CancelledError), result
    with anyio.fail_after(5):
        async with create_connected_server_and_client_session(app) as session:
            assert {tool.name for tool in (await session.list_tools()).tools} == READ_TOOLS


async def test_memory_transport_releases_audit_lease_on_error(settings) -> None:
    app = server.build_server(settings)
    with pytest.raises(ExceptionGroup) as error:
        async with create_connected_server_and_client_session(app):
            raise RuntimeError("client session interrupted")
    assert error.group_contains(RuntimeError, match="client session interrupted")
    AuditLog(settings).close()


async def test_memory_transport_leaves_injected_audit_open(read_only_context) -> None:
    app = server.build_server(context=read_only_context)
    async with create_connected_server_and_client_session(app) as session:
        tools = await session.list_tools()
        assert {tool.name for tool in tools.tools} == READ_TOOLS
    read_only_context.audit.require_admission()
