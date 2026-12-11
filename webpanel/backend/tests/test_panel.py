"""Regression tests for the hybrid Hardware Bench Web Panel backend."""

from __future__ import annotations

import asyncio
import errno
import hashlib
import json
import os
import shlex
import socket
import subprocess
import sys
import threading
from concurrent.futures import Future, ThreadPoolExecutor
from contextlib import asynccontextmanager, contextmanager
from dataclasses import dataclass
from io import BytesIO
from pathlib import Path
from typing import Any

import httpx
import pytest
from fastapi import HTTPException
from fastapi.testclient import TestClient
from mcp import ClientSession
from mcp.client.streamable_http import streamable_http_client
from mcp.shared.exceptions import McpError
from mcp.types import (
    CONNECTION_CLOSED,
    Annotations,
    BlobResourceContents,
    CallToolResult,
    EmbeddedResource,
    ErrorData,
    Icon,
    ImageContent,
    ListToolsResult,
    PaginatedRequestParams,
    ReadResourceResult,
    ResourceLink,
    TextContent,
    TextResourceContents,
    Tool,
    ToolAnnotations,
    ToolExecution,
)
from pydantic import AnyUrl
from starlette.requests import Request
from starlette.types import Message, Receive, Scope, Send
from uvicorn import Config

from bench_panel import audit_tail, events, mcp_proxy, upstream, workspace
from bench_panel.__main__ import _PanelServer
from bench_panel.analysis_bridge import AnalysisBridge
from bench_panel.app import create_app
from bench_panel.audit_tail import ReadOnlyAuditTailer
from bench_panel.bridge import McpBridge, parse_bench_error_text, watch_workspace_loop
from bench_panel.config import PanelConfig, parse_config
from bench_panel.events import EventHub, bound_payload, extract_artifact_paths, safe_json_dumps
from bench_panel.wire_json import decode_wire_json
from bench_panel.workspace import (
    FileReadCancelled,
    WorkspaceAccessError,
    extract_strings,
    list_artifacts,
    read_can_log,
    read_hex_slice,
    save_uploaded_stream,
)

MCP_INITIALIZE_PARAMS = {
    "protocolVersion": "2025-11-25",
    "capabilities": {},
    "clientInfo": {"name": "panel-test", "version": "1.0"},
}


SAMPLE_DBC = """VERSION ""

NS_ :

BS_:

BU_: ECU

BO_ 291 EngineData: 4 ECU
 SG_ RPM : 0|16@1+ (1,0) [0|10000] "rpm" Vector__XXX
 SG_ Temp : 16|8@1+ (1,-40) [-40|215] "C" Vector__XXX
"""


@dataclass
class _FakeResource:
    uri: str
    name: str
    description: str = ""
    mimeType: str | None = "application/json"


@dataclass
class _FakeResourcesResp:
    resources: list[_FakeResource]
    nextCursor: str | None = None


class FakeMcpSession:
    """In-process fake MCP ClientSession for fast deterministic API & proxy testing."""

    def __init__(self, workspace: Path) -> None:
        self.workspace = workspace
        self.calls: list[tuple[str, dict[str, Any]]] = []
        self.tools = [
            Tool(
                name="list_hardware", description="List bench hardware",
                inputSchema={"type": "object", "properties": {}},
            ),
            Tool(name="capture_serial", description="Capture UART", inputSchema={"type": "object", "properties": {}}),
            Tool(name="probe_spi_flash", description="Probe SPI", inputSchema={"type": "object", "properties": {}}),
            Tool(name="write_serial", description="Write UART", inputSchema={"type": "object", "properties": {}}),
        ]
        self.resources = [
            _FakeResource("bench://config", "bench_config", "Live bench configuration", "application/json"),
        ]

    async def initialize(self) -> None:
        pass

    async def list_tools(self) -> ListToolsResult:
        return ListToolsResult(tools=self.tools)

    async def list_resources(self) -> _FakeResourcesResp:
        return _FakeResourcesResp(self.resources)

    async def read_resource(self, uri: AnyUrl) -> ReadResourceResult:
        if str(uri) != "bench://config":
            raise RuntimeError(f"Unknown resource: {uri}")
        payload = {"workspace_dir": str(self.workspace), "write_policy": {"writes_enabled": True}}
        return ReadResourceResult(contents=[
            TextResourceContents(uri=uri, text=json.dumps(payload), mimeType="application/json"),
        ])

    async def call_tool(self, name: str, arguments: dict[str, Any]) -> CallToolResult:
        self.calls.append((name, arguments))
        if name == "list_hardware":
            inv = {
                "devices": [
                    {
                        "alias": "ch347_spi",
                        "description": "CH347 M1",
                        "vid": "0x1a86",
                        "pid": "0x55db",
                        "device_class": "ch347",
                        "serial_port": None,
                        "bus_type": "usb",
                        "status": "ready",
                        "mode": "M1",
                        "uart_available": True,
                        "spi_available": True,
                        "jtag_available": False,
                        "min_baudrate": None,
                        "max_baudrate": None,
                        "usb_location": "1-2.1",
                    }
                ],
                "tools_available": {"flashrom": True, "openocd": True},
                "tools_detail": {
                    "flashrom_version": "flashrom 1.8.0",
                    "flashrom_ch347_spi": True,
                    "flashrom_installed": True,
                    "openocd_version": "OpenOCD 0.12.0",
                    "openocd_ch347": True,
                    "openocd_installed": True,
                },
                "workspace_dir": str(self.workspace),
                "writes_enabled": True,
                "write_capabilities": ["serial_tx"],
                "write_audit_latched": False,
                "effective_writes_enabled": True,
                "effective_write_capabilities": ["serial_tx"],
                "allow_unconfirmed_can_tx": False,
                "resolve_indeterminate_on_startup": False,
                "write_audit_log": str(self.workspace / ".audit" / "write_audit.jsonl"),
            }
            return CallToolResult(content=[TextContent(type="text", text=json.dumps(inv))], structuredContent=inv)

        if name == "probe_spi_flash" and arguments.get("spispeed") == "BAD":
            return CallToolResult(
                content=[
                    TextContent(
                        type="text",
                        text=(
                            "Error executing tool probe_spi_flash: wrong_adapter_mode: "
                            "CH347 is in M3 (0x55dd); move red DIP switch to M1 and power-cycle."
                        ),
                    )
                ],
                isError=True,
            )

        if name == "write_serial" and arguments.get("payload") == "TRIGGER_POST_TX":
            return CallToolResult(
                content=[
                    TextContent(
                        type="text",
                        text=(
                            "post_transmit_error: Host drained 16 bytes but log failed "
                            "(audit_id=11111111-2222-4333-8444-555555555555)"
                        ),
                    )
                ],
                isError=True,
            )

        data = {"echo_tool": name, "args": arguments}
        return CallToolResult(content=[TextContent(type="text", text=json.dumps(data))], structuredContent=data)


@pytest.mark.parametrize("audited", [False, True])
def test_parse_bench_error_text(audited: bool) -> None:
    audit_id = "12345678-1234-4123-8123-123456789abc"
    unrelated_id = "11111111-2222-4333-8444-555555555555"
    message = f"drained but failed opening {unrelated_id}.bin (audit_id={unrelated_id}) in the workspace"
    if audited:
        message += f" (audit_id={audit_id})"
    code, msg, aid = parse_bench_error_text(f"Error executing tool write_serial: post_transmit_error: {message}")
    assert (code, msg, aid) == ("post_transmit_error", message, audit_id if audited else None)


def test_parse_config_port_bounds_and_token_strip(tmp_path: Path) -> None:
    cfg = parse_config(["--workspace", str(tmp_path), "--port", "9000", "--auth-token", "  tok123  "])
    assert cfg.port == 9000
    assert cfg.auth_token == "tok123"
    with pytest.raises(SystemExit):
        parse_config(["--port", "0"])
    with pytest.raises(SystemExit):
        parse_config(["--port", "70000"])


def test_config_auth_token_length_limit_counts_characters(tmp_path: Path) -> None:
    token = "✓" * 512
    args = ["--workspace", str(tmp_path), "--auth-token"]
    assert parse_config([*args, token]).auth_token == token
    with pytest.raises(ValueError, match="auth_token must be at most 512 characters"):
        parse_config([*args, token + "x"])
    with pytest.raises(ValueError, match="auth_token must be at most 512 characters"):
        PanelConfig(workspace=tmp_path, auth_token=token + "x")


def test_event_payload_bounding_and_artifact_extraction() -> None:
    small, truncated = bound_payload({"baud": 115200, "preview": "BOOT OK", "bad_float": float("nan")})
    assert truncated is False
    assert small == {"baud": 115200, "preview": "BOOT OK", "bad_float": None}

    big, truncated_big = bound_payload({"blob": "A" * 20_000}, max_bytes=1024)
    assert truncated_big is True
    assert isinstance(big, dict)
    assert len(big["blob"]) < 1024

    # Control chars (\x00 -> \u0000 = 6 bytes each) must still respect JSON byte budget
    ctrl, truncated_ctrl = bound_payload({"raw": "\x00" * 1000}, max_bytes=512)
    assert truncated_ctrl is True
    assert len(safe_json_dumps(ctrl)) <= 512

    # A massive nested log string must not starve trailing sibling metadata keys
    spi_like, spi_trunc = bound_payload(
        {
            "raw_stdout_tail": "L" * 50_000,
            "voltage_warning": "Verify 3.3V vs 1.8V",
            "audit_id": "12345678-1234-4123-8123-123456789abc",
        }
    )
    assert spi_trunc is True
    assert spi_like["voltage_warning"] == "Verify 3.3V vs 1.8V"
    assert spi_like["audit_id"] == "12345678-1234-4123-8123-123456789abc"

    # A massive nested list (like listen_can decoded_preview) must not starve trailing sibling keys
    can_like, can_trunc = bound_payload(
        {
            "bitrate": 500000,
            "decoded_preview": [
                {"arbitration_id": f"0x{i:03X}", "dlc": 8, "data_hex": "11 22 33 44 55 66 77 88", "decoded": {"Sig": i}}
                for i in range(250)
            ],
            "capture_truncated": False,
            "trailing_candidate_bytes": 3,
            "preview_truncated": True,
        }
    )
    assert can_trunc is True
    assert can_like["capture_truncated"] is False
    assert can_like["trailing_candidate_bytes"] == 3
    assert can_like["preview_truncated"] is True

    # safe_json_dumps never crashes on NaN/Infinity and emits strict JSON
    strict = safe_json_dumps({"ok": True, "bad": float("inf"), "nested": [float("nan")]})
    assert json.loads(strict) == {"ok": True, "bad": None, "nested": [None]}

    # Deep recursion is safely capped
    nested: dict[str, Any] = {}
    cur = nested
    for _ in range(25):
        nxt: dict[str, Any] = {}
        cur["k"] = nxt
        cur = nxt
    bounded_nested, nested_trunc = bound_payload(nested)
    assert nested_trunc is True
    assert isinstance(bounded_nested, dict)

    paths = extract_artifact_paths(
        {
            "raw_path": "/ws/uart.bin",
            "preview_log_path": "/ws/uart.txt",
            "output_path": "/ws/uart.bin",
            "backup_path": "/ws/dumps/backup.bin",
        }
    )
    assert paths == ["/ws/uart.bin", "/ws/uart.txt", "/ws/dumps/backup.bin"]


def test_event_preview_counts_escaped_text_and_primitive_bytes_exactly() -> None:
    assert bound_payload("OK\n", 5) == ("OK", True)
    assert bound_payload("OK\n", 6) == ("OK\n", False)
    value = {
        "floats": [1.7976931348623157e308] * 30,
        "metadata": [10**180, True, None, "x\n", "🙂" * 200, "\x00" * 3000],
    }
    for budget in (4, 12, 17, 80, 512, 1024, 2000):
        preview, truncated = bound_payload(value, budget)
        assert len(safe_json_dumps(preview)) <= budget
        assert truncated
    with pytest.raises(ValueError, match="must fit null"):
        bound_payload(value, 3)


@pytest.mark.parametrize(
    "value",
    [
        'plain prefix\n\t\\"é🙂\x7f\x00 trailing text',
        ("\x00🙂é" * 9) + "ASCII tail",
        "ASCII prefix" * 4 + "\n",
        "\ud800\udc00\\🙂",
    ],
)
def test_event_preview_keeps_the_longest_prefix_that_fits(value: str) -> None:
    costs = [len(json.dumps(value[:end])) for end in range(len(value) + 1)]
    for budget in range(4, costs[-1] + 2):
        end = max(i for i, cost in enumerate(costs) if cost <= budget)
        preview, truncated = bound_payload(value, max_bytes=budget)
        assert preview == value[:end]
        assert truncated is (end < len(value))


async def test_event_preview_bounds_visible_argument_summary_and_error() -> None:
    hub = EventHub()
    request = {"query": "x" * 1_000_000, "path": "firmware.bin"}
    op = hub.start_op("extract_binary_strings", source="mcp-client", arguments=request)
    entry = await hub.finish_op(op, ok=False, error_message="\x00" * 1_000_000)
    assert "path=firmware.bin" in op.summary and len(op.summary) <= 200
    assert len(safe_json_dumps(entry.error_message)) <= 8192


@pytest.mark.parametrize("limit", ["frames", "bytes"])
def test_event_hub_ends_overflowed_stream_without_blocking_other_subscribers(
    monkeypatch: pytest.MonkeyPatch, limit: str,
) -> None:
    if limit == "frames":
        monkeypatch.setattr(events, "_MAX_SSE_PENDING_FRAMES", 2)
    else:
        size = len(events.encode_sse_frame("op_finished", {"seq": 0}))
        monkeypatch.setattr(events, "_MAX_SSE_PENDING_BYTES", 2 * size)
    hub = EventHub()
    slow = hub.subscribe()
    fast = hub.subscribe()
    for i in range(10):
        hub.publish_nowait("op_finished", {"seq": i})
        assert f'"seq":{i}'.encode() in (fast.get_nowait() or b"")
        assert slow.closed is (i >= 2)
    assert slow.get_nowait() is None
    assert slow.empty()


async def test_sse_overflow_reconnect_recovers_live_audit_state(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(events, "_MAX_SSE_PENDING_FRAMES", 2)
    monkeypatch.setattr(events, "_MAX_SSE_SUBSCRIBERS", 1)
    app = create_app(
        PanelConfig(workspace=tmp_path, observe_only=True, disable_analysis=True), enable_watcher=False
    )
    ledger = app.state.audit_tailer.ledger_path
    started = [
        app.state.events.start_op(tool, source="mcp-client").op_id
        for tool in ("list_hardware", "capture_serial")
    ]
    ledger.parent.mkdir()

    async def flood_after_status(scope: Scope, receive: Receive, send: Send) -> None:
        async def forward(message: Message) -> None:
            await send(message)
            if message["type"] != "http.response.body" or not message.get("body", b"").startswith(b"event: status\n"):
                return
            if not ledger.exists():
                ledger.write_text('{"audit_id":"11111111-1111-4111-8111-111111111111","phase":"latched"}\n')
                latched = await app.state.bridge.status_snapshot()
                app.state.events.publish_nowait("audit_append", {"summary": latched["audit_summary"]})
            for seq in range(3):
                app.state.events.publish_nowait("op_finished", {"seq": seq})

        await app(scope, receive, forward)

    async with asyncio.timeout(2), httpx.AsyncClient(
        transport=httpx.ASGITransport(app=flood_after_status), base_url="http://localhost"
    ) as client:
        snapshot_status = app.state.bridge.status_snapshot

        async def snapshot_during_burst() -> dict[str, Any]:
            snap = await snapshot_status()
            for seq in range(3):
                app.state.events.publish_nowait("op_finished", {"seq": seq})
            return snap

        with monkeypatch.context() as patch:
            patch.setattr(app.state.bridge, "status_snapshot", snapshot_during_burst)
            assert (await client.get("/api/events")).raise_for_status().content == b""

        for expected in (False, True):
            response = (await client.get("/api/events")).raise_for_status()
            (frame,) = response.text.strip().split("\n\n")
            event, data = frame.splitlines()
            assert event == "event: status"
            snap = json.loads(data.removeprefix("data: "))
            assert snap["audit_summary"]["latched"] is expected
            assert [op["op_id"] for op in snap["active_operations"]] == started[::-1]


@pytest.mark.parametrize("asgi_spec", ["2.3", "2.4"])
@pytest.mark.parametrize("stall", ["snapshot", "wire"])
async def test_sse_stall_releases_subscription_for_reconnect(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, asgi_spec: str, stall: str
) -> None:
    monkeypatch.setattr(events, "_MAX_SSE_SUBSCRIBERS", 1)
    monkeypatch.setattr(events, "_MAX_SSE_PENDING_FRAMES", 2)
    monkeypatch.setattr("bench_panel.app._SSE_STALL_SECONDS", 0.05)
    app = create_app(
        PanelConfig(workspace=tmp_path, observe_only=True, disable_analysis=True), enable_watcher=False
    )
    hub = app.state.events
    entered, released, block = asyncio.Event(), asyncio.Event(), asyncio.Event()
    status_snapshot = app.state.bridge.status_snapshot

    async def wait_forever() -> None:
        entered.set()
        try:
            await block.wait()
        finally:
            released.set()

    async def snapshot() -> dict[str, Any]:
        if not entered.is_set():
            await wait_forever()
        return await status_snapshot()

    if stall == "snapshot":
        monkeypatch.setattr(app.state.bridge, "status_snapshot", snapshot)

    scope: Scope = {
        "type": "http",
        "asgi": {"version": "3.0", "spec_version": asgi_spec},
        "scheme": "http",
        "method": "GET",
        "path": "/api/events",
        "headers": [(b"host", b"localhost")],
        "query_string": b"",
    }

    async def receive() -> Message:
        await block.wait()
        return {"type": "http.disconnect"}

    async def send(message: Message) -> None:
        if stall == "wire" and message["type"] == "http.response.body" and message.get("more_body", False):
            await wait_forever()

    async def stalled_request() -> None:
        if stall == "wire":
            # A timed-out network write cannot safely finish the response on the same connection.
            with pytest.raises(TimeoutError):
                await app(scope, receive, send)
        else:
            await app(scope, receive, send)

    async def end_recovered_stream(scope: Scope, receive: Receive, send: Send) -> None:
        async def forward(message: Message) -> None:
            await send(message)
            if message["type"] == "http.response.body" and message.get("body", b"").startswith(b"event: status\n"):
                for seq in range(3):
                    hub.publish_nowait("artifact_changed", {"seq": seq})

        await app(scope, receive, forward)

    async with asyncio.timeout(2), asyncio.TaskGroup() as group:
        first = group.create_task(stalled_request())
        await entered.wait()
        op = hub.start_op("capture_serial", source="mcp-client")
        for seq in range(3):
            hub.publish_nowait("artifact_changed", {"seq": seq})
        await first
        await released.wait()

        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=end_recovered_stream), base_url="http://localhost"
        ) as client:
            response = (await client.get("/api/events")).raise_for_status()
        event, data = response.content.strip().splitlines()
        assert event == b"event: status"
        assert [row["op_id"] for row in json.loads(data.removeprefix(b"data: "))["active_operations"]] == [op.op_id]


@pytest.mark.parametrize("asgi_spec", ["2.3", "2.4"])
async def test_sse_concurrent_admission_and_disconnect(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, asgi_spec: str
) -> None:
    monkeypatch.setattr(events, "_MAX_SSE_SUBSCRIBERS", 1)
    monkeypatch.setattr("bench_panel.app._SSE_KEEPALIVE_SECONDS", 0.01)
    app = create_app(
        PanelConfig(workspace=tmp_path, observe_only=True, disable_analysis=True), enable_watcher=False
    )

    stream_entered, allow_stream = asyncio.Event(), asyncio.Event()

    async def status_snapshot() -> dict[str, Any]:
        if not stream_entered.is_set():
            stream_entered.set()
            await allow_stream.wait()
        app.state.events.publish_nowait("artifact_changed", {"path": "new.bin"})
        return {"connected": False}

    monkeypatch.setattr(app.state.bridge, "status_snapshot", status_snapshot)

    async def request(out: asyncio.Queue[Message], disconnect: asyncio.Event) -> None:
        scope: Scope = {
            "type": "http",
            "asgi": {"version": "3.0", "spec_version": asgi_spec},
            "scheme": "http",
            "method": "GET",
            "path": "/api/events",
            "headers": [(b"host", b"localhost")],
            "query_string": b"",
        }
        first = True

        async def receive() -> Message:
            nonlocal first
            if first:
                first = False
                return {"type": "http.request", "body": b"", "more_body": False}
            await disconnect.wait()
            return {"type": "http.disconnect"}

        async def send(message: Message) -> None:
            if message.get("body") == b": keepalive\n\n":
                # A disconnected idle stream must not wait on the next wire write.
                monkeypatch.setattr("bench_panel.app._SSE_KEEPALIVE_SECONDS", 15)
            out.put_nowait(message)

        await app(scope, receive, send)

    async with asyncio.timeout(2), asyncio.TaskGroup() as group:
        admitted: asyncio.Queue[Message] = asyncio.Queue()
        disconnect = asyncio.Event()
        first_request = group.create_task(request(admitted, disconnect))
        await stream_entered.wait()

        rejected: asyncio.Queue[Message] = asyncio.Queue()
        group.create_task(request(rejected, asyncio.Event()))
        assert (await rejected.get())["status"] == 429
        assert json.loads((await rejected.get())["body"]) == {"detail": "Too many concurrent SSE streams"}

        allow_stream.set()
        assert (await admitted.get())["status"] == 200
        assert (await admitted.get())["body"].startswith(b"event: status\n")
        assert (await admitted.get())["body"] == b'event: artifact_changed\ndata: {"path":"new.bin"}\n\n'
        assert (await admitted.get())["body"] == b": keepalive\n\n"
        disconnect.set()
        await first_request

        next_output: asyncio.Queue[Message] = asyncio.Queue()
        next_disconnect = asyncio.Event()
        group.create_task(request(next_output, next_disconnect))
        assert (await next_output.get())["status"] == 200
        next_disconnect.set()


async def test_sse_initial_read_is_owned_across_disconnect_and_shutdown(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(events, "_MAX_SSE_SUBSCRIBERS", 1)
    entered, lifespan_ready, shutdown = (asyncio.Event() for _ in range(3))
    release = threading.Event()
    loop = asyncio.get_running_loop()
    app = create_app(
        PanelConfig(workspace=tmp_path, observe_only=True, disable_analysis=True), enable_watcher=False,
    )
    tailer = app.state.audit_tailer
    read_summary = tailer.summary
    reads = []

    def paused_summary():
        reads.append(1)
        loop.call_soon_threadsafe(entered.set)
        assert release.wait(3)
        return read_summary()

    monkeypatch.setattr(tailer, "summary", paused_summary)
    scope: Scope = {
        "type": "http", "asgi": {"version": "3.0", "spec_version": "2.4"},
        "method": "GET", "scheme": "http", "path": "/api/events",
        "headers": [(b"host", b"localhost")], "query_string": b"",
    }

    async def run_lifespan():
        async with app.router.lifespan_context(app):
            lifespan_ready.set()
            await shutdown.wait()

    async def request(disconnect: asyncio.Event, messages: asyncio.Queue[Message]) -> None:
        async def receive() -> Message:
            await disconnect.wait()
            return {"type": "http.disconnect"}

        async def send(message: Message) -> None:
            messages.put_nowait(message)

        await app(scope, receive, send)

    async with asyncio.timeout(2), asyncio.TaskGroup() as group:
        lifespan = group.create_task(run_lifespan())
        try:
            await lifespan_ready.wait()
            for _ in range(3):
                output: asyncio.Queue[Message] = asyncio.Queue()
                disconnected = asyncio.Event()
                stream = group.create_task(request(disconnected, output))
                assert (await output.get())["status"] == 200
                await entered.wait()
                disconnected.set()
                await stream
            current: asyncio.Queue[Message] = asyncio.Queue()
            live = group.create_task(request(asyncio.Event(), current))
            assert (await current.get())["status"] == 200
            app.state.begin_shutdown()
            await live
            shutdown.set()
            await asyncio.sleep(0)
            assert not lifespan.done()
            assert reads == [1]
        finally:
            release.set()
            shutdown.set()


async def test_server_shutdown_drains_sse_and_approvals_without_cancelling_forwarded_work(tmp_path: Path) -> None:
    entered, release = asyncio.Event(), asyncio.Event()

    class SlowHardware(FakeMcpSession):
        async def call_tool(self, name: str, arguments: dict[str, Any]) -> CallToolResult:
            if name == "capture_serial":
                entered.set()
                await release.wait()
            return await super().call_tool(name, arguments)

    session = SlowHardware(tmp_path)
    app = create_app(
        PanelConfig(workspace=tmp_path, disable_analysis=True, copilot_gate=True),
        session_override=session,
        enable_watcher=False,
    )
    init = {"jsonrpc": "2.0", "id": "init", "method": "initialize", "params": MCP_INITIALIZE_PARAMS}

    def call(tool: str, req_id: int) -> dict[str, Any]:
        return {"jsonrpc": "2.0", "id": req_id, "method": "tools/call", "params": {"name": tool}}

    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        base_url = f"http://127.0.0.1:{listener.getsockname()[1]}"
        server = _PanelServer(Config(app, log_level="critical"), app.state.begin_shutdown)
        async with asyncio.timeout(5), asyncio.TaskGroup() as group:
            serving = group.create_task(server.serve(sockets=[listener]))
            try:
                while not server.started:
                    await asyncio.sleep(0.005)
                async with httpx.AsyncClient(base_url=base_url, trust_env=False) as client:
                    initialized = (await client.post("/mcp", json=init)).raise_for_status()
                    headers = {"Mcp-Session-Id": initialized.headers["mcp-session-id"]}
                    async with client.stream("GET", "/api/events") as response:
                        lines = response.raise_for_status().aiter_lines()
                        assert await anext(lines) == "event: status"

                        forwarded = group.create_task(
                            client.post("/mcp", json=call("capture_serial", 1), headers=headers)
                        )
                        await entered.wait()
                        approval = group.create_task(client.post("/mcp", json=call("write_serial", 2), headers=headers))
                        while await anext(lines) != "event: approval_requested":
                            pass

                        server.should_exit = True
                        async for _ in lines:
                            pass
                        denied = (await approval).raise_for_status().json()["result"]
                        assert denied["isError"] and "approval_cancelled" in denied["content"][0]["text"]
                        assert not serving.done() and not forwarded.done()
                        release.set()
                        result = (await forwarded).raise_for_status().json()["result"]
                        assert not result.get("isError")
                await serving
            finally:
                release.set()
                server.should_exit = True
    assert all(name != "write_serial" for name, _ in session.calls)


async def test_shutdown_denies_late_sse_and_late_gated_request_body(tmp_path: Path) -> None:
    body_waiting, release = asyncio.Event(), asyncio.Event()
    session = FakeMcpSession(tmp_path)
    app = create_app(
        PanelConfig(workspace=tmp_path, disable_analysis=True, copilot_gate=True),
        session_override=session,
        enable_watcher=False,
    )
    init = {"jsonrpc": "2.0", "id": "init", "method": "initialize", "params": MCP_INITIALIZE_PARAMS}
    call = {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "write_serial"}}

    async def delayed_body():
        body_waiting.set()
        await release.wait()
        yield json.dumps(call).encode()

    async with (
        asyncio.timeout(2),
        app.router.lifespan_context(app),
        httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://localhost") as client,
        asyncio.TaskGroup() as group,
    ):
        init_response = (await client.post("/mcp", json=init)).raise_for_status()
        headers = {"Mcp-Session-Id": init_response.headers["mcp-session-id"]}
        waiter = group.create_task(client.post("/mcp", content=delayed_body(), headers=headers))
        await body_waiting.wait()
        app.state.begin_shutdown()
        assert (await client.get("/api/events")).status_code == 503
        release.set()
        result = (await waiter).raise_for_status().json()["result"]
        assert result["isError"] and "approval_cancelled" in result["content"][0]["text"]
        assert (await client.get("/api/approvals")).json()["pending"] == []
    assert all(name != "write_serial" for name, _ in session.calls)


def test_extract_strings_chunk_boundary_and_long_run(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    ws.mkdir(mode=0o700)
    # Place a string across the actual 256 KiB read boundary.
    prefix = b"\x00" * (256 * 1024 - 6)
    straddle = b"BOUNDARY_TOKEN_OK"
    long_run = b"X" * 320 + b"LATE_NEEDLE"
    blob = prefix + straddle + b"\x00\x00" + long_run + b"\x00"
    (ws / "flash.bin").write_bytes(blob)

    res1 = extract_strings(ws, "flash.bin", min_len=5, query="boundary_token")
    assert len(res1["matches"]) == 1
    assert res1["matches"][0]["offset"] == len(prefix)
    assert res1["matches"][0]["text"] == "BOUNDARY_TOKEN_OK"

    res2 = extract_strings(ws, "flash.bin", min_len=5, query="late_needle")
    assert len(res2["matches"]) == 1
    assert res2["matches"][0]["offset"] == len(prefix) + len(straddle) + 2
    assert len(res2["matches"][0]["text"]) == 256

    # Non-ASCII needle short-circuits without scanning
    res3 = extract_strings(ws, "flash.bin", min_len=5, query="café")
    assert res3["matches"] == []
    assert res3["scanned_bytes"] == 0


def test_extract_strings_multichunk_filter_and_scan_cap(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    size = 256 * 1024
    data = b"\x00" + b"A" * (size - 6) + b"CROSS_BOUNDARY" + b"B" * size + b"LATE_NEEDLE\xffNEXT"
    (tmp_path / "long.bin").write_bytes(data)

    assert extract_strings(tmp_path, "long.bin")["matches"] == [
        {"offset": 1, "text": "A" * 256},
        {"offset": len(data) - 4, "text": "NEXT"},
    ]
    for query in ("cross_boundary", "late_needle", "b"):
        res = extract_strings(tmp_path, "long.bin", query=query, limit=1)
        assert res["matches"] == [{"offset": 1, "text": "A" * 256}]
        assert res["truncated"] is False
    assert extract_strings(tmp_path, "long.bin", query="needlenext")["matches"] == []

    cap = 2 * size
    monkeypatch.setattr(workspace, "MAX_STRINGS_SCAN_BYTES", cap)
    res = extract_strings(tmp_path, "long.bin")
    assert res["matches"] == [{"offset": 1, "text": "A" * 256}]
    assert res["truncated"] is True
    assert res["scanned_bytes"] == cap


def test_extract_strings_reports_unscanned_bytes_when_query_exceeds_cap(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(workspace, "MAX_STRINGS_SCAN_BYTES", 4)
    (tmp_path / "long.bin").write_bytes(b"\x00" * 4 + b"MATCH")
    result = extract_strings(tmp_path, "long.bin", query="match")
    assert result["matches"] == []
    assert result["scanned_bytes"] == 0
    assert result["truncated"] is True


def test_extract_strings_searches_only_maximal_runs_at_threshold(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(workspace, "_STRINGS_CHUNK_BYTES", 127)
    short = b"A" * 63 + b"\x00"
    path = tmp_path / "threshold.bin"
    path.write_bytes(short * 30 + b"B" * 64 + b"\x00" + short)
    result = extract_strings(tmp_path, path.name, min_len=64, limit=1)
    assert result["matches"] == [{"offset": len(short) * 30, "text": "B" * 64}]
    assert result["truncated"] is False


def test_extract_strings_filtered_search_skips_dense_short_hits(tmp_path: Path) -> None:
    noise = b"X\0" * 8192
    first, second = b"X-ray box", b"next-token"
    path = tmp_path / "dense.bin"
    path.write_bytes(noise + first + b"\0" + noise + second)

    result = extract_strings(tmp_path, path.name, min_len=8, query="x", limit=2)
    assert result["matches"] == [
        {"offset": len(noise), "text": first.decode("ascii")},
        {"offset": 2 * len(noise) + len(first) + 1, "text": second.decode("ascii")},
    ]
    assert result["truncated"] is False


def _dump_receipt(path: Path, payload: bytes, *, chip_name: str = "SST25VF016B") -> dict[str, Any]:
    return {
        "tool": "dump_spi_flash_verified",
        "path": str(path.absolute()),
        "size_bytes": len(payload),
        "sha256": hashlib.sha256(payload).hexdigest(),
        "chip_name": chip_name,
    }


def test_workspace_safety_hex_strings_and_can_dbc(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    ws.mkdir(mode=0o700)
    dumps = ws / "dumps"
    dumps.mkdir(mode=0o700)
    audit = ws / ".audit"
    audit.mkdir(mode=0o700)
    (audit / "write_audit.jsonl").write_text("{}\n", encoding="utf-8")

    # Verified SPI dump + sidecar
    payload = b"\x00\x01\x02HELLO_BENCH_FIRMWARE\x00\xff\xff"
    (dumps / "chip.bin").write_bytes(payload)
    (dumps / "chip.bin.verified.json").write_text(
        json.dumps(_dump_receipt(dumps / "chip.bin", payload)),
        encoding="utf-8",
    )

    # CAN log + DBC (including duplicate std/ext ID deduplication check)
    (ws / "bus.dbc").write_text(SAMPLE_DBC, encoding="utf-8")
    can_line = {
        "ts": 1.25,
        "id": "0x123",
        "extended": False,
        "rtr": False,
        "dlc": 4,
        "data": "e8035000",
    }
    can_line_ext = {
        "ts": 1.50,
        "id": "0x00000123",
        "extended": True,
        "rtr": False,
        "dlc": 4,
        "data": "01020304",
    }
    (ws / "can_capture.jsonl").write_text(
        json.dumps(can_line) + "\n" + json.dumps(can_line_ext) + "\n",
        encoding="utf-8",
    )

    # Symlink trap
    outside = tmp_path / "secret.txt"
    outside.write_text("do-not-read", encoding="utf-8")
    os.symlink(outside, ws / "evil.bin")

    listing = list_artifacts(ws)
    assert listing["workspace_exists"] is True
    assert len(listing["verified_backups"]) == 1
    assert listing["verified_backups"][0]["chip_name"] == "SST25VF016B"
    assert "bus.dbc" in listing["dbc_files"]
    # Symlinks are skipped from artifact listing
    assert all(a["name"] != "evil.bin" for a in listing["artifacts"])

    # Hex slice
    hx = read_hex_slice(ws, "dumps/chip.bin", offset=3, length=11)
    assert bytes(hx["bytes"]) == b"HELLO_BENCH"
    assert hx["total_size"] == len(payload)

    # Strings search
    st = extract_strings(ws, "dumps/chip.bin", min_len=5, query="bench")
    assert len(st["matches"]) == 1
    assert st["matches"][0]["offset"] == 3
    assert "HELLO_BENCH_FIRMWARE" in st["matches"][0]["text"]

    # CAN log + DBC decode (0x03E8 = 1000 rpm, 0x50 = 80 -> 80 - 40 = 40 C)
    can_page = read_can_log(ws, "can_capture.jsonl", dbc_rel_path="bus.dbc")
    assert can_page["total_frames"] == 2
    assert can_page["unique_arbitration_ids"] == ["0x123", "0x00000123"]
    assert can_page["frames"][0]["timestamp"] == 1.25
    assert can_page["frames"][0]["data_hex"] == "E8 03 50 00"
    decoded = can_page["frames"][0]["decoded"]
    assert decoded is not None
    assert decoded["RPM"] == 1000
    assert decoded["Temp"] == 40
    # Extended frame with same ID must not decode against standard DBC message
    assert can_page["frames"][1]["decoded"] is None

    # Containment refusals
    with pytest.raises(WorkspaceAccessError):
        read_hex_slice(ws, "../secret.txt")
    with pytest.raises(WorkspaceAccessError):
        read_hex_slice(ws, ".audit/write_audit.jsonl")
    with pytest.raises(WorkspaceAccessError):
        read_hex_slice(ws, "evil.bin")

    # Safe exclusive 0600 upload
    saved = save_uploaded_stream(ws, "new_image.bin", BytesIO(b"\xde\xad\xbe\xef"))
    assert saved["size_bytes"] == 4
    assert (ws / "new_image.bin").stat().st_mode & 0o777 == 0o600
    with pytest.raises(WorkspaceAccessError) as excinfo:
        save_uploaded_stream(ws, "new_image.bin", BytesIO(b"\x00"))
    assert excinfo.value.status_code == 409
    with pytest.raises(WorkspaceAccessError):
        save_uploaded_stream(ws, "script.sh", BytesIO(b"#!/bin/sh"))


@pytest.mark.parametrize("collision", [False, True])
def test_upload_publishes_atomically_without_overwrite(tmp_path: Path, collision: bool) -> None:
    target = tmp_path / "image.bin"
    data = b"a" * 65536 + b"tail"

    class ObservedUpload(BytesIO):
        def read(self, size: int = -1) -> bytes:
            if 0 < self.tell() < len(data):
                assert not target.exists()
                assert list_artifacts(tmp_path)["binary_images"] == []
                (stage,) = tmp_path.iterdir()
                with pytest.raises(WorkspaceAccessError) as blocked:
                    read_hex_slice(tmp_path, stage.name)
                assert blocked.value.status_code == 403
                if collision:
                    target.write_bytes(b"another upload")
            return super().read(size)

    stream = ObservedUpload(data)
    if collision:
        with pytest.raises(WorkspaceAccessError) as conflict:
            save_uploaded_stream(tmp_path, target.name, stream)
        assert conflict.value.status_code == 409
        assert target.read_bytes() == b"another upload"
    else:
        saved = save_uploaded_stream(tmp_path, target.name, stream)
        assert target.read_bytes() == data
        assert saved["sha256"] == hashlib.sha256(data).hexdigest()
    assert list(tmp_path.iterdir()) == [target]


@pytest.mark.parametrize(("size", "status"), [(0, 400), (65537, 413), (65536, 507)])
def test_failed_binary_upload_cleans_up_unpublished_data(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, size: int, status: int
) -> None:
    monkeypatch.setattr(workspace, "MAX_UPLOAD_BIN_BYTES", 65536)
    if status == 507:
        def out_of_space(_fd: int) -> None:
            raise OSError(errno.ENOSPC, "No space left on device")

        monkeypatch.setattr(workspace.os, "fsync", out_of_space)
    with pytest.raises(WorkspaceAccessError) as failure:
        save_uploaded_stream(tmp_path, "image.bin", BytesIO(b"x" * size))
    assert failure.value.status_code == status
    assert not list(tmp_path.iterdir())


def test_artifact_listing_ignores_unaddressable_paths_and_malformed_sidecars(tmp_path: Path) -> None:
    dumps = tmp_path / "dumps"
    dumps.mkdir()
    firmware = b"fixture"
    invalid_metadata = ("nonfinite.bin", "surrogate.bin", "duplicate.bin")
    for name, suffix in zip(
        invalid_metadata, (',"extra":1e999}', r',"extra":"\ud800"}', ',"sha256":"duplicate"}'), strict=True
    ):
        dump = dumps / name
        dump.write_bytes(firmware)
        encoded = json.dumps(_dump_receipt(dump, firmware))
        (dumps / f"{name}.verified.json").write_text(encoded[:-1] + suffix)
    dump = dumps / "valid.bin"
    dump.write_bytes(firmware)
    valid_record = _dump_receipt(dump, firmware, chip_name="café")
    (dumps / "valid.bin.verified.json").write_text(" \t" + json.dumps(valid_record) + "\n")
    (dumps / os.fsdecode(b"broken-\xff.bin")).touch()
    (tmp_path / "back\\slash.bin").touch()
    cache = tmp_path / "analysis_cache" / "scripts" / os.fsdecode(b"broken-\xff")
    cache.mkdir(parents=True)
    (cache / "unreachable.bin").touch()

    app = create_app(PanelConfig(workspace=tmp_path, observe_only=True, disable_analysis=True), enable_watcher=False)
    with TestClient(app) as client:
        response = client.get("/api/artifacts")
    response.raise_for_status()
    payload = response.json()
    assert {item["path"]: item["verification"] for item in payload["artifacts"]} == {
        **{f"dumps/{name}": None for name in invalid_metadata},
        "dumps/valid.bin": valid_record,
    }
    assert [item["path"] for item in payload["verified_backups"]] == ["dumps/valid.bin"]


def test_artifact_catalog_requires_matching_dump_receipts(tmp_path: Path) -> None:
    root = tmp_path / "physical"
    dumps = root / "workspace" / "dumps"
    dumps.mkdir(parents=True)
    alias = tmp_path / "alias"
    alias.symlink_to(root, target_is_directory=True)
    firmware = b"fixture"
    invalid_records = {
        "empty.bin": {},
        "wrong-tool.bin": {"tool": "other"},
        "wrong-path.bin": {"path": str(tmp_path / "wrong-path.bin")},
        "wrong-size.bin": {"size_bytes": len(firmware) + 1},
        "bool-size.bin": {"size_bytes": True},
        "bad-digest.bin": {"sha256": "A" * 64},
        "bad-chip.bin": {"chip_name": ["unexpected", "type"]},
    }
    for name, invalid in invalid_records.items():
        dump = dumps / name
        content = b"x" if name == "bool-size.bin" else firmware
        dump.write_bytes(content)
        record = _dump_receipt(dump, content)
        (dumps / f"{name}.verified.json").write_text(json.dumps(record | invalid if invalid else {}))
    for directory, name in (
        (dumps, "valid.bin"),
        (dumps, "missing.bin"),
        (dumps.parent, "unpaired-top-level.bin"),
    ):
        dump = directory / name
        if name != "missing.bin":
            dump.write_bytes(firmware)
        (directory / f"{name}.verified.json").write_text(json.dumps(_dump_receipt(dump, firmware)))

    cfg = PanelConfig(workspace=alias / "workspace", observe_only=True, disable_analysis=True)
    with TestClient(create_app(cfg, enable_watcher=False)) as client:
        payload = client.get("/api/artifacts").raise_for_status().json()
        report = client.get("/api/session/report").raise_for_status().json()["markdown"]
    assert [item["path"] for item in payload["verified_backups"]] == ["dumps/valid.bin"]
    assert [item["path"] for item in payload["binary_images"] if item["verified"]] == ["dumps/valid.bin"]
    artifacts = {item["path"]: item for item in payload["artifacts"]}
    for name in (*invalid_records, "missing.bin.verified.json"):
        assert artifacts[f"dumps/{name}"]["verification"] is None
    assert artifacts["unpaired-top-level.bin"]["verification"] is None
    assert artifacts["unpaired-top-level.bin.verified.json"]["kind"] == "verification_sidecar"
    assert "Recorded SHA-256" in report
    assert report.count(hashlib.sha256(firmware).hexdigest()) == 1


@pytest.mark.parametrize("action", ["replace_before_open", "rewrite_during_read", "replace_after_read", "replace_dump"])
def test_artifact_catalog_does_not_pair_racing_receipts(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, action: str
) -> None:
    dumps = tmp_path / "dumps"
    dumps.mkdir()
    dump = dumps / "chip.bin"
    sidecar = dumps / "chip.bin.verified.json"
    firmware = b"before"
    dump.write_bytes(firmware)
    encoded = json.dumps(_dump_receipt(dump, firmware)).encode()
    sidecar.write_bytes(encoded)
    changed = False

    def replace(path: Path, data: bytes) -> None:
        nonlocal changed
        staged = dumps / ".replacement"
        staged.write_bytes(data)
        staged.replace(path)
        changed = True

    if action == "replace_before_open":
        open_original = os.open

        def open_sidecar(path, flags, mode=0o777, *, dir_fd=None):
            if path == sidecar.name and dir_fd is not None:
                replace(sidecar, encoded)
            return open_original(path, flags, mode, dir_fd=dir_fd)

        monkeypatch.setattr(workspace.os, "open", open_sidecar)
    else:
        read_original = workspace._read_file_version

        def read_receipt(fd, version):
            nonlocal changed
            if action == "rewrite_during_read":
                sidecar.write_bytes(encoded.replace(b"SST25VF016B", b"SST25VF016C"))
                os.utime(sidecar, ns=(version[3], version[3] + 1_000_000_000))
                changed = True
            result = read_original(fd, version)
            if action == "replace_after_read":
                replace(sidecar, encoded)
            elif action == "replace_dump":
                replace(dump, b"after!")
            return result

        monkeypatch.setattr(workspace, "_read_file_version", read_receipt)

    payload = list_artifacts(tmp_path)
    assert changed
    assert payload["verified_backups"] == []
    assert payload["binary_images"][0]["verified"] is False
    assert payload["artifacts"][0]["verification"] is None


@pytest.mark.parametrize("directory", ["workspace", "dumps", "analysis_cache", "scripts", "missing", "symlink"])
@pytest.mark.parametrize("endpoint", ["/api/artifacts", "/api/session/report"])
def test_artifact_catalog_conflicts_when_a_scanned_directory_is_displaced(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, directory: str, endpoint: str
) -> None:
    root = tmp_path / "workspace"
    dumps = root / "dumps"
    dumps.mkdir(parents=True)
    cache = root / "analysis_cache"
    scripts = cache / "scripts"
    scripts.mkdir(parents=True)
    dump = dumps / "chip.bin"
    firmware = b"before"
    dump.write_bytes(firmware)
    (dumps / "chip.bin.verified.json").write_text(json.dumps(_dump_receipt(dump, firmware)))
    (scripts / "previous.bin").write_bytes(firmware)
    target = {
        "workspace": root, "dumps": dumps, "analysis_cache": cache, "scripts": scripts,
        "missing": root, "symlink": root,
    }[directory]
    observed = (scripts if directory == "analysis_cache" else target).stat()
    scandir = os.scandir
    displaced = False

    @contextmanager
    def displace_after_enumeration(fd: int | str | os.PathLike[str]):
        nonlocal displaced
        with scandir(fd) as entries:
            yield entries
        if isinstance(fd, int) and not displaced and os.path.samestat(os.fstat(fd), observed):
            moved = tmp_path / "displaced"
            target.rename(moved)
            if directory == "symlink":
                target.symlink_to(moved, target_is_directory=True)
            elif directory != "missing":
                target.mkdir()
                if directory in ("workspace", "dumps"):
                    dumps.mkdir(exist_ok=True)
                    dump.write_bytes(b"after!")
                else:
                    scripts.mkdir(exist_ok=True)
                    (scripts / "current.bin").write_bytes(b"new")
            displaced = True

    cfg = PanelConfig(workspace=root, observe_only=True, disable_analysis=True)
    with TestClient(create_app(cfg, enable_watcher=False)) as client:
        with monkeypatch.context() as patch:
            patch.setattr(workspace.os, "scandir", displace_after_enumeration)
            conflict = client.get(endpoint)
        assert conflict.status_code == 409
        assert "changed during listing" in conflict.json()["message"]
        listing = client.get("/api/artifacts").raise_for_status().json()
        if directory in ("workspace", "dumps", "missing", "symlink"):
            root_available = directory in ("workspace", "dumps")
            assert not listing["verified_backups"]
            assert listing["workspace_exists"] is root_available
            assert [item["verified"] for item in listing["binary_images"]] == ([False] if root_available else [])
        else:
            assert {item["path"] for item in listing["artifacts"] if item["directory"] == "analysis_cache/scripts"} == {
                "analysis_cache/scripts/current.bin",
            }


def test_artifact_cache_listing_counts_hidden_entries_in_each_bucket_budget(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cache = tmp_path / "analysis_cache"
    scripts = cache / "scripts"
    scripts.mkdir(parents=True)
    (cache / "extracted").mkdir()
    (cache / "extracted" / "output.bin").touch()
    for mtime, name in enumerate((".pending-run", "a-old.bin", "b-new.bin", "c-unscanned.bin"), start=1):
        path = scripts / name
        path.touch()
        timestamp = 1_700_000_000_000_000_000 + mtime
        os.utime(path, ns=(timestamp, timestamp))

    scandir = os.scandir

    @contextmanager
    def ordered_scandir(fd: int):
        with scandir(fd) as entries:
            yield iter(sorted(entries, key=lambda entry: entry.name))

    monkeypatch.setattr(workspace.os, "scandir", ordered_scandir)
    monkeypatch.setattr(workspace, "_MAX_CACHE_SCAN_ENTRIES", 3)
    monkeypatch.setattr(workspace, "_MAX_CACHE_ARTIFACTS", 1)
    assert {item["path"] for item in list_artifacts(tmp_path)["artifacts"]} == {
        "analysis_cache/scripts/b-new.bin",
        "analysis_cache/extracted/output.bin",
    }


@pytest.mark.parametrize("append", [False, True])
@pytest.mark.parametrize("size", [0, 256 * 1024 + 31])
def test_artifact_download_checks_snapshot_before_headers_and_closes_fd(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, size: int, append: bool
) -> None:
    path = tmp_path / "active.bin"
    initial = b"x" * size
    path.write_bytes(initial)
    opened_fd: int | None = None
    open_original = workspace.open_workspace_file_ro

    def open_then_maybe_append(directory: Path, rel_path: str, **kwargs):
        nonlocal opened_fd
        opened = open_original(directory, rel_path, **kwargs)
        if opened_fd is None:
            opened_fd = opened[0]
            if append:
                with path.open("ab") as writer:
                    writer.write(b"later")
        return opened

    monkeypatch.setattr(workspace, "open_workspace_file_ro", open_then_maybe_append)
    app = create_app(PanelConfig(workspace=tmp_path, observe_only=True, disable_analysis=True), enable_watcher=False)
    with TestClient(app) as client:
        response = client.get("/api/artifacts/download", params={"path": path.name})
        if append:
            assert response.status_code == 409
            assert response.json()["error_code"] == "workspace_violation"
        else:
            response.raise_for_status()
            assert int(response.headers["content-length"]) == size
            assert response.content == initial
        assert opened_fd is not None
        with pytest.raises(OSError):
            os.fstat(opened_fd)


async def test_artifact_download_closes_fd_when_transport_aborts_before_body(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    (tmp_path / "download.bin").write_bytes(b"payload")
    opened_fd: int | None = None
    open_original = workspace.open_workspace_file_ro

    def track_open(directory: Path, rel_path: str, **kwargs):
        nonlocal opened_fd
        opened = open_original(directory, rel_path, **kwargs)
        if opened_fd is None:
            opened_fd = opened[0]
        return opened

    monkeypatch.setattr(workspace, "open_workspace_file_ro", track_open)
    app = create_app(PanelConfig(workspace=tmp_path, observe_only=True, disable_analysis=True), enable_watcher=False)
    scope: Scope = {
        "type": "http",
        "asgi": {"version": "3.0", "spec_version": "2.4"},
        "scheme": "http",
        "method": "GET",
        "path": "/api/artifacts/download",
        "headers": [(b"host", b"localhost")],
        "query_string": b"path=download.bin",
    }
    disconnect = asyncio.Event()

    class PeerClosed(OSError):
        pass

    async def receive() -> Message:
        await disconnect.wait()
        return {"type": "http.disconnect"}

    async def send(message: Message) -> None:
        assert message["type"] == "http.response.start" and message["status"] == 200
        disconnect.set()
        raise PeerClosed

    async with asyncio.timeout(2):
        with pytest.raises(PeerClosed):
            await app(scope, receive, send)
    assert opened_fd is not None
    with pytest.raises(OSError):
        os.fstat(opened_fd)


@pytest.mark.parametrize("phase", ["open", "read", "disconnect-open", "disconnect-2.3", "disconnect-2.4"])
async def test_artifact_download_keeps_fd_until_cancelled_io_finishes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, phase: str,
) -> None:
    from bench_panel import app as panel_app

    path = tmp_path / "download.bin"
    path.write_bytes(b"x" * (panel_app._DOWNLOAD_CHUNK_BYTES + 1))
    entered, disconnected, receive_seen = asyncio.Event(), asyncio.Event(), asyncio.Event()
    resume = threading.Event()
    loop = asyncio.get_running_loop()
    open_file, read_exact = workspace.open_workspace_file_ro, panel_app._pread_exact
    opened_fd = root_fd = None
    opening = phase in ("open", "disconnect-open")

    def pause() -> None:
        loop.call_soon_threadsafe(entered.set)
        assert resume.wait(3), "test did not release the I/O thread"

    def track_open(directory: Path, rel_path: str, *, root=None):
        nonlocal opened_fd, root_fd
        opened = open_file(directory, rel_path, root=root)
        if opened_fd is None:
            opened_fd = opened[0]
            root_fd = root.fd
            if opening:
                pause()
        return opened

    def track_read(fd: int, count: int, offset: int, label: str) -> bytes:
        assert offset == 0, "a cancelled download submitted another read"
        pause()
        return read_exact(fd, count, offset, label)

    monkeypatch.setattr(workspace, "open_workspace_file_ro", track_open)
    monkeypatch.setattr(panel_app, "_pread_exact", track_read)
    response = panel_app._ArtifactDownloadResponse(tmp_path, path.name)
    scope: Scope = {
        "type": "http",
        "asgi": {"version": "3.0", "spec_version": "2.3" if phase == "disconnect-2.3" else "2.4"},
        "scheme": "http",
        "method": "GET",
        "path": "/api/artifacts/download",
        "headers": [(b"host", b"localhost")],
        "query_string": b"path=download.bin",
    }
    sent: list[Message] = []

    async def send(message: Message) -> None:
        sent.append(message)

    async def receive() -> Message:
        await disconnected.wait()
        receive_seen.set()
        return {"type": "http.disconnect"}

    task = asyncio.create_task(response(scope, receive, send))
    try:
        async with asyncio.timeout(2):
            await entered.wait()
            if phase.startswith("disconnect"):
                disconnected.set()
                await receive_seen.wait()
            else:
                task.cancel()
                await asyncio.sleep(0)
                task.cancel()
            await asyncio.sleep(0)
            assert not task.done()
            assert opened_fd is not None and os.path.samestat(os.fstat(opened_fd), path.stat())
            assert root_fd is not None and os.path.samestat(os.fstat(root_fd), tmp_path.stat())
            resume.set()
            if phase == "disconnect-open":
                with pytest.raises(HTTPException) as rejected:
                    await task
                assert rejected.value.status_code == 499
            elif phase.startswith("disconnect"):
                await task
            else:
                with pytest.raises(asyncio.CancelledError):
                    await task
        assert [msg["type"] for msg in sent] == ([] if opening else ["http.response.start"])
        for fd in (opened_fd, root_fd):
            with pytest.raises(OSError) as error:
                os.fstat(fd)
            assert error.value.errno == errno.EBADF
    finally:
        resume.set()
        if not task.done():
            task.cancel()
        await asyncio.gather(task, return_exceptions=True)
        if opened_fd is not None:
            try:
                info = os.fstat(opened_fd)
            except OSError:
                pass
            else:
                if os.path.samestat(info, path.stat()):
                    os.close(opened_fd)


@pytest.mark.parametrize("change", ["rewrite_and_grow", "truncate", "detach-directory"])
async def test_artifact_download_withholds_chunk_after_mutation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, change: str
) -> None:
    capture = tmp_path / "capture"
    capture.mkdir()
    path = capture / "download.bin"
    chunk_size = 256 * 1024
    initial = b"x" * chunk_size + (b"y" * chunk_size if change == "detach-directory" else b"") + b"tail"
    path.write_bytes(initial)
    opened_fd = None
    open_artifact = workspace.open_workspace_file_ro
    pread = os.pread

    def track_open(directory: Path, rel_path: str, **kwargs):
        nonlocal opened_fd
        opened = open_artifact(directory, rel_path, **kwargs)
        if opened_fd is None:
            opened_fd = opened[0]
        return opened

    def mutate_during_next_read(fd: int, count: int, offset: int) -> bytes:
        if fd == opened_fd and offset == chunk_size:
            if change == "truncate":
                path.write_bytes(initial[:-2])
            elif change == "rewrite_and_grow":
                path.write_bytes(initial[:-4] + b"changed tail")
            else:
                capture.rename(tmp_path / "retired")
                capture.mkdir()
                path.write_bytes(initial[:-4] + b"new!")
        return pread(fd, count, offset)

    monkeypatch.setattr(workspace, "open_workspace_file_ro", track_open)
    monkeypatch.setattr(workspace.os, "pread", mutate_during_next_read)
    app = create_app(PanelConfig(workspace=tmp_path, observe_only=True, disable_analysis=True), enable_watcher=False)
    scope: Scope = {
        "type": "http",
        "asgi": {"version": "3.0", "spec_version": "2.4"},
        "scheme": "http",
        "method": "GET",
        "path": "/api/artifacts/download",
        "headers": [(b"host", b"localhost")],
        "query_string": b"path=capture/download.bin",
    }
    sent: list[Message] = []

    async def receive() -> Message:
        await asyncio.Event().wait()
        return {"type": "http.disconnect"}

    async def send(message: Message) -> None:
        sent.append(message)

    async with asyncio.timeout(2):
        with pytest.raises(RuntimeError, match="Artifact changed during download"):
            await app(scope, receive, send)
    assert sent[0]["status"] == 200
    assert b"".join(msg["body"] for msg in sent[1:] if msg["type"] == "http.response.body") == initial[:chunk_size]
    assert opened_fd is not None
    with pytest.raises(OSError):
        os.fstat(opened_fd)


@pytest.mark.parametrize(
    ("change", "length"),
    [("truncate", 4096), ("truncate", 2), ("rewrite", 2), ("rewrite_and_grow", 4096), ("append", 4096)],
)
def test_hex_http_rejects_mutated_artifact(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, change: str, length: int
) -> None:
    path = tmp_path / "active.bin"
    initial = b"first second"
    path.write_bytes(initial)
    open_original = workspace.open_workspace_file_ro

    def open_then_change(directory: Path, rel_path: str, **kwargs):
        opened = open_original(directory, rel_path, **kwargs)
        if change == "truncate":
            path.write_bytes(b"first")
        elif change == "rewrite":
            path.write_bytes(b"first SECOND")
            st = opened[1]
            os.utime(path, ns=(st.st_atime_ns, st.st_mtime_ns))
        elif change == "rewrite_and_grow":
            path.write_bytes(b"first SECOND third")
        else:
            with path.open("ab") as writer:
                writer.write(b" third")
        return opened

    monkeypatch.setattr(workspace, "open_workspace_file_ro", open_then_change)
    app = create_app(PanelConfig(workspace=tmp_path, observe_only=True, disable_analysis=True), enable_watcher=False)
    with TestClient(app) as client:
        response = client.get("/api/artifacts/hex", params={"path": path.name, "offset": 3, "length": length})
    assert response.status_code == 409
    assert response.json()["error_code"] == "workspace_violation"


@pytest.mark.parametrize("change", ["append", "rewrite", "replace", "remove", "directory", "symlink", "fifo"])
def test_hex_revision_binds_pages_and_string_offsets_across_requests(tmp_path: Path, change: str) -> None:
    path = tmp_path / "capture.bin"
    path.write_bytes(b"first\0second")
    initial = path.stat()
    app = create_app(PanelConfig(workspace=tmp_path, observe_only=True, disable_analysis=True), enable_watcher=False)
    with TestClient(app) as client:
        hex_url = "/api/artifacts/hex"
        strings_url = "/api/artifacts/strings"
        params = {"path": path.name}
        first = client.get(hex_url, params={**params, "length": 6}).json()
        assert bytes(first["bytes"]) == b"first\0"
        pinned = {**params, "revision": first["revision"]}
        page = client.get(hex_url, params={**pinned, "offset": 6})
        assert page.status_code == 200
        assert bytes(page.json()["bytes"]) == b"second"
        assert page.json()["revision"] == first["revision"]
        strings = client.get(strings_url, params=pinned)
        assert strings.status_code == 200
        assert strings.json()["revision"] == first["revision"]
        assert strings.json()["matches"][-1] == {"offset": 6, "text": "second"}

        if change == "append":
            with path.open("ab") as stream:
                stream.write(b"\0third")
        elif change == "rewrite":
            path.write_bytes(b"FIRST\0SECOND")
            os.utime(path, ns=(initial.st_atime_ns, initial.st_mtime_ns))
        elif change == "remove":
            path.unlink()
        elif change == "directory":
            path.unlink()
            path.mkdir()
        elif change == "symlink":
            path.unlink()
            path.symlink_to(tmp_path / "other.bin")
        elif change == "fifo":
            path.unlink()
            os.mkfifo(path)
        else:
            replacement = tmp_path / "replacement.bin"
            replacement.write_bytes(b"FIRST\0SECOND")
            replacement.replace(path)

        for url in (hex_url, strings_url):
            response = client.get(url, params=pinned)
            assert response.status_code == 409
            assert response.json()["error_code"] == "workspace_violation"
        unavailable = {"remove": 404, "directory": 400, "symlink": 403, "fifo": 400}.get(change)
        if unavailable is not None:
            assert all(client.get(url, params=params).status_code == unavailable for url in (hex_url, strings_url))
            return
        refreshed = client.get(hex_url, params=params).json()
        assert refreshed["revision"] != first["revision"]
        assert bytes(refreshed["bytes"]) == path.read_bytes()


@pytest.mark.parametrize(("bad_path", "status"), [("../capture.bin", 400), ("/capture.bin", 400), (".audit/log", 403)])
def test_pinned_workspace_reads_still_reject_policy_violations(tmp_path: Path, bad_path: str, status: int) -> None:
    artifact = tmp_path / "valid.bin"
    artifact.write_bytes(b"valid")
    cfg = PanelConfig(workspace=tmp_path, observe_only=True, disable_analysis=True)
    with TestClient(create_app(cfg, enable_watcher=False)) as client:
        for endpoint in ("hex", "strings", "can", "hex_diff"):
            params = {"path_a": artifact.name, "path_b": bad_path} if endpoint == "hex_diff" else {"path": bad_path}
            response = client.get(f"/api/artifacts/{endpoint}", params={**params, "revision": "0" * 64})
            assert response.status_code == status
            assert response.json()["error_code"] == "workspace_violation"
        response = client.get(
            "/api/artifacts/can", params={"path": artifact.name, "dbc": "decoder.bin", "revision": "0" * 64},
        )
        assert response.status_code == 400
        assert response.json()["error_code"] == "workspace_violation"


def test_pinned_hex_rejects_parent_directory_replaced_by_symlink(tmp_path: Path) -> None:
    directory = tmp_path / "captures"
    directory.mkdir()
    (directory / "capture.bin").write_bytes(b"original")
    cfg = PanelConfig(workspace=tmp_path, observe_only=True, disable_analysis=True)
    with TestClient(create_app(cfg, enable_watcher=False)) as client:
        url = "/api/artifacts/hex"
        params = {"path": "captures/capture.bin"}
        revision = client.get(url, params=params).raise_for_status().json()["revision"]
        directory.rename(tmp_path / "renamed")
        directory.symlink_to(tmp_path / "renamed", target_is_directory=True)
        response = client.get(url, params={**params, "revision": revision})
        assert response.status_code == 409
        assert response.json()["error_code"] == "workspace_violation"
        assert client.get(url, params=params).status_code == 403


@pytest.mark.parametrize("endpoint", ["hex", "strings", "strings-no-scan", "download"])
@pytest.mark.parametrize("swap", ["directory", "workspace", "directory-symlink"])
def test_standalone_artifact_read_rejects_a_detached_snapshot(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, endpoint: str, swap: str,
) -> None:
    root = tmp_path / "workspace"
    folder = root / "captures"
    folder.mkdir(parents=True)
    (folder / "image.bin").write_bytes(b"original artifact")
    open_file = workspace.open_workspace_file_ro
    changed = False

    def replace_after_open(directory, path, **kwargs):
        nonlocal changed
        opened = open_file(directory, path, **kwargs)
        if not changed:
            changed = True
            retired = tmp_path / "retired"
            (root if swap == "workspace" else folder).rename(retired)
            if swap == "directory-symlink":
                folder.symlink_to(retired, target_is_directory=True)
            else:
                folder.mkdir(parents=True)
                (folder / "image.bin").write_bytes(b"replacement artifact")
        return opened

    monkeypatch.setattr(workspace, "open_workspace_file_ro", replace_after_open)
    params = {"path": "captures/image.bin"}
    if endpoint == "strings-no-scan":
        endpoint = "strings"
        params["q"] = "café"
    config = PanelConfig(workspace=root, observe_only=True, disable_analysis=True)
    with TestClient(create_app(config, enable_watcher=False)) as client:
        response = client.get(f"/api/artifacts/{endpoint}", params=params)
    assert response.status_code == 409
    assert response.json()["error_code"] == "workspace_violation"


def test_extract_strings_rejects_early_eof_without_partial_evidence(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    path = tmp_path / "capture.bin"
    path.write_bytes(b"marker\0" * 8)
    monkeypatch.setattr(workspace, "_STRINGS_CHUNK_BYTES", 16)
    pread = workspace._pread_exact

    def shorten_after_read(fd, count, offset, label):
        data = pread(fd, count, offset, label)
        if offset == 0:
            path.write_bytes(b"marker\0")
        return data

    monkeypatch.setattr(workspace, "_pread_exact", shorten_after_read)
    with pytest.raises(WorkspaceAccessError, match="shortened") as changed:
        extract_strings(tmp_path, path.name)
    assert changed.value.status_code == 409


def test_panel_artifacts_reject_writerless_fifo_without_blocking(tmp_path: Path) -> None:
    os.mkfifo(tmp_path / "pipe.bin")
    code = (
        "from pathlib import Path\n"
        "from sys import argv\n"
        "from bench_panel.workspace import WorkspaceAccessError, read_hex_slice\n"
        "try:\n"
        "    read_hex_slice(Path(argv[1]), 'pipe.bin')\n"
        "except WorkspaceAccessError:\n"
        "    pass\n"
        "else:\n"
        "    raise AssertionError('FIFO accepted')\n"
    )
    subprocess.run([sys.executable, "-c", code, str(tmp_path)], timeout=3, check=True)


def test_can_log_skips_overlong_rows_and_rejects_growth_on_cached_page(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(workspace, "MAX_CAN_LINE_BYTES", 64)
    path = tmp_path / "can.jsonl"
    fields = b',"extended":false,"rtr":false,"data":""}'
    first = b'{"id":"0x123"' + fields
    second = b'{"id":"0x456"' + fields
    valid_line = first.ljust(63, b" ") + b"\n"
    path.write_bytes(b" " * 65 + first + b"\n" + valid_line + second)
    page = read_can_log(tmp_path, path.name)
    assert page["total_frames"] == 2
    assert page["unique_arbitration_ids"] == ["0x123", "0x456"]
    assert [frame["arbitration_id"] for frame in page["frames"]] == ["0x123", "0x456"]
    open_original = workspace.open_workspace_file_ro

    def open_then_append(*args, **kwargs):
        opened = open_original(*args, **kwargs)
        with path.open("ab") as log:
            log.write(b"\n" + first + b"\n")
        return opened

    monkeypatch.setattr(workspace, "open_workspace_file_ro", open_then_append)
    with pytest.raises(WorkspaceAccessError) as changed:
        read_can_log(tmp_path, path.name, offset=1, limit=1)
    assert changed.value.status_code == 409
    monkeypatch.setattr(workspace, "open_workspace_file_ro", open_original)
    later = read_can_log(tmp_path, path.name, offset=2, limit=1)
    assert [(frame["index"], frame["arbitration_id"]) for frame in later["frames"]] == [(2, "0x123")]


def test_can_log_skips_over_nested_json_and_invalid_utf8(tmp_path: Path) -> None:
    path = tmp_path / "can.jsonl"
    path.write_bytes(b"[" * 2048 + b"0" + b"]" * 2048 + b'\n\xff\n{"id":"0x123","extended":false,"data":""}\n')
    page = read_can_log(tmp_path, path.name)
    assert page["total_frames"] == 1
    assert page["frames"][0]["arbitration_id"] == "0x123"


def test_can_log_http_skips_jsonl_rows_with_duplicate_keys(tmp_path: Path) -> None:
    path = tmp_path / "capture.jsonl"
    path.write_bytes(
        b'{"id":"0x123","extended":false,"data":"01"}\n'
        b'{"id":"0x555","id":"0x777","extended":false,"data":"02"}\n'
        b'{"id":"0x666","extended":false,"data":"02","arbitration_id":"0x555","arbitration_id":"0x666"}\n'
        b'{"id":"0x456","extended":false,"data":"03"}\n'
    )
    cfg = PanelConfig(workspace=tmp_path, observe_only=True, disable_analysis=True)
    with TestClient(create_app(cfg, enable_watcher=False)) as client:
        url = "/api/artifacts/can"
        params = {"path": path.name, "limit": 1}
        page = client.get(url, params=params).raise_for_status().json()
        assert page["total_frames"] == page["total_matched"] == 2
        assert page["unique_arbitration_ids"] == ["0x123", "0x456"]
        assert page["frames"][0]["arbitration_id"] == "0x123"
        second = client.get(url, params={**params, "offset": 1, "revision": page["revision"]}).raise_for_status().json()
        assert [(row["index"], row["arbitration_id"]) for row in second["frames"]] == [(1, "0x456")]


def test_can_log_index_paginates_sparse_matches_and_invalidates_on_rewrite(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(workspace, "_CAN_INDEX_STRIDE", 2)
    monkeypatch.setattr(workspace, "_CAN_INDEX_CHECKPOINTS", 4)
    path = tmp_path / "can.jsonl"
    rows = [
        json.dumps({"id": ("0x0AB" if i % 2 else "0x0ab") if i % 3 == 0 else "0x123", "extended": False, "data": ""})
        for i in range(100)
    ]
    path.write_text("\ninvalid row\n".join(rows))
    expected = list(range(0, len(rows), 3))
    for offset in (0, 1, 7, 8, 15, 16, 23, 31, 35):
        page = read_can_log(tmp_path, path.name, arb_id="0x0AB", offset=offset, limit=3)
        assert page["total_frames"] == len(rows)
        assert page["total_matched"] == len(expected)
        assert page["unique_arbitration_ids"] == ["0x0ab", "0x123"]
        assert [frame["index"] for frame in page["frames"]] == expected[offset : offset + 3]

    before = path.stat()
    path.write_text(path.read_text().replace("0x0ab", "0x0cd", 1))
    os.utime(path, ns=(before.st_atime_ns, before.st_mtime_ns))
    changed = read_can_log(tmp_path, path.name, arb_id="0x0AB", limit=1)
    assert changed["total_matched"] == len(expected) - 1
    assert [frame["index"] for frame in changed["frames"]] == [expected[1]]
    assert changed["unique_arbitration_ids"] == ["0x0cd", "0x123", "0x0AB"]


@pytest.mark.parametrize("mutation", ["append", "rewrite", "replace", "remove", "directory", "change_filter"])
def test_can_log_http_rejects_stale_page_revision(tmp_path: Path, mutation: str) -> None:
    path = tmp_path / "can_revision.jsonl"
    rows = b'{"id":"0x123","extended":false,"data":"0102"}\n' * 3
    path.write_bytes(rows)
    cfg = PanelConfig(workspace=tmp_path, observe_only=True, disable_analysis=True)

    with TestClient(create_app(cfg, enable_watcher=False)) as client:
        params = {"path": path.name, "limit": "1", "arb_id": "0X123", "data_q": "01:02"}
        first = client.get("/api/artifacts/can", params=params)
        first.raise_for_status()
        revision = first.json()["revision"]
        pinned = {**params, "offset": "1", "arb_id": "0x123", "data_q": "0102", "revision": revision}
        second = client.get("/api/artifacts/can", params=pinned)
        second.raise_for_status()
        assert second.json()["revision"] == revision
        assert second.json()["frames"][0]["index"] == 1

        before = path.stat()
        changed = rows.replace(b"0x123", b"0x124", 1)
        if mutation == "append":
            with path.open("ab") as log:
                log.write(rows[:len(rows) // 3])
        elif mutation == "rewrite":
            path.write_bytes(changed)
            os.utime(path, ns=(before.st_atime_ns, before.st_mtime_ns))
        elif mutation == "replace":
            replacement = tmp_path / "replacement.jsonl"
            replacement.write_bytes(changed)
            os.utime(replacement, ns=(before.st_atime_ns, before.st_mtime_ns))
            replacement.replace(path)
        elif mutation == "remove":
            path.unlink()
        elif mutation == "directory":
            path.unlink()
            path.mkdir()
        else:
            pinned["data_q"] = "ffff"

        stale = client.get("/api/artifacts/can", params=pinned)
        assert stale.status_code == 409
        assert stale.json()["error_code"] == "workspace_violation"
        if mutation in ("remove", "directory"):
            assert "no longer available" in stale.json()["message"]
            response = client.get("/api/artifacts/can", params={"path": path.name})
            assert response.status_code == (404 if mutation == "remove" else 400)
            return
        assert "changed between pages" in stale.json()["message"]
        # Start at page one of the new selection without the old revision.
        restart = {key: value for key, value in pinned.items() if key != "revision"}
        restart["offset"] = "0"
        fresh = client.get("/api/artifacts/can", params=restart)
        fresh.raise_for_status()
        page = fresh.json()
        assert page["revision"] != revision
        assert page["total_matched"] == {"append": 4, "rewrite": 2, "replace": 2, "change_filter": 0}[mutation]
        expected = [] if mutation == "change_filter" else [0 if mutation == "append" else 1]
        assert [frame["index"] for frame in page["frames"]] == expected


@pytest.mark.parametrize("mutation", ["none", "append", "rewrite", "rewrite_and_grow"])
def test_concurrent_can_pages_keep_independent_offsets_and_open_snapshots(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, mutation: str
) -> None:
    path = tmp_path / "can.jsonl"
    row = b'{"id":"0x123","extended":false,"data":"0102"}\n'
    initial = row * 200
    path.write_bytes(initial)
    open_original = workspace.open_workspace_file_ro

    def change_log() -> None:
        if mutation == "append":
            with path.open("ab") as writer:
                writer.write(row)
        elif mutation == "rewrite":
            path.write_bytes(initial.replace(b"0x123", b"0x456", 1))
        elif mutation == "rewrite_and_grow":
            path.write_bytes(initial.replace(b"0x123", b"0x456", 1) + row)

    both_opened = threading.Barrier(2, action=change_log, timeout=3)

    thread = threading.local()

    def open_together(directory: Path, rel: str, **kwargs):
        opened = open_original(directory, rel, **kwargs)
        if not getattr(thread, "opened", False):
            thread.opened = True
            both_opened.wait()
        return opened

    with monkeypatch.context() as patch, ThreadPoolExecutor(max_workers=2) as workers:
        patch.setattr(workspace, "open_workspace_file_ro", open_together)
        pages = [
            workers.submit(read_can_log, tmp_path, path.name, offset=offset, limit=2, arb_id="0x123")
            for offset in (7, 95)
        ]
        for offset, result in zip((7, 95), pages, strict=True):
            if mutation != "none":
                with pytest.raises(WorkspaceAccessError) as changed:
                    result.result(timeout=3)
                assert changed.value.status_code == 409
            else:
                page = result.result(timeout=3)
                assert page["total_matched"] == 200
                assert [frame["index"] for frame in page["frames"]] == [offset, offset + 1]

    fresh = read_can_log(tmp_path, path.name, arb_id="0x123", limit=1)
    expected = {"none": 200, "append": 201, "rewrite": 199, "rewrite_and_grow": 200}
    assert fresh["total_matched"] == expected[mutation]
    assert fresh["frames"][0]["index"] == (1 if mutation.startswith("rewrite") else 0)


def test_can_log_waiters_share_one_recovery_scan_after_read_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "can.jsonl"
    path.write_bytes(b'{"id":"0x123","extended":false,"data":"0102"}\n' * 120)
    started = threading.Event()
    release = threading.Event()
    waiting = threading.Barrier(3, timeout=3)
    scan = workspace._scan_can_page
    cold_offsets: list[int] = []
    scan_lock = threading.Lock()

    class RendezvousFuture(Future):
        def result(self, timeout: float | None = None) -> Any:
            if not release.is_set():
                waiting.wait()
            return super().result(timeout)

    def fail_first(fh, size, offset, limit, arb_filter, data_filter, db, cached, stop):
        if cached is None:
            with scan_lock:
                first = not cold_offsets
                cold_offsets.append(offset)
            if first:
                started.set()
                assert release.wait(3)
                raise OSError(errno.EIO, "failed reading first descriptor")
        return scan(fh, size, offset, limit, arb_filter, data_filter, db, cached, stop)

    monkeypatch.setattr(workspace, "Future", RendezvousFuture)
    monkeypatch.setattr(workspace, "_scan_can_page", fail_first)
    with ThreadPoolExecutor(max_workers=3) as workers:
        first = workers.submit(read_can_log, tmp_path, path.name)
        try:
            assert started.wait(3)
            offsets = (7, 95)
            readers = [
                workers.submit(read_can_log, tmp_path, path.name, offset=offset, limit=2) for offset in offsets
            ]
            waiting.wait()
        finally:
            release.set()
        with pytest.raises(WorkspaceAccessError, match="failed reading first descriptor"):
            first.result(timeout=3)
        for offset, reader in zip(offsets, readers, strict=True):
            page = reader.result(timeout=3)
            assert page["total_frames"] == 120
            assert [frame["index"] for frame in page["frames"]] == [offset, offset + 1]
    assert len(cold_offsets) == 2  # One failed read and one successful full scan.


@pytest.mark.parametrize("ending", ["owner-cancelled", "waiter-cancelled", "record-limit", "dbc-waiter-cancelled"])
def test_can_log_flight_survives_an_unrelated_cancellation_or_shares_limit(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, ending: str,
) -> None:
    path = tmp_path / "capture.jsonl"
    dbc = tmp_path / "bus.dbc"
    path.write_bytes(b'{"id":"0x123","extended":false,"data":"e8035000"}\n' * 4)
    dbc.write_text(SAMPLE_DBC)
    started, waiting, release = threading.Event(), threading.Event(), threading.Event()
    stop_owner, stop_waiter = threading.Event(), threading.Event()
    attempts = []
    scan = workspace._scan_can_page
    parse = workspace._parse_dbc

    class ObservedFuture(Future):
        def result(self, timeout: float | None = None) -> Any:
            waiting.set()
            return super().result(timeout)

    def read_first(fh, size, offset, limit, arb_filter, data_filter, db, cached, stop):
        if cached is None:
            attempts.append(offset)
            if len(attempts) == 1:
                started.set()
                assert release.wait(3)
        return scan(fh, size, offset, limit, arb_filter, data_filter, db, cached, stop)

    def parse_first(data):
        started.set()
        assert release.wait(3)
        return parse(data)

    opts = {"dbc_rel_path": dbc.name} if ending == "dbc-waiter-cancelled" else {}
    monkeypatch.setattr(workspace, "Future", ObservedFuture)
    if opts:
        monkeypatch.setattr(workspace, "_parse_dbc", parse_first)
    else:
        monkeypatch.setattr(workspace, "_scan_can_page", read_first)
    if ending == "record-limit":
        monkeypatch.setattr(workspace, "_MAX_CAN_LOG_RECORD_READS", 2)
    with ThreadPoolExecutor(max_workers=2) as workers:
        owner = workers.submit(read_can_log, tmp_path, path.name, limit=1, stop=stop_owner, **opts)
        try:
            assert started.wait(3)
            waiter = workers.submit(read_can_log, tmp_path, path.name, offset=2, limit=1, stop=stop_waiter, **opts)
            assert waiting.wait(3)
            if ending.endswith("waiter-cancelled"):
                stop_waiter.set()
                with pytest.raises(FileReadCancelled):
                    waiter.result(timeout=2)
                assert not owner.done()
            if ending == "owner-cancelled":
                stop_owner.set()
        finally:
            release.set()
        if ending == "record-limit":
            for reader in (owner, waiter):
                with pytest.raises(WorkspaceAccessError, match="record-read limit") as rejected:
                    reader.result(timeout=3)
                assert rejected.value.status_code == 413
            assert attempts == [0]
        elif ending == "owner-cancelled":
            with pytest.raises(FileReadCancelled):
                owner.result(timeout=3)
            page = waiter.result(timeout=3)
            assert page["total_frames"] == 4 and page["frames"][0]["index"] == 2
            assert attempts == [0, 2]
        else:
            page = owner.result(timeout=3)
            assert page["total_frames"] == 4 and page["frames"][0]["index"] == 0
            if opts:
                assert page["frames"][0]["decoded"] == {"RPM": 1000, "Temp": 40}


def test_can_log_closes_descriptor_if_buffer_creation_fails(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    path = tmp_path / "can.jsonl"
    path.touch()
    fd = None
    fdopen = os.fdopen
    open_log = workspace.open_workspace_file_ro

    def track_open(directory: Path, rel: str, **kwargs):
        nonlocal fd
        opened = open_log(directory, rel, **kwargs)
        fd = opened[0]
        return opened

    def fail_log_fdopen(opened_fd: int, *args, **kwargs):
        if opened_fd == fd:
            raise OSError(errno.EIO, "failed creating read buffer")
        return fdopen(opened_fd, *args, **kwargs)

    monkeypatch.setattr(workspace, "open_workspace_file_ro", track_open)
    monkeypatch.setattr(workspace.os, "fdopen", fail_log_fdopen)
    with pytest.raises(WorkspaceAccessError, match="failed creating read buffer"):
        read_can_log(tmp_path, path.name)
    assert fd is not None
    with pytest.raises(OSError) as closed:
        os.fstat(fd)
    assert closed.value.errno == errno.EBADF


def test_can_log_decodes_same_numeric_id_in_both_formats_and_checks_dlc(tmp_path: Path) -> None:
    dbc = SAMPLE_DBC + (
        "\nBO_ 2147483939 ExtendedData: 4 ECU\n"
        ' SG_ EXT : 0|8@1+ (1,0) [0|255] "" Vector__XXX\n'
    )
    (tmp_path / "bus.dbc").write_text(dbc)
    frame = {"ts": 1.0, "id": "0x123", "extended": False, "rtr": False, "data": "e8035000", "dlc": 4}
    log = tmp_path / "can.jsonl"
    extended = {**frame, "id": "0x00000123", "extended": True}
    remote = {**frame, "id": "0x124", "rtr": True, "dlc": 8, "data": ""}
    rows = [frame, {**frame, "dlc": 3}, extended, {**extended, "dlc": 5}, remote]
    log.write_text("\n".join(map(json.dumps, rows)))
    page = read_can_log(tmp_path, log.name, dbc_rel_path="bus.dbc")
    assert page["total_frames"] == 3
    assert [row["decoded"] for row in page["frames"]] == [{"RPM": 1000, "Temp": 40}, {"EXT": 232}, None]
    later = read_can_log(tmp_path, log.name, offset=2, limit=1, dbc_rel_path="bus.dbc")
    rtr, = later["frames"]
    assert (rtr["index"], rtr["arbitration_id"], rtr["rtr"], rtr["dlc"], rtr["data_hex"]) == (2, "0x124", True, 8, "")


def test_can_log_dbc_http_preserves_integer_precision_and_nulls_unrepresentable_signals(tmp_path: Path) -> None:
    factor = "9" * 400
    (tmp_path / "bus.dbc").write_text(
        'VERSION ""\nNS_ :\nBS_:\nBU_: ECU\n'
        "BO_ 291 Counter: 8 ECU\n"
        ' SG_ value : 0|64@1- (1,0) [0|0] "" ECU\n\n'
        "BO_ 292 Scaled: 8 ECU\n"
        f' SG_ scaled : 0|63@1- ({factor},0) [0|0] "" ECU\n'
        ' SG_ flag : 63|1@1+ (1,0) [0|1] "" ECU\n\n'
        "BO_ 293 Floating: 5 ECU\n"
        ' SG_ floating : 0|32@1+ (1,0) [0|0] "" ECU\n'
        ' SG_ neighbor : 32|8@1+ (1,0) [0|255] "" ECU\n'
        "SIG_VALTYPE_ 293 floating : 1;\n",
        encoding="ascii",
    )

    safe = (1 << 53) - 1
    wide_positive = (1 << 63) - 1
    wide_negative = -(1 << 63) + 1
    rows = [
        ("0x123", number.to_bytes(8, "little", signed=True), {"value": expected})
        for number, expected in [
            (safe, safe), (-safe, -safe),
            (safe + 1, str(safe + 1)), (-safe - 1, str(-safe - 1)),
            (wide_positive, str(wide_positive)), (wide_negative, str(wide_negative)),
        ]
    ] + [
        ("0x124", bytes.fromhex("01 00 00 00 00 00 00 80"), {"scaled": None, "flag": 1}),
        ("0x124", bytes.fromhex("00 00 00 00 00 00 00 40"), {"scaled": None, "flag": 0}),
        ("0x125", bytes.fromhex("00 00 80 7F 01"), {"floating": None, "neighbor": 1}),
        ("0x125", bytes.fromhex("00 00 00 40 02"), {"floating": 2.0, "neighbor": 2}),
    ]
    path = tmp_path / "can_values.jsonl"
    path.write_text("\n".join(
        json.dumps({"id": aid, "extended": False, "data": payload.hex()})
        for aid, payload, _ in rows
    ))

    cfg = PanelConfig(workspace=tmp_path, observe_only=True, disable_analysis=True)
    with TestClient(create_app(cfg, enable_watcher=False)) as client:
        response = client.get("/api/artifacts/can", params={"path": path.name, "dbc": "bus.dbc"})
    response.raise_for_status()
    assert [(frame["arbitration_id"], frame["data_hex"], frame["decoded"]) for frame in response.json()["frames"]] == [
        (aid, payload.hex(" ").upper(), expected) for aid, payload, expected in rows
    ]


def test_can_log_dbc_cache_observes_edits_that_preserve_mtime_and_size(tmp_path: Path) -> None:
    dbc = tmp_path / "bus.dbc"
    text = SAMPLE_DBC + '\nVAL_ 291 RPM 1000 "Montée";\n'
    save_uploaded_stream(tmp_path, dbc.name, BytesIO(text.encode("cp1252")))
    before = dbc.stat()
    path = tmp_path / "can.jsonl"
    path.write_text('{"ts":1,"id":"0x123","extended":false,"dlc":4,"data":"e8035000"}\n')

    def rpm():
        return read_can_log(tmp_path, path.name, dbc_rel_path=dbc.name)["frames"][0]["decoded"]["RPM"]

    assert rpm() == "Montée"
    dbc.write_text(text.replace("Montée", "Baisse"), encoding="cp1252")
    os.utime(dbc, ns=(before.st_atime_ns, before.st_mtime_ns))
    assert rpm() == "Baisse"


@pytest.mark.parametrize(
    "change", ["rewrite", "replace", "switch", "disable", "enable", "remove", "directory", "invalid"],
)
def test_can_log_http_rejects_pagination_after_decoder_changes(tmp_path: Path, change: str) -> None:
    log = tmp_path / "can.jsonl"
    log.write_bytes(b'{"ts":1,"id":"0x123","extended":false,"dlc":4,"data":"e8035000"}\n' * 2)
    dbc = tmp_path / "bus.dbc"
    dbc.write_text(SAMPLE_DBC)
    updated = SAMPLE_DBC.replace("RPM", "RPS")
    cfg = PanelConfig(workspace=tmp_path, observe_only=True, disable_analysis=True)

    with TestClient(create_app(cfg, enable_watcher=False)) as client:
        params = {"path": log.name, "limit": "1"}
        if change != "enable":
            params["dbc"] = dbc.name
        first = client.get("/api/artifacts/can", params=params)
        first.raise_for_status()
        page = first.json()
        assert page["frames"][0]["decoded"] == (None if change == "enable" else {"RPM": 1000, "Temp": 40})
        pinned = {**params, "offset": "1", "revision": page["revision"]}
        second = client.get("/api/artifacts/can", params=pinned)
        second.raise_for_status()
        assert second.json()["revision"] == page["revision"]
        assert second.json()["frames"][0]["index"] == 1
        assert second.json()["frames"][0]["decoded"] == page["frames"][0]["decoded"]

        before = dbc.stat()
        if change == "rewrite":
            dbc.write_text(updated)
            os.utime(dbc, ns=(before.st_atime_ns, before.st_mtime_ns))
        elif change in ("replace", "switch"):
            replacement = tmp_path / "another.dbc"
            replacement.write_text(updated)
            os.utime(replacement, ns=(before.st_atime_ns, before.st_mtime_ns))
            if change == "replace":
                replacement.replace(dbc)
            else:
                pinned["dbc"] = replacement.name
        elif change == "enable":
            pinned["dbc"] = dbc.name
        elif change == "disable":
            del pinned["dbc"]
        elif change == "remove":
            dbc.unlink()
        elif change == "directory":
            dbc.unlink()
            dbc.mkdir()
        else:
            dbc.write_text(SAMPLE_DBC + "\nBO_ invalid\n")

        stale = client.get("/api/artifacts/can", params=pinned)
        assert stale.status_code == 409
        assert "DBC" in stale.json()["message"]
        restart = {name: value for name, value in pinned.items() if name not in ("offset", "revision")}
        fresh = client.get("/api/artifacts/can", params=restart)
        if change in ("invalid", "remove", "directory"):
            assert fresh.status_code == (404 if change == "remove" else 400)
            del restart["dbc"]
            fresh = client.get("/api/artifacts/can", params=restart)
        fresh.raise_for_status()
        decoded = fresh.json()["frames"][0]["decoded"]
        if change in ("rewrite", "replace", "switch"):
            assert decoded == {"RPS": 1000, "Temp": 40}
        elif change == "enable":
            assert decoded == {"RPM": 1000, "Temp": 40}
        else:
            assert decoded is None
        assert fresh.json()["revision"] != page["revision"]


@pytest.mark.parametrize("swap", ["root-before-dbc-open", "capture-parent", "dbc-parent"])
def test_can_log_rechecks_log_and_decoder_paths_under_one_workspace(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, swap: str,
) -> None:
    root = tmp_path / "work"
    capture = root / "captures" / "log.jsonl"
    decoder = root / "definitions" / "bus.dbc"
    capture.parent.mkdir(parents=True)
    decoder.parent.mkdir()
    row = '{"id":"0x123","extended":false,"data":"e8035000"}\n'
    capture.write_text(row)
    decoder.write_text(SAMPLE_DBC)
    open_file = workspace.open_workspace_file_ro
    swapped = False

    def replace_during_open(directory, path, **kwargs):
        nonlocal swapped
        result = open_file(directory, path, **kwargs)
        if swapped:
            return result
        if swap == "root-before-dbc-open" and path == "captures/log.jsonl":
            root.rename(tmp_path / "retired")
            capture.parent.mkdir(parents=True)
            decoder.parent.mkdir()
            capture.write_text(row)
            # The held root must supply a valid DBC even if the new root has an invalid one.
            decoder.write_text("not a DBC")
        elif swap == "capture-parent" and path == "definitions/bus.dbc":
            capture.parent.rename(tmp_path / "retired")
            capture.parent.mkdir()
            capture.write_text(row * 2)
        elif swap == "dbc-parent" and path == "definitions/bus.dbc":
            decoder.parent.rename(tmp_path / "retired")
            decoder.parent.mkdir()
            decoder.write_text(SAMPLE_DBC.replace("RPM", "RPS"))
        else:
            return result
        swapped = True
        return result

    monkeypatch.setattr(workspace, "open_workspace_file_ro", replace_during_open)
    cfg = PanelConfig(workspace=root, observe_only=True, disable_analysis=True)
    with TestClient(create_app(cfg, enable_watcher=False)) as client:
        response = client.get("/api/artifacts/can", params={
            "path": "captures/log.jsonl", "dbc": "definitions/bus.dbc",
        })
    assert response.status_code == 409
    assert "changed" in response.json()["message"]


@pytest.mark.parametrize("extra", ["", "\n", " " * 140 + "\n"])
def test_can_log_record_limit_counts_nonframes_and_overlong_fragments(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, extra: str,
) -> None:
    monkeypatch.setattr(workspace, "_MAX_CAN_LOG_RECORD_READS", 4)
    monkeypatch.setattr(workspace, "MAX_CAN_LINE_BYTES", 72)
    path = tmp_path / "log.jsonl"
    prefix = '{"id":"0x123","extended":false,"data":"01"}\n' + " " * 140 + "\n" + "not JSON\n"
    path.write_text(prefix + extra)
    cfg = PanelConfig(workspace=tmp_path, observe_only=True, disable_analysis=True)
    with TestClient(create_app(cfg, enable_watcher=False)) as client:
        response = client.get("/api/artifacts/can", params={"path": path.name, "arb_id": "0x123"})
        if extra:
            assert response.status_code == 413
            assert "record-read limit" in response.json()["message"]
        else:
            page = response.raise_for_status().json()
            assert page["total_frames"] == page["total_matched"] == 1
            assert [frame["data_hex"] for frame in page["frames"]] == ["01"]


def test_can_log_rejects_files_over_pagination_size_limit(tmp_path: Path) -> None:
    path = tmp_path / "log.jsonl"
    with path.open("wb") as log:
        log.truncate(128 * 1024 * 1024 + 1)
    cfg = PanelConfig(workspace=tmp_path, observe_only=True, disable_analysis=True)
    with TestClient(create_app(cfg, enable_watcher=False)) as client:
        response = client.get("/api/artifacts/can", params={"path": path.name})
    assert response.status_code == 413
    assert "128 MiB" in response.json()["message"]


@pytest.mark.parametrize("cached", [False, True], ids=["cold-load", "cached-decode"])
def test_can_log_rejects_dbc_edits_during_a_page(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, cached: bool
) -> None:
    log = tmp_path / "can.jsonl"
    log.write_bytes(b'{"ts":1,"id":"0x123","extended":false,"dlc":4,"data":"e8035000"}\n')
    dbc = tmp_path / "bus.dbc"
    dbc.write_text(SAMPLE_DBC)
    before = dbc.stat()
    options = {"dbc_rel_path": dbc.name, "limit": 1}
    if cached:
        read_can_log(tmp_path, log.name, **options)
        target = "_scan_can_page"
    else:
        target = "_read_file_version"
    original = getattr(workspace, target)

    def edit_dbc_during_read(*args, **kwargs):
        dbc.write_text(SAMPLE_DBC.replace("RPM", "RPS"))
        os.utime(dbc, ns=(before.st_atime_ns, before.st_mtime_ns))
        return original(*args, **kwargs)

    with monkeypatch.context() as patch:
        patch.setattr(workspace, target, edit_dbc_during_read)
        with pytest.raises(WorkspaceAccessError, match="changed while being read") as stale:
            read_can_log(tmp_path, log.name, **options)
        assert stale.value.status_code == 409

    page = read_can_log(tmp_path, log.name, **options)
    assert page["frames"][0]["decoded"] == {"RPS": 1000, "Temp": 40}


def test_dbc_upload_and_decode_both_reject_duplicate_ids(tmp_path: Path) -> None:
    duplicate = SAMPLE_DBC + '\nBO_ 291 Other: 4 ECU\n SG_ OTHER : 0|8@1+ (1,0) [0|255] "" Vector__XXX\n'
    dbc = tmp_path / "bus.dbc"
    with pytest.raises(WorkspaceAccessError, match="Duplicate standard CAN frame ID 0x123"):
        save_uploaded_stream(tmp_path, dbc.name, BytesIO(duplicate.encode("ascii")))

    dbc.write_text(duplicate)
    log = tmp_path / "can.jsonl"
    log.write_text('{"ts":1,"id":"0x123","extended":false,"dlc":4,"data":"e8035000"}\n')
    with pytest.raises(WorkspaceAccessError, match="Duplicate standard CAN frame ID 0x123"):
        read_can_log(tmp_path, log.name, dbc_rel_path=dbc.name)


@pytest.mark.parametrize(
    "invalid",
    [
        "devices: &cycle [*cycle]\n",
        "devices:\n  - alias: old\n    alias: new\n",
        r'devices: [{alias: "\uD800"}]',
    ],
)
def test_devices_preview_ignores_unsafe_yaml_and_refreshes_preserved_mtime(tmp_path: Path, invalid: str) -> None:
    path = tmp_path / "devices.yaml"
    path.write_text("devices:\n  - alias: old\n    vid: 0x0403\n")
    before = path.stat()
    assert workspace.load_devices_yaml_preview(path) == [{"alias": "old", "vid": 0x0403}]
    path.write_text("devices:\n  - alias: new\n    vid: 0x0403\n")
    os.utime(path, ns=(before.st_atime_ns, before.st_mtime_ns))
    assert workspace.load_devices_yaml_preview(path) == [{"alias": "new", "vid": 0x0403}]
    path.write_text(invalid)
    assert workspace.load_devices_yaml_preview(path) == []


def test_can_log_api_reads_transmit_and_uds_rows_and_ignores_invalid_timestamps(tmp_path: Path) -> None:
    (tmp_path / "can_tx.jsonl").write_text(
        '{"id":"0x123","extended":false,"rtr":false,"data":"e8035000",'
        '"submitted":true,"submission_indeterminate":false}\n'
        '{"id":"0X123","extended":false,"rtr":true,"dlc":4,"data":""}\n'
    )
    (tmp_path / "uds.jsonl").write_text(
        '{"ts":1.5,"dir":"rx","id":"0x7E8","extended":false,"dlc":3,"data":"026201"}\n'
        '{"ts":2.0,"dir":"rx","id":"0x7E8","extended":false,"data":"0262"}\n'
        '{"ts":NaN,"dir":"rx","id":"0x7E8","extended":false,"dlc":3,"data":"026201"}\n'
        '{"ts":1e999,"dir":"rx","id":"0x7E8","extended":false,"dlc":3,"data":"026201"}\n'
    )
    (tmp_path / "bus.dbc").write_text(SAMPLE_DBC)
    app = create_app(
        PanelConfig(workspace=tmp_path, auth_token=None, disable_analysis=True),
        session_override=FakeMcpSession(tmp_path),
        enable_watcher=False,
    )
    with TestClient(app) as client:
        tx = client.get("/api/artifacts/can", params={"path": "can_tx.jsonl", "dbc": "bus.dbc"})
        uds = client.get("/api/artifacts/can", params={"path": "uds.jsonl"})
    tx.raise_for_status()
    uds.raise_for_status()
    assert tx.json()["frames"] == [{
        "index": 0, "timestamp": None, "arbitration_id": "0x123", "extended": False, "rtr": False,
        "dlc": 4, "data_hex": "E8 03 50 00", "decoded": {"RPM": 1000, "Temp": 40},
    }, {
        "index": 1, "timestamp": None, "arbitration_id": "0X123", "extended": False, "rtr": True,
        "dlc": 4, "data_hex": "", "decoded": None,
    }]
    assert uds.json()["total_frames"] == 2
    assert uds.json()["frames"] == [{
        "index": 0, "timestamp": 1.5, "arbitration_id": "0x7E8", "extended": False, "rtr": False,
        "dlc": 3, "data_hex": "02 62 01", "decoded": None,
    }, {
        "index": 1, "timestamp": 2.0, "arbitration_id": "0x7E8", "extended": False, "rtr": False,
        "dlc": 2, "data_hex": "02 62", "decoded": None,
    }]


def test_can_log_http_rejects_truncated_open_snapshot(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    path = tmp_path / "active.jsonl"
    row = '{"id":"0x123","extended":false,"rtr":false,"data":""}\n'
    path.write_text(row * 2)
    open_artifact = workspace.open_workspace_file_ro

    def open_then_truncate(directory: Path, rel: str, **kwargs):
        opened = open_artifact(directory, rel, **kwargs)
        path.write_text(row)
        return opened

    monkeypatch.setattr(workspace, "open_workspace_file_ro", open_then_truncate)
    app = create_app(
        PanelConfig(workspace=tmp_path, auth_token=None, disable_analysis=True),
        session_override=FakeMcpSession(tmp_path),
        enable_watcher=False,
    )
    with TestClient(app) as client:
        response = client.get("/api/artifacts/can", params={"path": path.name})
    assert response.status_code == 409
    assert response.json()["error_code"] == "workspace_violation"


def test_audit_tailer_and_latch_grouping(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    audit_dir = ws / ".audit"
    audit_dir.mkdir(parents=True, mode=0o700)
    ledger = audit_dir / "write_audit.jsonl"

    aid1 = "11111111-1111-4111-8111-111111111111"
    aid2 = "22222222-2222-4222-8222-222222222222"
    lines = [
        {
            "ts": "2026-12-05T01:00:00Z",
            "audit_id": aid1,
            "phase": "started",
            "tool": "write_serial",
            "capability": "serial_tx",
        },
        {
            "ts": "2026-12-05T01:00:01Z",
            "audit_id": aid1,
            "phase": "completed",
            "tool": "write_serial",
            "invocations": [{"kind": "serial_write", "requested_bytes": 4}],
        },
        {
            "ts": "2026-12-05T01:01:00Z",
            "audit_id": aid2,
            "phase": "started",
            "tool": "write_spi_flash_verified",
            "capability": "spi_program",
        },
        {
            "ts": "2026-12-05T01:01:20Z",
            "audit_id": aid2,
            "phase": "latched",
            "tool": "write_spi_flash_verified",
            "error": "readback mismatch",
        },
    ]
    ledger.write_text("\n".join(json.dumps(x) for x in lines) + "\n", encoding="utf-8")

    tailer = ReadOnlyAuditTailer(ws)
    snap = json.loads(tailer.snapshot_json())
    assert snap["ledger_exists"] is True
    assert snap["total_transactions"] == 2
    assert snap["latched"] is True
    assert snap["latched_ids"] == [aid2]
    assert snap["unresolved_ids"] == [aid2]
    assert [tx["audit_id"] for tx in snap["transactions"]] == [aid2, aid1]
    assert json.loads(tailer.transaction_json(aid2))["invocations"] == []
    assert json.loads(tailer.transaction_json(aid1))["invocations"] == lines[1]["invocations"]

    # Append operator_cleared line and verify incremental tail clears latch
    cleared_rec = {
        "ts": "2026-12-05T01:05:00Z",
        "audit_id": aid2,
        "phase": "operator_cleared",
        "tool": "write_spi_flash_verified",
    }
    with ledger.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(cleared_rec) + "\n")

    snap2 = json.loads(tailer.snapshot_json())
    assert snap2["latched"] is False
    assert snap2["unresolved_ids"] == []
    assert snap2["total_records"] == 5

    # Strict NaN rejection in audit JSONL + marker creation/removal detection
    with ledger.open("a", encoding="utf-8") as fh:
        fh.write('{"audit_id": "bad", "phase": "started", "x": NaN}\n')
    snap_nan = json.loads(tailer.snapshot_json())
    assert snap_nan["malformed_lines"] == 1
    assert snap_nan["total_records"] == 5
    assert snap_nan["latched"] is True

    marker_file = audit_dir / ".write_audit.outstanding.44444444-4444-4444-8444-444444444444"
    marker_file.write_text("", encoding="utf-8")
    _, snap_m = tailer.summary()
    assert snap_m["latched"] is True
    assert "44444444-4444-4444-8444-444444444444" in snap_m["outstanding_markers"]
    marker_file.unlink()
    _, snap_m2 = tailer.summary()
    assert snap_m2["latched"] is True
    assert snap_m2["outstanding_markers"] == []

    ledger.unlink()
    marker_file.touch()
    orphan = json.loads(tailer.snapshot_json())
    assert orphan["latched"] is True
    assert orphan["ledger_exists"] is False
    assert orphan["transactions"] == []


def test_audit_transaction_revision_tracks_its_own_phases_and_marker(tmp_path: Path) -> None:
    tailer = ReadOnlyAuditTailer(tmp_path)
    ledger = tailer.ledger_path
    ledger.parent.mkdir()
    first_id = "11111111-1111-4111-8111-111111111111"
    other_id = "22222222-2222-4222-8222-222222222222"

    def append(audit_id: str, *phases: str) -> None:
        with ledger.open("a") as stream:
            for phase in phases:
                stream.write(json.dumps({"audit_id": audit_id, "phase": phase}) + "\n")

    def revisions() -> tuple[int, dict[str, int]]:
        page = json.loads(tailer.snapshot_json())
        detail = json.loads(tailer.transaction_json(first_id))
        per_tx = {row["audit_id"]: row["tx_revision"] for row in page["transactions"]}
        assert (detail["epoch"], detail["revision"], detail["tx_revision"]) == (
            page["epoch"], page["revision"], per_tx[first_id],
        )
        return page["revision"], per_tx

    append(first_id, "started", "completed")
    first_revision, per_tx = revisions()
    assert per_tx == {first_id: first_revision}

    append(other_id, "started", "completed")
    second_revision, per_tx = revisions()
    assert second_revision > first_revision
    assert per_tx == {first_id: first_revision, other_id: second_revision}

    append(first_id, "operator_cleared")
    phase_revision, per_tx = revisions()
    assert phase_revision > second_revision
    assert per_tx == {first_id: phase_revision, other_id: second_revision}
    assert json.loads(tailer.transaction_json(first_id))["phases"] == ["started", "completed", "operator_cleared"]

    marker = ledger.parent / f".write_audit.outstanding.{first_id}"
    marker.touch()
    marked_revision, per_tx = revisions()
    assert marked_revision > phase_revision
    assert per_tx == {first_id: marked_revision, other_id: second_revision}
    marker.unlink()
    cleared_revision, per_tx = revisions()
    assert cleared_revision > marked_revision
    assert per_tx == {first_id: cleared_revision, other_id: second_revision}
    assert revisions() == (cleared_revision, per_tx)


def test_audit_marker_cache_tracks_renames_and_directory_replacement(tmp_path: Path) -> None:
    tailer = ReadOnlyAuditTailer(tmp_path)
    directory = tailer.ledger_path.parent
    directory.mkdir()
    first = "11111111-1111-4111-8111-111111111111"
    second = "22222222-2222-4222-8222-222222222222"
    marker = directory / f".write_audit.outstanding.{first}"
    marker.touch()
    st = directory.stat()

    revision, snap = tailer.summary()
    assert snap["outstanding_markers"] == [first]
    assert tailer.summary_since(revision) is None

    marker.rename(directory / f".write_audit.outstanding.{second}")
    os.utime(directory, ns=(st.st_atime_ns, st.st_mtime_ns))
    renamed = tailer.summary_since(revision)
    assert renamed is not None
    _, snap = renamed
    assert snap["latched"] is True and snap["outstanding_markers"] == [second]

    directory.rename(tmp_path / "retired")
    directory.mkdir()
    (directory / f".write_audit.outstanding.{first}").touch()
    os.utime(directory, ns=(st.st_atime_ns, st.st_mtime_ns))
    assert json.loads(tailer.snapshot_json())["outstanding_markers"] == [first]


@pytest.mark.parametrize("entry_kind", ["symlink", "directory", "fifo", "missing_id"])
def test_audit_latches_for_malformed_outstanding_entries(tmp_path: Path, entry_kind: str) -> None:
    tailer = ReadOnlyAuditTailer(tmp_path)
    directory = tailer.ledger_path.parent
    directory.mkdir()
    audit_id = "11111111-1111-4111-8111-111111111111"
    prefix = ".write_audit.outstanding."
    marker = directory / (prefix if entry_kind == "missing_id" else prefix + audit_id)
    if entry_kind == "symlink":
        marker.symlink_to(tmp_path / "does-not-exist")
    elif entry_kind == "directory":
        marker.mkdir()
    elif entry_kind == "fifo":
        os.mkfifo(marker)
    else:
        marker.touch()

    _, snapshot = tailer.summary()
    assert snapshot["latched"] is True
    assert snapshot["outstanding_markers"] == [prefix if entry_kind == "missing_id" else audit_id]

    if entry_kind == "directory":
        marker.rmdir()
    else:
        marker.unlink()
    _, snapshot = tailer.summary()
    assert snapshot["latched"] is False and snapshot["outstanding_markers"] == []


def test_audit_summary_returns_independent_lists_and_refreshes_on_append(tmp_path: Path) -> None:
    tailer = ReadOnlyAuditTailer(tmp_path)
    ledger = tailer.ledger_path
    ledger.parent.mkdir()
    audit_id = "11111111-1111-4111-8111-111111111111"
    marker_id = "22222222-2222-4222-8222-222222222222"
    (ledger.parent / f".write_audit.outstanding.{marker_id}").touch()
    ledger.write_text(json.dumps({"audit_id": audit_id, "phase": "started"}) + "\n")

    revision, summary = tailer.summary()
    assert summary["unresolved_ids"] == [audit_id, marker_id]
    summary["unresolved_ids"].clear()
    summary["outstanding_markers"].clear()
    snapshot = json.loads(tailer.snapshot_json())
    assert snapshot["unresolved_ids"] == [audit_id, marker_id]
    assert snapshot["outstanding_markers"] == [marker_id]

    with ledger.open("a") as writer:
        writer.write(json.dumps({"audit_id": audit_id, "phase": "completed"}) + "\n")
    updated = tailer.summary_since(revision)
    assert updated is not None
    _, summary = updated
    assert summary["total_records"] == 2 and summary["unresolved_ids"] == [marker_id]
    assert summary["outstanding_markers"] == [marker_id]


async def test_audit_history_in_flight_does_not_overwrite_new_revision(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    tailer = ReadOnlyAuditTailer(tmp_path)
    ledger = tailer.ledger_path
    ledger.parent.mkdir()
    audit_id = "11111111-1111-4111-8111-111111111111"
    first_record = {"audit_id": audit_id, "phase": "started"}
    ledger.write_text(json.dumps(first_record) + "\n")

    loop = asyncio.get_running_loop()
    encoding = asyncio.Event()
    resume = threading.Event()
    dump_json = audit_tail._AUDIT_JSON.dump_json

    def pause_first_snapshot(snapshot):
        if snapshot["total_records"] == 1:
            loop.call_soon_threadsafe(encoding.set)
            if not resume.wait(3):
                raise TimeoutError("waiting to serialize the captured audit revision")
        return dump_json(snapshot)

    monkeypatch.setattr(audit_tail._AUDIT_JSON, "dump_json", pause_first_snapshot)
    async with asyncio.timeout(3), asyncio.TaskGroup() as group:
        original = group.create_task(asyncio.to_thread(tailer.snapshot_json))
        try:
            await encoding.wait()
            with ledger.open("a") as writer:
                writer.write(json.dumps({**first_record, "phase": "completed"}) + "\n")
            _, summary = await asyncio.to_thread(tailer.summary)
            assert summary["total_records"] == 2 and summary["latched"] is False
        finally:
            resume.set()

    (old_tx,) = json.loads(original.result())["transactions"]
    assert old_tx["status"] == "started"
    (current_tx,) = json.loads(tailer.snapshot_json())["transactions"]
    assert current_tx["status"] == "completed"


@pytest.mark.parametrize("interruption", ["io_error", "directory_change"])
def test_audit_marker_scan_never_clears_known_latch_on_incomplete_listing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, interruption: str
) -> None:
    tailer = ReadOnlyAuditTailer(tmp_path)
    directory = tailer.ledger_path.parent
    directory.mkdir()
    marker = directory / ".write_audit.outstanding.11111111-1111-4111-8111-111111111111"
    marker.touch()
    revision, snap = tailer.summary()
    assert snap["latched"] is True
    marker.unlink()
    scandir = os.scandir

    @contextmanager
    def interrupted_scan(fd: int):
        with scandir(fd) as entries:
            yield entries
        if interruption == "io_error":
            raise OSError("incomplete audit directory read")
        other = directory / "other"
        if other.exists():
            other.unlink()
        else:
            other.touch()

    with monkeypatch.context() as patch:
        patch.setattr(audit_tail.os, "scandir", interrupted_scan)
        unavailable = tailer.summary_since(revision)
        assert unavailable is not None
        revision, snap = unavailable
        assert snap["read_unavailable"] is True and snap["latched"] is True
        assert snap["outstanding_markers"] == [marker.name.rsplit(".", 1)[1]]
        assert tailer.summary_since(revision) is None

    cleared = tailer.summary_since(revision)
    assert cleared is not None
    _, snap = cleared
    assert snap["latched"] is False and snap["outstanding_markers"] == []
    assert snap["read_unavailable"] is False


@pytest.mark.parametrize(
    ("blocked_leaf", "previously_read"),
    [(".audit", True), ("write_audit.jsonl", True), ("write_audit.jsonl", False)],
)
def test_audit_open_failure_latches_panel_until_readable(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, blocked_leaf: str, previously_read: bool
) -> None:
    app = create_app(
        PanelConfig(workspace=tmp_path, observe_only=True, disable_analysis=True), enable_watcher=False
    )
    audit_id = "11111111-1111-4111-8111-111111111111"
    original_open = os.open

    def deny_audit_open(path, flags, *args, dir_fd=None):
        if dir_fd is not None and path == blocked_leaf:
            raise PermissionError(errno.EACCES, "permission denied", path)
        return original_open(path, flags, *args, dir_fd=dir_fd)

    with TestClient(app) as client:
        directory = tmp_path / ".audit"
        directory.mkdir()
        (directory / "write_audit.jsonl").write_text(
            json.dumps({"audit_id": audit_id, "phase": "denied"}) + "\n"
        )
        if previously_read:
            before = client.get("/api/audit").json()
            assert before["latched"] is False and before["total_records"] == 1

        with monkeypatch.context() as patch:
            patch.setattr(audit_tail.os, "open", deny_audit_open)
            audit = client.get("/api/audit").json()
            status = client.get("/api/status").json()["audit_summary"]
            assert audit["read_unavailable"] is status["read_unavailable"] is True
            assert audit["latched"] is status["latched"] is True
            assert [tx["audit_id"] for tx in audit["transactions"]] == ([audit_id] if previously_read else [])

        recovered = client.get("/api/audit").json()
        assert recovered["read_unavailable"] is False and recovered["latched"] is False
        assert [tx["audit_id"] for tx in recovered["transactions"]] == [audit_id]


def test_audit_tail_carries_partial_rows_and_discards_an_oversized_line_once(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    limit = 160
    monkeypatch.setattr(audit_tail, "_MAX_LINE_BYTES", limit)
    tailer = ReadOnlyAuditTailer(tmp_path)
    ledger = tailer.ledger_path
    ledger.parent.mkdir()
    ledger.touch()
    revision, _ = tailer.summary()
    first = json.dumps({
        "audit_id": "11111111-1111-4111-8111-111111111111", "tool": "test", "phase": "started",
    }).encode().ljust(limit - 1)
    second = first.rstrip().replace(b'"started"', b'"completed"')

    with ledger.open("ab", buffering=0) as writer:
        for chunk in range(5):
            writer.write(b"z" * 71)
            current, snap = tailer.summary()
            if chunk in (0, 2):
                assert current > revision
                revision = current
            else:
                assert current == revision
            assert snap["malformed_lines"] == int(chunk >= 2)
            assert snap["incomplete_trailing_line"] is True
            assert snap["total_records"] == 0
            assert snap["latched"] is True
        writer.write(b"\n")
        current, snap = tailer.summary()
        assert current > revision and snap["incomplete_trailing_line"] is False
        writer.write(first[:75])
        _, snap = tailer.summary()
        assert snap["malformed_lines"] == 1 and snap["total_records"] == 0
        assert snap["incomplete_trailing_line"] is True
        writer.write(first[75:] + b"\n" + second + b"\n")

    snap = json.loads(tailer.snapshot_json())
    assert snap["total_records"] == 2 and snap["malformed_lines"] == 1
    assert snap["incomplete_trailing_line"] is False
    detail = json.loads(tailer.transaction_json(snap["transactions"][0]["audit_id"]))
    assert detail["phases"] == ["started", "completed"]
    assert snap["latched"] is True


def test_audit_partial_first_record_blocks_until_complete(tmp_path: Path) -> None:
    tailer = ReadOnlyAuditTailer(tmp_path)
    ledger = tailer.ledger_path
    ledger.parent.mkdir()
    row = b'{"audit_id":"11111111-1111-4111-8111-111111111111","phase":"denied"}'
    ledger.write_bytes(row)

    revision, partial = tailer.summary()
    assert partial["latched"] and partial["incomplete_trailing_line"]
    assert partial["total_records"] == partial["malformed_lines"] == 0
    with ledger.open("ab") as writer:
        writer.write(b"\n")

    complete = json.loads(tailer.snapshot_json())
    assert complete["revision"] > revision
    assert not complete["latched"] and not complete["incomplete_trailing_line"]
    assert complete["total_records"] == 1 and complete["malformed_lines"] == 0


@pytest.mark.parametrize(
    "phases",
    [
        [(1, "completed")],
        [(1, "started"), (1, "started"), (1, "completed")],
        [(1, "latched"), (2, "started"), (1, "operator_cleared")],
    ],
)
def test_audit_invalid_lifecycle_keeps_history_latched_until_replaced(
    tmp_path: Path, phases: list[tuple[int, str]]
) -> None:
    tailer = ReadOnlyAuditTailer(tmp_path)
    ledger = tailer.ledger_path
    ledger.parent.mkdir()

    def row(item: tuple[int, str]) -> str:
        index, phase = item
        return json.dumps({"audit_id": f"11111111-1111-4111-8111-{index:012x}", "phase": phase}) + "\n"

    ledger.write_text("".join(map(row, phases)) + row((3, "denied")))
    snapshot = json.loads(tailer.snapshot_json())
    assert snapshot["malformed_lines"] == 1
    assert snapshot["total_records"] == len(phases)
    assert snapshot["latched"] is True and snapshot["unresolved_ids"] == []

    ledger.write_text(row((3, "denied")))
    snapshot = json.loads(tailer.snapshot_json())
    assert snapshot["malformed_lines"] == 0
    assert snapshot["latched"] is False


def test_audit_tail_rebuilds_after_same_inode_truncate_and_regrow(tmp_path: Path) -> None:
    tailer = ReadOnlyAuditTailer(tmp_path)
    ledger = tailer.ledger_path
    ledger.parent.mkdir()
    old_id = "11111111-1111-4111-8111-111111111111"
    new_id = "22222222-2222-4222-8222-222222222222"

    def record(audit_id: str, phase: str) -> str:
        return json.dumps({"audit_id": audit_id, "tool": "test", "phase": phase})

    ledger.write_text(record(old_id, "latched") + "\n" + record(old_id, "failed")[:45])
    before = ledger.stat()
    revision, snap = tailer.summary()
    assert snap["latched_ids"] == [old_id] and snap["total_records"] == 1

    ledger.write_text(record(new_id, "started") + "\n" + record(new_id, "completed") + "\n")
    after = ledger.stat()
    assert after.st_ino == before.st_ino and after.st_size > before.st_size

    updated, snap = tailer.summary()
    assert updated > revision
    assert snap["total_records"] == 2 and snap["malformed_lines"] == 0
    assert snap["latched"] is False
    (transaction,) = json.loads(tailer.snapshot_json())["transactions"]
    assert transaction["audit_id"] == new_id and transaction["status"] == "completed"
    assert json.loads(tailer.transaction_json(new_id))["phases"] == ["started", "completed"]


@pytest.mark.parametrize("during_scan", [False, True])
@pytest.mark.parametrize("position", ["head", "middle"])
def test_audit_detects_growth_with_rewritten_prefix(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, during_scan: bool, position: str
) -> None:
    tailer = ReadOnlyAuditTailer(tmp_path)
    ledger = tailer.ledger_path
    ledger.parent.mkdir()

    def row(index: int, phase: str = "denied", *, note: str = "") -> bytes:
        audit_id = f"11111111-1111-4111-8111-{index:012x}"
        return json.dumps({"audit_id": audit_id, "phase": phase, "note": note}).encode().ljust(160) + b"\n"

    middle = position == "middle"
    old_row, new_row = (row(1), row(2, "latched")) if middle else (row(1, "latched"), row(2))
    retained_head = row(6, note="head" * 100) if middle else b""
    retained_tail = row(3, note="unchanged" * 64)
    appended = row(4)
    ledger.write_bytes(retained_head + old_row + retained_tail)
    before = ledger.stat()
    _, initial = tailer.summary()
    assert initial["latched"] is not middle and initial["total_records"] == (3 if middle else 2)

    replacement = retained_head + new_row + retained_tail + appended
    if during_scan:
        with ledger.open("ab") as writer:
            writer.write(appended)
        read_delta = audit_tail._read_audit_delta

        def rewrite_after_read(*args):
            delta = read_delta(*args)
            ledger.write_bytes(replacement + row(5))
            return delta

        with monkeypatch.context() as patch:
            patch.setattr(audit_tail, "_read_audit_delta", rewrite_after_read)
            _, retrying = tailer.summary()
        assert retrying["read_unavailable"] and retrying["latched"]
        assert retrying["total_records"] == initial["total_records"]
        assert retrying["latched_ids"] == initial["latched_ids"]
    else:
        ledger.write_bytes(replacement)

    after = ledger.stat()
    assert after.st_ino == before.st_ino and after.st_size > before.st_size
    recovered = json.loads(tailer.snapshot_json())
    assert recovered["latched"] is middle and recovered["read_unavailable"] is False
    assert recovered["total_records"] == initial["total_records"] + (2 if during_scan else 1)
    assert recovered["latched_ids"] == (["11111111-1111-4111-8111-000000000002"] if middle else [])


def test_wire_json_nesting_limit_at_shortest_container_input() -> None:
    allowed = b"[" * 64 + b"]" * 64
    assert decode_wire_json(allowed) == json.loads(allowed)
    with pytest.raises(ValueError, match="oversized JSON nesting"):
        decode_wire_json(b"[" + allowed + b"]")


def test_audit_http_skips_unserializable_rows_and_preserves_corrupt_marker_signal(tmp_path: Path) -> None:
    audit_dir = tmp_path / ".audit"
    audit_dir.mkdir()
    base = b'{"audit_id":"11111111-1111-4111-8111-111111111111","tool":"test","phase":"denied"'
    malformed = [
        base + b',"payload":1e999}',
        base + rb',"payload":"\uD800"}',
        base + b',"phase":"started"}',
        base + b',"payload":' + b"[" * 64 + b"0" + b"]" * 64 + b"}",
        base + b',"payload":' + b"1" * 641 + b"}",
        base.replace(b'"denied"', b'"unknown"') + b"}",
        base.replace(b"11111111-1111-4111-8111-111111111111", b"invalid") + b"}",
    ]
    big = b"1" * 640
    valid = b" \t" + base + rb',"note":"ok \ud83d\ude42","payload":' + big + b"}"
    (audit_dir / "write_audit.jsonl").write_bytes(b"\n".join([*malformed, valid]) + b"\n")
    marker = Path(os.fsdecode(os.fsencode(audit_dir) + b"/.write_audit.outstanding.\xff"))
    marker.touch()
    app = create_app(
        PanelConfig(workspace=tmp_path, auth_token=None, disable_analysis=True),
        session_override=FakeMcpSession(tmp_path),
        enable_watcher=False,
    )
    with TestClient(app) as client:
        response = client.get("/api/audit")
        audit_id = "11111111-1111-4111-8111-111111111111"
        detail = client.get(f"/api/audit/{audit_id}").raise_for_status().json()
        record = client.get(f"/api/audit/{audit_id}?record=0").raise_for_status().json()
        status = client.get("/api/status").json()["audit_summary"]
    response.raise_for_status()
    assert response.headers["cache-control"] == "no-store"
    snapshot = response.json()
    assert snapshot["malformed_lines"] == len(malformed)
    assert snapshot["total_records"] == 1
    assert detail["note"] == "ok \U0001f642" and detail["revision"] == snapshot["revision"]
    assert record["record"]["payload"] == int(big) and record["total_records"] == 1
    assert snapshot["latched"] is True and snapshot["outstanding_markers"] == [r"\udcff"]
    assert status["latched"] is True and status["malformed_lines"] == len(malformed)


def test_audit_http_pages_compact_rows_without_hiding_older_matches(tmp_path: Path) -> None:
    directory = tmp_path / ".audit"
    directory.mkdir()
    ledger = directory / "write_audit.jsonl"
    ids = [f"00000000-0000-4000-8000-{n:012x}" for n in range(137)]
    oldest = {"audit_id": ids[0], "phase": "denied", "tool": "early", "error": "BÜS"}
    with ledger.open("w") as fh:
        fh.write(json.dumps(oldest) + "\n")
        for audit_id in ids[1:]:
            fh.write(json.dumps({
                "audit_id": audit_id, "phase": "denied", "tool": "later",
                "target": {"transcript": "x" * 16384}, "error": ids[0],
            }) + "\n")
    marker = directory / f".write_audit.outstanding.{ids[0]}"
    marker.touch()
    app = create_app(
        PanelConfig(workspace=tmp_path, observe_only=True, disable_analysis=True), enable_watcher=False
    )
    with TestClient(app) as client:
        response = client.get("/api/audit").raise_for_status()
        first = response.json()
        second = client.get("/api/audit?offset=50").raise_for_status().json()
        last = client.get("/api/audit?offset=100").raise_for_status().json()
        assert first["total_matched"] == first["total_transactions"] == 137
        assert first["unresolved_ids"] == [ids[0]] and first["latched"]
        assert len(response.content) < 32_768 and response.headers["cache-control"] == "no-store"
        assert [page["offset"] for page in (first, second, last)] == [0, 50, 100]
        assert [tx["audit_id"] for page in (first, second, last) for tx in page["transactions"]] == ids[::-1]

        for q in ("büS", "EARLY", ids[0].upper()):
            hit = client.get("/api/audit", params={"q": q, "phase": "denied"}).raise_for_status().json()
            assert hit["total_matched"] == 1
            (tx,) = hit["transactions"]
            assert tx["audit_id"] == ids[0] and tx["outstanding_marker"]
        assert client.get("/api/audit?phase=completed").raise_for_status().json()["total_matched"] == 0
        for params in ({"limit": 101}, {"limit": 0}, {"offset": -1}, {"q": "x" * 201}):
            assert client.get("/api/audit", params=params).status_code == 422

        ledger.write_text(json.dumps(oldest) + "\n")
        replacement = client.get("/api/audit?offset=100").raise_for_status().json()
        assert replacement["revision"] > first["revision"]
        assert replacement["offset"] == 0 and replacement["total_matched"] == 1
        detail = client.get(f"/api/audit/{ids[0]}").raise_for_status().json()
        assert (detail["epoch"], detail["revision"], detail["error"]) == (
            replacement["epoch"], replacement["revision"], oldest["error"]
        )
        assert client.get(f"/api/audit/{ids[-1]}").status_code == 404


def test_audit_http_keeps_older_phase_records_addressable_individually(tmp_path: Path) -> None:
    audit_id = "11111111-1111-4111-8111-111111111111"
    ledger = ReadOnlyAuditTailer(tmp_path).ledger_path
    ledger.parent.mkdir()
    first = {"audit_id": audit_id, "phase": "started", "payload": "original evidence"}
    with ledger.open("w") as fh:
        fh.write(json.dumps(first) + "\n")
        for _ in range(40):
            fh.write(json.dumps({"audit_id": audit_id, "phase": "operator_cleared"}) + "\n")
    app = create_app(
        PanelConfig(workspace=tmp_path, observe_only=True, disable_analysis=True), enable_watcher=False
    )
    with TestClient(app) as client:
        url = f"/api/audit/{audit_id}"
        detail = client.get(url).raise_for_status().json()
        oldest = client.get(f"{url}?record=0").raise_for_status().json()
        newest = client.get(f"{url}?record=40").raise_for_status().json()
        assert client.get(f"{url}?record=41").status_code == 404
        assert client.get(f"{url}?record=-1").status_code == 422
    assert detail["total_records"] == 41 and detail["phases"] == ["operator_cleared"] * 32
    assert oldest["record"] == first and oldest["revision"] == detail["revision"]
    assert newest["record"]["phase"] == "operator_cleared" and newest["total_records"] == 41


def test_audit_tailer_does_not_wait_for_a_fifo_writer(tmp_path: Path) -> None:
    ledger = ReadOnlyAuditTailer(tmp_path).ledger_path
    ledger.parent.mkdir()
    os.mkfifo(ledger)
    code = (
        "import json\n"
        "from pathlib import Path\n"
        "from sys import argv\n"
        "from bench_panel.audit_tail import ReadOnlyAuditTailer\n"
        "snapshot = json.loads(ReadOnlyAuditTailer(Path(argv[1])).snapshot_json())\n"
        "assert not snapshot['ledger_exists'] and snapshot['read_unavailable'] and snapshot['latched']\n"
    )
    subprocess.run([sys.executable, "-c", code, str(tmp_path)], timeout=3, check=True)


async def test_audit_sse_reports_changes_already_seen_by_an_http_reader(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import watchfiles

    tailer = ReadOnlyAuditTailer(tmp_path)
    ledger = tailer.ledger_path
    ledger.parent.mkdir()
    record = {"audit_id": "11111111-1111-4111-8111-111111111111", "tool": "test", "phase": "latched"}
    ledger.write_text(json.dumps(record).ljust(160) + "\n")
    before = ledger.stat()
    stop = asyncio.Event()
    touched = {(watchfiles.Change.modified, str(ledger))}

    async def changes(*_args, **_kwargs):
        assert json.loads(await asyncio.to_thread(tailer.snapshot_json))["latched"] is True
        yield touched
        yield touched  # The same ledger generation should not emit again.
        ledger.write_text(json.dumps({**record, "phase": "denied"}).ljust(160) + "\n")
        os.utime(ledger, ns=(before.st_atime_ns, before.st_mtime_ns))
        assert json.loads(await asyncio.to_thread(tailer.snapshot_json))["latched"] is False
        yield set()  # Recover changes even when the filesystem notification was lost.
        saved = ledger.with_suffix(".saved")
        ledger.rename(saved)
        ledger.symlink_to(saved)
        yield set()
        ledger.unlink()
        saved.rename(ledger)
        yield set()
        stop.set()

    monkeypatch.setattr(watchfiles, "awatch", changes)
    events = EventHub()
    queue = events.subscribe()
    async with asyncio.timeout(2):
        await watch_workspace_loop(tmp_path, tailer, events, stop)

    epoch = tailer.summary()[1]["epoch"]
    previous_revision = 0
    for index, (latched, unavailable) in enumerate(((True, False), (False, False), (True, True), (False, False))):
        frame = queue.get_nowait()
        assert frame is not None
        event, payload = frame.splitlines()[:2]
        assert event == b"event: audit_append"
        summary = json.loads(payload.removeprefix(b"data: "))["summary"]
        assert summary["latched"] is latched and summary["read_unavailable"] is unavailable
        assert summary["epoch"] == epoch and summary["revision"] > previous_revision
        previous_revision = summary["revision"]
        if index == 0:
            attached = queue.get_nowait()
            assert attached is not None and attached.startswith(b"event: artifact_changed\n")
    assert queue.empty()


@pytest.mark.parametrize("protocol_error", [False, True])
async def test_bridge_publishes_audit_latch_on_upstream_failure(tmp_path: Path, protocol_error: bool) -> None:
    ledger = ReadOnlyAuditTailer(tmp_path).ledger_path
    ledger.parent.mkdir()
    audit_id = "11111111-1111-4111-8111-111111111111"

    class LatchingSession(FakeMcpSession):
        async def call_tool(self, name: str, arguments: dict[str, Any]) -> CallToolResult:
            if name != "capture_serial":
                return await super().call_tool(name, arguments)
            ledger.write_text(json.dumps({"audit_id": audit_id, "phase": "latched"}) + "\n")
            message = f"indeterminate_audit: sample audit failure (audit_id={audit_id})"
            if protocol_error:
                raise McpError(ErrorData(code=-32000, message=message))
            return CallToolResult(
                content=[TextContent(type="text", text=message)],
                structuredContent={"audit_id": "not-an-audit-id"},
                isError=True,
            )

    app = create_app(
        PanelConfig(workspace=tmp_path, disable_analysis=True),
        session_override=LatchingSession(tmp_path),
        enable_watcher=False,
    )
    async with asyncio.timeout(2), app.router.lifespan_context(app):
        before = await app.state.bridge.status_snapshot()
        assert not before["audit_summary"]["latched"]
        hub = app.state.events
        queue = hub.subscribe()
        result = (await app.state.bridge.call_tool("capture_serial")).panel
        assert not result["ok"] and result["error_code"] == "indeterminate_audit" and result["audit_id"] == audit_id

        for event in ("op_started", "op_finished", "status"):
            frame = await queue.get()
            assert frame is not None
            assert frame.startswith(f"event: {event}\n".encode())
        summary = json.loads(frame.split(b"\ndata: ", 1)[1])["audit_summary"]
        assert summary["latched"] and summary["latched_ids"] == [audit_id]
        assert summary["revision"] > before["audit_summary"]["revision"]


def test_mcp_rejects_invalid_utf8_json_and_request_envelopes(tmp_path: Path) -> None:
    app = create_app(PanelConfig(workspace=tmp_path, observe_only=True, disable_analysis=True), enable_watcher=False)
    cases = [
        (b'{"jsonrpc":"1.0","id":1,"method":"ping"}', -32600),
        (b'[{"jsonrpc":"2.0","id":1,"method":"ping"}]', -32600),
        (b'{"jsonrpc":"2.0","id":null,"method":"ping"}', -32600),
        (b'{"jsonrpc":"2.0","id":true,"method":"ping"}', -32600),
        (b'{"jsonrpc":"2.0","id":1.1,"method":"ping"}', -32600),
        (b'{"jsonrpc":"2.0","id":{},"method":"ping"}', -32600),
        (b'{"jsonrpc":"2.0","id":1,"method":"ping","params":null}', -32602),
        (b'{"jsonrpc":"2.0","id":1,"method":"ping","method":"ping"}', -32700),
        (b'{"jsonrpc":"2.0","id":1,"method":"ping","params":{"number":1e999}}', -32700),
        (rb'{"jsonrpc":"2.0","id":"\ud800","method":"ping"}', -32700),
        ('{"jsonrpc":"2.0","id":1,"method":"ping"}'.encode("utf-16"), -32700),
        (b'{"jsonrpc":"2.0","id":1,"method":"ping","params":' + b"[" * 64 + b"0" + b"]" * 64 + b"}", -32700),
    ]
    with TestClient(app) as client:
        for raw, code in cases:
            response = client.post("/mcp", content=raw)
            assert response.status_code == 400, raw
            assert response.json()["error"]["code"] == code, raw
            assert "mcp-session-id" not in response.headers
        assert client.get("/api/status").json()["mcp_sessions"] == []


def test_mcp_validates_client_responses_and_notification_envelopes(tmp_path: Path) -> None:
    app = create_app(PanelConfig(workspace=tmp_path, observe_only=True, disable_analysis=True), enable_watcher=False)
    base = {"jsonrpc": "2.0"}
    error = {"code": -32603, "message": "fixture error"}
    with TestClient(app) as client:
        init = {**base, "id": 1, "method": "initialize", "params": MCP_INITIALIZE_PARAMS}
        session_id = client.post("/mcp", json=init).headers["mcp-session-id"]
        headers = {"Mcp-Session-Id": session_id}
        for fields in [
            {"id": 2, "result": {}},
            {"id": "reply", "error": error},
            {"error": error},
            {"method": "notifications/initialized", "params": {"_meta": {}}},
        ]:
            response = client.post("/mcp", headers=headers, json=base | fields)
            assert response.status_code == 202 and not response.content
        for fields in [
            {"id": 2, "result": {}, "error": error},
            {"id": 2, "result": []},
            {"result": {}},
            {"id": 2, "result": {}, "params": {}},
            {"error": {"message": "missing code"}},
            {"error": {"code": -32603}},
            {"error": error | {"code": True}},
            {"error": error | {"code": "-32603"}},
            {"error": error | {"message": 7}},
            {"id": 3, "method": "ping", "result": {}},
            {"id": 3, "method": "notifications/initialized"},
            {"method": "notifications/initialized", "params": {"_meta": []}},
            {"method": "initialize", "params": MCP_INITIALIZE_PARAMS},
        ]:
            assert client.post("/mcp", headers=headers, json=base | fields).status_code == 400, fields
        assert [row["session_id"] for row in client.get("/api/status").json()["mcp_sessions"]] == [session_id]


def test_mcp_version_negotiation_and_singleton_transport_headers(tmp_path: Path) -> None:
    app = create_app(PanelConfig(workspace=tmp_path, observe_only=True, disable_analysis=True), enable_watcher=False)
    init = {"jsonrpc": "2.0", "id": 1, "method": "initialize"}
    ping = {"jsonrpc": "2.0", "id": 2, "method": "ping"}
    with TestClient(app) as client:
        for override in [
            {"protocolVersion": 20251125},
            {"protocolVersion": True},
            {"protocolVersion": ""},
            {"capabilities": {"roots": {"listChanged": "true"}}},
            {"task": {}},
        ]:
            response = client.post("/mcp", json=init | {"params": MCP_INITIALIZE_PARAMS | override})
            assert response.status_code == 400 and response.json()["error"]["code"] == -32602
        for offered, expected in [("2025-06-18", "2025-06-18"), ("2099-01-01", "2025-11-25")]:
            response = client.post("/mcp", json=init | {"params": MCP_INITIALIZE_PARAMS | {"protocolVersion": offered}})
            assert response.raise_for_status().json()["result"]["protocolVersion"] == expected
            session_id = response.headers["mcp-session-id"]
            headers = [("Mcp-Session-Id", session_id), ("MCP-Protocol-Version", expected)]
            assert client.post("/mcp", headers=headers[:1], json=ping).status_code == 200
            for extra in [headers[0], headers[1], ("MCP-Protocol-Version", "2025-03-26")]:
                ambiguous = [*headers, extra]
                assert client.post("/mcp", headers=ambiguous, json=ping).status_code == 400
                assert client.get("/mcp", headers=ambiguous).status_code == 400
                assert client.delete("/mcp", headers=ambiguous).status_code == 400
            assert client.get("/mcp", headers=headers).status_code == 405
            assert client.delete("/mcp", headers=headers).status_code == 204
            assert client.post("/mcp", headers=headers, json=ping).status_code == 404
        duplicate_versions = [("MCP-Protocol-Version", "2025-11-25")] * 2
        assert client.post(
            "/mcp", headers=duplicate_versions, json=init | {"params": MCP_INITIALIZE_PARAMS},
        ).status_code == 400
        assert client.get("/api/status").json()["mcp_sessions"] == []


def test_mcp_task_augmentation_does_not_dispatch_as_a_normal_call(tmp_path: Path) -> None:
    upstream_session = FakeMcpSession(tmp_path)
    app = create_app(
        PanelConfig(workspace=tmp_path, disable_analysis=True), session_override=upstream_session, enable_watcher=False,
    )
    with TestClient(app) as client:
        init = {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": MCP_INITIALIZE_PARAMS}
        headers = {"Mcp-Session-Id": client.post("/mcp", json=init).headers["mcp-session-id"]}
        params = {"name": "capture_serial", "arguments": {"task": "ordinary argument"}}
        call = {"jsonrpc": "2.0", "id": 2, "method": "tools/call"}
        prior_calls = upstream_session.calls.copy()
        response = client.post("/mcp", headers=headers, json=call | {"params": params | {"task": {}}})
        assert response.json()["error"]["code"] == -32601
        assert upstream_session.calls == prior_calls
        # Explicit null optional fields from non-omitting serializers remain valid.
        null_task = client.post("/mcp", headers=headers, json=call | {"params": params | {"task": None}}).json()
        assert null_task["result"]["structuredContent"]["args"] == params["arguments"]
        cancel_nulls = client.post(
            "/mcp",
            headers=headers,
            json={
                "jsonrpc": "2.0",
                "method": "notifications/cancelled",
                "params": {"requestId": 99, "reason": None, "_meta": None},
            },
        )
        assert cancel_nulls.status_code == 202
        null_id_error = client.post(
            "/mcp",
            headers=headers,
            json={"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "client error"}},
        )
        assert null_id_error.status_code == 202
        normal = client.post("/mcp", headers=headers, json=call | {"params": params}).json()
        assert normal["result"]["structuredContent"]["args"] == params["arguments"]


def test_mcp_session_lifecycle_and_eviction(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(events, "_MAX_MCP_SESSIONS", 2)
    app = create_app(PanelConfig(workspace=tmp_path, observe_only=True, disable_analysis=True), enable_watcher=False)
    initialize = {"jsonrpc": "2.0", "id": "init", "method": "initialize", "params": MCP_INITIALIZE_PARAMS}
    ping = {"jsonrpc": "2.0", "id": "ping", "method": "ping"}
    with TestClient(app) as client:
        assert client.post("/mcp", json=ping).status_code == 400
        assert client.post("/mcp", json=initialize, headers={"Mcp-Session-Id": "client-chosen"}).status_code == 400
        assert client.get("/mcp", headers={"Origin": "https://testserver"}).status_code == 403
        assert client.get("/mcp", headers={"Origin": "http://testserver"}).status_code == 405
        bad_version = client.post("/mcp", json=initialize, headers={"MCP-Protocol-Version": "2024-11-05"})
        assert bad_version.status_code == 400
        invalid_init = client.post("/mcp", json={**initialize, "params": {}})
        assert invalid_init.json()["error"]["code"] == -32602
        # Older Streamable HTTP clients negotiate their supported protocolVersion per session.
        older_init = {
            "jsonrpc": "2.0",
            "id": "init-older",
            "method": "initialize",
            "params": {**MCP_INITIALIZE_PARAMS, "protocolVersion": "2025-03-26"},
        }
        older_resp = client.post("/mcp", json=older_init)
        assert older_resp.status_code == 200
        assert older_resp.json()["result"]["protocolVersion"] == "2025-03-26"
        older_sid = older_resp.headers["mcp-session-id"]
        assert (
            client.post(
                "/mcp",
                headers={"Mcp-Session-Id": older_sid, "MCP-Protocol-Version": "2025-03-26"},
                json=ping,
            ).status_code
            == 200
        )
        assert (
            client.post(
                "/mcp",
                headers={"Mcp-Session-Id": older_sid, "MCP-Protocol-Version": "2025-11-25"},
                json=ping,
            ).status_code
            == 400
        )
        assert (
            client.delete(
                "/mcp",
                headers={"Mcp-Session-Id": older_sid, "MCP-Protocol-Version": "2025-03-26"},
            ).status_code
            == 204
        )
        a, b = (client.post("/mcp", json=initialize).headers["mcp-session-id"] for _ in range(2))
        assert a != b
        headers = {"Mcp-Session-Id": a, "MCP-Protocol-Version": "2025-11-25"}
        notice = client.post("/mcp", headers=headers, json={"jsonrpc": "2.0", "method": "notifications/initialized"})
        assert notice.status_code == 202 and not notice.content
        assert client.post("/mcp", headers=headers, json=ping).json()["id"] == "ping"
        mismatch = client.post("/mcp", headers={**headers, "MCP-Protocol-Version": "2025-03-26"}, json=ping)
        assert mismatch.status_code == 400
        c = client.post("/mcp", json=initialize).headers["mcp-session-id"]
        assert client.post("/mcp", headers={"Mcp-Session-Id": b}, json=ping).status_code == 404
        assert client.delete("/mcp", headers=headers).status_code == 204
        assert client.get("/mcp", headers=headers).status_code == 404
        assert client.post("/mcp", headers=headers, json=ping).status_code == 404
        assert [row["session_id"] for row in client.get("/api/status").json()["mcp_sessions"]] == [c]


@pytest.mark.parametrize("channel", ["mcp", "rest"])
async def test_request_body_limits_match_for_declared_and_streamed_sizes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, channel: str
) -> None:
    from bench_panel import app as panel_app

    app = create_app(
        PanelConfig(workspace=tmp_path, observe_only=True, disable_analysis=True, allowed_hosts=("panel",)),
        enable_watcher=False,
    )
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://panel") as client:
        if channel == "mcp":
            endpoint = "/mcp"
            init = await client.post(
                endpoint, json={"jsonrpc": "2.0", "id": 0, "method": "initialize", "params": MCP_INITIALIZE_PARAMS}
            )
            headers = {"Mcp-Session-Id": init.headers["mcp-session-id"]}
            monkeypatch.setattr(mcp_proxy, "_MAX_MCP_BODY_BYTES", 128)
            payload = b'{"jsonrpc":"2.0","id":1,"method":"ping"}'
            expected = {"jsonrpc": "2.0", "id": 1, "result": {}}
        else:
            endpoint = "/api/auth/login"
            headers = {"Content-Type": "application/json"}
            monkeypatch.setattr(panel_app, "_MAX_API_JSON_BYTES", 128)
            payload = b'{"token":"test"}'
            expected = {"ok": True}
        payload = payload.ljust(128)

        async def exact_body():
            yield payload[:57]
            yield payload[57:]

        async def oversized_body():
            yield b" " * 100
            yield b" " * 29
            pytest.fail("transport read beyond the first chunk over the body limit")

        async def no_body():
            pytest.fail("transport read a body with a rejected declared length")
            yield b""

        for declared_size in ({}, {"Content-Length": "0" * 5000 + "128"}):
            exact = await client.post(endpoint, headers=headers | declared_size, content=exact_body())
            exact.raise_for_status()
            assert exact.json() == expected
        too_large = await client.post(endpoint, headers=headers, content=oversized_body())
        assert too_large.status_code == 413
        for length, status in (("9" * 5000, 413), ("0" * 5000 + "129", 413), ("12x", 400)):
            declared = await client.post(endpoint, headers=headers | {"Content-Length": length}, content=no_body())
            assert declared.status_code == status


async def test_mcp_sdk_negotiates_calls_and_closes_http_session(tmp_path: Path) -> None:
    app = create_app(
        PanelConfig(workspace=tmp_path, disable_analysis=True),
        session_override=FakeMcpSession(tmp_path),
        enable_watcher=False,
    )
    async with (
        app.router.lifespan_context(app),
        httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://127.0.0.1:8745") as http_client,
    ):
        async with streamable_http_client("http://127.0.0.1:8745/mcp", http_client=http_client) as (rx, tx, get_sid):
            async with ClientSession(rx, tx) as session:
                init = await session.initialize()
                assert init.protocolVersion == "2025-11-25"
                assert "capture_serial" in {tool.name for tool in (await session.list_tools()).tools}
                config = await session.read_resource("bench://config")
                assert json.loads(config.contents[0].text)["workspace_dir"] == str(tmp_path)
                result = await session.call_tool("capture_serial", {})
                assert not result.isError
                assert result.structuredContent == {"echo_tool": "capture_serial", "args": {}}
                assert json.loads(result.content[0].text)["echo_tool"] == "capture_serial"
                session_id = get_sid()
                assert session_id
        expired = await http_client.post(
            "/mcp", headers={"Mcp-Session-Id": session_id}, json={"jsonrpc": "2.0", "id": 9, "method": "ping"}
        )
        assert expired.status_code == 404


def test_bridge_api_mcp_proxy_and_csrf_guards(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    ws.mkdir(mode=0o700)
    fake_session = FakeMcpSession(ws)
    cfg = PanelConfig(workspace=ws, auth_token=None, disable_analysis=True)
    app = create_app(cfg, session_override=fake_session, enable_watcher=False)
    (ws / "strings.bin").write_bytes(b"FIRST\x00SECOND")
    (ws / "words.bin").write_bytes(b"DOGHOUSE\x00PRINT DOG TAG")

    with TestClient(app) as client:
        strings = client.get("/api/artifacts/strings", params={"path": "strings.bin", "limit": 1}).json()
        assert strings["matches"] == [{"offset": 0, "text": "FIRST"}]
        assert strings["truncated"] is True
        exact = client.get("/api/artifacts/strings", params={"path": "strings.bin", "limit": 2}).json()
        assert exact["matches"] == [{"offset": 0, "text": "FIRST"}, {"offset": 6, "text": "SECOND"}]
        assert exact["truncated"] is False
        literal = client.get("/api/artifacts/strings", params={"path": "words.bin", "q": " dog "}).json()
        assert literal["matches"] == [{"offset": 9, "text": "PRINT DOG TAG"}]

        with pytest.MonkeyPatch.context() as patch:
            open_artifact = workspace.open_workspace_file_ro

            def shorten_before_read(directory: Path, rel: str, **kwargs):
                opened = open_artifact(directory, rel, **kwargs)
                (directory / rel).write_bytes(b"FIRST")
                return opened

            patch.setattr(workspace, "open_workspace_file_ro", shorten_before_read)
            changed = client.get("/api/artifacts/strings", params={"path": "strings.bin"})
            assert changed.status_code == 409
            assert changed.json()["error_code"] == "workspace_violation"

        st = client.get("/api/status").json()
        assert st["mode"] == "bridge"
        assert st["connected"] is True
        assert "probe_spi_flash" in st["registered_tools"]
        assert st["inventory"]["devices"][0]["mode"] == "M1"

        # Structured error normalization (wrong_adapter_mode)
        err = client.post(
            "/api/tools/probe_spi_flash",
            json={"arguments": {"spispeed": "BAD"}},
        ).json()
        assert err["ok"] is False
        assert err["error_code"] == "wrong_adapter_mode"

        # Structured post_transmit_error with extracted audit_id
        post_tx = client.post(
            "/api/tools/write_serial",
            json={"arguments": {"payload": "TRIGGER_POST_TX"}},
        ).json()
        assert post_tx["ok"] is False
        assert post_tx["error_code"] == "post_transmit_error"
        assert post_tx["audit_id"] == "11111111-2222-4333-8444-555555555555"

        # Unregistered write tools use the same capability registry as the approval gate.
        for tool in ("erase_spi_flash_chip", "uds_sweep_dids"):
            denied = client.post(f"/api/tools/{tool}", json={"arguments": {}}).json()
            assert denied["ok"] is False
            assert denied["error_code"] == "write_not_permitted"

        # Cross-origin CSRF refusal on LAN (/api/* AND /mcp)
        csrf = client.post(
            "/api/hardware/refresh",
            headers={"Origin": "https://evil.example", "Host": "192.168.1.10:8745"},
        )
        assert csrf.status_code == 403
        assert csrf.json()["error_code"] == "csrf_origin_mismatch"

        csrf_mcp = client.post(
            "/mcp",
            headers={"Origin": "https://evil.example", "Host": "127.0.0.1:8745"},
            json={"jsonrpc": "2.0", "id": 1, "method": "ping"},
        )
        assert csrf_mcp.status_code == 403
        assert csrf_mcp.json()["error_code"] == "csrf_origin_mismatch"

        # Same-origin LAN host passes
        ok_lan = client.post(
            "/api/hardware/refresh",
            headers={"Origin": "http://192.168.1.10:8745", "Host": "192.168.1.10:8745"},
        )
        assert ok_lan.status_code == 200
        assert ok_lan.json()["ok"] is True

        # The proxy returns JSON responses to POST and does not offer an MCP GET stream.
        get_mcp = client.get("/mcp")
        assert get_mcp.status_code == 405
        assert "POST" in get_mcp.headers.get("allow", "")

        # /mcp Streamable HTTP proxy shares the same single session
        init_res = client.post(
            "/mcp",
            json={
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {**MCP_INITIALIZE_PARAMS, "clientInfo": {"name": "claude-code", "version": "1.2.3"}},
            },
        )
        assert init_res.status_code == 200
        sid = init_res.headers["mcp-session-id"]
        list_res = client.post(
            "/mcp",
            headers={"Mcp-Session-Id": sid},
            json={"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
        ).json()
        assert len(list_res["result"]["tools"]) == 4

        call_res = client.post(
            "/mcp",
            headers={"Mcp-Session-Id": sid},
            json={
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {"name": "capture_serial", "arguments": {"device_alias_or_port": "isolated_multibus"}},
            },
        ).json()
        assert call_res["result"]["isError"] is False
        # Confirm agent call appears in panel recent activity with payload, session_id, and live client tracking
        st2 = client.get("/api/status").json()
        agent_entries = [
            a for a in st2["recent_activity"] if a["source"] == "mcp-client" and a["tool"] == "capture_serial"
        ]
        assert len(agent_entries) == 1
        assert agent_entries[0]["session_id"] == sid
        assert agent_entries[0]["arguments"] == {"device_alias_or_port": "isolated_multibus"}
        assert agent_entries[0]["result"]["echo_tool"] == "capture_serial"
        assert any(
            s["session_id"] == sid and s["client_name"] == "claude-code" and s["call_count"] == 1
            for s in st2["mcp_sessions"]
        )
        # Confirm error calls also preserve error_message in recent activity
        err_entries = [a for a in st2["recent_activity"] if a["error_code"] == "wrong_adapter_mode"]
        assert len(err_entries) == 1
        assert "DIP switch" in (err_entries[0]["error_message"] or "")

        # DELETE /mcp unregisters the MCP client session
        del_res = client.delete("/mcp", headers={"Mcp-Session-Id": sid})
        assert del_res.status_code == 204
        st3 = client.get("/api/status").json()
        assert all(s["session_id"] != sid for s in st3["mcp_sessions"])

        # Strict JSON-RPC validation on /mcp (non-string method, non-object params, dirty session header)
        bad_method = client.post("/mcp", json={"jsonrpc": "2.0", "id": 9, "method": 123}).json()
        assert bad_method["error"]["code"] == -32600
        bad_params = client.post("/mcp", json={"jsonrpc": "2.0", "id": 10, "method": "ping", "params": [1, 2]}).json()
        assert bad_params["error"]["code"] == -32602
        dirty_sid = client.post(
            "/mcp",
            headers={"Mcp-Session-Id": "evil\nheader " + "x" * 200},
            json={"jsonrpc": "2.0", "id": 11, "method": "ping"},
        )
        assert dirty_sid.status_code == 400
        assert "mcp-session-id" not in dirty_sid.headers

        # Disk state and the writer's own gate are independent observations.
        audit_dir = ws / ".audit"
        audit_dir.mkdir(mode=0o700, exist_ok=True)
        (audit_dir / "write_audit.jsonl").write_text(
            json.dumps(
                {
                    "ts": "2026-12-05T06:00:00Z",
                    "audit_id": "99999999-9999-4999-8999-999999999999",
                    "phase": "latched",
                    "tool": "write_spi_flash_verified",
                    "error": "readback mismatch",
                }
            )
            + "\n",
            encoding="utf-8",
        )
        st_latched = client.get("/api/status").json()
        assert st_latched["audit_summary"]["latched"] is True
        assert st_latched["inventory"]["write_audit_latched"] is False
        history = client.get("/api/audit").json()
        assert history["epoch"] == st_latched["audit_summary"]["epoch"]
        assert history["revision"] == st_latched["audit_summary"]["revision"]


def test_observer_mode_and_optional_auth_token(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    ws.mkdir(mode=0o700)
    (ws / "sample.bin").write_bytes(b"TEST1234")
    cfg = PanelConfig(workspace=ws, observe_only=True, disable_analysis=True, auth_token="secret-bench-token")
    app = create_app(cfg, enable_watcher=False)

    with TestClient(app) as client:
        assert client.get("/api/status").status_code == 401
        assert client.get("/api/auth/status").json() == {"auth_required": True, "authenticated": False}

        # Login sets HttpOnly cookie
        login = client.post("/api/auth/login", json={"token": "secret-bench-token"})
        assert login.status_code == 200

        st = client.get("/api/status").json()
        assert st["mode"] == "observer"
        assert st["connected"] is False
        assert st["observe_only"] is True and st["analysis"]["status"] == "disabled"
        reconnect = client.post("/api/bridge/reconnect").json()
        assert reconnect["status"]["mode"] == "observer" and reconnect["status"]["registered_tools"] == []
        analysis_reconnect = client.post("/api/analysis/reconnect").json()
        assert not analysis_reconnect["ok"] and analysis_reconnect["analysis"]["status"] == "disabled"

        # Tool calls blocked cleanly in observer mode
        blocked = client.post("/api/tools/capture_serial", json={"arguments": {}}).json()
        assert blocked["ok"] is False
        assert blocked["error_code"] == "observer_mode"

        # Artifacts, hex & streaming download still work in observer mode
        hx = client.get("/api/artifacts/hex", params={"path": "sample.bin"}).json()
        assert bytes(hx["bytes"]) == b"TEST1234"
        dl = client.get("/api/artifacts/download", params={"path": "sample.bin"})
        assert dl.status_code == 200
        assert dl.content == b"TEST1234"


def test_live_stdio_bridge_with_real_waveshare_bench_mcp(tmp_path: Path) -> None:
    """End-to-end smoke test spawning the real waveshare-bench-mcp stdio server."""
    mcp_dir = Path(__file__).resolve().parents[3] / "FastMCP"
    if not (mcp_dir / ".venv" / "bin" / "waveshare-bench-mcp").is_file():
        pytest.skip("Real waveshare-bench-mcp checkout not present")

    ws = tmp_path / "live_ws"
    ws.mkdir(mode=0o700)
    cfg = PanelConfig(workspace=ws, mcp_dir=mcp_dir, allow_writes=False, disable_analysis=True)
    app = create_app(cfg, enable_watcher=False)

    with TestClient(app) as client:
        st = client.get("/api/status").json()
        assert st["mode"] == "bridge", f"Unexpected bridge_error: {st.get('bridge_error')}"
        assert st["connected"] is True
        # Read-only default must register only the 6 default tools
        assert set(st["registered_tools"]) == {
            "list_hardware",
            "capture_serial",
            "estimate_uart_baud",
            "listen_can",
            "probe_spi_flash",
            "jtag_probe_and_dump",
        }
        assert st["inventory"] is not None
        assert st["inventory"]["writes_enabled"] is False
        assert st["inventory"]["write_audit_latched"] is False

        # Verify /mcp proxy lists the exact same 6 read-only tools and bench://config resource
        init = client.post(
            "/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": MCP_INITIALIZE_PARAMS}
        )
        headers = {"Mcp-Session-Id": init.headers["mcp-session-id"]}
        proxy_list = client.post(
            "/mcp",
            headers=headers,
            json={"jsonrpc": "2.0", "id": 10, "method": "tools/list", "params": {}},
        ).json()
        names = {t["name"] for t in proxy_list["result"]["tools"]}
        assert names == set(st["registered_tools"])

        res_list = client.post(
            "/mcp",
            headers=headers,
            json={"jsonrpc": "2.0", "id": 11, "method": "resources/list", "params": {}},
        ).json()
        assert any(r["uri"] == "bench://config" for r in res_list["result"]["resources"])

        res_read = client.post(
            "/mcp",
            headers=headers,
            json={"jsonrpc": "2.0", "id": 12, "method": "resources/read", "params": {"uri": "bench://config"}},
        ).json()
        cfg_data = json.loads(res_read["result"]["contents"][0]["text"])
        assert cfg_data["workspace_dir"] == str(ws)
        assert cfg_data["write_policy"]["writes_enabled"] is False


class FakeAnalysisSession:
    """In-process fake bench-analysis-mcp session for multiplexing and crash-recovery tests."""

    def __init__(self) -> None:
        self.calls: list[tuple[str, dict[str, Any]]] = []
        self.fail_transport = False
        self.tools = [
            Tool(
                name="scan_entropy", description="Scan firmware entropy",
                inputSchema={"type": "object", "properties": {}},
            ),
            Tool(
                name="run_analysis_python", description="Run sandboxed python",
                inputSchema={"type": "object", "properties": {}},
            ),
        ]

    async def list_tools(self) -> ListToolsResult:
        return ListToolsResult(tools=self.tools)

    async def call_tool(self, name: str, arguments: dict[str, Any]) -> CallToolResult:
        self.calls.append((name, arguments))
        if self.fail_transport:
            raise McpError(ErrorData(code=CONNECTION_CLOSED, message="Connection closed"))
        if name == "run_analysis_python" and arguments.get("code") == "BAD_SANDBOX":
            return CallToolResult(
                content=[
                    TextContent(
                        type="text", text="Error executing tool run_analysis_python: sandbox_unavailable: bwrap missing"
                    )
                ],
                isError=True,
            )
        data = {"tool": name, "entropy_avg": 7.91, "args": arguments}
        return CallToolResult(content=[TextContent(type="text", text=json.dumps(data))], structuredContent=data)


@pytest.mark.parametrize("channel", ["hardware", "analysis", "resource"])
async def test_mcp_capacity_keeps_forwarded_sessions_until_upstream_finishes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, channel: str
) -> None:
    monkeypatch.setattr(events, "_MAX_MCP_SESSIONS", 2)
    monkeypatch.setattr(events, "_MAX_MCP_PENDING_PER_SESSION", 1)
    monkeypatch.setattr(events, "_MAX_MCP_PENDING_REQUESTS", 2)
    entered = asyncio.Queue[int]()
    releases = [asyncio.Event(), asyncio.Event()]
    started = 0

    async def block() -> None:
        nonlocal started
        index = started
        started += 1
        entered.put_nowait(index)
        await releases[index].wait()

    class SlowHardware(FakeMcpSession):
        async def call_tool(self, name: str, arguments: dict[str, Any]) -> CallToolResult:
            if name == "capture_serial":
                await block()
            return await super().call_tool(name, arguments)

        async def read_resource(self, uri: AnyUrl) -> ReadResourceResult:
            await block()
            return await super().read_resource(uri)

    class SlowAnalysis(FakeAnalysisSession):
        async def call_tool(self, name: str, arguments: dict[str, Any]) -> CallToolResult:
            await block()
            return await super().call_tool(name, arguments)

    app = create_app(
        PanelConfig(workspace=tmp_path, disable_analysis=channel != "analysis"),
        session_override=SlowHardware(tmp_path),
        analysis_session_override=SlowAnalysis() if channel == "analysis" else None,
        enable_watcher=False,
    )
    init = {"jsonrpc": "2.0", "id": "init", "method": "initialize", "params": MCP_INITIALIZE_PARAMS}
    ping = {"jsonrpc": "2.0", "id": "ping", "method": "ping"}
    if channel == "resource":
        call = {"jsonrpc": "2.0", "id": 1, "method": "resources/read", "params": {"uri": "bench://config"}}
    else:
        tool = "scan_entropy" if channel == "analysis" else "capture_serial"
        call = {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": tool}}

    async with (
        app.router.lifespan_context(app),
        httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://localhost") as client,
        asyncio.timeout(3),
    ):
        async def initialize() -> dict[str, str]:
            response = await client.post("/mcp", json=init)
            assert response.status_code == 200
            return {"Mcp-Session-Id": response.headers["mcp-session-id"]}

        oldest = await initialize()
        async with asyncio.TaskGroup() as calls:
            try:
                first = calls.create_task(client.post("/mcp", headers=oldest, json=call))
                assert await entered.get() == 0
                conflict = await client.post("/mcp", headers=oldest, json=call)
                assert conflict.status_code == 409 and conflict.json()["error"]["code"] == -32600
                conflict = await client.post("/mcp", headers=oldest, json={**ping, "id": 1})
                assert conflict.status_code == 409
                assert (await client.post("/mcp", headers=oldest, json={**ping, "id": "1"})).status_code == 200
                busy = await client.post("/mcp", headers=oldest, json={**call, "id": 2})
                assert busy.status_code == 503 and busy.headers["retry-after"] == "1"
                idle = await initialize()
                newer = await initialize()
                assert (await client.post("/mcp", headers=idle, json=ping)).status_code == 404

                second = calls.create_task(client.post("/mcp", headers=newer, json=call))
                assert await entered.get() == 1
                first.cancel()
                with pytest.raises(asyncio.CancelledError):
                    await first
                assert (await client.post("/mcp", headers=oldest, json=call)).status_code == 409
                full = await client.post("/mcp", json=init)
                assert full.status_code == 503 and full.headers["retry-after"] == "1"
                assert "mcp-session-id" not in full.headers
                assert (await client.post("/mcp", headers=oldest, json=ping)).status_code == 200

                releases[1].set()
                result = await second
                assert result.status_code == 200 and not result.json()["result"].get("isError", False)
                assert (await client.post("/mcp", headers=newer, json={**ping, "id": 1})).status_code == 200
                await initialize()
                assert (await client.post("/mcp", headers=newer, json=ping)).status_code == 404
                assert (await client.post("/mcp", headers=oldest, json=ping)).status_code == 200
            finally:
                for release in releases:
                    release.set()


async def test_mcp_global_capacity_counts_work_after_session_close(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(events, "_MAX_MCP_PENDING_REQUESTS", 1)
    entered, release = asyncio.Event(), asyncio.Event()

    class SlowHardware(FakeMcpSession):
        async def call_tool(self, name: str, arguments: dict[str, Any]) -> CallToolResult:
            if name == "capture_serial":
                entered.set()
                await release.wait()
            return await super().call_tool(name, arguments)

    app = create_app(
        PanelConfig(workspace=tmp_path, disable_analysis=True),
        session_override=SlowHardware(tmp_path),
        enable_watcher=False,
    )
    init = {"jsonrpc": "2.0", "id": "init", "method": "initialize", "params": MCP_INITIALIZE_PARAMS}
    call = {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "capture_serial"}}
    async with (
        app.router.lifespan_context(app),
        httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://localhost") as client,
        asyncio.timeout(3),
        asyncio.TaskGroup() as tasks,
    ):
        async def initialize() -> dict[str, str]:
            response = await client.post("/mcp", json=init)
            return {"Mcp-Session-Id": response.headers["mcp-session-id"]}

        first, second = await initialize(), await initialize()
        pending = tasks.create_task(client.post("/mcp", headers=first, json=call))
        try:
            await entered.wait()
            assert (await client.delete("/mcp", headers=first)).status_code == 204
            busy = await client.post("/mcp", headers=second, json=call)
            assert busy.status_code == 503 and busy.headers["retry-after"] == "1"
            release.set()
            assert not (await pending).json()["result"].get("isError", False)
            invalid = await client.post("/mcp", headers=second, json={**call, "params": {}})
            assert invalid.json()["error"]["code"] == -32602
            retried = await client.post("/mcp", headers=second, json=call)
            assert retried.status_code == 200 and not retried.json()["result"].get("isError", False)
        finally:
            release.set()


async def test_bridge_cancelled_inventory_waiter_does_not_restart_census(tmp_path: Path) -> None:
    entered, release = asyncio.Event(), asyncio.Event()

    class InventorySession(FakeMcpSession):
        paused = False
        census_calls = 0

        async def call_tool(self, name: str, arguments: dict[str, Any]) -> CallToolResult:
            if name == "list_hardware" and self.paused:
                self.census_calls += 1
                entered.set()
                await release.wait()
            return await super().call_tool(name, arguments)

    session, hub = InventorySession(tmp_path), EventHub()
    bridge = McpBridge(PanelConfig(workspace=tmp_path), hub, ReadOnlyAuditTailer(tmp_path), session_override=session)
    async with asyncio.timeout(4):
        await bridge.start()
        try:
            session.paused = True
            first = asyncio.create_task(bridge.refresh_inventory())
            await entered.wait()
            first.cancel()
            with pytest.raises(asyncio.CancelledError):
                await first
            assert [active["tool"] for active in hub.active_operations()] == ["list_hardware"]
            second = asyncio.create_task(bridge.refresh_inventory())
            release.set()
            assert (await second)["result"]["workspace_dir"] == str(tmp_path)
            assert session.census_calls == 1
            assert not hub.active_operations()
        finally:
            await bridge.stop()


@pytest.mark.parametrize("channel", ["hardware", "analysis", "resource"])
async def test_bridge_keeps_operation_visible_until_upstream_or_stop(tmp_path: Path, channel: str) -> None:
    entered, ended = asyncio.Event(), asyncio.Event()

    async def block() -> None:
        entered.set()
        try:
            await asyncio.Event().wait()
        finally:
            ended.set()

    class HardwareSession(FakeMcpSession):
        async def call_tool(self, name: str, arguments: dict[str, Any]) -> CallToolResult:
            if name == "probe_spi_flash":
                await block()
            return await super().call_tool(name, arguments)

        async def read_resource(self, uri: AnyUrl) -> ReadResourceResult:
            await block()
            return await super().read_resource(uri)

    class AnalysisSession(FakeAnalysisSession):
        async def call_tool(self, name: str, arguments: dict[str, Any]) -> CallToolResult:
            await block()
            return await super().call_tool(name, arguments)

    hub, cfg = EventHub(), PanelConfig(workspace=tmp_path)
    if channel == "analysis":
        bridge = AnalysisBridge(cfg, hub, session_override=AnalysisSession())
        invocation = bridge.call_tool("scan_entropy")
        tool = "scan_entropy"
    else:
        bridge = McpBridge(cfg, hub, ReadOnlyAuditTailer(tmp_path), session_override=HardwareSession(tmp_path))
        if channel == "hardware":
            invocation = bridge.call_tool("probe_spi_flash")
            tool = "probe_spi_flash"
        else:
            invocation = bridge.read_resource("bench://config")
            tool = "resource:bench://config"
    async with asyncio.timeout(4):
        await bridge.start()
        try:
            waiter = asyncio.create_task(invocation)
            await entered.wait()
            waiter.cancel()
            with pytest.raises(asyncio.CancelledError):
                await waiter
            assert not ended.is_set()
            assert [entry["tool"] for entry in hub.active_operations()] == [tool]
            if channel == "hardware":
                assert hub.wch_lock_active()
            await bridge.stop()
            assert ended.is_set()
            assert not hub.active_operations() and not hub.wch_lock_active()
            assert not bridge.connected and not bridge.tool_descriptors()
            assert hub.recent_activity()[0]["error_code"] == "cancelled"
        finally:
            await bridge.stop()


@pytest.mark.parametrize("channel", ["hardware", "analysis"])
async def test_bridge_observes_idle_stdio_exit_and_reconnects(tmp_path: Path, channel: str) -> None:
    exit_signal = tmp_path / "close"
    script = tmp_path / "upstream_fixture.py"
    script.write_text(
        "import os, sys, time\n"
        "from pathlib import Path\n"
        "from threading import Thread\n"
        "from mcp.server.fastmcp import FastMCP\n"
        "mcp = FastMCP('fixture')\n"
        "@mcp.tool()\n"
        "def list_hardware() -> dict[str, str]:\n"
        "    return {'mode': 'fixture'}\n"
        "@mcp.resource('bench://config')\n"
        "def config() -> str:\n"
        "    return 'fixture'\n"
        "def exit_when_requested():\n"
        "    marker = Path(sys.argv[1])\n"
        "    while not marker.exists():\n"
        "        time.sleep(0.01)\n"
        "    os._exit(0)\n"
        "Thread(target=exit_when_requested, daemon=True).start()\n"
        "mcp.run(transport='stdio')\n"
    )
    command = shlex.join((sys.executable, str(script), str(exit_signal)))
    cfg = PanelConfig(workspace=tmp_path, mcp_cmd=command, analysis_cmd=command)
    hub = EventHub()
    bridge = McpBridge(cfg, hub, ReadOnlyAuditTailer(tmp_path)) if channel == "hardware" else AnalysisBridge(cfg, hub)
    queue = hub.subscribe()
    async with asyncio.timeout(8):
        try:
            await bridge.start()
            assert bridge.connected and bridge.has_tool("list_hardware")
            exit_signal.touch()
            while bridge.connected:
                await queue.get()
            assert not bridge.tool_descriptors()
            if isinstance(bridge, McpBridge):
                assert bridge.mode == "observer" and bridge.resource_descriptors() == []
                assert (await bridge.status_snapshot())["inventory"] is None
            else:
                assert bridge.status == "error"
            exit_signal.unlink()
            await bridge.try_reconnect()
            assert bridge.connected and bridge.has_tool("list_hardware")
        finally:
            await bridge.stop()


@pytest.mark.parametrize(
    ("channel", "stage"),
    [
        ("hardware", "launch"),
        ("hardware", "tools"),
        ("hardware", "resources"),
        ("analysis", "launch"),
        ("analysis", "tools"),
    ],
)
async def test_reconnect_waits_for_cancelled_stdio_attempt_to_exit(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, channel: str, stage: str
) -> None:
    cmd = shlex.join((sys.executable, "-c", "pass"))
    config = PanelConfig(workspace=tmp_path, mcp_cmd=cmd, analysis_cmd=cmd)
    app = create_app(config, enable_watcher=False)
    if channel == "hardware":
        bridge = app.state.bridge
        patch_target = "bench_panel.bridge.open_upstream"
    else:
        bridge = app.state.analysis_bridge
        patch_target = "bench_panel.analysis_bridge.open_upstream"
    monkeypatch.setattr(upstream, "_RUNNER_GRACE_SECONDS", 0.01)
    monkeypatch.setattr(upstream, "_RUNNER_CANCEL_SECONDS", 0.01)
    entered, cancelled, release = asyncio.Event(), asyncio.Event(), asyncio.Event()
    old_runner: asyncio.Task[Any] | None = None
    launches = 0

    async def delay() -> None:
        entered.set()
        try:
            await asyncio.Event().wait()
        except asyncio.CancelledError:
            cancelled.set()
            await release.wait()

    class SlowDiscovery(FakeMcpSession):
        async def list_tools(self) -> ListToolsResult:
            await delay()
            return ListToolsResult(tools=[Tool(name="obsolete", inputSchema={})])

    class SlowResourceDiscovery(FakeMcpSession):
        async def list_resources(self) -> _FakeResourcesResp:
            await delay()
            raise RuntimeError("abandoned resource discovery failed")

    @asynccontextmanager
    async def launch(_spec, _stop_event, _closing):
        nonlocal launches, old_runner
        launches += 1
        if launches == 1:
            old_runner = asyncio.current_task()
            if stage == "launch":
                await delay()
                raise ConnectionError("abandoned startup failed")
            yield SlowResourceDiscovery(tmp_path) if stage == "resources" else SlowDiscovery(tmp_path)
        else:
            yield FakeMcpSession(tmp_path)

    monkeypatch.setattr(patch_target, launch)
    try:
        async with asyncio.timeout(2):
            first = asyncio.create_task(bridge.start())
            await entered.wait()
            first.cancel()
            with pytest.raises(asyncio.CancelledError):
                await first
            assert cancelled.is_set() and old_runner is not None and not old_runner.done()
            assert not bridge.connected and not bridge.tool_descriptors()
            refused = await bridge.try_reconnect()
            assert not refused["connected"]
            assert "still closing" in (refused.get("bridge_error") or refused["error"])
            await bridge.start()
            assert launches == 1 and not old_runner.done()
            release.set()
            await old_runner
            assert (await bridge.try_reconnect())["connected"]
            await bridge.start()  # Repeated start must not replace the connected runner.
            assert launches == 2
            assert bridge.connected and bridge.has_tool("list_hardware") and not bridge.has_tool("obsolete")
    finally:
        release.set()
        await bridge.stop()


@pytest.mark.parametrize("channel", ["hardware", "analysis"])
@pytest.mark.parametrize(
    ("outcome", "expected"),
    [
        ("complete", None),
        ("repeated_cursor", "repeated a pagination cursor"),
        ("closed", "catalog discovery: stdio stream closed"),
        ("duplicate", "duplicate tool names"),
        ("page_limit", "exceeded 3 pages"),
        ("entry_limit", "exceeded 3 catalog entries"),
    ],
)
async def test_bridge_discovery_paginates_or_fails_without_partial_tools(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, channel: str, outcome: str, expected: str | None,
) -> None:
    cmd = shlex.join((sys.executable, "-c", "pass"))
    app = create_app(PanelConfig(workspace=tmp_path, mcp_cmd=cmd, analysis_cmd=cmd), enable_watcher=False)
    is_hardware = channel == "hardware"
    bridge = app.state.bridge if is_hardware else app.state.analysis_bridge
    monkeypatch.setattr(upstream, "_MAX_DISCOVERY_PAGES", 3)
    monkeypatch.setattr(upstream, "_MAX_DISCOVERY_ENTRIES", 3)
    launches = 0

    @asynccontextmanager
    async def launch(_spec, stopped, _closing):
        nonlocal launches
        launches += 1
        result = outcome if launches == 1 else "complete"

        class PagedSession(FakeMcpSession):
            async def list_tools(self, *, params: PaginatedRequestParams | None = None) -> ListToolsResult:
                cursor = None if params is None else params.cursor
                if cursor is None:
                    return ListToolsResult(tools=[Tool(name="first", inputSchema={})], nextCursor="")
                if cursor == "":
                    if result == "closed":
                        stopped.set()
                    return ListToolsResult(tools=[Tool(name="second", inputSchema={})], nextCursor="next")
                assert cursor == "next"
                if result == "duplicate":
                    return ListToolsResult(tools=[Tool(name="first", description="different schema", inputSchema={})])
                tools = [Tool(name="third", inputSchema={})]
                if result == "entry_limit":
                    tools.append(Tool(name="fourth", inputSchema={}))
                cursor = {"page_limit": "over-limit", "repeated_cursor": ""}.get(result)
                return ListToolsResult(tools=tools, nextCursor=cursor)

        yield PagedSession(tmp_path)

    module = "bridge" if is_hardware else "analysis_bridge"
    monkeypatch.setattr(f"bench_panel.{module}.open_upstream", launch)
    try:
        async with asyncio.timeout(2):
            await bridge.start()
            if expected is None:
                assert bridge.connected
                assert bridge.registered_tool_names() == ["first", "second", "third"]
            else:
                assert not bridge.connected and not bridge.tool_descriptors()
                if is_hardware:
                    status = await bridge.status_snapshot()
                    assert status["mode"] == "observer"
                    reason = status["bridge_error"]
                else:
                    assert bridge.status == "error"
                    reason = bridge.error
                assert expected in reason
                assert (await bridge.try_reconnect())["connected"]
                assert launches == 2 and bridge.registered_tool_names() == ["first", "second", "third"]
    finally:
        await bridge.stop()


@pytest.mark.parametrize("outcome", ["complete", "incomplete", "duplicate", "page_limit", "closed"])
async def test_bench_resource_discovery_does_not_restrict_reads_to_partial_catalog(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, outcome: str
) -> None:
    monkeypatch.setattr(upstream, "_MAX_DISCOVERY_PAGES", 2)

    class PagedResources(FakeMcpSession):
        async def list_resources(self, *, params: PaginatedRequestParams | None = None) -> _FakeResourcesResp:
            if params is None:
                return _FakeResourcesResp([_FakeResource("bench://other", "other")], "next")
            assert params.cursor == "next"
            if outcome == "closed":
                raise ConnectionError("resource discovery transport closed")
            if outcome == "incomplete":
                return _FakeResourcesResp([], "next")
            if outcome == "duplicate":
                return _FakeResourcesResp([_FakeResource("bench://other", "other")])
            if outcome == "page_limit":
                return _FakeResourcesResp([], "over-limit")
            return _FakeResourcesResp(self.resources)

    @asynccontextmanager
    async def launch(_spec, _stopped, _closing):
        yield PagedResources(tmp_path)

    monkeypatch.setattr("bench_panel.bridge.open_upstream", launch)
    cfg = PanelConfig(workspace=tmp_path, mcp_cmd=shlex.join((sys.executable, "-c", "pass")))
    bridge = McpBridge(cfg, EventHub(), ReadOnlyAuditTailer(tmp_path))
    try:
        async with asyncio.timeout(2):
            await bridge.start()
            if outcome == "closed":
                status = await bridge.status_snapshot()
                assert status["mode"] == "observer" and not status["resources"]
                assert "catalog discovery: stdio stream closed" in status["bridge_error"]
            else:
                uris = [resource["uri"] for resource in bridge.resource_descriptors()]
                assert uris == (["bench://other", "bench://config"] if outcome == "complete" else [])
                assert (await bridge.read_resource("bench://config")).upstream is not None
    finally:
        await bridge.stop()


async def test_panel_failed_peer_startup_stops_already_attached_bridge(tmp_path: Path) -> None:
    census_started, census_ended = asyncio.Event(), asyncio.Event()

    class HardwareSession(FakeMcpSession):
        async def call_tool(self, name: str, arguments: dict[str, Any]) -> CallToolResult:
            census_started.set()
            try:
                await asyncio.Event().wait()
            finally:
                census_ended.set()

    class FailingAnalysis(FakeAnalysisSession):
        async def list_tools(self) -> ListToolsResult:
            await census_started.wait()
            raise RuntimeError("analysis discovery failed")

    app = create_app(
        PanelConfig(workspace=tmp_path), session_override=HardwareSession(tmp_path),
        analysis_session_override=FailingAnalysis(), enable_watcher=False,
    )
    async with asyncio.timeout(4):
        with pytest.raises(ExceptionGroup) as failure:
            async with app.router.lifespan_context(app):
                pytest.fail("panel startup succeeded despite failed analysis discovery")
        assert any(str(exc) == "analysis discovery failed" for exc in failure.value.exceptions)
        assert census_ended.is_set()
        assert not app.state.bridge.connected and not app.state.bridge.tool_descriptors()
        assert not app.state.events.active_operations()


def test_mcp_preserves_content_blocks_metadata_and_empty_structured_results(tmp_path: Path) -> None:
    class AnalysisWithMixedContent(FakeAnalysisSession):
        async def call_tool(self, name: str, arguments: dict[str, Any]) -> CallToolResult:
            return CallToolResult(
                content=[
                    TextContent(type="text", text='{"output_path":"not-a-manifest.bin"}'),
                    ImageContent(type="image", data="AAEC", mimeType="image/png"),
                ],
                structuredContent={} if name == "scan_entropy" else None,
                _meta={"diagnostic": {"count": 2}},
            )

    analysis = AnalysisWithMixedContent()
    schema = {"type": "object", "additionalProperties": False}
    analysis.tools[0].outputSchema = schema
    app = create_app(
        PanelConfig(workspace=tmp_path, observe_only=True), analysis_session_override=analysis, enable_watcher=False
    )
    with TestClient(app) as client:
        init = client.post("/mcp", json={
            "jsonrpc": "2.0", "id": 1, "method": "initialize", "params": MCP_INITIALIZE_PARAMS,
        })
        headers = {"Mcp-Session-Id": init.headers["mcp-session-id"]}
        descriptors = client.post("/mcp", headers=headers, json={
            "jsonrpc": "2.0", "id": 2, "method": "tools/list",
        }).json()["result"]["tools"]
        assert next(tool for tool in descriptors if tool["name"] == "scan_entropy")["outputSchema"] == schema
        forwarded = client.post("/mcp", headers=headers, json={
            "jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "scan_entropy"},
        }).json()["result"]
        assert forwarded == {
            "content": [
                {"type": "text", "text": '{"output_path":"not-a-manifest.bin"}'},
                {"type": "image", "data": "AAEC", "mimeType": "image/png"},
            ],
            "structuredContent": {},
            "_meta": {"diagnostic": {"count": 2}},
            "isError": False,
        }
        projected = client.post("/api/tools/run_analysis_python", json={"arguments": {}}).json()["result"]
        assert projected == {"content": forwarded["content"]}
        activity = client.get("/api/status").json()["recent_activity"]
        assert [(row["result"], row["artifact_paths"]) for row in activity] == [(projected, []), ({}, [])]


def test_mcp_payloads_follow_each_negotiated_version_and_read_unlisted_links(tmp_path: Path) -> None:
    link_uri = AnyUrl("bench://unlisted")
    schema = {"type": "object", "properties": {"value": {"type": "string"}}}
    native_tool = CallToolResult(
        content=[
            TextContent(type="text", text="See the attached data.", _meta={"locale": "en"}),
            ResourceLink(
                type="resource_link", uri=link_uri, name="Unlisted",
                icons=[Icon(src="https://example.test/icon.png")],
            ),
            EmbeddedResource(
                type="resource",
                resource=TextResourceContents(uri=link_uri, text="hello", _meta={"revision": 1}),
                annotations=Annotations(lastModified="2025-11-25T12:00:00Z"),
            ),
        ],
        structuredContent={"value": "résultat"},
        _meta={"native": True},
    )
    native_read = ReadResourceResult(
        contents=[
            BlobResourceContents(uri=link_uri, blob="AAEC", mimeType="application/octet-stream", _meta={"size": 3}),
            TextResourceContents(uri=link_uri, text="hello", _meta={"locale": "en"}),
        ],
        _meta={"snapshot": True},
    )
    reads: list[AnyUrl] = []

    class RichSession(FakeMcpSession):
        async def call_tool(self, name: str, arguments: dict[str, Any]) -> CallToolResult:
            if name == "capture_serial":
                return native_tool
            return await super().call_tool(name, arguments)

        async def read_resource(self, uri: AnyUrl) -> ReadResourceResult:
            reads.append(uri)
            if uri == link_uri:
                return native_read
            raise McpError(ErrorData(code=-32002, message="fixture is unavailable"))

    session = RichSession(tmp_path)
    session.tools[1].outputSchema = schema
    session.tools[1].title = "UART capture"
    session.tools[1].annotations = ToolAnnotations(readOnlyHint=True, openWorldHint=False)
    session.tools[1].meta = {"fixture": True}
    session.tools[1].icons = [Icon(src="https://example.test/tool.png")]
    session.tools[1].execution = ToolExecution(taskSupport="optional")
    app = create_app(
        PanelConfig(workspace=tmp_path, disable_analysis=True), session_override=session, enable_watcher=False,
    )
    with TestClient(app) as client:
        def rpc(headers: dict[str, str], req_id: int, method: str, **params: Any) -> dict[str, Any]:
            return client.post("/mcp", headers=headers, json={
                "jsonrpc": "2.0", "id": req_id, "method": method, "params": params,
            }).raise_for_status().json()

        for version in ("2025-03-26", "2025-06-18", "2025-11-25"):
            init = client.post("/mcp", json={
                "jsonrpc": "2.0", "id": 1, "method": "initialize",
                "params": {**MCP_INITIALIZE_PARAMS, "protocolVersion": version},
            })
            headers = {"Mcp-Session-Id": init.headers["mcp-session-id"]}

            listing = rpc(headers, 2, "tools/list")["result"]["tools"]
            descriptor = next(item for item in listing if item["name"] == "capture_serial")
            assert descriptor["annotations"] == {"readOnlyHint": True, "openWorldHint": False}
            assert "execution" not in descriptor
            assert ("icons" in descriptor) is (version == "2025-11-25")
            result = rpc(headers, 3, "tools/call", name="capture_serial")["result"]
            assert result["_meta"] == {"native": True}
            if version == "2025-03-26":
                assert "outputSchema" not in descriptor and "structuredContent" not in result
                assert "title" not in descriptor and "_meta" not in descriptor
                text, link, embedded, structured = result["content"]
                assert text == {"type": "text", "text": "See the attached data."}
                assert link["type"] == "text" and json.loads(link["text"])["uri"] == str(link_uri)
                assert embedded["type"] == "resource" and embedded["resource"]["text"] == "hello"
                assert "_meta" not in embedded["resource"] and "lastModified" not in embedded["annotations"]
                assert json.loads(structured["text"]) == {"value": "résultat"}
                ordinary = rpc(headers, 8, "tools/call", name="probe_spi_flash")["result"]
                assert "structuredContent" not in ordinary
                (existing,) = ordinary["content"]
                assert json.loads(existing["text"])["echo_tool"] == "probe_spi_flash"
            else:
                assert descriptor["outputSchema"] == schema
                assert descriptor["title"] == "UART capture" and descriptor["_meta"] == {"fixture": True}
                assert result["structuredContent"] == {"value": "résultat"}
                link = result["content"][1]
                assert link["type"] == "resource_link" and link["uri"] == str(link_uri)
                assert ("icons" in link) is (version == "2025-11-25")

            resources = rpc(headers, 4, "resources/list")["result"]["resources"]
            assert [resource["uri"] for resource in resources] == ["bench://config"]
            read = rpc(headers, 5, "resources/read", uri=str(link_uri))["result"]
            assert read["_meta"] == {"snapshot": True}
            blob, text = read["contents"]
            assert blob["blob"] == "AAEC" and text["text"] == "hello"
            assert ("_meta" in blob and "_meta" in text) is (version != "2025-03-26")
            assert rpc(headers, 6, "resources/read", uri="bench://gone")["error"]["code"] == -32002
            assert rpc(headers, 7, "resources/read", uri="not a URI")["error"]["code"] == -32602
            assert reads[-2:] == [link_uri, AnyUrl("bench://gone")]

        rest = client.get("/api/resources/read", params={"uri": str(link_uri)}).raise_for_status().json()
        assert rest["contents"] == [
            {"uri": str(link_uri), "blob": "AAEC", "mimeType": "application/octet-stream"},
            {"uri": str(link_uri), "text": "hello"},
        ]


def test_mcp_empty_connected_analysis_catalog_is_not_a_transport_error(tmp_path: Path) -> None:
    analysis = FakeAnalysisSession()
    analysis.tools.clear()
    app = create_app(
        PanelConfig(workspace=tmp_path, observe_only=True), analysis_session_override=analysis, enable_watcher=False
    )
    with TestClient(app) as client:
        init = client.post(
            "/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": MCP_INITIALIZE_PARAMS}
        )
        response = client.post(
            "/mcp",
            headers={"Mcp-Session-Id": init.headers["mcp-session-id"]},
            json={"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
        )
        assert response.json()["result"] == {"tools": []}


def test_mcp_catalog_and_dispatch_exclude_task_only_and_reserved_tools(tmp_path: Path) -> None:
    hardware = FakeMcpSession(tmp_path)
    analysis = FakeAnalysisSession()
    hardware.tools[1].execution = ToolExecution(taskSupport="required")
    hardware.tools = [tool for tool in hardware.tools if tool.name != "write_serial"]
    analysis.tools[1].execution = ToolExecution(taskSupport="required")
    analysis.tools.extend(
        Tool(name=name, inputSchema={"type": "object"})
        for name in ("capture_serial", "write_serial", "jtag_probe_and_dump")
    )
    app = create_app(
        PanelConfig(workspace=tmp_path, copilot_gate=True), session_override=hardware,
        analysis_session_override=analysis, enable_watcher=False,
    )
    with TestClient(app) as client:
        init = client.post("/mcp", json={
            "jsonrpc": "2.0", "id": 1, "method": "initialize", "params": MCP_INITIALIZE_PARAMS,
        })
        assert "tasks" not in init.json()["result"]["capabilities"]
        headers = {"Mcp-Session-Id": init.headers["mcp-session-id"]}
        catalog = client.post("/mcp", headers=headers, json={
            "jsonrpc": "2.0", "id": 2, "method": "tools/list",
        }).json()["result"]["tools"]
        assert [tool["name"] for tool in catalog] == ["list_hardware", "probe_spi_flash", "scan_entropy"]
        assert client.get("/api/tools").json()["tools"] == catalog
        assert "write_serial" not in client.get("/api/status").json()["analysis"]["tools"]
        before = hardware.calls.copy()
        for name in ("capture_serial", "run_analysis_python", "write_serial", "jtag_probe_and_dump"):
            rest = client.post(f"/api/tools/{name}", json={"arguments": {}}).json()
            assert rest["ok"] is False
            rpc = client.post("/mcp", headers=headers, json={
                "jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": name},
            }).json()
            if name in ("capture_serial", "run_analysis_python"):
                assert rpc["error"]["code"] == -32601
            else:
                assert rpc["result"]["isError"]
        assert hardware.calls == before and analysis.calls == []


def test_mcp_resources_and_analysis_multiplexing_and_crash_recovery(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    ws.mkdir(mode=0o700)
    hw_session = FakeMcpSession(ws)
    an_session = FakeAnalysisSession()
    an_session.tools.append(
        Tool(name="capture_serial", description="Conflicting analysis tool", inputSchema={"type": "object"})
    )
    cfg = PanelConfig(workspace=ws, auth_token=None)
    app = create_app(
        cfg,
        session_override=hw_session,
        analysis_session_override=an_session,
        enable_watcher=False,
    )

    with TestClient(app) as client:
        # 1. initialize advertises resources capability
        init = client.post(
            "/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": MCP_INITIALIZE_PARAMS}
        )
        sid = init.headers["mcp-session-id"]
        caps = init.json()["result"]["capabilities"]
        assert caps["resources"] == {"subscribe": False, "listChanged": False}

        # 2. resources/list and resources/read forward cleanly and emit activity
        rlist = client.post(
            "/mcp",
            headers={"Mcp-Session-Id": sid},
            json={"jsonrpc": "2.0", "id": 2, "method": "resources/list", "params": {}},
        ).json()
        assert [r["uri"] for r in rlist["result"]["resources"]] == ["bench://config"]

        rread = client.post(
            "/mcp",
            headers={"Mcp-Session-Id": sid},
            json={"jsonrpc": "2.0", "id": 3, "method": "resources/read", "params": {"uri": "bench://config"}},
        ).json()
        assert json.loads(rread["result"]["contents"][0]["text"])["workspace_dir"] == str(ws)

        rmiss = client.post(
            "/mcp",
            headers={"Mcp-Session-Id": sid},
            json={"jsonrpc": "2.0", "id": 4, "method": "resources/read", "params": {"uri": "bench://missing"}},
        ).json()
        assert rmiss["error"]["code"] == -32002

        # 3. tools/list multiplexes hardware (4) + analysis (2) = 6 tools
        tlist = client.post(
            "/mcp",
            headers={"Mcp-Session-Id": sid},
            json={"jsonrpc": "2.0", "id": 5, "method": "tools/list", "params": {}},
        ).json()
        tools = tlist["result"]["tools"]
        assert tools == client.get("/api/tools").json()["tools"]
        assert [tool["name"] for tool in tools] == [t.name for t in hw_session.tools] + [
            "scan_entropy", "run_analysis_python",
        ]
        assert tools[1]["description"] == "Capture UART"

        # 4. tools/call routes scan_entropy to AnalysisBridge and streams into recent_activity
        tcall = client.post(
            "/mcp",
            headers={"Mcp-Session-Id": sid},
            json={
                "jsonrpc": "2.0",
                "id": 6,
                "method": "tools/call",
                "params": {"name": "scan_entropy", "arguments": {"path": "dumps/fw.bin"}},
            },
        ).json()
        assert tcall["result"]["isError"] is False
        assert json.loads(tcall["result"]["content"][0]["text"])["entropy_avg"] == 7.91
        assert an_session.calls[-1][0] == "scan_entropy"
        assert all(c[0] != "scan_entropy" for c in hw_session.calls)

        # 5. Error normalization for analysis error codes
        terr = client.post(
            "/mcp",
            headers={"Mcp-Session-Id": sid},
            json={
                "jsonrpc": "2.0",
                "id": 7,
                "method": "tools/call",
                "params": {"name": "run_analysis_python", "arguments": {"code": "BAD_SANDBOX"}},
            },
        ).json()
        assert terr["result"]["isError"] is True
        assert "sandbox_unavailable:" in terr["result"]["content"][0]["text"]

        # 6. Analysis crash leaves hardware bridge completely healthy and recovers independently
        an_session.fail_transport = True
        crash = client.post(
            "/mcp",
            headers={"Mcp-Session-Id": sid},
            json={
                "jsonrpc": "2.0",
                "id": 8,
                "method": "tools/call",
                "params": {"name": "scan_entropy", "arguments": {"path": "dumps/fw.bin"}},
            },
        ).json()
        assert crash["result"]["isError"] is True
        assert "analysis_error:" in crash["result"]["content"][0]["text"]

        st_after = client.get("/api/status").json()
        assert st_after["connected"] is True
        assert st_after["analysis"]["connected"] is False
        # Hardware calls still work while analysis is down
        hw_ok = client.post("/api/tools/capture_serial", json={"arguments": {}}).json()
        assert hw_ok["ok"] is True

        # Independent reconnect restores analysis bridge
        an_session.fail_transport = False
        reconn = client.post("/api/analysis/reconnect").json()
        assert reconn["ok"] is True
        assert reconn["analysis"]["connected"] is True

        # Verify spectator feed recorded resource read + analysis calls
        st_final = client.get("/api/status").json()
        tools_seen = {a["tool"] for a in st_final["recent_activity"]}
        assert "resource:bench://config" in tools_seen
        assert "scan_entropy" in tools_seen
        assert "run_analysis_python" in tools_seen


def test_live_multiplexed_hardware_and_analysis_stdio_bridges(tmp_path: Path) -> None:
    """End-to-end smoke test spawning BOTH real waveshare-bench-mcp and real bench-analysis-mcp."""
    repo_root = Path(__file__).resolve().parents[3]
    mcp_dir = repo_root / "FastMCP"
    analysis_dir = repo_root / "analysis-mcp"
    if not (mcp_dir / ".venv" / "bin" / "waveshare-bench-mcp").is_file():
        pytest.skip("Real waveshare-bench-mcp checkout not present")
    if not (analysis_dir / ".venv" / "bin" / "bench-analysis-mcp").is_file():
        pytest.skip("Real bench-analysis-mcp checkout not present")

    ws = tmp_path / "live_mux_ws"
    ws.mkdir(mode=0o700)
    (ws / "fw.bin").write_bytes(b"\x00" * 4096 + b"LIVE_MUX_STRING_TEST" + b"\xff" * 4096)

    cfg = PanelConfig(
        workspace=ws,
        mcp_dir=mcp_dir,
        analysis_dir=analysis_dir,
        allow_writes=False,
    )
    app = create_app(cfg, enable_watcher=False)

    with TestClient(app) as client:
        st = client.get("/api/status").json()
        assert st["connected"] is True
        assert st["analysis"]["connected"] is True
        assert len(st["registered_tools"]) == 6
        assert len(st["analysis"]["tools"]) == 26

        init = client.post(
            "/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": MCP_INITIALIZE_PARAMS}
        )
        sid = init.headers["mcp-session-id"]

        tlist = client.post(
            "/mcp",
            headers={"Mcp-Session-Id": sid},
            json={"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
        ).json()
        names = {t["name"] for t in tlist["result"]["tools"]}
        assert len(names) == 32
        assert {
            "list_hardware",
            "list_workspace_files",
            "read_workspace_text",
            "scan_entropy",
            "re_decompile_function",
            "run_analysis_python",
        } <= names

        ent = client.post(
            "/mcp",
            headers={"Mcp-Session-Id": sid},
            json={
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {"name": "scan_entropy", "arguments": {"path": "fw.bin"}},
            },
        ).json()
        assert ent["result"]["isError"] is False
        ent_data = ent["result"]["structuredContent"]
        assert ent_data["size_bytes"] == 4096 + len(b"LIVE_MUX_STRING_TEST") + 4096

        cfg_res = client.post(
            "/mcp",
            headers={"Mcp-Session-Id": sid},
            json={
                "jsonrpc": "2.0",
                "id": 4,
                "method": "resources/read",
                "params": {"uri": "bench://config"},
            },
        ).json()
        assert "contents" in cfg_res["result"]
        assert json.loads(cfg_res["result"]["contents"][0]["text"])["workspace_dir"] == str(ws)

        st2 = client.get("/api/status").json()
        seen_tools = {a["tool"] for a in st2["recent_activity"]}
        assert "scan_entropy" in seen_tools
        assert "resource:bench://config" in seen_tools


async def test_workspace_watcher_notifies_only_after_output_publication(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import watchfiles

    stop = asyncio.Event()
    workspace_root = tmp_path / ".audit" / "workspace"
    workspace_root.mkdir(parents=True)
    cache = workspace_root / "analysis_cache"
    staged = cache / "scripts" / ".pending-x" / "files" / "output.bin"
    extracting = cache / "extracted" / "source" / ".pending-x" / "files" / "output.bin"
    published = cache / "scripts" / "run" / "output.bin"
    published_hidden = published.with_name(".pending-report")

    async def changes(*_args, **_kwargs):
        yield set()
        attached = queue.get_nowait()
        assert attached is not None and attached.startswith(b"event: artifact_changed\n")
        yield {(watchfiles.Change.added, str(staged)), (watchfiles.Change.added, str(extracting))}
        assert queue.empty()
        yield {(watchfiles.Change.deleted, str(staged)), (watchfiles.Change.added, str(published))}
        published_event = queue.get_nowait()
        assert published_event is not None and published_event.startswith(b"event: artifact_changed\n")
        yield {
            (watchfiles.Change.added, str(published_hidden)),
            (watchfiles.Change.modified, str(cache / "ghidra" / "hidden.bin")),
            (watchfiles.Change.added, str(workspace_root / "other" / "out.bin")),
            (watchfiles.Change.added, str(workspace_root.with_name("outside.bin"))),
        }
        stop.set()

    monkeypatch.setattr(watchfiles, "awatch", changes)
    events = EventHub()
    queue = events.subscribe()
    async with asyncio.timeout(2):
        await watch_workspace_loop(workspace_root, ReadOnlyAuditTailer(workspace_root), events, stop)
    assert queue.empty()


@pytest.mark.parametrize("failure", ["replace", "filesystem", "native"])
async def test_workspace_watcher_reconciles_after_replacement_or_io_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, failure: str
) -> None:
    import watchfiles

    monkeypatch.setattr("bench_panel.bridge._WORKSPACE_WATCH_INTERVAL_SEC", 0.01)
    watch_root = tmp_path / "workspace"
    watch_root.mkdir()
    stop = asyncio.Event()
    tailer = ReadOnlyAuditTailer(watch_root)
    audit_id = "11111111-1111-4111-8111-111111111111"
    old_watcher_closed = False

    async def changes(*_args, **_kwargs):
        nonlocal old_watcher_closed
        if old_watcher_closed:
            yield set()
            yield {(watchfiles.Change.added, str(watch_root / "new.bin"))}
            stop.set()
            return

        try:
            if failure == "replace":
                watch_root.rename(tmp_path / "displaced")
                watch_root.mkdir()
            tailer.ledger_path.parent.mkdir()
            tailer.ledger_path.write_text(json.dumps({"audit_id": audit_id, "phase": "latched"}) + "\n")
            if failure == "native":
                raise RuntimeError("native watcher failed during audit append")
            if failure == "filesystem":
                raise OSError("watch failed during audit append")
            yield set()
        finally:
            old_watcher_closed = True

    monkeypatch.setattr(watchfiles, "awatch", changes)
    events = EventHub()
    queue = events.subscribe()
    async with asyncio.timeout(2):
        await watch_workspace_loop(watch_root, tailer, events, stop)

    frame = queue.get_nowait()
    assert frame is not None
    event, payload = frame.splitlines()[:2]
    assert event == b"event: audit_append"
    assert json.loads(payload.removeprefix(b"data: "))["summary"]["latched_ids"] == [audit_id]
    for _ in range(2):
        frame = queue.get_nowait()
        assert frame is not None and frame.startswith(b"event: artifact_changed\n")
    assert queue.empty()


@pytest.mark.parametrize("phase", ["audit-worker", "native-watch"])
async def test_lifespan_waits_for_workspace_watcher_to_finish(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, phase: str,
) -> None:
    import watchfiles

    from bench_panel import app as panel_app

    app = create_app(PanelConfig(workspace=tmp_path, observe_only=True, disable_analysis=True))
    entered, shutdown_requested, allow_watch_end = asyncio.Event(), asyncio.Event(), asyncio.Event()
    allow_audit_end = threading.Event()
    audit_finished, watch_finished = threading.Event(), asyncio.Event()
    stop_signals: list[asyncio.Event] = []
    loop = asyncio.get_running_loop()
    watch = panel_app.watch_workspace_loop
    tailer = app.state.audit_tailer
    summary_since = tailer.summary_since

    async def record_stop(workspace_path, audit, events, stop):
        stop_signals.append(stop)
        await watch(workspace_path, audit, events, stop)

    def block_audit(revision):
        loop.call_soon_threadsafe(entered.set)
        assert allow_audit_end.wait(3)
        try:
            return summary_since(revision)
        finally:
            audit_finished.set()

    async def block_watch(*args, stop_event, **kwargs):
        entered.set()
        await stop_event.wait()
        await allow_watch_end.wait()
        watch_finished.set()
        yield set()

    monkeypatch.setattr(panel_app, "watch_workspace_loop", record_stop)
    if phase == "audit-worker":
        monkeypatch.setattr(tailer, "summary_since", block_audit)
    else:
        monkeypatch.setattr(watchfiles, "awatch", block_watch)
    hub = app.state.events

    async def run_lifespan() -> None:
        async with app.router.lifespan_context(app):
            hub.subscribe()
            await shutdown_requested.wait()

    lifecycle = asyncio.create_task(run_lifespan())
    try:
        async with asyncio.timeout(2):
            await entered.wait()
            shutdown_requested.set()
            await stop_signals[0].wait()
            await asyncio.sleep(0)
            assert not lifecycle.done(), "lifespan abandoned the workspace watcher"
            allow_audit_end.set()
            allow_watch_end.set()
            await lifecycle
            assert audit_finished.is_set() if phase == "audit-worker" else watch_finished.is_set()
    finally:
        shutdown_requested.set()
        allow_audit_end.set()
        allow_watch_end.set()
        await asyncio.gather(lifecycle, return_exceptions=True)


@pytest.mark.parametrize("replace_root", [False, True], ids=["initial", "replacement"])
async def test_workspace_watcher_catches_artifacts_written_before_attach(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, replace_root: bool
) -> None:
    import watchfiles

    watch_root = tmp_path / "workspace"
    watch_root.mkdir()
    stop = asyncio.Event()
    hub = EventHub()
    queue = hub.subscribe()
    needs_replace = replace_root

    async def changes(*_args, **_kwargs):
        nonlocal needs_replace
        if needs_replace:
            needs_replace = False
            watch_root.rename(tmp_path / "displaced")
            watch_root.mkdir()
            yield set()
            pytest.fail("watcher stayed attached to the old directory")

        # Model a browser refreshing on any notices sent before the OS watch is armed.
        while not queue.empty():
            queue.get_nowait()
        assert list_artifacts(watch_root)["artifacts"] == []
        (watch_root / "early.bin").write_bytes(b"new")
        yield set()  # This change happened before registration, so it has no native event.
        frame = queue.get_nowait()
        assert frame is not None and frame.startswith(b"event: artifact_changed\n")
        assert [row["path"] for row in list_artifacts(watch_root)["artifacts"]] == ["early.bin"]
        assert queue.empty()
        stop.set()

    monkeypatch.setattr(watchfiles, "awatch", changes)
    async with asyncio.timeout(2):
        await watch_workspace_loop(watch_root, ReadOnlyAuditTailer(watch_root), hub, stop)


@pytest.mark.parametrize("audit_unreadable", [False, True])
async def test_workspace_watcher_reconciles_audit_despite_root_stat_failure(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, audit_unreadable: bool
) -> None:
    tailer = ReadOnlyAuditTailer(tmp_path)
    tailer.ledger_path.parent.mkdir()
    audit_id = "11111111-1111-4111-8111-111111111111"
    tailer.ledger_path.write_text(json.dumps({"audit_id": audit_id, "phase": "latched"}) + "\n")
    hub = EventHub()
    queue = hub.subscribe()
    stop = asyncio.Event()

    def unavailable(_path_or_fd: Path | int) -> None:
        raise PermissionError("workspace identity unavailable")

    monkeypatch.setattr("bench_panel.bridge._directory_identity", unavailable)
    if audit_unreadable:
        monkeypatch.setattr(audit_tail, "_open_audit_dir_ro", unavailable)
    async with asyncio.timeout(2), asyncio.TaskGroup() as group:
        group.create_task(watch_workspace_loop(tmp_path, tailer, hub, stop))
        frame = await queue.get()
        stop.set()
    assert frame is not None and frame.startswith(b"event: audit_append\n")
    summary = json.loads(frame.split(b"\ndata: ", 1)[1])["summary"]
    assert summary["latched"] and summary["read_unavailable"] is audit_unreadable
    assert summary["latched_ids"] == ([] if audit_unreadable else [audit_id])


@pytest.mark.parametrize("failure", ["startup", "hardware-tool", "hardware-resource", "analysis-tool"])
async def test_stdio_status_diagnostics_omit_argv_and_raw_failures(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture, failure: str,
) -> None:
    marker = "fixture-private-launch-argument"

    class Session(FakeMcpSession):
        async def initialize(self) -> None:
            if failure == "startup":
                raise McpError(ErrorData(code=-32603, message=marker))

        async def call_tool(self, name: str, arguments: dict[str, Any]) -> CallToolResult:
            if name in {"capture_serial", "scan_entropy"}:
                raise ConnectionError(marker)
            return await super().call_tool(name, arguments)

        async def read_resource(self, uri: AnyUrl) -> ReadResourceResult:
            raise ConnectionError(marker)

    @asynccontextmanager
    async def launch(spec, _stopped, _closing):
        assert spec.args[0] == f"--credential={marker}"  # Arguments still reach the child unchanged.
        session = Session(tmp_path)
        if spec.command == "analysis-fixture":
            session.tools = FakeAnalysisSession().tools
        yield session

    monkeypatch.setattr("bench_panel.bridge.open_upstream", launch)
    monkeypatch.setattr("bench_panel.analysis_bridge.open_upstream", launch)
    cfg = PanelConfig(
        workspace=tmp_path,
        mcp_cmd=f"hardware-fixture --credential={marker}",
        analysis_cmd=f"analysis-fixture --credential={marker}",
    )
    app = create_app(cfg, enable_watcher=False)

    async def one_snapshot(scope: Scope, receive: Receive, send: Send) -> None:
        async def forward(message: Message) -> None:
            await send(message)
            if message.get("body", b"").startswith(b"event: status\n"):
                app.state.events.close_streams()

        await app(scope, receive, forward)

    async with (
        asyncio.timeout(3),
        app.router.lifespan_context(app),
        httpx.AsyncClient(transport=httpx.ASGITransport(app=one_snapshot), base_url="http://localhost") as client,
    ):
        before = (await client.get("/api/status")).raise_for_status().json()
        assert before["mcp_command"] == "hardware-fixture"
        assert before["analysis"]["command"] == "analysis-fixture"
        initial = (await client.get("/api/events")).raise_for_status().text
        snapshot = json.loads(initial.split("data: ", 1)[1].splitlines()[0])
        assert snapshot["mcp_command"] == "hardware-fixture"
        assert snapshot["analysis"]["command"] == "analysis-fixture"
        assert marker not in initial

        hub = app.state.events
        subscriber = hub.subscribe()
        try:
            if failure == "startup":
                hardware = (await client.post("/api/bridge/reconnect")).json()["status"]
                analysis = (await client.post("/api/analysis/reconnect")).json()["analysis"]
                assert "MCP initialization: MCP error -32603" in hardware["bridge_error"]
                assert "MCP initialization: MCP error -32603" in analysis["error"]
                assert marker not in json.dumps([hardware, analysis])
            else:
                if failure == "hardware-resource":
                    response = await client.get("/api/resources/read", params={"uri": "bench://config"})
                else:
                    tool = "scan_entropy" if failure == "analysis-tool" else "capture_serial"
                    response = await client.post(f"/api/tools/{tool}", json={"arguments": {}})
                assert "stdio stream closed" in response.raise_for_status().json()["message"]
                assert marker not in response.text
            after = (await client.get("/api/status")).raise_for_status().text
            assert marker not in after
            publications = []
            while not subscriber.empty():
                publications.append(subscriber.get_nowait() or b"")
            assert all(marker.encode() not in frame for frame in publications)
            expected_event = b"analysis_status" if failure == "analysis-tool" else b"status"
            assert any(frame.startswith(b"event: " + expected_event + b"\n") for frame in publications)
        finally:
            hub.unsubscribe(subscriber)
    assert marker not in caplog.text


def test_sse_status_includes_analysis_resources_and_saved_output_artifact_paths(tmp_path: Path) -> None:
    from bench_panel.events import extract_artifact_paths

    # Verify extract_artifact_paths surfaces files from saved_outputs & binwalk manifests without raw directories
    paths = extract_artifact_paths(
        {
            "output_dir": "analysis_cache/scripts/run1",
            "extracted_dir": "analysis_cache/extracted/abc",
            "saved_outputs": [{"rel_path": "analysis_cache/scripts/run1/decoded.bin"}],
            "files": [{"rel_path": "analysis_cache/extracted/abc/kernel.img"}],
        }
    )
    assert "analysis_cache/scripts/run1/decoded.bin" in paths
    assert "analysis_cache/extracted/abc/kernel.img" in paths
    assert "analysis_cache/scripts/run1" not in paths
    assert "analysis_cache/extracted/abc" not in paths

    ws = tmp_path / "ws_sse"
    ws.mkdir(mode=0o700)
    hw_session = FakeMcpSession(ws)
    an_session = FakeAnalysisSession()
    cfg = PanelConfig(workspace=ws, auth_token=None)
    app = create_app(
        cfg,
        session_override=hw_session,
        analysis_session_override=an_session,
        enable_watcher=False,
    )

    with TestClient(app) as client:
        # Subscribe directly to EventHub so we capture live SSE frames without blocking TestClient
        q = app.state.events.subscribe()
        try:
            # Verify initial status_snapshot() (used by /api/events SSE & bridge pushes) carries analysis + resources
            st = client.get("/api/status").json()
            assert st["analysis"]["connected"] is True
            assert any(r["uri"] == "bench://config" for r in st["resources"])

            # Trigger analysis transport crash -> must emit analysis_status SSE event with connected=False
            an_session.fail_transport = True
            client.post("/api/tools/scan_entropy", json={"arguments": {"path": "x.bin"}})

            frames = []
            while not q.empty():
                frames.append(q.get_nowait())
            an_frames = [f for f in frames if f is not None and f.startswith(b"event: analysis_status\n")]
            assert an_frames
            last_an = json.loads(an_frames[-1].split(b"data: ", 1)[1])
            assert last_an["analysis"]["connected"] is False

            # Reconnect analysis -> must emit analysis_status SSE event with connected=True
            an_session.fail_transport = False
            client.post("/api/analysis/reconnect")
            frames = []
            while not q.empty():
                frames.append(q.get_nowait())
            an_frames = [f for f in frames if f is not None and f.startswith(b"event: analysis_status\n")]
            assert an_frames
            reconn_an = json.loads(an_frames[-1].split(b"data: ", 1)[1])
            assert reconn_an["analysis"]["connected"] is True
        finally:
            app.state.events.unsubscribe(q)


@pytest.mark.parametrize(
    ("token", "raw_cookie"),
    [("ascii-secret%20", True), (" café✓ ", False), ('ascii; "token"', False), ("🔧" * 512, False)],
    ids=["cookie-safe-ascii", "unicode", "unsafe-ascii", "max-length-unicode"],
)
async def test_auth_login_cookie_authenticates_status_and_sse(tmp_path: Path, token: str, raw_cookie: bool) -> None:
    cfg = PanelConfig(workspace=tmp_path, observe_only=True, disable_analysis=True, auth_token=token)
    app = create_app(cfg, enable_watcher=False)

    async def one_snapshot(scope: Scope, receive: Receive, send: Send) -> None:
        async def forward(message: Message) -> None:
            await send(message)
            if message.get("body", b"").startswith(b"event: status\n"):
                app.state.events.close_streams()

        await app(scope, receive, forward)

    async with asyncio.timeout(3), httpx.AsyncClient(
        transport=httpx.ASGITransport(app=one_snapshot), base_url="http://localhost",
    ) as client:
        assert (await client.get("/api/status")).status_code == 401
        login = await client.post("/api/auth/login", json={"token": token})
        assert login.status_code == 200
        cookie_header = login.headers["set-cookie"]
        assert cookie_header.isascii() and len(cookie_header) < 4096
        assert "HttpOnly" in cookie_header and "SameSite=strict" in cookie_header
        cookie = client.cookies["bench_token"]
        if raw_cookie:
            assert cookie == token
        else:
            assert cookie != token and cookie.isascii()
            for headers in (
                {"Authorization": f"Bearer {cookie}"}, {"X-Bench-Token": cookie}, {"Cookie": "bench_token=!"},
            ):
                assert (await client.get("/api/status", headers=headers)).status_code == 401
            client.cookies.clear()
            assert (await client.get("/api/status", params={"token": cookie})).status_code == 401
            client.cookies.update(login.cookies)

        assert (await client.get("/api/auth/status")).json()["authenticated"] is True
        assert (await client.get("/api/status")).status_code == 200
        stream = await client.get("/api/events")
        assert stream.status_code == 200
        assert stream.headers["content-type"].startswith("text/event-stream")
        assert stream.content.startswith(b"event: status\n")


def test_dns_rebinding_unicode_auth_null_params_and_artifact_safety(tmp_path: Path) -> None:
    ws = tmp_path / "ws_sec"
    ws.mkdir(mode=0o700)
    (ws / "serial_tx_01.bin").write_bytes(b"console output")
    (ws / "serial_01.bin").write_bytes(b"passive console")
    (ws / "firmware.bin").write_bytes(b"\xde\xad\xbe\xef")
    (ws / "uds_01.jsonl").write_text('{"id":"0x7E8","extended":false,"data":"025001"}\n', encoding="utf-8")
    (ws / "analysis_cache" / "scripts" / "run1").mkdir(parents=True)
    (ws / "analysis_cache" / "scripts" / "run1" / "carved.elf").write_bytes(b"\x7fELF")
    (ws / "analysis_cache" / "scripts" / ".pending-wip").mkdir(parents=True)
    (ws / "analysis_cache" / "scripts" / ".pending-wip" / "secret.bin").write_bytes(b"wip")
    (ws / "analysis_cache" / "ghidra" / "proj.gpr").parent.mkdir(parents=True)
    (ws / "analysis_cache" / "ghidra" / "proj.gpr").write_text("gpr", encoding="utf-8")

    # 1. list_artifacts excludes serial_raw from binary_images, classifies uds_*.jsonl as can_log,
    #    surfaces published scripts outputs, and hides .pending-* / ghidra internal files.
    listed = list_artifacts(ws)
    assert [b["name"] for b in listed["binary_images"]] == ["firmware.bin"]
    by_path = {item["path"]: item for item in listed["artifacts"]}
    assert by_path["uds_01.jsonl"]["kind"] == "can_log"
    assert "analysis_cache/scripts/run1/carved.elf" in by_path
    assert "analysis_cache/scripts/.pending-wip/secret.bin" not in by_path
    assert "analysis_cache/ghidra/proj.gpr" not in by_path

    # 2. DNS rebinding protection, Sec-Fetch-Site, non-ASCII auth, omitted/null MCP args, and cache access
    cfg = PanelConfig(
        workspace=ws,
        auth_token="ascii-secret",
        disable_analysis=True,
    )
    app = create_app(cfg, session_override=FakeMcpSession(ws), enable_watcher=False)
    with TestClient(app) as client:
        rebind = client.post(
            "/mcp",
            headers={
                "Host": "evil.example:8745",
                "Origin": "http://evil.example:8745",
                "Authorization": "Bearer ascii-secret",
            },
            json={"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": MCP_INITIALIZE_PARAMS},
        )
        assert rebind.status_code == 403
        assert rebind.json()["error_code"] == "untrusted_host"

        rebind_api = client.get(
            "/api/status",
            headers={"Host": "evil.example:8745", "Authorization": "Bearer ascii-secret"},
        )
        assert rebind_api.status_code == 403
        assert rebind_api.json()["error_code"] == "untrusted_host"

        # Cross-site GET to /api/resources/read blocked by Sec-Fetch-Site
        cross_site = client.get(
            "/api/resources/read?uri=bench://config",
            headers={
                "Host": "127.0.0.1:8745",
                "Sec-Fetch-Site": "cross-site",
                "Authorization": "Bearer ascii-secret",
            },
        )
        assert cross_site.status_code == 403
        assert cross_site.json()["error_code"] == "csrf_origin_mismatch"

        # Non-ASCII token (via JSON login and latin-1 header bytes) returns 401 instead of 500 TypeError
        non_ascii_login = client.post(
            "/api/auth/login",
            headers={"Host": "127.0.0.1:8745"},
            json={"token": "café"},
        )
        assert non_ascii_login.status_code == 401
        non_ascii_auth = client.get(
            "/api/status",
            headers=[(b"host", b"127.0.0.1:8745"), (b"authorization", b"Bearer caf\xe9")],
        )
        assert non_ascii_auth.status_code == 401

        auth_headers = {"Host": "127.0.0.1:8745", "Authorization": "Bearer ascii-secret"}
        ghidra_res = client.get("/api/artifacts/hex?path=analysis_cache/ghidra/proj.gpr", headers=auth_headers)
        assert ghidra_res.status_code == 403

        init_res = client.post(
            "/mcp",
            headers=auth_headers,
            json={"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": MCP_INITIALIZE_PARAMS},
        )
        assert init_res.status_code == 200
        mcp_headers = {**auth_headers, "Mcp-Session-Id": init_res.headers["mcp-session-id"]}

        # Omitted "params" and "arguments": null accepted gracefully (while explicit "params": null stays -32602)
        ping_omitted = client.post(
            "/mcp",
            headers=mcp_headers,
            json={"jsonrpc": "2.0", "id": 2, "method": "ping"},
        )
        assert ping_omitted.status_code == 200 and ping_omitted.json()["result"] == {}

        bad_cursor = client.post(
            "/mcp",
            headers=mcp_headers,
            json={"jsonrpc": "2.0", "id": 3, "method": "tools/list", "params": {"cursor": "bad"}},
        )
        assert bad_cursor.json()["error"]["code"] == -32602

        call_null = client.post(
            "/mcp",
            headers=mcp_headers,
            json={
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {"name": "list_hardware", "arguments": None},
            },
        )
        assert call_null.status_code == 200 and call_null.json()["result"].get("isError") is not True

        # Bad DBC returns clean 400 WorkspaceAccessError rather than 500
        bad_dbc = client.post(
            "/api/artifacts/upload",
            headers=auth_headers,
            files={"file": ("broken.dbc", b"BO_ not_an_id Msg: 8 Vector__XXX\n")},
        )
        assert bad_dbc.status_code == 400
        assert bad_dbc.json()["error_code"] == "workspace_violation"


def test_backend_audit_latch_events_origin_and_workspace_fixes(tmp_path: Path) -> None:
    from bench_panel.audit_tail import ReadOnlyAuditTailer
    from bench_panel.events import TOOL_LOCK_GROUP, extract_artifact_paths
    from bench_panel.workspace import extract_strings, read_can_log

    # 1. All 4 new Ghidra tools mapped to ghidra lock group
    for tool in ("re_define_function", "re_read_memory", "re_search_bytes", "re_analyze_range"):
        assert TOOL_LOCK_GROUP[tool] == "ghidra"

    # 2. list_workspace_files does not harvest listed files as produced artifacts
    listed_paths = extract_artifact_paths(
        {"files": [{"rel_path": "existing.bin"}, {"rel_path": "old.bin"}]},
        tool_name="list_workspace_files",
    )
    assert listed_paths == []

    # 3. Trailing failed record after latched does not clear tx.status == "latched"
    ws = tmp_path / "ws_fixes"
    ws.mkdir(mode=0o700)
    audit_dir = ws / ".audit"
    audit_dir.mkdir(mode=0o700)
    aid = "11111111-2222-4333-8444-555555555555"
    (audit_dir / "write_audit.jsonl").write_text(
        "\n".join(
            [
                json.dumps({"audit_id": aid, "phase": "started", "tool": "write_spi_flash_verified"}),
                json.dumps({"audit_id": aid, "phase": "latched", "tool": "write_spi_flash_verified"}),
                json.dumps({"audit_id": aid, "phase": "failed", "tool": "write_spi_flash_verified", "error": "boom"}),
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    snap = json.loads(ReadOnlyAuditTailer(ws).snapshot_json())
    assert snap["latched"] is True
    assert snap["latched_ids"] == [aid]
    assert snap["transactions"][0]["status"] == "latched"

    # 4. Filtered extract_strings direct jump & CAN log data_query filter
    (ws / "blob.bin").write_bytes(b"\x00hello_world_123\x00noise\x00HELLO_WORLD_456\x00")
    sres = extract_strings(ws, "blob.bin", min_len=6, query="hello_world", limit=10)
    assert [m["text"] for m in sres["matches"]] == ["hello_world_123", "HELLO_WORLD_456"]

    (ws / "can_test.jsonl").write_text(
        "\n".join(
            [
                json.dumps({"ts": 1.0, "id": "0x123", "extended": False, "dlc": 4, "data": "DEADBEEF"}),
                json.dumps({"ts": 2.0, "id": "0x123", "extended": False, "dlc": 4, "data": "01020304"}),
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    can_res = read_can_log(ws, "can_test.jsonl", data_query="ad be")
    assert can_res["total_matched"] == 1
    assert can_res["frames"][0]["data_hex"] == "DE AD BE EF"

    # 5. Cross-origin GET /api/events refused with 403; default port :80 normalized
    app = create_app(PanelConfig(workspace=ws), session_override=FakeMcpSession(ws), enable_watcher=False)
    with TestClient(app) as client:
        cross_sse = client.get(
            "/api/events",
            headers={"Host": "127.0.0.1:8745", "Origin": "https://evil.example", "Sec-Fetch-Site": "cross-site"},
        )
        assert cross_sse.status_code == 403
        assert cross_sse.json()["error_code"] == "csrf_origin_mismatch"

        up = client.post(
            "/api/artifacts/upload",
            headers={"Host": "127.0.0.1:80", "Origin": "http://127.0.0.1"},
            files={"file": ("streamed.bin", b"\xaa\xbb\xcc\xdd")},
        )
        assert up.status_code == 200
        assert up.json()["artifact"]["size_bytes"] == 4


@pytest.mark.parametrize(
    ("tail", "status"),
    [
        (b"\r\n--upload--\r\n", 200),
        (b"\r\n--upload\r\n", 400),
        (b"", 400),
        (
            b'\r\n--upload\r\nContent-Disposition: form-data; name="file"; filename="second.bin"'
            b"\r\n\r\nsecond file\r\n--upload--\r\n",
            400,
        ),
    ],
    ids=["complete", "next-part-without-close", "unfinished-file", "duplicate-file"],
)
async def test_upload_requires_one_complete_file_and_closes_the_spool(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, tail: bytes, status: int
) -> None:
    from starlette import formparsers

    files = []
    tempfile = formparsers.SpooledTemporaryFile

    def track_file(*args, **kwargs):
        kwargs["max_size"] = 1
        file = tempfile(*args, **kwargs)
        files.append(file)
        return file

    monkeypatch.setattr(formparsers, "SpooledTemporaryFile", track_file)
    data = b"contents of upload"
    part = b'--upload\r\nContent-Disposition: form-data; name="file"; filename="first.bin"\r\n\r\n'

    async def body():
        yield part + data
        if tail:
            yield tail[:5]
            yield tail[5:]

    app = create_app(PanelConfig(workspace=tmp_path, observe_only=True, disable_analysis=True), enable_watcher=False)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://localhost") as client:
        res = await client.post(
            "/api/artifacts/upload", headers={"Content-Type": "multipart/form-data; boundary=upload"}, content=body()
        )
    assert res.status_code == status
    assert len(files) == 1 and files[0].closed
    if status == 200:
        assert res.json()["artifact"]["sha256"] == hashlib.sha256(data).hexdigest()
        assert (tmp_path / "first.bin").read_bytes() == data
    else:
        assert res.json()["error_code"] == "workspace_violation"
        assert not list(tmp_path.iterdir())


async def test_oversized_multipart_upload_stops_reading_and_closes_the_spool(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from starlette import formparsers

    from bench_panel import app as panel_app

    files = []
    tempfile = formparsers.SpooledTemporaryFile

    def track_file(*args, **kwargs):
        kwargs["max_size"] = 1
        file = tempfile(*args, **kwargs)
        files.append(file)
        return file

    part = b'--upload\r\nContent-Disposition: form-data; name="file"; filename="first.bin"\r\n\r\ncontents'
    monkeypatch.setattr(formparsers, "SpooledTemporaryFile", track_file)
    monkeypatch.setattr(panel_app, "MAX_UPLOAD_BIN_BYTES", len(part))
    monkeypatch.setattr(panel_app, "_UPLOAD_MULTIPART_OVERHEAD_BYTES", 0)

    async def body():
        yield part
        yield b" past the limit"
        pytest.fail("transport read past the first chunk over the upload cap")

    app = create_app(PanelConfig(workspace=tmp_path, observe_only=True, disable_analysis=True), enable_watcher=False)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://localhost") as client:
        res = await client.post(
            "/api/artifacts/upload", headers={"Content-Type": "multipart/form-data; boundary=upload"}, content=body()
        )
    assert res.status_code == 413
    assert res.json()["error_code"] == "payload_too_large"
    assert len(files) == 1 and files[0].closed
    assert not list(tmp_path.iterdir())


def _upload_request(data: bytes) -> Request:
    body = (
        b'--upload\r\nContent-Disposition: form-data; name="file"; filename="first.bin"\r\n\r\n'
        + data + b"\r\n--upload--\r\n"
    )

    async def receive() -> Message:
        return {"type": "http.request", "body": body, "more_body": False}

    return Request(
        {"type": "http", "headers": [(b"content-type", b"multipart/form-data; boundary=upload")]},
        receive,
    )


@pytest.mark.parametrize("phase", ["rollover", "rewind"])
async def test_multipart_cancelled_during_spool_io_closes_without_publishing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, phase: str,
) -> None:
    from starlette import formparsers

    entered = asyncio.Event()
    resume = threading.Event()
    loop = asyncio.get_running_loop()
    spools = []

    def pause() -> None:
        loop.call_soon_threadsafe(entered.set)
        assert resume.wait(3), "test did not release the spool"

    class PausedSpool(formparsers.SpooledTemporaryFile):
        def __init__(self, *args, **kwargs):
            kwargs["max_size"] = 1
            super().__init__(*args, **kwargs)
            spools.append(self)

        def write(self, data):
            if phase == "rollover" and not self._rolled:
                pause()
            return super().write(data)

        def seek(self, offset, whence=os.SEEK_SET):
            if phase == "rewind" and self._rolled:
                pause()
            return super().seek(offset, whence)

    monkeypatch.setattr(formparsers, "SpooledTemporaryFile", PausedSpool)
    app = create_app(PanelConfig(workspace=tmp_path, observe_only=True, disable_analysis=True), enable_watcher=False)
    endpoint = next(route.endpoint for route in app.routes if route.path == "/api/artifacts/upload")
    updates = app.state.events.subscribe()
    request = asyncio.create_task(endpoint(_upload_request(b"pending import")))
    try:
        async with asyncio.timeout(2):
            await entered.wait()
            (spool,) = spools
            request.cancel()
            await asyncio.sleep(0)
            request.cancel()
            await asyncio.sleep(0)
            assert not request.done() and not spool.closed
            resume.set()
            with pytest.raises(asyncio.CancelledError):
                await request
        assert spool.closed
        assert list(tmp_path.iterdir()) == []
        assert updates.empty()
    finally:
        resume.set()
        if not request.done():
            request.cancel()
        await asyncio.gather(request, return_exceptions=True)
        app.state.events.unsubscribe(updates)


@pytest.mark.parametrize("collision", [False, True], ids=["published", "competing-file"])
async def test_multipart_upload_finishes_publication_after_cancellation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, collision: bool,
) -> None:
    from bench_panel import app as panel_app

    data = b"first" * (256 * 1024)
    app = create_app(PanelConfig(workspace=tmp_path, observe_only=True, disable_analysis=True), enable_watcher=False)
    endpoint = next(route.endpoint for route in app.routes if route.path == "/api/artifacts/upload")
    updates = app.state.events.subscribe()
    loop = asyncio.get_running_loop()
    copying = asyncio.Event()
    resume = threading.Event()
    write_all = workspace._write_all_fd
    save = panel_app.save_uploaded_stream
    files = []
    final = tmp_path / "first.bin"

    def track_save(root, filename, stream):
        files.append(stream)
        return save(root, filename, stream)

    def pause_first_write(fd, chunk):
        if not resume.is_set():
            loop.call_soon_threadsafe(copying.set)
            assert resume.wait(3), "test did not release the publisher"
        write_all(fd, chunk)

    monkeypatch.setattr(panel_app, "save_uploaded_stream", track_save)
    monkeypatch.setattr(workspace, "_write_all_fd", pause_first_write)
    request = asyncio.create_task(endpoint(_upload_request(data)))
    try:
        async with asyncio.timeout(2):
            await copying.wait()
            assert not final.exists() and updates.empty()
            if collision:
                final.write_bytes(b"already published")
            request.cancel()
            await asyncio.sleep(0)
            request.cancel()
            await asyncio.sleep(0)
            assert not request.done() and not files[0].closed
            resume.set()
            with pytest.raises(asyncio.CancelledError):
                await request
        assert files[0].closed
        assert not list(tmp_path.glob(".panel-upload-*"))
        if collision:
            assert final.read_bytes() == b"already published"
        else:
            assert final.read_bytes() == data
            event, payload, _ = updates.get_nowait().splitlines()
            assert event == b"event: artifact_changed"
            assert json.loads(payload.removeprefix(b"data: "))["uploaded"] == final.name
        assert updates.empty()
    finally:
        resume.set()
        if not request.done():
            request.cancel()
        await asyncio.gather(request, return_exceptions=True)
        app.state.events.unsubscribe(updates)


@pytest.mark.parametrize("phase", ["copy", "link"])
async def test_upload_reports_workspace_replacement_without_emitting_event(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, phase: str,
) -> None:
    ws = tmp_path / "workspace"
    ws.mkdir()
    previous = tmp_path / "previous"
    existing = ws / "image.bin"

    def move_workspace() -> None:
        ws.rename(previous)
        ws.mkdir()
        existing.write_bytes(b"artifact in the new workspace")

    if phase == "copy":
        write = workspace._write_all_fd

        def write_during_move(fd, data):
            write(fd, data)
            move_workspace()

        monkeypatch.setattr(workspace, "_write_all_fd", write_during_move)
    else:
        link = os.link

        def link_during_move(src, dst, **kwargs):
            link(src, dst, **kwargs)
            if dst == existing.name:
                move_workspace()

        monkeypatch.setattr(workspace.os, "link", link_during_move)

    app = create_app(PanelConfig(workspace=ws, observe_only=True, disable_analysis=True), enable_watcher=False)
    updates = app.state.events.subscribe()
    try:
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://localhost") as client:
            response = await client.post("/api/artifacts/upload", files={"file": (existing.name, b"new bytes")})
        assert response.status_code == 409
        assert response.json()["message"] == "Workspace directory changed during upload"
        assert list(previous.iterdir()) == []
        assert existing.read_bytes() == b"artifact in the new workspace"
        assert updates.empty()
    finally:
        app.state.events.unsubscribe(updates)


@pytest.mark.parametrize(
    ("extra_argv", "expected_snippet"),
    [
        (
            [
                "--allow-writes", "--write-capabilities", "serial_tx",
                "--mcp-cmd", "waveshare-bench-mcp --credential=fixture-private-argv",
                "--analysis-cmd", "bench-analysis-mcp --credential=fixture-private-argv",
            ],
            "MCP Cmd   : 'waveshare-bench-mcp'",
        ),
        (
            ["--observe-only", "--disable-analysis"],
            "Mode      : OBSERVER ONLY (--observe-only)",
        ),
    ],
)
def test_cli_main_starts_cleanly(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    extra_argv: list[str],
    expected_snippet: str,
) -> None:
    from bench_panel import __main__ as cli_main

    launched: dict[str, Any] = {}

    def fake_run(server: _PanelServer) -> None:
        config = server.config
        launched.update(app=config.app, host=config.host, port=config.port, log_level=config.log_level)
        server.started = True

    monkeypatch.setattr(cli_main._PanelServer, "run", fake_run)
    cli_main.main(["--workspace", str(tmp_path), "--host", "127.0.0.1", "--port", "9876", *extra_argv])

    err = capsys.readouterr().err
    assert expected_snippet in err
    assert "fixture-private-argv" not in err
    if "--analysis-cmd" in extra_argv:
        assert "Analysis  : 'bench-analysis-mcp'" in err
    assert launched["host"] == "127.0.0.1"
    assert launched["port"] == 9876
    assert launched["app"].state.config.workspace == tmp_path.resolve()


@pytest.mark.parametrize("run_length", [0, 7, 8, 9, 255, 256, 257, 263, 264, 265, 600, 8192])
def test_ascii_tail_start_fast_path_mid_buffer(tmp_path: Path, run_length: int) -> None:
    prefix = b"earlier text\x00\x7f\xff\n"
    printable = b"A" * run_length + b"NEEDLE" + b"B" * 400
    buf = prefix + printable + b"\x00" * 100
    hit = len(prefix) + run_length
    bound = len(prefix) + run_length // 2
    assert workspace._ascii_tail_start(buf, 0, hit) == len(prefix)
    assert workspace._ascii_tail_start(buf, bound, hit) == bound

    bin_path = tmp_path / "mid_buffer.bin"
    bin_path.write_bytes(buf)
    res = extract_strings(tmp_path, "mid_buffer.bin", min_len=4, query="needle", limit=10)
    assert res["matches"] == [{"offset": len(prefix), "text": printable[:256].decode("ascii")}]


@pytest.mark.parametrize("data", [b"", b"complete"])
def test_upload_cleanup_error_preserves_publication_outcome(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, data: bytes
) -> None:
    def failing_unlink(path: str | bytes | os.PathLike[str], *, dir_fd: int | None = None) -> None:
        raise OSError(errno.EIO, "simulated cleanup failure")

    monkeypatch.setattr(workspace.os, "unlink", failing_unlink)
    if not data:
        with pytest.raises(WorkspaceAccessError, match="empty") as failed:
            workspace.save_uploaded_stream(tmp_path, "image.bin", BytesIO(data))
        assert failed.value.status_code == 400 and not (tmp_path / "image.bin").exists()
    else:
        saved = workspace.save_uploaded_stream(tmp_path, "image.bin", BytesIO(data))
        assert saved["sha256"] == hashlib.sha256(data).hexdigest()
        assert (tmp_path / "image.bin").read_bytes() == data
        assert [item["name"] for item in list_artifacts(tmp_path)["binary_images"]] == ["image.bin"]


def test_empty_write_capabilities_and_symlink_paths_preserved(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    real_ws = tmp_path / "real_ws"
    real_ws.mkdir()
    ws_link = tmp_path / "ws_link"
    ws_link.symlink_to(real_ws, target_is_directory=True)
    real_dev = tmp_path / "real_devices.yaml"
    real_dev.write_text("devices: []\n", encoding="utf-8")
    dev_link = tmp_path / "devices_link.yaml"
    dev_link.symlink_to(real_dev)

    monkeypatch.setenv("HWBENCH_WRITE_CAPABILITIES", "serial_tx,spi_program")
    cfg = parse_config([
        "--workspace", str(ws_link),
        "--devices", str(dev_link),
        "--allow-writes",
        "--write-capabilities", "",
        "--mcp-cmd", "waveshare-bench-mcp",
    ])
    assert cfg.workspace == ws_link
    assert cfg.devices == dev_link

    spec = cfg.resolve_mcp_command()
    assert spec is not None
    args = list(spec.args)
    assert args[args.index("--workspace") + 1] == str(ws_link)
    assert args[args.index("--devices") + 1] == str(dev_link)
    assert args[args.index("--write-capabilities") + 1] == ""


@pytest.mark.parametrize("via_env", [False, True])
async def test_resolve_indeterminate_consumed_once_and_reconnect_is_idempotent(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, via_env: bool
) -> None:
    if via_env:
        monkeypatch.setenv("HWBENCH_RESOLVE_INDETERMINATE", "1")
        cfg = PanelConfig(workspace=tmp_path, mcp_cmd="waveshare-bench-mcp")
    else:
        monkeypatch.delenv("HWBENCH_RESOLVE_INDETERMINATE", raising=False)
        cfg = PanelConfig(workspace=tmp_path, mcp_cmd="waveshare-bench-mcp", resolve_indeterminate=True)

    seen_specs: list[Any] = []
    stop_events: list[asyncio.Event] = []

    @asynccontextmanager
    async def launch(spec: Any, stop_event: asyncio.Event, _closing: asyncio.Event):
        seen_specs.append(spec)
        stop_events.append(stop_event)
        yield FakeMcpSession(tmp_path)

    monkeypatch.setattr("bench_panel.bridge.open_upstream", launch)
    bridge = McpBridge(cfg, EventHub(), ReadOnlyAuditTailer(tmp_path))
    try:
        await bridge.start()
        assert bridge.connected and len(seen_specs) == 1
        if via_env:
            assert seen_specs[0].env.get("HWBENCH_RESOLVE_INDETERMINATE") == "1"
            assert "--no-resolve-indeterminate" not in seen_specs[0].args
        else:
            assert "--resolve-indeterminate" in seen_specs[0].args

        # Idempotent reconnect while healthy must not disrupt or respawn the live child.
        snap = await bridge.try_reconnect()
        assert snap["connected"] is True and len(seen_specs) == 1

        # After an actual disconnect, reconnect must never replay one-time clearance.
        stop_events[0].set()
        for _ in range(50):
            if not bridge.connected:
                break
            await asyncio.sleep(0.01)
        assert not bridge.connected

        snap2 = await bridge.try_reconnect()
        assert snap2["connected"] is True and len(seen_specs) == 2
        assert "--resolve-indeterminate" not in seen_specs[1].args
        assert "--no-resolve-indeterminate" in seen_specs[1].args
        assert "HWBENCH_RESOLVE_INDETERMINATE" not in seen_specs[1].env
    finally:
        await bridge.stop()


def test_panel_config_rejects_multiline_and_surrogate_auth_tokens(tmp_path: Path) -> None:
    for bad_token in ("line1\nline2", "line1\rline2", "bad\ud800surrogate"):
        with pytest.raises(ValueError):
            PanelConfig(workspace=tmp_path, observe_only=True, disable_analysis=True, auth_token=bad_token)


def test_pinned_reads_return_409_when_workspace_root_replaced_by_symlink(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    ws.mkdir()
    (ws / "sample.bin").write_bytes(b"hello world 1234")
    (ws / "other.bin").write_bytes(b"hello world 5678")
    (ws / "capture.jsonl").write_text('{"id":"0x123","extended":false,"data":"1122"}\n')
    cfg = PanelConfig(workspace=ws, observe_only=True, disable_analysis=True)
    with TestClient(create_app(cfg, enable_watcher=False)) as client:
        hex_rev = client.get("/api/artifacts/hex", params={"path": "sample.bin"}).json()["revision"]
        str_rev = client.get("/api/artifacts/strings", params={"path": "sample.bin"}).json()["revision"]
        can_rev = client.get("/api/artifacts/can", params={"path": "capture.jsonl"}).json()["revision"]
        diff_rev = client.get(
            "/api/artifacts/hex_diff", params={"path_a": "sample.bin", "path_b": "other.bin"},
        ).json()["revision"]

        relocated = tmp_path / "ws_moved"
        ws.rename(relocated)
        ws.symlink_to(relocated)

        # Unpinned still refuses symlinked workspace root with 403.
        assert client.get("/api/artifacts/hex", params={"path": "sample.bin"}).status_code == 403
        # Pinned reads consistently classify replaced workspace root as 409 conflict.
        assert client.get("/api/artifacts/hex", params={"path": "sample.bin", "revision": hex_rev}).status_code == 409
        assert client.get(
            "/api/artifacts/strings", params={"path": "sample.bin", "revision": str_rev},
        ).status_code == 409
        assert client.get(
            "/api/artifacts/can", params={"path": "capture.jsonl", "revision": can_rev},
        ).status_code == 409
        assert client.get(
            "/api/artifacts/hex_diff",
            params={"path_a": "sample.bin", "path_b": "other.bin", "revision": diff_rev},
        ).status_code == 409
