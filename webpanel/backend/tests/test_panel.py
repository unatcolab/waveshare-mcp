"""Regression tests for the hybrid Hardware Bench Web Panel backend."""

from __future__ import annotations

import asyncio
import errno
import hashlib
import json
import os
import shlex
import subprocess
import sys
import threading
from concurrent.futures import ThreadPoolExecutor
from contextlib import asynccontextmanager, contextmanager
from dataclasses import dataclass
from io import BytesIO
from pathlib import Path
from typing import Any

import httpx
import pytest
from fastapi.testclient import TestClient
from mcp import ClientSession
from mcp.client.streamable_http import streamable_http_client
from mcp.shared.exceptions import McpError
from mcp.types import CONNECTION_CLOSED, CallToolResult, ErrorData, ImageContent, PaginatedRequestParams, TextContent
from starlette.responses import StreamingResponse
from starlette.types import Message, Receive, Scope, Send

from bench_panel import audit_tail, events, mcp_proxy, upstream, workspace
from bench_panel.analysis_bridge import AnalysisBridge
from bench_panel.app import create_app
from bench_panel.audit_tail import ReadOnlyAuditTailer
from bench_panel.bridge import McpBridge, parse_bench_error_text, watch_workspace_loop
from bench_panel.config import PanelConfig, parse_config
from bench_panel.events import EventHub, bound_payload, extract_artifact_paths, safe_json_dumps
from bench_panel.wire_json import decode_wire_json
from bench_panel.workspace import (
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
class _FakeTool:
    name: str
    description: str
    inputSchema: dict[str, Any]
    outputSchema: dict[str, Any] | None = None


@dataclass
class _FakeToolsResp:
    tools: list[_FakeTool]
    nextCursor: str | None = None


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


@dataclass
class _FakeResourceContent:
    uri: str
    text: str
    mimeType: str | None = "application/json"


@dataclass
class _FakeReadResourceResp:
    contents: list[_FakeResourceContent]


class FakeMcpSession:
    """In-process fake MCP ClientSession for fast deterministic API & proxy testing."""

    def __init__(self, workspace: Path) -> None:
        self.workspace = workspace
        self.calls: list[tuple[str, dict[str, Any]]] = []
        self.tools = [
            _FakeTool("list_hardware", "List bench hardware", {"type": "object", "properties": {}}),
            _FakeTool("capture_serial", "Capture UART", {"type": "object", "properties": {}}),
            _FakeTool("probe_spi_flash", "Probe SPI", {"type": "object", "properties": {}}),
            _FakeTool("write_serial", "Write UART", {"type": "object", "properties": {}}),
        ]
        self.resources = [
            _FakeResource("bench://config", "bench_config", "Live bench configuration", "application/json"),
        ]

    async def list_tools(self) -> _FakeToolsResp:
        return _FakeToolsResp(self.tools)

    async def list_resources(self) -> _FakeResourcesResp:
        return _FakeResourcesResp(self.resources)

    async def read_resource(self, uri: str) -> _FakeReadResourceResp:
        if str(uri) != "bench://config":
            raise RuntimeError(f"Unknown resource: {uri}")
        payload = {"workspace_dir": str(self.workspace), "write_policy": {"writes_enabled": True}}
        return _FakeReadResourceResp([_FakeResourceContent("bench://config", json.dumps(payload))])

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
    entry = hub.finish_op(op, ok=False, error_message="\x00" * 1_000_000)
    assert "path=firmware.bin" in op.summary and len(op.summary) <= 200
    assert len(safe_json_dumps(entry.error_message)) <= 8192


def test_event_hub_ends_overflowed_stream_without_blocking_other_subscribers(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(events, "_MAX_SSE_PENDING_FRAMES", 2)
    hub = EventHub()
    slow = hub.subscribe()
    fast = hub.subscribe()
    for i in range(10):
        hub.publish_nowait("op_finished", {"seq": i})
        assert f'"seq":{i}' in (fast.get_nowait() or "")
        fast.task_done()
    assert slow.get_nowait() is None
    slow.task_done()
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
async def test_sse_concurrent_admission_and_disconnect(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, asgi_spec: str
) -> None:
    monkeypatch.setattr(events, "_MAX_SSE_SUBSCRIBERS", 1)
    monkeypatch.setattr("bench_panel.app._SSE_KEEPALIVE_SECONDS", 0.01)
    app = create_app(
        PanelConfig(workspace=tmp_path, observe_only=True, disable_analysis=True), enable_watcher=False
    )

    async def status_snapshot() -> dict[str, Any]:
        app.state.events.publish_nowait("artifact_changed", {"path": "new.bin"})
        return {"connected": False}

    monkeypatch.setattr(app.state.bridge, "status_snapshot", status_snapshot)
    stream_entered, allow_stream = asyncio.Event(), asyncio.Event()
    stream_call = StreamingResponse.__call__

    async def pause_first_stream(response: StreamingResponse, scope: Scope, receive: Receive, send: Send) -> None:
        if not stream_entered.is_set():
            stream_entered.set()
            await allow_stream.wait()
        await stream_call(response, scope, receive, send)

    monkeypatch.setattr(StreamingResponse, "__call__", pause_first_stream)

    class PeerClosed(OSError):
        pass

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
            if asgi_spec == "2.4" and disconnect.is_set():
                raise PeerClosed
            out.put_nowait(message)

        try:
            await app(scope, receive, send)
        except PeerClosed:
            pass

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
        json.dumps({"chip_name": "SST25VF016B", "sha256": "a" * 64, "size_bytes": len(payload)}),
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
    invalid_metadata = {
        "nonfinite.bin": '{"sha256":"hash", "extra":1e999}',
        "surrogate.bin": r'{"sha256":"hash", "extra":"\ud800"}',
        "duplicate.bin": '{"sha256":"first", "sha256":"second"}',
    }
    for name, text in invalid_metadata.items():
        (dumps / name).touch()
        (dumps / f"{name}.verified.json").write_text(text)
    (dumps / "valid.bin").touch()
    (dumps / "valid.bin.verified.json").write_text(' \t{"sha256":"hash", "chip_name":"café"}\n')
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
        "dumps/valid.bin": {"sha256": "hash", "chip_name": "café"},
    }
    assert [item["path"] for item in payload["verified_backups"]] == ["dumps/valid.bin"]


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
        os.utime(path, (mtime, mtime))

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


@pytest.mark.parametrize("size", [0, 65536 + 31])
def test_artifact_download_excludes_bytes_appended_after_open_and_closes_fd(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, size: int
) -> None:
    from bench_panel import app as panel_app

    path = tmp_path / "active.bin"
    initial = b"x" * size
    path.write_bytes(initial)
    opened_fd: int | None = None
    open_original = panel_app.open_workspace_file_ro

    def open_then_append(root: Path, rel_path: str):
        nonlocal opened_fd
        opened = open_original(root, rel_path)
        opened_fd = opened[0]
        with path.open("ab") as writer:
            writer.write(b"later")
        return opened

    monkeypatch.setattr(panel_app, "open_workspace_file_ro", open_then_append)
    app = create_app(PanelConfig(workspace=tmp_path, observe_only=True, disable_analysis=True), enable_watcher=False)
    with TestClient(app) as client:
        response = client.get("/api/artifacts/download", params={"path": path.name})
        response.raise_for_status()
        assert int(response.headers["content-length"]) == size
        assert response.content == initial
        assert opened_fd is not None
        with pytest.raises(OSError):
            os.fstat(opened_fd)


async def test_artifact_download_closes_fd_when_transport_aborts_before_body(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from bench_panel import app as panel_app

    (tmp_path / "download.bin").write_bytes(b"payload")
    opened_fd: int | None = None
    open_original = panel_app.open_workspace_file_ro

    def track_open(root: Path, rel_path: str):
        nonlocal opened_fd
        opened = open_original(root, rel_path)
        opened_fd = opened[0]
        return opened

    monkeypatch.setattr(panel_app, "open_workspace_file_ro", track_open)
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


@pytest.mark.parametrize(
    ("change", "length", "status"),
    [("truncate", 4096, 409), ("truncate", 2, 409), ("rewrite", 2, 409), ("append", 4096, 200)],
)
def test_hex_http_reads_within_open_snapshot_or_reports_mutation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, change: str, length: int, status: int
) -> None:
    path = tmp_path / "active.bin"
    initial = b"first second"
    path.write_bytes(initial)
    open_original = workspace.open_workspace_file_ro

    def open_then_change(root: Path, rel_path: str):
        opened = open_original(root, rel_path)
        if change == "truncate":
            path.write_bytes(b"first")
        elif change == "rewrite":
            path.write_bytes(b"first SECOND")
            st = opened[1]
            os.utime(path, ns=(st.st_atime_ns, st.st_mtime_ns))
        else:
            with path.open("ab") as writer:
                writer.write(b" third")
        return opened

    monkeypatch.setattr(workspace, "open_workspace_file_ro", open_then_change)
    app = create_app(PanelConfig(workspace=tmp_path, observe_only=True, disable_analysis=True), enable_watcher=False)
    with TestClient(app) as client:
        response = client.get("/api/artifacts/hex", params={"path": path.name, "offset": 3, "length": length})
    assert response.status_code == status
    payload = response.json()
    if status == 200:
        assert payload["total_size"] == len(initial)
        assert bytes(payload["bytes"]) == initial[3:]
    else:
        assert payload["error_code"] == "workspace_violation"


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


def test_can_log_skips_overlong_rows_and_stops_at_opened_size(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(workspace, "MAX_CAN_LINE_BYTES", 64)
    path = tmp_path / "can.jsonl"
    fields = b',"extended":false,"rtr":false,"data":""}'
    first = b'{"id":"0x123"' + fields
    second = b'{"id":"0x456"' + fields
    valid_line = first.ljust(63, b" ") + b"\n"
    path.write_bytes(b" " * 65 + first + b"\n" + valid_line + second)
    assert read_can_log(tmp_path, path.name)["total_frames"] == 2
    open_original = workspace.open_workspace_file_ro

    def open_then_append(*args):
        opened = open_original(*args)
        with path.open("ab") as log:
            log.write(b"\n" + first + b"\n")
        return opened

    monkeypatch.setattr(workspace, "open_workspace_file_ro", open_then_append)
    page = read_can_log(tmp_path, path.name, offset=1, limit=1)
    assert page["total_frames"] == 2
    assert page["unique_arbitration_ids"] == ["0x123", "0x456"]
    assert [(frame["index"], frame["arbitration_id"]) for frame in page["frames"]] == [(1, "0x456")]
    monkeypatch.setattr(workspace, "open_workspace_file_ro", open_original)
    later = read_can_log(tmp_path, path.name, offset=2, limit=1)
    assert [(frame["index"], frame["arbitration_id"]) for frame in later["frames"]] == [(2, "0x123")]


def test_can_log_skips_over_nested_json_and_invalid_utf8(tmp_path: Path) -> None:
    path = tmp_path / "can.jsonl"
    path.write_bytes(b"[" * 2048 + b"0" + b"]" * 2048 + b'\n\xff\n{"id":"0x123","extended":false,"data":""}\n')
    page = read_can_log(tmp_path, path.name)
    assert page["total_frames"] == 1
    assert page["frames"][0]["arbitration_id"] == "0x123"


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


@pytest.mark.parametrize("mutation", ["none", "append", "rewrite"])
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

    both_opened = threading.Barrier(2, action=change_log, timeout=3)

    def open_together(root: Path, rel: str):
        opened = open_original(root, rel)
        both_opened.wait()
        return opened

    with monkeypatch.context() as patch, ThreadPoolExecutor(max_workers=2) as workers:
        patch.setattr(workspace, "open_workspace_file_ro", open_together)
        pages = [
            workers.submit(read_can_log, tmp_path, path.name, offset=offset, limit=2, arb_id="0x123")
            for offset in (7, 95)
        ]
        for offset, result in zip((7, 95), pages, strict=True):
            if mutation == "rewrite":
                with pytest.raises(WorkspaceAccessError) as changed:
                    result.result(timeout=3)
                assert changed.value.status_code == 409
            else:
                page = result.result(timeout=3)
                assert page["total_matched"] == 200
                assert [frame["index"] for frame in page["frames"]] == [offset, offset + 1]

    fresh = read_can_log(tmp_path, path.name, arb_id="0x123", limit=1)
    expected = {"none": 200, "append": 201, "rewrite": 199}
    assert fresh["total_matched"] == expected[mutation]
    assert fresh["frames"][0]["index"] == (1 if mutation == "rewrite" else 0)


def test_can_log_decodes_same_numeric_id_in_both_formats_and_checks_dlc(tmp_path: Path) -> None:
    dbc = SAMPLE_DBC + (
        "\nBO_ 2147483939 ExtendedData: 4 ECU\n"
        ' SG_ EXT : 0|8@1+ (1,0) [0|255] "" Vector__XXX\n'
    )
    (tmp_path / "bus.dbc").write_text(dbc)
    frame = {"ts": 1.0, "id": "0x123", "extended": False, "rtr": False, "data": "e8035000", "dlc": 4}
    log = tmp_path / "can.jsonl"
    extended = {**frame, "id": "0x00000123", "extended": True}
    rows = [frame, extended, {**extended, "dlc": 5}]
    log.write_text("\n".join(map(json.dumps, rows)))
    page = read_can_log(tmp_path, log.name, dbc_rel_path="bus.dbc")
    assert [row["decoded"] for row in page["frames"]] == [{"RPM": 1000, "Temp": 40}, {"EXT": 232}, None]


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
    )
    (tmp_path / "uds.jsonl").write_text(
        '{"ts":1.5,"dir":"rx","id":"0x7E8","extended":false,"dlc":3,"data":"026201"}\n'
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
    }]
    assert uds.json()["total_frames"] == 1
    assert uds.json()["frames"] == [{
        "index": 0, "timestamp": 1.5, "arbitration_id": "0x7E8", "extended": False, "rtr": False,
        "dlc": 3, "data_hex": "02 62 01", "decoded": None,
    }]


def test_can_log_http_rejects_truncated_open_snapshot(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    path = tmp_path / "active.jsonl"
    row = '{"id":"0x123","extended":false,"rtr":false,"data":""}\n'
    path.write_text(row * 2)
    open_artifact = workspace.open_workspace_file_ro

    def open_then_truncate(root: Path, rel: str):
        opened = open_artifact(root, rel)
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
    assert snap["transactions"][0]["invocations"] == []
    assert snap["transactions"][1]["invocations"] == lines[1]["invocations"]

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
    assert old_tx["phases"] == ["started"]
    (current_tx,) = json.loads(tailer.snapshot_json())["transactions"]
    assert current_tx["phases"] == ["started", "completed"]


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
    assert snap["transactions"][0]["phases"] == ["started", "completed"]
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
    assert transaction["audit_id"] == new_id and transaction["phases"] == ["started", "completed"]


@pytest.mark.parametrize("during_scan", [False, True])
def test_audit_detects_growth_with_an_overwritten_head_and_unchanged_tail(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, during_scan: bool
) -> None:
    tailer = ReadOnlyAuditTailer(tmp_path)
    ledger = tailer.ledger_path
    ledger.parent.mkdir()

    def row(index: int, phase: str = "denied", *, note: str = "") -> bytes:
        audit_id = f"11111111-1111-4111-8111-{index:012x}"
        return json.dumps({"audit_id": audit_id, "phase": phase, "note": note}).encode().ljust(160) + b"\n"

    old_head, new_head = row(1, "latched"), row(2)
    retained_tail = row(3, note="unchanged" * 64)
    appended = row(4)
    ledger.write_bytes(old_head + retained_tail)
    before = ledger.stat()
    _, initial = tailer.summary()
    assert initial["latched"] is True and initial["total_records"] == 2

    replacement = new_head + retained_tail + appended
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
        assert retrying["read_unavailable"] is True and retrying["total_records"] == 2
    else:
        ledger.write_bytes(replacement)

    after = ledger.stat()
    assert after.st_ino == before.st_ino and after.st_size > before.st_size
    recovered = json.loads(tailer.snapshot_json())
    assert recovered["latched"] is False and recovered["read_unavailable"] is False
    assert recovered["total_records"] == (4 if during_scan else 3)
    assert recovered["latched_ids"] == []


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
        status = client.get("/api/status").json()["audit_summary"]
    response.raise_for_status()
    assert response.headers["cache-control"] == "no-store"
    snapshot = response.json()
    assert snapshot["malformed_lines"] == len(malformed)
    assert snapshot["total_records"] == 1
    assert snapshot["transactions"][0]["note"] == "ok \U0001f642"
    assert snapshot["transactions"][0]["records"][0]["payload"] == int(big)
    assert snapshot["latched"] is True and snapshot["outstanding_markers"] == [r"\udcff"]
    assert status["latched"] is True and status["malformed_lines"] == len(malformed)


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
    for latched, unavailable in ((True, False), (False, False), (True, True), (False, False)):
        event, payload = queue.get_nowait().splitlines()[:2]
        assert event == "event: audit_append"
        summary = json.loads(payload.removeprefix("data: "))["summary"]
        assert summary["latched"] is latched and summary["read_unavailable"] is unavailable
        assert summary["epoch"] == epoch and summary["revision"] > previous_revision
        previous_revision = summary["revision"]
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
            assert frame.startswith(f"event: {event}\n")
        summary = json.loads(frame.split("\ndata: ", 1)[1])["audit_summary"]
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

            def shorten_before_read(root: Path, rel: str):
                opened = open_artifact(root, rel)
                (root / rel).write_bytes(b"FIRST")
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

        # Unregistered write tool refused
        denied = client.post("/api/tools/erase_spi_flash_chip", json={"arguments": {}}).json()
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
            _FakeTool("scan_entropy", "Scan firmware entropy", {"type": "object", "properties": {}}),
            _FakeTool("run_analysis_python", "Run sandboxed python", {"type": "object", "properties": {}}),
        ]

    async def list_tools(self) -> _FakeToolsResp:
        return _FakeToolsResp(self.tools)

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

        async def read_resource(self, uri: str) -> _FakeReadResourceResp:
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
        async def list_tools(self) -> _FakeToolsResp:
            await delay()
            return _FakeToolsResp([_FakeTool("obsolete", "", {})])

    class SlowResourceDiscovery(FakeMcpSession):
        async def list_resources(self) -> _FakeResourcesResp:
            await delay()
            raise RuntimeError("abandoned resource discovery failed")

    @asynccontextmanager
    async def launch(_spec, _stop_event):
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
@pytest.mark.parametrize("outcome", ["complete", "repeated_cursor", "closed"])
async def test_bridge_discovery_paginates_or_fails_without_partial_tools(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, channel: str, outcome: str
) -> None:
    cmd = shlex.join((sys.executable, "-c", "pass"))
    app = create_app(PanelConfig(workspace=tmp_path, mcp_cmd=cmd, analysis_cmd=cmd), enable_watcher=False)
    is_hardware = channel == "hardware"
    bridge = app.state.bridge if is_hardware else app.state.analysis_bridge

    @asynccontextmanager
    async def launch(_spec, stopped):
        class PagedSession(FakeMcpSession):
            async def list_tools(self, *, params: PaginatedRequestParams | None = None) -> _FakeToolsResp:
                cursor = None if params is None else params.cursor
                if cursor is None:
                    return _FakeToolsResp([_FakeTool("first", "", {})], "")
                if cursor == "":
                    if outcome == "closed":
                        stopped.set()
                    return _FakeToolsResp([_FakeTool("second", "", {})], "next")
                assert cursor == "next"
                return _FakeToolsResp([_FakeTool("third", "", {})], "" if outcome == "repeated_cursor" else None)

        yield PagedSession(tmp_path)

    module = "bridge" if is_hardware else "analysis_bridge"
    monkeypatch.setattr(f"bench_panel.{module}.open_upstream", launch)
    try:
        async with asyncio.timeout(2):
            await bridge.start()
            if outcome == "complete":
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
                expected = "repeated a pagination cursor" if outcome == "repeated_cursor" else "closed during discovery"
                assert expected in reason
    finally:
        await bridge.stop()


@pytest.mark.parametrize("outcome", ["complete", "incomplete", "closed"])
async def test_bench_resource_discovery_does_not_restrict_reads_to_partial_catalog(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, outcome: str
) -> None:
    class PagedResources(FakeMcpSession):
        async def list_resources(self, *, params: PaginatedRequestParams | None = None) -> _FakeResourcesResp:
            if params is None:
                return _FakeResourcesResp([_FakeResource("bench://other", "other")], "next")
            assert params.cursor == "next"
            if outcome == "closed":
                raise ConnectionError("resource discovery transport closed")
            if outcome == "incomplete":
                return _FakeResourcesResp([], "next")
            return _FakeResourcesResp(self.resources)

    @asynccontextmanager
    async def launch(_spec, _stopped):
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
                assert "resource discovery transport closed" in status["bridge_error"]
            else:
                uris = [resource["uri"] for resource in bridge.resource_descriptors()]
                assert uris == (["bench://other", "bench://config"] if outcome == "complete" else [])
                assert (await bridge.read_resource("bench://config"))["ok"]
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
        async def list_tools(self) -> _FakeToolsResp:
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


def test_mcp_resources_and_analysis_multiplexing_and_crash_recovery(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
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
        tool_names = {t["name"] for t in tlist["result"]["tools"]}
        assert {"list_hardware", "capture_serial", "scan_entropy", "run_analysis_python"} <= tool_names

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
        yield {(watchfiles.Change.added, str(staged)), (watchfiles.Change.added, str(extracting))}
        yield {(watchfiles.Change.deleted, str(staged)), (watchfiles.Change.added, str(published))}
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
    assert queue.get_nowait().startswith("event: artifact_changed\n")
    assert queue.empty()


@pytest.mark.parametrize("replace_root", [False, True])
async def test_workspace_watcher_reconciles_after_replacement_or_io_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, replace_root: bool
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
            if replace_root:
                watch_root.rename(tmp_path / "displaced")
                watch_root.mkdir()
            tailer.ledger_path.parent.mkdir()
            tailer.ledger_path.write_text(json.dumps({"audit_id": audit_id, "phase": "latched"}) + "\n")
            if not replace_root:
                raise OSError("watch failed during audit append")
            yield set()
        finally:
            old_watcher_closed = True

    monkeypatch.setattr(watchfiles, "awatch", changes)
    events = EventHub()
    queue = events.subscribe()
    async with asyncio.timeout(2):
        await watch_workspace_loop(watch_root, tailer, events, stop)

    event, payload = queue.get_nowait().splitlines()[:2]
    assert event == "event: audit_append"
    assert json.loads(payload.removeprefix("data: "))["summary"]["latched_ids"] == [audit_id]
    assert queue.get_nowait().startswith("event: artifact_changed\n")
    assert queue.get_nowait().startswith("event: artifact_changed\n")
    assert queue.empty()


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

            frames: list[str] = []
            while not q.empty():
                frames.append(q.get_nowait())
            an_frames = [f for f in frames if f.startswith("event: analysis_status\n")]
            assert len(an_frames) >= 1
            last_an = json.loads(an_frames[-1].split("data: ", 1)[1])
            assert last_an["analysis"]["connected"] is False

            # Reconnect analysis -> must emit analysis_status SSE event with connected=True
            an_session.fail_transport = False
            client.post("/api/analysis/reconnect")
            frames2: list[str] = []
            while not q.empty():
                frames2.append(q.get_nowait())
            an_frames2 = [f for f in frames2 if f.startswith("event: analysis_status\n")]
            assert len(an_frames2) >= 1
            reconn_an = json.loads(an_frames2[-1].split("data: ", 1)[1])
            assert reconn_an["analysis"]["connected"] is True
        finally:
            app.state.events.unsubscribe(q)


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
    ("extra_argv", "expected_snippet"),
    [
        (
            ["--allow-writes", "--write-capabilities", "serial_tx", "--mcp-cmd", "waveshare-bench-mcp"],
            "MCP Cmd   : waveshare-bench-mcp",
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

    def fake_run(app: Any, *, host: str, port: int, log_level: str) -> None:
        launched.update(app=app, host=host, port=port, log_level=log_level)

    monkeypatch.setattr(cli_main.uvicorn, "run", fake_run)
    cli_main.main(["--workspace", str(tmp_path), "--host", "127.0.0.1", "--port", "9876", *extra_argv])

    err = capsys.readouterr().err
    assert expected_snippet in err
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
    async def launch(spec: Any, stop_event: asyncio.Event):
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
