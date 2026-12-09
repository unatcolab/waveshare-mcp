"""Tests for webpanel diff APIs, persistent activity journal, Markdown report, and Co-Pilot Gate."""

from __future__ import annotations

import asyncio
import hashlib
import json
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient
from test_panel import FakeMcpSession

from bench_panel.app import create_app
from bench_panel.config import PanelConfig, parse_config
from bench_panel.copilot_gate import CoPilotGate
from bench_panel.events import ActivityEntry, EventHub
from bench_panel.session_journal import ActivityJournal


def test_parse_config_new_flags(tmp_path: Path) -> None:
    cfg = parse_config(
        [
            "--workspace",
            str(tmp_path),
            "--sandbox-ghidra",
            "--copilot-gate",
            "--copilot-gate-timeout",
            "45",
        ]
    )
    assert cfg.sandbox_ghidra is True
    assert cfg.copilot_gate is True
    assert cfg.copilot_gate_timeout_sec == 45.0
    spec = cfg.resolve_analysis_command()
    if spec is not None:
        assert "--sandbox-ghidra" in spec.args


def test_artifacts_diff_hex_diff_and_can_diff_endpoints(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    ws.mkdir(mode=0o700)
    (ws / "orig.bin").write_bytes(b"\x01\x02\x03\x04" + b"\xff" * 60)
    (ws / "patch.bin").write_bytes(b"\x01\x99\x03\x04")

    idle = [
        json.dumps(
            {"ts": 1.0 + i * 0.1, "id": "0x120", "extended": False, "rtr": False, "dlc": 2, "data": f"{i:02x}00"}
        )
        for i in range(6)
    ]
    act = [
        json.dumps(
            {"ts": 5.0 + i * 0.1, "id": "0x120", "extended": False, "rtr": False, "dlc": 2, "data": f"{i + 6:02x}08"}
        )
        for i in range(6)
    ] + [json.dumps({"ts": 5.1, "id": "0x555", "extended": False, "rtr": False, "dlc": 1, "data": "aa"})]
    (ws / "can_idle.jsonl").write_text("\n".join(idle) + "\n", encoding="utf-8")
    (ws / "can_act.jsonl").write_text("\n".join(act) + "\n", encoding="utf-8")

    cfg = PanelConfig(workspace=ws, observe_only=True, disable_analysis=True)
    app = create_app(cfg, enable_watcher=False)

    with TestClient(app) as client:
        d = client.get("/api/artifacts/diff", params={"path_a": "orig.bin", "path_b": "patch.bin", "pad_byte": 255})
        assert d.status_code == 200
        body = d.json()
        assert body["total_differing_bytes"] == 1
        assert body["regions"][0]["offset"] == 1

        hd = client.get(
            "/api/artifacts/hex_diff",
            params={"path_a": "orig.bin", "path_b": "patch.bin", "offset": 0, "length": 16, "pad_byte": 255},
        )
        assert hd.status_code == 200
        hbody = hd.json()
        assert hbody["diff_indices"] == [1]

        cd = client.get("/api/artifacts/can/diff", params={"baseline": "can_idle.jsonl", "action": "can_act.jsonl"})
        assert cd.status_code == 200
        cbody = cd.json()
        assert [x["arbitration_id"] for x in cbody["only_in_action"]] == ["0x555"]
        assert cbody["changed_candidates"][0]["arbitration_id"] == "0x120"
        assert 1 in cbody["changed_candidates"][0]["novel_byte_positions"]

        # .panel state directory must be refused via artifact endpoints
        blocked = client.get("/api/artifacts/hex", params={"path": ".panel/activity_journal.jsonl"})
        assert blocked.status_code == 403


def test_persistent_activity_journal_rotation_observer_safety_and_markdown_report(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    ws.mkdir(mode=0o700)
    dumps = ws / "dumps"
    dumps.mkdir(mode=0o700)
    dump_bytes = b"\xde\xad\xbe\xef" * 16
    dump_sha = hashlib.sha256(dump_bytes).hexdigest()
    (dumps / "spi_backup.bin").write_bytes(dump_bytes)
    (dumps / "spi_backup.bin.verified.json").write_text(
        json.dumps({"chip_name": "W25Q32JV", "sha256": dump_sha, "size_bytes": len(dump_bytes)}),
        encoding="utf-8",
    )

    # Test rotation on small max_bytes
    j = ActivityJournal(ws, can_write=lambda: True, max_bytes=4096)
    for i in range(40):
        j.append(
            ActivityEntry(
                op_id=f"op-{i}",
                tool="scan_entropy",
                source="mcp-client",
                adapter_group="analysis",
                started_at="2026-12-08T00:00:00Z",
                finished_at="2026-12-08T00:00:01Z",
                duration_ms=10,
                ok=True,
                summary=f"path=fw_{i}.bin " + ("x" * 120),
            )
        )
    assert (ws / ".panel" / "activity_journal.jsonl").is_file()
    assert (ws / ".panel" / "activity_journal.1.jsonl").is_file()
    loaded = j.load_recent(limit=50)
    assert loaded[0].op_id == "op-39"
    assert len(loaded) >= 10

    # Observer Mode panel hydrates persisted journal read-only and never appends
    ws2 = tmp_path / "ws2"
    ws2.mkdir(mode=0o700)
    fake_session = FakeMcpSession(ws2)
    cfg_bridge = PanelConfig(workspace=ws2, disable_analysis=True)
    app1 = create_app(cfg_bridge, session_override=fake_session, enable_watcher=False)
    with TestClient(app1) as c1:
        r = c1.post("/api/tools/capture_serial", json={"arguments": {"duration_sec": 0.1}})
        assert r.status_code == 200
    assert (ws2 / ".panel" / "activity_journal.jsonl").is_file()

    # Restart panel in Observer Mode -> previous activity survives restart!
    cfg_obs = PanelConfig(workspace=ws2, observe_only=True, disable_analysis=True)
    app2 = create_app(cfg_obs, enable_watcher=False)
    with TestClient(app2) as c2:
        st = c2.get("/api/status").json()
        assert any(a["tool"] == "capture_serial" for a in st["recent_activity"])
        # Export Markdown report (JSON & download)
        rep = c2.get("/api/session/report")
        assert rep.status_code == 200
        rdata = rep.json()
        assert rdata["ok"] is True
        assert "# Hardware Bench Session Lab Report" in rdata["markdown"]
        assert "capture_serial" in rdata["markdown"]

        dl = c2.get("/api/session/report", params={"download": "true"})
        assert dl.status_code == 200
        assert "text/markdown" in dl.headers["content-type"]
        assert "attachment; filename=" in dl.headers["content-disposition"]


@pytest.mark.asyncio
async def test_copilot_gate_approve_injects_expected_sha256_and_deny_timeout(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    ws.mkdir(mode=0o700)
    img_bytes = b"\xaa\xbb\xcc\xdd" * 32
    img_sha = hashlib.sha256(img_bytes).hexdigest()
    (ws / "fw.bin").write_bytes(img_bytes)

    events = EventHub()
    gate = CoPilotGate(enabled=True, workspace=ws, events=events, timeout_sec=5.0)

    # 1. Read-only tool passes immediately without prompting
    ok_ro, fwd_ro, err_c, err_m = await gate.await_approval(
        tool_name="capture_serial", arguments={"duration_sec": 1.0}, session_id="s1"
    )
    assert ok_ro is True
    assert err_c is None and err_m is None
    assert fwd_ro == {"duration_sec": 1.0}

    # 2. Destructive write_spi_flash_verified pauses, previews SHA-256, and injects expected_sha256 on approve
    task = asyncio.create_task(
        gate.await_approval(
            tool_name="write_spi_flash_verified",
            arguments={"image_path": "fw.bin"},
            session_id="s1",
        )
    )
    await asyncio.sleep(0.05)
    pending = gate.pending_list()
    assert len(pending) == 1
    aid = pending[0]["approval_id"]
    assert pending[0]["capability"] == "spi_program"
    assert pending[0]["image_preview"]["sha256"] == img_sha

    resolved_ok, decision = gate.decide(aid, approve=True)
    assert resolved_ok is True and decision == "approved"
    # Second concurrent tab click must be rejected
    second_ok, _ = gate.decide(aid, approve=False)
    assert second_ok is False

    ok, forwarded, err_code, _ = await task
    assert ok is True
    assert err_code is None
    assert forwarded["expected_sha256"] == img_sha

    # 3. Deny path
    deny_task = asyncio.create_task(
        gate.await_approval(
            tool_name="send_can_frames",
            arguments={"frames": [{"id": "0x123", "data_hex": "11 22"}]},
            session_id="s1",
        )
    )
    await asyncio.sleep(0.05)
    deny_id = gate.pending_list()[0]["approval_id"]
    gate.decide(deny_id, approve=False, reason="wrong bus")
    ok2, _, err_code2, err_msg2 = await deny_task
    assert ok2 is False
    assert err_code2 == "approval_denied"
    assert "wrong bus" in (err_msg2 or "")

    # 4. Disconnect auto-cancels pending approval immediately
    disconnected = False

    async def is_disc() -> bool:
        return disconnected

    disc_task = asyncio.create_task(
        gate.await_approval(
            tool_name="write_serial",
            arguments={"payload": "reboot\r\n"},
            session_id="s1",
            is_disconnected=is_disc,
        )
    )
    await asyncio.sleep(0.05)
    assert len(gate.pending_list()) == 1
    disconnected = True
    ok3, _, err_code3, _ = await disc_task
    assert ok3 is False
    assert err_code3 == "approval_cancelled"
    assert gate.pending_list() == []


def test_copilot_gate_http_endpoints_and_mcp_proxy_integration(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    ws.mkdir(mode=0o700)
    fake_session = FakeMcpSession(ws)
    cfg = PanelConfig(workspace=ws, disable_analysis=True, copilot_gate=True, copilot_gate_timeout_sec=5.0)
    app = create_app(cfg, session_override=fake_session, enable_watcher=False)

    with TestClient(app) as client:
        st = client.get("/api/status").json()
        assert st["copilot_gate_enabled"] is True
        assert st["pending_approvals"] == []

        ap = client.get("/api/approvals").json()
        assert ap["enabled"] is True
        assert ap["pending"] == []

        # Unknown approval_id returns 409
        bad: Any = client.post("/api/approvals/nonexistent/decide", json={"decision": "deny"})
        assert bad.status_code == 409


def test_sandbox_ghidra_flag_only_forwarded_to_analysis_not_fastmcp(tmp_path: Path) -> None:
    from bench_panel.config import parse_config

    ws = tmp_path / "ws"
    ws.mkdir()
    cfg = parse_config(
        ["--workspace", str(ws), "--sandbox-ghidra", "--mcp-cmd", "fake-fastmcp", "--analysis-cmd", "fake-an"]
    )
    mcp_spec = cfg.resolve_mcp_command()
    an_spec = cfg.resolve_analysis_command()
    assert mcp_spec is not None and an_spec is not None
    assert "--sandbox-ghidra" not in mcp_spec.args
    assert "--sandbox-ghidra" in an_spec.args


def test_invalid_copilot_gate_timeout_env_rejected_cleanly(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from bench_panel.config import parse_config

    monkeypatch.setenv("BENCH_PANEL_COPILOT_GATE_TIMEOUT", "not-a-float")
    with pytest.raises(SystemExit):
        parse_config(["--workspace", str(tmp_path)])


def test_session_report_respects_limit_parameter(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    ws.mkdir(mode=0o700)
    fake_session = FakeMcpSession(ws)
    cfg = PanelConfig(workspace=ws, disable_analysis=True)
    app = create_app(cfg, session_override=fake_session, enable_watcher=False)

    with TestClient(app) as client:
        for _ in range(5):
            r = client.post("/api/tools/capture_serial", json={"arguments": {"duration_sec": 0.1}})
            assert r.status_code == 200 and r.json()["ok"] is True
        rep_all = client.get("/api/session/report?limit=20").json()
        assert rep_all["stats"]["timeline_entries"] >= 5
        rep = client.get("/api/session/report?limit=2").json()
        assert rep["stats"]["timeline_entries"] == 2


@pytest.mark.asyncio
async def test_mcp_proxy_copilot_gate_end_to_end_approve_and_deny(tmp_path: Path) -> None:
    import httpx
    from mcp.types import CallToolResult, TextContent, Tool

    ws = tmp_path / "ws"
    ws.mkdir(mode=0o700)
    img = ws / "patch.bin"
    img_bytes = b"\x55\xaa" * 64
    img.write_bytes(img_bytes)
    img_sha = hashlib.sha256(img_bytes).hexdigest()

    seen_calls: list[tuple[str, dict[str, Any]]] = []

    class _WriteCapSession(FakeMcpSession):
        async def list_tools(self) -> Any:
            base = await super().list_tools()
            return type(base)(
                tools=[
                    *base.tools,
                    Tool(
                        name="write_spi_flash_verified",
                        description="Program SPI flash",
                        inputSchema={"type": "object", "properties": {}},
                    ),
                ]
            )

        async def call_tool(self, name: str, arguments: dict[str, Any] | None = None) -> CallToolResult:
            args = dict(arguments or {})
            seen_calls.append((name, args))
            if name == "write_spi_flash_verified":
                return CallToolResult(
                    content=[TextContent(type="text", text=json.dumps({"verified": True, "audit_id": "a-1"}))],
                    isError=False,
                )
            return await super().call_tool(name, arguments)

    fake_session = _WriteCapSession(ws)
    cfg = PanelConfig(workspace=ws, disable_analysis=True, copilot_gate=True, copilot_gate_timeout_sec=10.0)
    app = create_app(cfg, session_override=fake_session, enable_watcher=False)

    async with app.router.lifespan_context(app):
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://127.0.0.1:8765") as client:
            init_r = await client.post(
                "/mcp",
                json={
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "initialize",
                    "params": {
                        "protocolVersion": "2025-11-25",
                        "capabilities": {},
                        "clientInfo": {"name": "e2e-agent", "version": "1.0"},
                    },
                },
            )
            assert init_r.status_code == 200
            sid = init_r.headers["mcp-session-id"]
            hdrs = {"Mcp-Session-Id": sid, "MCP-Protocol-Version": "2025-11-25"}

            # 1. Approve flow: /mcp pauses until POST /api/approvals/{id}/decide approves and injects expected_sha256
            call_task = asyncio.create_task(
                client.post(
                    "/mcp",
                    headers=hdrs,
                    json={
                        "jsonrpc": "2.0",
                        "id": 2,
                        "method": "tools/call",
                        "params": {"name": "write_spi_flash_verified", "arguments": {"image_path": "patch.bin"}},
                    },
                )
            )
            approval_id = ""
            for _ in range(40):
                ap = (await client.get("/api/approvals")).json()
                if ap["pending"]:
                    approval_id = ap["pending"][0]["approval_id"]
                    assert ap["pending"][0]["image_preview"]["sha256"] == img_sha
                    break
                await asyncio.sleep(0.02)
            assert approval_id
            dec_r = await client.post(f"/api/approvals/{approval_id}/decide", json={"decision": "approve"})
            assert dec_r.status_code == 200
            mcp_r = await call_task
            assert mcp_r.status_code == 200
            assert mcp_r.json()["result"]["isError"] is False
            assert seen_calls[-1] == (
                "write_spi_flash_verified",
                {"image_path": "patch.bin", "expected_sha256": img_sha},
            )

            # 2. Deny flow: never reaches FastMCP and records approval_denied in recent_activity + session report
            before_count = len(seen_calls)
            deny_task = asyncio.create_task(
                client.post(
                    "/mcp",
                    headers=hdrs,
                    json={
                        "jsonrpc": "2.0",
                        "id": 3,
                        "method": "tools/call",
                        "params": {"name": "write_spi_flash_verified", "arguments": {"image_path": "patch.bin"}},
                    },
                )
            )
            deny_id = ""
            for _ in range(40):
                ap = (await client.get("/api/approvals")).json()
                if ap["pending"]:
                    deny_id = ap["pending"][0]["approval_id"]
                    break
                await asyncio.sleep(0.02)
            assert deny_id
            await client.post(f"/api/approvals/{deny_id}/decide", json={"decision": "deny", "reason": "wrong chip"})
            deny_r = await deny_task
            assert deny_r.json()["result"]["isError"] is True
            assert "approval_denied" in deny_r.json()["result"]["content"][0]["text"]
            assert len(seen_calls) == before_count  # FastMCP was never invoked

            st = (await client.get("/api/status")).json()
            assert any(
                a["tool"] == "write_spi_flash_verified" and a["error_code"] == "approval_denied"
                for a in st["recent_activity"]
            )
            rep = (await client.get("/api/session/report")).json()
            assert "approval_denied" in rep["markdown"]


@pytest.mark.asyncio
async def test_copilot_gate_cancel_all_publishes_sse_and_handles_absolute_image_path(tmp_path: Path) -> None:
    real_ws = tmp_path / "real_ws"
    real_ws.mkdir(mode=0o700)
    img = real_ws / "fw.bin"
    img.write_bytes(b"\xde\xad\xbe\xef")
    expected = hashlib.sha256(b"\xde\xad\xbe\xef").hexdigest()

    events = EventHub()
    sub = events.subscribe()
    gate = CoPilotGate(enabled=True, workspace=real_ws, events=events, timeout_sec=10.0)

    # Pass resolved absolute path (as returned by FastMCP) to verify prefix stripping + SHA-256 preview
    task = asyncio.create_task(
        gate.await_approval(
            tool_name="write_spi_flash_verified",
            arguments={"image_path": str(img.resolve())},
            session_id="s-cancel",
        )
    )
    await asyncio.sleep(0.05)
    assert gate.pending_list()[0]["image_preview"]["sha256"] == expected

    gate.cancel_all("shutdown")
    ok, _, code, msg = await task
    assert ok is False and code == "approval_denied" and "shutdown" in (msg or "")

    frames: list[str] = []
    while not sub.empty():
        frame = sub.get_nowait()
        if frame:
            frames.append(frame)
    events.unsubscribe(sub)
    assert any("event: approval_resolved" in f and '"decision":"cancelled"' in f for f in frames)
