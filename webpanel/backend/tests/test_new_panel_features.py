"""Tests for webpanel diff APIs, persistent activity journal, Markdown report, and Co-Pilot Gate."""

from __future__ import annotations

import asyncio
import hashlib
import json
import math
import os
import threading
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from fastapi.testclient import TestClient
from mcp.types import ToolAnnotations
from starlette.types import ASGIApp, Message, Receive, Scope, Send
from test_panel import MCP_INITIALIZE_PARAMS, FakeAnalysisSession, FakeMcpSession

from bench_panel import diffing, session_journal
from bench_panel.app import create_app
from bench_panel.config import PanelConfig, parse_config
from bench_panel.copilot_gate import ApprovalRejection, AuthorizedCall, CoPilotGate
from bench_panel.events import ActivityEntry, EventHub
from bench_panel.session_journal import ActivityJournal
from bench_panel.workspace import WorkspaceRoot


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


@pytest.mark.parametrize("change", ["rewrite-a", "replace-b", "remove-b", "directory-b", "swap", "padding"])
def test_binary_diff_revision_pins_hex_pages_to_the_compared_pair(tmp_path: Path, change: str) -> None:
    a, b = tmp_path / "a.bin", tmp_path / "b.bin"
    a.write_bytes(b"a" * 1200)
    b.write_bytes(b"b" + b"a" * 1199)
    params = {"path_a": a.name, "path_b": b.name, "pad_byte": 255}
    app = create_app(PanelConfig(workspace=tmp_path, observe_only=True, disable_analysis=True), enable_watcher=False)
    summary_url, slice_url = "/api/artifacts/diff", "/api/artifacts/hex_diff"
    with TestClient(app) as client:
        summary = client.get(summary_url, params=params)
        assert summary.status_code == 200
        revision = summary.json()["revision"]
        assert summary.json()["total_differing_bytes"] == 1
        first = client.get(slice_url, params={**params, "length": 512, "revision": revision})
        assert first.status_code == 200 and first.json()["diff_indices"] == [0]
        second = client.get(slice_url, params={**params, "offset": 512, "length": 512, "revision": revision})
        assert second.status_code == 200
        assert second.json()["revision"] == revision and second.json()["diff_count"] == 0
        assert bytes(second.json()["bytes_a"]) == bytes(second.json()["bytes_b"]) == b"a" * 512

        if change == "rewrite-a":
            stamp = a.stat()
            a.write_bytes(b"c" + b"a" * 1199)
            os.utime(a, ns=(stamp.st_atime_ns, stamp.st_mtime_ns))
        elif change == "replace-b":
            replacement = tmp_path / "replacement.bin"
            replacement.write_bytes(b"b" + b"a" * 1199)
            replacement.replace(b)
        elif change == "remove-b":
            b.unlink()
        elif change == "directory-b":
            b.unlink()
            b.mkdir()
        elif change == "swap":
            params["path_a"], params["path_b"] = params["path_b"], params["path_a"]
        else:
            params["pad_byte"] = 0

        stale = client.get(slice_url, params={**params, "revision": revision})
        assert stale.status_code == 409
        assert stale.json()["error_code"] == "workspace_violation"
        if change in ("remove-b", "directory-b"):
            assert client.get(slice_url, params=params).status_code == (404 if change == "remove-b" else 400)
            return
        fresh_summary = client.get(summary_url, params=params)
        current = client.get(slice_url, params=params)
        assert fresh_summary.status_code == current.status_code == 200
        assert fresh_summary.json()["revision"] == current.json()["revision"] != revision


@pytest.mark.parametrize("endpoint", ["diff", "hex_diff"])
@pytest.mark.parametrize("change", ["root-between-opens", "directory-during-read", "alias-between-opens"])
def test_binary_diff_rejects_a_changed_pair(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, endpoint: str, change: str,
) -> None:
    workspace = tmp_path / "workspace"
    folder = workspace / "captures"
    folder.mkdir(parents=True)
    a, b = folder / "a.bin", folder / "b.bin"
    a.write_bytes(b"A" * 40)
    if change == "alias-between-opens":
        b.hardlink_to(a)
    else:
        b.write_bytes(b"B" * 40)
    open_file = diffing.open_workspace_file_ro
    pread = diffing._pread_exact
    changed = False

    def mutate_after_open(directory, path, **kwargs):
        result = open_file(directory, path, **kwargs)
        if path == "captures/a.bin":
            if change == "root-between-opens":
                workspace.rename(tmp_path / "retired")
                folder.mkdir(parents=True)  # The new root has no B.
            else:
                stamp = b.stat()
                b.write_bytes(b"C" * 40)
                os.utime(b, ns=(stamp.st_atime_ns, stamp.st_mtime_ns))
        return result

    def mutate_after_read(*args):
        nonlocal changed
        result = pread(*args)
        if not changed:
            changed = True
            folder.rename(tmp_path / "retired")
            folder.mkdir()
            a.write_bytes(b"C" * 40)
            b.write_bytes(b"D" * 40)
        return result

    if change == "directory-during-read":
        monkeypatch.setattr(diffing, "_pread_exact", mutate_after_read)
    else:
        monkeypatch.setattr(diffing, "open_workspace_file_ro", mutate_after_open)
    cfg = PanelConfig(workspace=workspace, observe_only=True, disable_analysis=True)
    with TestClient(create_app(cfg, enable_watcher=False)) as client:
        response = client.get(f"/api/artifacts/{endpoint}", params={
            "path_a": "captures/a.bin", "path_b": "captures/b.bin",
        })
    assert response.status_code == 409
    assert "changed" in response.json()["message"]


@pytest.mark.parametrize("right", ["alias", "copy", "delta", "empty"])
def test_binary_diff_preserves_digests_and_entropy_for_shared_prefixes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, right: str,
) -> None:
    monkeypatch.setattr(diffing, "_DIFF_CHUNK_BYTES", 4)
    a = b"\x01\x01\x02\x02" b"\x00\x00\x00\x00" b"\x01\x01\x02\x02"
    b = b"\x01\x01\x02\x02" b"\x00\x01\x00\x01" b"\x01\x01\x02\x02" if right == "delta" else a
    if right == "empty":
        b = b""
    (tmp_path / "a.bin").write_bytes(a)
    operand = tmp_path / f"{right}.bin"
    if right == "alias":
        operand.hardlink_to(tmp_path / "a.bin")
    else:
        operand.write_bytes(b)

    def entropy(data: bytes) -> float:
        probabilities = [data.count(value) / len(data) for value in set(data)]
        return round(-sum(p * math.log2(p) for p in probabilities), 4)

    result = diffing.diff_workspace_binaries_panel(tmp_path, "a.bin", operand.name)
    assert result["sha256_a"] == hashlib.sha256(a).hexdigest()
    assert result["sha256_b"] == hashlib.sha256(b).hexdigest()
    assert (result["entropy_a"], result["entropy_b"]) == (entropy(a), entropy(b))
    assert result["total_differing_bytes"] == {"alias": 0, "copy": 0, "delta": 2, "empty": len(a)}[right]


@pytest.mark.parametrize("pad", [None, 0, 255])
def test_hex_diff_counts_common_bytes_and_unpadded_or_padded_tails(
    tmp_path: Path, pad: int | None,
) -> None:
    (tmp_path / "short.bin").write_bytes(b"\x99\xb2\xcc")
    (tmp_path / "long.bin").write_bytes(b"\x99\xa1\xcc\x00\xff")
    expected = {None: [0, 2, 3], 0: [0, 3], 255: [0, 2]}[pad]
    for a, b in [("short.bin", "long.bin"), ("long.bin", "short.bin")]:
        result = diffing.read_hex_diff_slice(tmp_path, a, b, offset=1, length=4, pad_byte=pad)
        assert result["diff_indices"] == expected
        assert result["diff_count"] == len(expected)
        assert result["length"] == 4


def test_binary_diff_rejects_files_over_summary_size_limit(tmp_path: Path) -> None:
    (tmp_path / "small.bin").write_bytes(b"prefix")
    with (tmp_path / "large.bin").open("wb") as handle:
        handle.truncate(128 * 1024 * 1024 + 1)
    cfg = PanelConfig(workspace=tmp_path, observe_only=True, disable_analysis=True)
    with TestClient(create_app(cfg, enable_watcher=False)) as client:
        response = client.get("/api/artifacts/diff", params={"path_a": "small.bin", "path_b": "large.bin"})
    assert response.status_code == 413
    assert "128 MiB" in response.json()["message"]


@pytest.mark.parametrize("replace_root", [False, True], ids=["capture-directory", "workspace-root"])
def test_can_diff_rejects_a_detached_pair(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, replace_root: bool,
) -> None:
    root = tmp_path / "workspace"
    captures = root / "captures"
    captures.mkdir(parents=True)
    initial = '{"id":"0x123","extended":false,"data":"01"}\n'
    for name in ("baseline.jsonl", "action.jsonl"):
        (captures / name).write_text(initial)
    open_file = diffing.open_workspace_file_ro

    def replace_after_open(workspace, path, *, root=None):
        opened = open_file(workspace, path, root=root)
        if path == "captures/action.jsonl":
            (workspace if replace_root else captures).rename(tmp_path / "retired")
            captures.mkdir(parents=True)
            for name in ("baseline.jsonl", "action.jsonl"):
                (captures / name).write_text(initial.replace("0x123", "0x321"))
        return opened

    cfg = PanelConfig(workspace=root, observe_only=True, disable_analysis=True)
    app = create_app(cfg, enable_watcher=False)
    monkeypatch.setattr(diffing, "open_workspace_file_ro", replace_after_open)
    with TestClient(app) as client:
        response = client.get("/api/artifacts/can/diff", params={
            "baseline": "captures/baseline.jsonl", "action": "captures/action.jsonl",
        })
    assert response.status_code == 409
    assert "changed" in response.json()["message"]
    assert "0x321" in (captures / "baseline.jsonl").read_text()


@pytest.mark.parametrize("noise", ["not JSON\n\n", " " * 140 + "\n"], ids=["short-lines", "oversized-row"])
def test_can_diff_record_cap_preserves_only_supported_evidence(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, noise: str,
) -> None:
    from bench_panel import workspace

    monkeypatch.setattr(workspace, "MAX_CAN_LINE_BYTES", 72)
    monkeypatch.setattr(diffing, "_MAX_CAN_DIFF_RECORD_READS", 4)

    def row(aid, ts, value):
        return " \t" + json.dumps({"id": aid, "extended": False, "ts": ts, "data": value}) + "\n"

    limited = tmp_path / "limited.jsonl"
    prefix = row("0x100", 0, "01") + row("0x100", 1, "01") + noise
    limited.write_text(prefix)
    (tmp_path / "complete.jsonl").write_text(row("0x100", 0, "02") + row("0x100", 1, "02") + row("0x200", 2, "02"))
    cfg = PanelConfig(workspace=tmp_path, observe_only=True, disable_analysis=True)
    with TestClient(create_app(cfg, enable_watcher=False)) as client:
        def diff(baseline: str, action: str) -> dict[str, Any]:
            return client.get("/api/artifacts/can/diff", params={
                "baseline": baseline, "action": action,
            }).raise_for_status().json()

        exact = diff(limited.name, limited.name)
        assert not exact["truncated"] and exact["unchanged_ids"] == ["0x100"]
        limited.write_text(prefix + row("0x300", 2, "01"))
        result = diff(limited.name, "complete.jsonl")
        assert result["truncated"] and result["baseline_frames"] == 2
        assert result["only_in_action"] == result["changed_candidates"] == result["unchanged_ids"] == []
        reverse = diff("complete.jsonl", limited.name)
        candidate, = reverse["changed_candidates"]
        assert (candidate["baseline_hz"], candidate["action_hz"]) == (1.0, None)
        assert candidate["novel_byte_positions"] == [0]
        assert reverse["only_in_baseline"] == reverse["unchanged_ids"] == []


def test_can_diff_rejects_captures_over_size_limit(tmp_path: Path) -> None:
    with (tmp_path / "huge.jsonl").open("wb") as handle:
        handle.truncate(128 * 1024 * 1024 + 1)
    cfg = PanelConfig(workspace=tmp_path, observe_only=True, disable_analysis=True)
    with TestClient(create_app(cfg, enable_watcher=False)) as client:
        response = client.get("/api/artifacts/can/diff", params={"baseline": "huge.jsonl", "action": "huge.jsonl"})
    assert response.status_code == 413
    assert "128 MiB" in response.json()["message"]


@pytest.mark.parametrize("route", ["can", "can/diff", "diff", "hex_diff", "hex", "strings"])
@pytest.mark.parametrize("end", ["disconnect", "cancel"])
async def test_artifact_read_http_stops_and_joins_worker(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, end: str, route: str,
) -> None:
    from bench_panel import app as panel_app
    from bench_panel import workspace

    for name in ("baseline.jsonl", "action.jsonl"):
        (tmp_path / name).write_text('{"id":"0x123","extended":false,"data":"01"}\n' * 4)
    started, disconnected = asyncio.Event(), asyncio.Event()
    release = threading.Event()
    stops = []
    reads = []
    files = []
    statuses = []
    loop = asyncio.get_running_loop()
    module = workspace if route in ("can", "hex", "strings") else diffing
    handler, query = {
        "can": ("read_can_log", b"path=baseline.jsonl"),
        "can/diff": ("diff_can_logs_panel", b"baseline=baseline.jsonl&action=action.jsonl"),
        "diff": ("diff_workspace_binaries_panel", b"path_a=baseline.jsonl&path_b=action.jsonl"),
        "hex_diff": ("read_hex_diff_slice", b"path_a=baseline.jsonl&path_b=action.jsonl"),
        "hex": ("read_hex_slice", b"path=baseline.jsonl"),
        "strings": ("extract_strings", b"path=baseline.jsonl"),
    }[route]
    run = getattr(panel_app, handler)
    iter_rows = module._iter_can_log_rows
    pread = module._pread_exact
    open_file = module.open_workspace_file_ro

    def observe_stop(*args, stop, **kwargs):
        stops.append(stop)
        return run(*args, stop=stop, **kwargs)

    def observe_read(path):
        reads.append(path)
        if len(reads) == 1:
            loop.call_soon_threadsafe(started.set)
            assert release.wait(3)

    def count_preads(fd, size, offset, path):
        observe_read(path)
        return pread(fd, size, offset, path)

    def count_reads(fh, *args, capture_path=None, **kwargs):
        def readline(size):
            observe_read(capture_path or "baseline.jsonl")
            return fh.readline(size)

        return iter_rows(SimpleNamespace(readline=readline), *args, capture_path=capture_path, **kwargs)

    def track_fd(*args, **kwargs):
        opened = open_file(*args, **kwargs)
        files.append(opened[0])
        return opened

    monkeypatch.setattr(panel_app, handler, observe_stop)
    if route.startswith("can"):
        monkeypatch.setattr(module, "_iter_can_log_rows", count_reads)
    else:
        monkeypatch.setattr(module, "_pread_exact", count_preads)
    if route == "strings":
        monkeypatch.setattr(workspace, "_STRINGS_CHUNK_BYTES", 32)
    monkeypatch.setattr(module, "open_workspace_file_ro", track_fd)
    cfg = PanelConfig(workspace=tmp_path, observe_only=True, disable_analysis=True)
    app = create_app(cfg, enable_watcher=False)
    scope: Scope = {
        "type": "http",
        "asgi": {"version": "3.0", "spec_version": "2.4"},
        "scheme": "http",
        "method": "GET",
        "path": f"/api/artifacts/{route}",
        "query_string": query,
        "headers": [(b"host", b"localhost")],
    }
    body_sent = False

    async def receive() -> Message:
        nonlocal body_sent
        if not body_sent:
            body_sent = True
            return {"type": "http.request", "body": b"", "more_body": False}
        await disconnected.wait()
        return {"type": "http.disconnect"}

    async def send(message: Message) -> None:
        if message["type"] == "http.response.start":
            statuses.append(message["status"])

    request = asyncio.create_task(app(scope, receive, send))
    try:
        await asyncio.wait_for(started.wait(), 2)
        if end == "disconnect":
            disconnected.set()
        else:
            request.cancel()
        assert await asyncio.to_thread(stops[0].wait, 2)
        assert not request.done(), "request left its artifact read running"
    finally:
        release.set()
        if end == "cancel":
            with pytest.raises(asyncio.CancelledError):
                await asyncio.wait_for(request, 3)
        else:
            await asyncio.wait_for(request, 3)
    assert reads == ["baseline.jsonl"]
    assert all(status == 499 for status in statuses)
    for fd in files:
        with pytest.raises(OSError):
            os.fstat(fd)


def test_can_diff_reports_novel_values_and_finite_measured_rates(tmp_path: Path) -> None:
    values = [*range(64), 0x40, 0x80]
    leading = [{"id": "0x100", "extended": False, "data": f"{v:02x}"} for v in values]
    action: list[dict[str, Any]] = [*leading, {"id": "0x100", "extended": False, "data": "c0"}]
    action.extend(
        {"id": aid, "extended": False, "data": "", **fields}
        for aid, timestamps in [
            ("0x200", [{"ts": 10}, {"ts": 11}, {}]),
            ("0x300", [{"ts": 0.0}, {"ts": 5e-324}]),
            ("0x400", [{"ts": -1e308}, {"ts": 1e308}]),
            ("0x500", [{"ts": 10**400}]),
            ("0x600", [{"ts": 1 << 53}, {"ts": 1 << 53}, {"ts": (1 << 53) + 1}]),
        ]
        for fields in timestamps
    )
    action.sort(key=lambda row: row.get("ts", 10))
    (tmp_path / "a.jsonl").write_text("\n".join(map(json.dumps, leading)))
    (tmp_path / "b.jsonl").write_text("\n".join(map(json.dumps, action)))
    cfg = PanelConfig(workspace=tmp_path, observe_only=True, disable_analysis=True)
    with TestClient(create_app(cfg, enable_watcher=False)) as client:
        res = client.get("/api/artifacts/can/diff", params={"baseline": "a.jsonl", "action": "b.jsonl"})
    res.raise_for_status()
    body = res.json()
    (candidate,) = body["changed_candidates"]
    assert candidate["arbitration_id"] == "0x100"
    assert candidate["novel_bit_mask"] == "00"
    assert candidate["novel_byte_positions"] == [0]
    assert body["action_frames"] == len(values) + 11
    assert {row["arbitration_id"]: (row["action_count"], row["action_hz"]) for row in body["only_in_action"]} == {
        "0x200": (3, None),
        "0x300": (2, None),
        "0x400": (2, None),
        "0x600": (3, 2.0),
    }


def test_can_diff_http_suppresses_rates_after_clock_reversal_even_at_id_cap(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    def write(path: str, rows: list[tuple[float, str, str]]) -> None:
        (tmp_path / path).write_text("\n".join(
            json.dumps({"ts": ts, "id": aid, "extended": False, "data": data}) for ts, aid, data in rows
        ))

    write("good.jsonl", [(0, "0x100", "01"), (0, "0x200", "01"), (1, "0x100", "01"), (1, "0x200", "01")])
    write("step.jsonl", [
        (10, "0x100", "02"), (10, "0x200", "01"), (0, "0x300", ""),
        (10.1, "0x100", "02"), (10.1, "0x200", "01"),
    ])
    monkeypatch.setattr(diffing, "_MAX_CAN_DIFF_IDS", 2)
    cfg = PanelConfig(workspace=tmp_path, observe_only=True, disable_analysis=True)
    with TestClient(create_app(cfg, enable_watcher=False)) as client:
        for baseline, action, rates in [
            ("good.jsonl", "step.jsonl", (1.0, None)),
            ("step.jsonl", "good.jsonl", (None, 1.0)),
        ]:
            response = client.get("/api/artifacts/can/diff", params={"baseline": baseline, "action": action})
            response.raise_for_status()
            candidate, = response.json()["changed_candidates"]
            assert candidate["arbitration_id"] == "0x100"
            assert (candidate["baseline_hz"], candidate["action_hz"]) == rates
            assert candidate["hz_delta"] is None


@pytest.mark.parametrize("budget", ["_MAX_CAN_DIFF_IDS", "_MAX_CAN_DIFF_FRAMES"])
def test_can_diff_reports_absence_only_against_a_complete_scan(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, budget: str
) -> None:
    def rows(ids: tuple[int, ...]) -> str:
        return "".join(json.dumps({"id": f"0x{aid:03X}", "extended": False, "data": ""}) + "\n" for aid in ids)

    (tmp_path / "a.jsonl").write_text(rows((0x100, 0x200, 0x300)))
    (tmp_path / "b.jsonl").write_text(rows((0x200, 0x300)))
    monkeypatch.setattr(diffing, budget, 2)
    cfg = PanelConfig(workspace=tmp_path, observe_only=True, disable_analysis=True)
    with TestClient(create_app(cfg, enable_watcher=False)) as client:
        for baseline, action, present, unknown in [
            ("a.jsonl", "b.jsonl", "only_in_baseline", "only_in_action"),
            ("b.jsonl", "a.jsonl", "only_in_action", "only_in_baseline"),
        ]:
            res = client.get("/api/artifacts/can/diff", params={"baseline": baseline, "action": action})
            res.raise_for_status()
            body = res.json()
            assert body["truncated"] is True
            assert body[unknown] == []
            assert [row["arbitration_id"] for row in body[present]] == ["0x100"]
            assert body["unchanged_ids"] == (["0x200"] if budget == "_MAX_CAN_DIFF_IDS" else [])


@pytest.mark.parametrize("limited_side", ["baseline", "action", None], ids=["baseline-cap", "action-cap", "shorter"])
def test_can_diff_http_does_not_invent_payload_or_rate_evidence(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, limited_side: str | None,
) -> None:
    def write(name: str, samples: list[tuple[float, str]]) -> None:
        rows = [{"ts": ts, "id": "0x100", "extended": False, "data": data} for ts, data in samples]
        (tmp_path / name).write_text("\n".join(map(json.dumps, rows)))

    monkeypatch.setattr(diffing, "_MAX_CAN_DIFF_FRAMES", 2)
    if limited_side == "baseline":
        write("a.jsonl", [(0.0, "01"), (0.1, "01"), (0.2, "03ff")])
        write("b.jsonl", [(0.0, "01"), (1.0, "03ff")])
    elif limited_side == "action":
        write("a.jsonl", [(0.0, "01"), (1.0, "01")])
        write("b.jsonl", [(0.0, "01"), (0.1, "03ff"), (0.2, "01")])
    else:
        write("a.jsonl", [(0.0, "01ff")])
        write("b.jsonl", [(0.0, "01")])

    cfg = PanelConfig(workspace=tmp_path, observe_only=True, disable_analysis=True)
    with TestClient(create_app(cfg, enable_watcher=False)) as client:
        res = client.get("/api/artifacts/can/diff", params={"baseline": "a.jsonl", "action": "b.jsonl"})
    res.raise_for_status()
    result = res.json()
    assert result["truncated"] is (limited_side is not None)
    assert result["unchanged_ids"] == []
    if limited_side == "baseline":
        assert result["changed_candidates"] == []
    else:
        candidate, = result["changed_candidates"]
        assert candidate["dlc_changed"] is True
        if limited_side == "action":
            assert candidate["novel_bit_mask"] == "02 FF"
            assert (candidate["baseline_hz"], candidate["action_hz"], candidate["hz_delta"]) == (1.0, None, None)
        else:
            assert candidate["novel_bit_mask"] == "00 00"
            assert candidate["novel_byte_positions"] == []
            assert candidate["constant_byte_positions"] == [0]
            assert candidate["score"] == 5


def test_can_diff_http_detects_same_dlc_data_to_remote_transition(tmp_path: Path) -> None:
    data = {"id": "0x123", "extended": False, "data": "01", "dlc": 1}
    (tmp_path / "a.jsonl").write_text(json.dumps(data) + "\n")
    (tmp_path / "b.jsonl").write_text(json.dumps({**data, "data": "", "rtr": True}) + "\n")
    cfg = PanelConfig(workspace=tmp_path, observe_only=True, disable_analysis=True)
    with TestClient(create_app(cfg, enable_watcher=False)) as client:
        response = client.get("/api/artifacts/can/diff", params={"baseline": "a.jsonl", "action": "b.jsonl"})
    result = response.raise_for_status().json()
    candidate, = result["changed_candidates"]
    assert candidate["arbitration_id"] == "0x123"
    assert candidate["rtr_changed"] is True
    assert candidate["dlc_changed"] is False
    assert candidate["novel_byte_positions"] == []
    assert candidate["score"] == 5
    assert result["unchanged_ids"] == []


@pytest.mark.parametrize("limited_side", ["baseline", "action"])
def test_can_diff_suppresses_frame_kind_absence_on_an_incomplete_side(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, limited_side: str,
) -> None:
    data = {"id": "0x123", "extended": False, "data": "01", "dlc": 1}
    remote = {**data, "data": "", "rtr": True}
    (tmp_path / "limited.jsonl").write_text("\n".join(map(json.dumps, [data, data, remote])))
    (tmp_path / "complete.jsonl").write_text("\n".join(map(json.dumps, [data, remote])))
    monkeypatch.setattr(diffing, "_MAX_CAN_DIFF_FRAMES", 2)
    paths = ("limited.jsonl", "complete.jsonl")
    if limited_side == "action":
        paths = paths[::-1]
    result = diffing.diff_can_logs_panel(tmp_path, *paths)
    assert result["truncated"] is True
    assert result["baseline_frames"] == result["action_frames"] == 2
    assert result["changed_candidates"] == result["unchanged_ids"] == []


def test_can_diff_keeps_standard_and_extended_ids_with_same_value_distinct(tmp_path: Path) -> None:
    for path, aid, extended in [("a.jsonl", "0x123", False), ("b.jsonl", "0x00000123", True)]:
        (tmp_path / path).write_text(json.dumps({"id": aid, "extended": extended, "data": "01"}) + "\n")
    result = diffing.diff_can_logs_panel(tmp_path, "a.jsonl", "b.jsonl")
    standard, = result["only_in_baseline"]
    extended_frame, = result["only_in_action"]
    assert (standard["arbitration_id"], standard["extended"]) == ("0x123", False)
    assert (extended_frame["arbitration_id"], extended_frame["extended"]) == ("0x00000123", True)
    assert result["changed_candidates"] == result["unchanged_ids"] == []


def test_can_paging_and_diff_ignore_conflicting_dlc_rows(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    data = {"id": "0x123", "extended": False, "data": "01"}
    remote = {"id": "0x124", "extended": False, "rtr": True, "data": "", "dlc": 0}
    action = [
        {**data, "id": "0x400", "dlc": 0},
        data,
        {**data, "id": "0x401", "dlc": 2},
        {**remote, "dlc": 8},
        {**remote, "id": "0x402", "data": "02", "dlc": 1},
        {**data, "id": "0x125", "data": "", "dlc": 0},
    ]
    (tmp_path / "a.jsonl").write_text("\n".join(map(json.dumps, [data, remote])))
    (tmp_path / "b.jsonl").write_text("\n".join(map(json.dumps, action)))
    monkeypatch.setattr(diffing, "_MAX_CAN_DIFF_FRAMES", 3)

    cfg = PanelConfig(workspace=tmp_path, observe_only=True, disable_analysis=True)
    with TestClient(create_app(cfg, enable_watcher=False)) as client:
        page = client.get("/api/artifacts/can", params={"path": "b.jsonl", "offset": 1, "limit": 2})
        page.raise_for_status()
        comparison = client.get("/api/artifacts/can/diff", params={"baseline": "a.jsonl", "action": "b.jsonl"})
        comparison.raise_for_status()

    paged = page.json()
    assert paged["unique_arbitration_ids"] == ["0x123", "0x124", "0x125"]
    assert [(row["index"], row["arbitration_id"], row["dlc"]) for row in paged["frames"]] == [
        (1, "0x124", 8), (2, "0x125", 0),
    ]
    result = comparison.json()
    assert result["action_frames"] == paged["total_frames"] == 3
    assert result["truncated"] is False
    assert [row["arbitration_id"] for row in result["only_in_action"]] == ["0x125"]
    candidate, = result["changed_candidates"]
    assert candidate["arbitration_id"] == "0x124"
    assert candidate["dlc_changed"] is True
    assert candidate["novel_bit_mask"] == ""


@pytest.mark.parametrize(("filename", "metadata"), [
    ("copy.jsonl", {"submitted": True, "submission_indeterminate": False}),
    ("copy.jsonl", {"submitted": False, "submission_indeterminate": True}),
    ("copy.jsonl", {"submitted": False, "submission_indeterminate": False}),
    ("copy.jsonl", {"dir": "tx"}),
    ("copy.jsonl", {"dir": "rx"}),
    ("can_tx_empty_500000.jsonl", None),
    ("uds_sweep_empty_500000.jsonl", None),
])
def test_can_diff_refuses_procedural_logs_but_paging_can_read_them(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, filename: str, metadata: dict[str, object] | None,
) -> None:
    row = {"id": "0x123", "extended": False, "data": "01"}
    (tmp_path / "capture.jsonl").write_text(json.dumps(row) + "\n")
    records = [row, {**row, **metadata}] if metadata is not None else []
    (tmp_path / filename).write_text("\n".join(map(json.dumps, records)))
    monkeypatch.setattr(diffing, "_MAX_CAN_DIFF_FRAMES", 1)

    cfg = PanelConfig(workspace=tmp_path, observe_only=True, disable_analysis=True)
    with TestClient(create_app(cfg, enable_watcher=False)) as client:
        page = client.get("/api/artifacts/can", params={"path": filename})
        page.raise_for_status()
        assert page.json()["total_frames"] == len(records)

        comparisons = [(filename, "capture.jsonl"), ("capture.jsonl", filename)]
        if metadata is None:
            (tmp_path / "alias.jsonl").hardlink_to(tmp_path / filename)
            comparisons.append(("alias.jsonl", filename))
        for baseline, action in comparisons:
            result = client.get("/api/artifacts/can/diff", params={"baseline": baseline, "action": action})
            assert result.status_code == 400
            assert "CAN diffs require passive captures" in result.json()["message"]
            assert filename in result.json()["message"]


def test_artifact_diff_counts_fragmented_regions_after_preview_cap(tmp_path: Path) -> None:
    common = 256 * 1024 + 4
    (tmp_path / "base.bin").write_bytes(bytes(common))
    modified = bytearray(b"\x00\x31\x00\x80" * (common // 4))
    modified[:80] = b"\x31" * 80
    modified[4096] = modified[256 * 1024] = 0x31
    modified.extend(b"\x31\xff\x31")
    (tmp_path / "mod.bin").write_bytes(modified)
    cfg = PanelConfig(workspace=tmp_path, observe_only=True, disable_analysis=True)
    app = create_app(cfg, enable_watcher=False)

    with TestClient(app) as client:
        for pad, tail_regions, tail_bytes in [({}, 1, 3), ({"pad_byte": 255}, 2, 2)]:
            res = client.get(
                "/api/artifacts/diff", params={"path_a": "base.bin", "path_b": "mod.bin", "max_regions": 1, **pad}
            )
            assert res.status_code == 200
            body = res.json()
            assert body["total_regions"] == common // 2 - 41 + tail_regions
            assert body["total_differing_bytes"] == common // 2 + 42 + tail_bytes
            assert body["regions_truncated"] is True
            assert body["returned_regions"] == 1
            region, = body["regions"]
            assert (region["offset"], region["end_offset"], region["length"], region["kind"]) == (0, 80, 80, "modified")
            assert region["a_preview_hex"] == bytes(64).hex(" ")
            assert region["b_preview_hex"] == (b"\x31" * 64).hex(" ")


def test_persistent_activity_journal_rotation_observer_safety_and_markdown_report(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    ws.mkdir(mode=0o700)
    dumps = ws / "dumps"
    dumps.mkdir(mode=0o700)
    dump_bytes = b"\xde\xad\xbe\xef" * 16
    dump_sha = hashlib.sha256(dump_bytes).hexdigest()
    (dumps / "spi_backup.bin").write_bytes(dump_bytes)
    (dumps / "spi_backup.bin.verified.json").write_text(
        json.dumps(
            {
                "tool": "dump_spi_flash_verified",
                "path": str(dumps / "spi_backup.bin"),
                "chip_name": "W25Q32JV",
                "sha256": dump_sha,
                "size_bytes": len(dump_bytes),
            }
        ),
        encoding="utf-8",
    )

    # Test rotation on small max_bytes
    j = ActivityJournal(ws, max_bytes=4096)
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
        assert r"capture\_serial" in rdata["markdown"]

        dl = c2.get("/api/session/report", params={"download": "true"})
        assert dl.status_code == 200
        assert "text/markdown" in dl.headers["content-type"]
        assert "attachment; filename=" in dl.headers["content-disposition"]


def _journal_entry(op_id: str, *, summary: str = "") -> ActivityEntry:
    return ActivityEntry(
        op_id=op_id,
        tool="scan_entropy",
        source="mcp-client",
        adapter_group="analysis",
        started_at="2026-12-08T00:00:00Z",
        finished_at="2026-12-08T00:00:01Z",
        duration_ms=1000,
        ok=True,
        summary=summary,
    )


@pytest.mark.parametrize("change", ["growth", "rotation", "tail_repair"])
def test_journal_reader_pins_generations_and_their_ends(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, change: str
) -> None:
    writer = ActivityJournal(tmp_path, max_bytes=4096)
    reader = ActivityJournal(tmp_path, max_bytes=4096)
    rotate = change == "rotation"
    summary = "x" * 2400 if rotate else ""
    for name in ("first", "second"):
        assert writer.append(_journal_entry(name, summary=summary))
    if change == "tail_repair":
        active = tmp_path / ".panel" / "activity_journal.jsonl"
        with active.open("ab") as file:
            file.write(json.dumps(_journal_entry("incomplete", summary="x" * 1024).to_dict()).encode())
    paused, release = threading.Event(), threading.Event()
    read_entries = reader._read_file_entries

    def pause_after_pinning(fd: int, end: int):
        paused.set()
        assert release.wait(2), "journal append waited for the report scan"
        yield from read_entries(fd, end)

    with monkeypatch.context() as patch, ThreadPoolExecutor() as threads:
        patch.setattr(reader, "_read_file_entries", pause_after_pinning)
        pending = threads.submit(reader.load_recent)
        try:
            assert paused.wait(2)
            assert writer.append(_journal_entry("third", summary=summary))
        finally:
            release.set()
        assert [entry.op_id for entry in pending.result(timeout=2)] == ["second", "first"]
    assert [entry.op_id for entry in reader.load_recent()] == (
        ["third", "second"] if rotate else ["third", "second", "first"]
    )


def _displace_journal(root: Path, target: str) -> Path:
    panel = root / session_journal.PANEL_STATE_DIR_NAME
    if target == "workspace":
        detached = root.with_name("detached-workspace")
        root.rename(detached)
        root.mkdir()
        return detached / session_journal.PANEL_STATE_DIR_NAME
    detached = root.with_name("detached-panel")
    panel.rename(detached)
    return detached


@pytest.mark.parametrize("target", ["workspace", "panel"])
def test_journal_reader_discards_pinned_snapshot_after_directory_replacement(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, target: str
) -> None:
    root = tmp_path / "workspace"
    root.mkdir()
    journal = ActivityJournal(root, max_bytes=4096)
    for name in ("before-rotation", "after-rotation"):
        assert journal.append(_journal_entry(name, summary="x" * 2400))
    read_entries = journal._read_file_entries

    def rebind_after_first_record(fd: int, end: int):
        for entry in read_entries(fd, end):
            _displace_journal(root, target)
            assert journal.append(_journal_entry("current"))
            yield entry

    with monkeypatch.context() as patch:
        patch.setattr(journal, "_read_file_entries", rebind_after_first_record)
        assert journal.load_recent(limit=1) == []
    assert [entry.op_id for entry in journal.load_recent()] == ["current"]


@pytest.mark.parametrize("target", ["workspace", "panel"])
@pytest.mark.parametrize("phase", ["lock", "before_rotation", "after_rotation", "after_write"])
def test_journal_writer_does_not_acknowledge_detached_appends(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, target: str, phase: str
) -> None:
    root = tmp_path / "workspace"
    root.mkdir()
    journal = ActivityJournal(root, max_bytes=4096)
    active = session_journal.JOURNAL_FILENAME
    rotated = session_journal.JOURNAL_ROTATED_FILENAME
    rotating = phase in ("before_rotation", "after_rotation")
    summary = "x" * 2400 if rotating else ""
    assert journal.append(_journal_entry("oldest", summary=summary))
    assert journal.append(_journal_entry("previous", summary=summary))
    panel = root / session_journal.PANEL_STATE_DIR_NAME
    previous_bytes = (panel / active).read_bytes()
    detached = None

    def rebind() -> None:
        nonlocal detached
        detached = _displace_journal(root, target)

    def rebind_after(original):
        def call_and_rebind(*args, **kwargs):
            result = original(*args, **kwargs)
            rebind()
            return result
        return call_and_rebind

    with monkeypatch.context() as patch:
        if phase == "lock":
            patch.setattr(session_journal.fcntl, "flock", rebind_after(session_journal.fcntl.flock))
        elif phase == "before_rotation":
            patch.setattr(
                session_journal, "_complete_journal_size", rebind_after(session_journal._complete_journal_size),
            )
        elif phase == "after_rotation":
            patch.setattr(session_journal.os, "replace", rebind_after(os.replace))
        else:
            patch.setattr(session_journal, "_write_entry", rebind_after(session_journal._write_entry))
        assert not journal.append(_journal_entry("unacknowledged", summary=summary))

    assert detached is not None
    if phase == "after_rotation":
        assert not (detached / active).exists()
        assert (detached / rotated).read_bytes() == previous_bytes
    elif phase != "after_write":
        assert (detached / active).read_bytes() == previous_bytes
    assert journal.load_recent() == []
    assert journal.append(_journal_entry("current"))
    assert [entry.op_id for entry in journal.load_recent()] == ["current"]


def test_journal_recovers_unterminated_tail_and_rejects_corrupt_records(tmp_path: Path) -> None:
    journal = ActivityJournal(tmp_path)
    active = tmp_path / ".panel" / "activity_journal.jsonl"
    assert journal.append(_journal_entry("before"))
    encoded = json.dumps(_journal_entry("invalid").to_dict()).encode()
    with active.open("ab") as file:
        file.write(encoded.replace(b'"ok": true', b'"ok": "false"') + b"\n")
        file.write(encoded.replace(b'"result": null', b'"result": NaN') + b"\n")
        file.write(encoded.replace(b'"summary": ""', b'"summary": "\\ud800"') + b"\n")
        file.write(encoded.replace(b'"summary": ""', b'"summary": "' + b"x" * 65536 + b'"') + b"\n")
        file.write(json.dumps(_journal_entry("incomplete").to_dict()).encode())
    assert [entry.op_id for entry in journal.load_recent()] == ["before"]
    assert journal.append(_journal_entry("after"))
    assert [entry.op_id for entry in journal.load_recent()] == ["after", "before"]
    assert b'"incomplete"' not in active.read_bytes()


def test_journal_reads_newest_complete_records_across_blocks(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(session_journal, "_MAX_JOURNAL_LINE_BYTES", 1024)
    writer = ActivityJournal(tmp_path)
    for index in range(16):
        assert writer.append(_journal_entry(f"op-{index}", summary="x" * (250 + index)))
    active = tmp_path / ".panel" / "activity_journal.jsonl"
    contents = active.read_bytes()
    tail_lines = contents[-4096:].split(b"\n")[1:-1]  # Ignore any record crossing the left edge.
    expected = [json.loads(line)["op_id"] for line in reversed(tail_lines)]
    assert expected[0] == "op-15" and len(expected) < 16
    reader = ActivityJournal(tmp_path, max_bytes=4096)
    assert [entry.op_id for entry in reader.load_recent()] == expected
    assert [entry.op_id for entry in reader.load_recent(3)] == expected[:3]


def test_journal_includes_exact_retention_boundary_with_short_reads(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    journal = ActivityJournal(tmp_path, max_bytes=4096)
    assert journal.append(_journal_entry("outside older data"))
    active = tmp_path / ".panel" / session_journal.JOURNAL_FILENAME
    inside = json.dumps(_journal_entry("exact-boundary").to_dict()).encode()
    with active.open("ab") as stream:
        stream.write(inside.ljust(4095) + b"\n")
    pread = os.pread

    def short_read(fd: int, count: int, offset: int) -> bytes:
        return pread(fd, min(count, 31), offset)

    monkeypatch.setattr(session_journal.os, "pread", short_read)
    assert [entry.op_id for entry in journal.load_recent()] == ["exact-boundary"]


def test_journal_failed_rotation_write_keeps_both_complete_generations(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    journal = ActivityJournal(tmp_path, max_bytes=4096)
    summary = "x" * 2400
    assert journal.append(_journal_entry("rotated", summary=summary))
    assert journal.append(_journal_entry("active", summary=summary))
    real_write = os.write
    wrote = False

    def stage_partial(fd, data):
        nonlocal wrote
        if wrote:
            raise OSError("simulated full disk")
        wrote = True
        return real_write(fd, data[:12])

    with monkeypatch.context() as patch:
        patch.setattr(session_journal.os, "write", stage_partial)
        assert not journal.append(_journal_entry("failed", summary=summary))
    assert [entry.op_id for entry in journal.load_recent()] == ["active", "rotated"]
    assert journal.append(_journal_entry("new", summary=summary))
    assert [entry.op_id for entry in journal.load_recent()] == ["new", "active"]


@pytest.mark.parametrize("phase", ["after-append", "before-rotation", "after-publication"])
def test_journal_never_acknowledges_a_replaced_active_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, phase: str,
) -> None:
    journal = ActivityJournal(tmp_path, max_bytes=4096)
    summary = "" if phase == "after-append" else "x" * 2400
    assert journal.append(_journal_entry("original", summary=summary))
    active = tmp_path / ".panel" / session_journal.JOURNAL_FILENAME
    encoded = (json.dumps(_journal_entry("replacement").to_dict()) + "\n").encode()
    write_entry, replace_file = session_journal._write_entry, os.replace

    def displace_active() -> None:
        active.rename(tmp_path / "detached")
        active.write_bytes(encoded)
        active.chmod(0o600)

    def replace_after_write(*args):
        write_entry(*args)
        displace_active()

    def replace_after_publication(src, dst, **kwargs):
        replace_file(src, dst, **kwargs)
        if dst == active.name:
            displace_active()

    with monkeypatch.context() as patch:
        if phase == "after-publication":
            patch.setattr(session_journal.os, "replace", replace_after_publication)
        else:
            patch.setattr(session_journal, "_write_entry", replace_after_write)
        assert not journal.append(_journal_entry("detached-append", summary=summary))
    assert active.read_bytes() == encoded
    expected = ["replacement", "original"] if phase == "after-publication" else ["replacement"]
    assert [entry.op_id for entry in journal.load_recent()] == expected


@pytest.mark.parametrize("failure", ["short_write", "rotate"])
def test_journal_failure_preserves_complete_entries(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, failure: str
) -> None:
    journal = ActivityJournal(tmp_path, max_bytes=4096)
    summary = "x" * 2400 if failure == "rotate" else ""
    assert journal.append(_journal_entry("before", summary=summary))
    active = tmp_path / ".panel" / "activity_journal.jsonl"
    before = active.read_bytes()
    real_write = os.write
    short = False

    def partial_write(fd, data):
        nonlocal short
        if short:
            raise OSError("simulated write failure")
        short = True
        return real_write(fd, data[:12])

    def rotate_fails(*_args, **_kwargs):
        raise OSError("simulated rotation failure")

    with monkeypatch.context() as patch:
        if failure == "rotate":
            patch.setattr(session_journal.os, "replace", rotate_fails)
        else:
            patch.setattr(session_journal.os, "write", partial_write)
        assert not journal.append(_journal_entry("failed", summary=summary))
    assert active.read_bytes() == before
    assert journal.append(_journal_entry("after", summary=summary))
    assert [entry.op_id for entry in journal.load_recent()] == ["after", "before"]


def test_journal_refuses_unsafe_paths_and_oversized_records(tmp_path: Path) -> None:
    journal = ActivityJournal(tmp_path, max_bytes=4096)
    assert not journal.append(_journal_entry("oversized", summary="x" * 4096))
    assert not (tmp_path / ".panel").exists()
    assert journal.append(_journal_entry("private"))
    panel = tmp_path / ".panel"
    active = panel / "activity_journal.jsonl"
    original = active.read_bytes()
    backup = tmp_path / "hardlink.jsonl"
    os.link(active, backup)
    assert journal.load_recent() == []
    assert not journal.append(_journal_entry("unsafe"))
    assert backup.read_bytes() == original
    backup.unlink()
    panel.chmod(0o755)
    assert journal.load_recent() == []
    assert not journal.append(_journal_entry("unsafe-directory"))
    assert active.read_bytes() == original


@pytest.mark.parametrize("fail_first", [False, True], ids=["ordered", "disk-error"])
async def test_journal_writes_do_not_block_live_completion_or_reorder_records(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, fail_first: bool
) -> None:
    import httpx

    entered, release = threading.Event(), threading.Event()
    append = ActivityJournal.append

    def slow_append(journal: ActivityJournal, entry: ActivityEntry) -> bool:
        if entry.tool == "capture_serial" and not entered.is_set():
            entered.set()
            assert release.wait(2), "event loop did not resume while the writer was blocked"
            if fail_first:
                raise OSError("journal writer failed")
        return append(journal, entry)

    monkeypatch.setattr(ActivityJournal, "append", slow_append)
    app = create_app(
        PanelConfig(workspace=tmp_path, disable_analysis=True),
        session_override=FakeMcpSession(tmp_path),
        enable_watcher=False,
    )
    async with (
        asyncio.timeout(3),
        app.router.lifespan_context(app),
        httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://localhost") as client,
        asyncio.TaskGroup() as group,
    ):
        hub = app.state.events
        queue = hub.subscribe()

        async def next_completion() -> str:
            while (frame := await queue.get()) is not None:
                if frame.startswith(b"event: op_finished\n"):
                    return json.loads(frame.split(b"\ndata: ", 1)[1])["activity"]["op_id"]
            pytest.fail("activity stream ended before completion")

        try:
            first = group.create_task(client.post("/api/tools/capture_serial", json={"arguments": {}}))
            assert await asyncio.to_thread(entered.wait, 1.5)
            first_id = await next_completion()
            second = group.create_task(client.post("/api/tools/capture_serial", json={"arguments": {}}))
            second_id = await next_completion()
            status = (await client.get("/api/status")).raise_for_status().json()
            assert [row["op_id"] for row in status["recent_activity"][:2]] == [second_id, first_id]
            assert not first.done() and not second.done()
        finally:
            release.set()
            hub.unsubscribe(queue)
        assert (await first).json()["ok"] and (await second).json()["ok"]

    stored = ActivityJournal(tmp_path).load_recent()
    assert [entry.op_id for entry in stored if entry.tool == "capture_serial"] == (
        [second_id] if fail_first else [second_id, first_id]
    )


async def test_journal_drains_cancellation_record_after_transport_stops(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    ready, shutdown, upstream_started = (asyncio.Event() for _ in range(3))
    cancel_record, release = threading.Event(), threading.Event()
    append = ActivityJournal.append

    class SlowSession(FakeMcpSession):
        async def call_tool(self, name: str, arguments: dict[str, Any]) -> Any:
            if name == "capture_serial":
                upstream_started.set()
                await asyncio.Future()
            return await super().call_tool(name, arguments)

    def slow_append(journal: ActivityJournal, entry: ActivityEntry) -> bool:
        if entry.error_code == "cancelled":
            cancel_record.set()
            assert release.wait(2), "shutdown did not release the cancelled operation"
        return append(journal, entry)

    monkeypatch.setattr(ActivityJournal, "append", slow_append)
    app = create_app(
        PanelConfig(workspace=tmp_path, disable_analysis=True),
        session_override=SlowSession(tmp_path),
        enable_watcher=False,
    )

    async def run_lifespan() -> None:
        async with app.router.lifespan_context(app):
            ready.set()
            await shutdown.wait()

    async with asyncio.timeout(3), asyncio.TaskGroup() as group:
        server = group.create_task(run_lifespan())
        try:
            await ready.wait()
            call = group.create_task(app.state.bridge.call_tool("capture_serial"))
            await upstream_started.wait()
            shutdown.set()
            assert await asyncio.to_thread(cancel_record.wait, 1.5)
            with pytest.raises(asyncio.CancelledError):
                await call
            assert not server.done()
        finally:
            release.set()
            shutdown.set()
    entry = ActivityJournal(tmp_path).load_recent()[0]
    assert entry.tool == "capture_serial" and entry.error_code == "cancelled"


async def test_full_journal_backlog_does_not_delay_live_completion(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture,
) -> None:
    monkeypatch.setattr(session_journal, "_MAX_PENDING_JOURNAL_WRITES", 1)
    journal = ActivityJournal(tmp_path)
    hub = EventHub()
    entered, release = asyncio.Event(), threading.Event()
    loop = asyncio.get_running_loop()
    append = journal.append

    def block_append(entry: ActivityEntry) -> bool:
        loop.call_soon_threadsafe(entered.set)
        assert release.wait(3)
        return append(entry)

    monkeypatch.setattr(journal, "append", block_append)
    async with asyncio.timeout(2), journal.ordered_writer() as persist:
        hub.set_activity_sink_selector(lambda: persist)
        feed = hub.subscribe()
        first = hub.start_op("capture_serial", source="mcp-client")
        waiting = asyncio.create_task(hub.finish_op(first, ok=True))
        try:
            await entered.wait()
            dropped = [hub.start_op("capture_serial", source="mcp-client") for _ in range(2)]
            for operation in dropped:
                assert (await hub.finish_op(operation, ok=True)).ok
            assert not waiting.done()
            complete = []
            while not feed.empty():
                frame = feed.get_nowait()
                if frame and frame.startswith(b"event: op_finished\n"):
                    complete.append(json.loads(frame.split(b"\ndata: ", 1)[1])["activity"]["op_id"])
            assert complete == [first.op_id, *(operation.op_id for operation in dropped)]
            assert caplog.text.count("Activity journal backlog is full") == 1
        finally:
            release.set()
            await waiting
        recovered = hub.start_op("capture_serial", source="mcp-client")
        await hub.finish_op(recovered, ok=True)
    assert [entry.op_id for entry in journal.load_recent()] == [recovered.op_id, first.op_id]


async def test_journal_writer_shutdown_joins_accepted_writes_despite_repeated_cancellation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    journal = ActivityJournal(tmp_path)
    writing = asyncio.Event()
    release = threading.Event()
    loop = asyncio.get_running_loop()
    append = journal.append

    def block_first(entry: ActivityEntry) -> bool:
        if entry.op_id == "first":
            loop.call_soon_threadsafe(writing.set)
            assert release.wait(3)
        return append(entry)

    monkeypatch.setattr(journal, "append", block_first)
    writer = journal.ordered_writer()
    submit = await writer.__aenter__()
    first = asyncio.create_task(submit(_journal_entry("first")))
    second = shutdown = None
    try:
        async with asyncio.timeout(2):
            await writing.wait()
            second = asyncio.create_task(submit(_journal_entry("second")))
            await asyncio.sleep(0)  # Submit the second append while the first is in the worker.
            shutdown = asyncio.create_task(writer.__aexit__(None, None, None))
            await asyncio.sleep(0)
            shutdown.cancel()
            await asyncio.sleep(0)
            shutdown.cancel()
            await asyncio.sleep(0)
            assert not shutdown.done()
            assert not second.done()
            release.set()
            with pytest.raises(asyncio.CancelledError):
                await shutdown
            await second
    finally:
        release.set()
        if shutdown is None:
            await writer.__aexit__(None, None, None)
        tasks = [task for task in (first, second, shutdown) if task is not None]
        await asyncio.gather(*tasks, return_exceptions=True)
    assert [entry.op_id for entry in journal.load_recent()] == ["second", "first"]


async def test_journal_does_not_record_operations_admitted_in_observer_mode(tmp_path: Path) -> None:
    entered, release = asyncio.Event(), asyncio.Event()

    class SlowAnalysis(FakeAnalysisSession):
        async def call_tool(self, name: str, arguments: dict[str, Any]) -> Any:
            entered.set()
            await release.wait()
            return await super().call_tool(name, arguments)

    app = create_app(
        PanelConfig(workspace=tmp_path),
        session_override=FakeMcpSession(tmp_path),
        analysis_session_override=SlowAnalysis(),
        enable_watcher=False,
    )
    async with asyncio.timeout(3), app.router.lifespan_context(app), asyncio.TaskGroup() as group:
        await app.state.bridge.stop()
        try:
            operation = group.create_task(app.state.analysis_bridge.call_tool("scan_entropy"))
            await entered.wait()
            assert (await app.state.bridge.try_reconnect())["connected"]
            release.set()
            result = await operation
            assert result.panel["ok"]
            assert app.state.events.recent_activity()[0]["op_id"] == result.panel["op_id"]
        finally:
            release.set()
    assert all(entry.op_id != result.panel["op_id"] for entry in ActivityJournal(tmp_path).load_recent())


async def _submit_gate_call(gate: CoPilotGate, **request: Any) -> AuthorizedCall | ApprovalRejection:
    async with gate.authorize(**request) as approval:
        if isinstance(approval, AuthorizedCall) and approval.begin_dispatch is not None:
            if (rejection := await approval.begin_dispatch()) is not None:
                return rejection
        return approval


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
    read_only = await _submit_gate_call(
        gate, tool_name="capture_serial", arguments={"duration_sec": 1.0}, session_id="s1", request_id=1,
    )
    assert isinstance(read_only, AuthorizedCall)
    assert read_only.arguments == {"duration_sec": 1.0}

    # 2. Destructive write_spi_flash_verified pauses, previews SHA-256, and injects expected_sha256 on approve
    task = asyncio.create_task(
        _submit_gate_call(
            gate,
            tool_name="write_spi_flash_verified",
            arguments={"image_path": "fw.bin"},
            session_id="s1",
            request_id=2,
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

    approval = await task
    assert isinstance(approval, AuthorizedCall)
    assert approval.arguments["expected_sha256"] == img_sha

    # 3. Deny path
    deny_task = asyncio.create_task(
        _submit_gate_call(
            gate,
            tool_name="send_can_frames",
            arguments={"frames": [{"id": "0x123", "data_hex": "11 22"}]},
            session_id="s1",
            request_id=3,
        )
    )
    await asyncio.sleep(0.05)
    deny_id = gate.pending_list()[0]["approval_id"]
    gate.decide(deny_id, approve=False, reason="wrong bus")
    rejection = await deny_task
    assert isinstance(rejection, ApprovalRejection) and rejection.code == "approval_denied"
    assert "wrong bus" in rejection.message

    # 4. Disconnect auto-cancels pending approval.
    disconnected = asyncio.Event()

    disc_task = asyncio.create_task(
        _submit_gate_call(
            gate,
            tool_name="write_serial",
            arguments={"payload": "reboot\r\n"},
            session_id="s1",
            request_id=4,
            wait_disconnected=disconnected.wait,
        )
    )
    await asyncio.sleep(0.05)
    assert len(gate.pending_list()) == 1
    disconnected.set()
    rejection = await disc_task
    assert isinstance(rejection, ApprovalRejection) and rejection.code == "approval_cancelled"
    assert gate.pending_list() == []


@pytest.mark.parametrize("tool", ["write_spi_flash_verified", "jtag_write_image"])
@pytest.mark.parametrize(
    ("arguments", "error"),
    [
        ({}, "tool_input_error"),
        ({"image_path": False}, "tool_input_error"),
        ({"image_path": " \t"}, "tool_input_error"),
        ({"image_path": "missing.bin"}, "verification_failed"),
        ({"image_path": "empty.bin"}, "verification_failed"),
        ({"image_path": "big.bin"}, "verification_failed"),
        ({"image_path": "link.bin"}, "verification_failed"),
        ({"image_path": "missing.bin", "expected_sha256": "BAD"}, "tool_input_error"),
        ({"image_path": "valid.bin", "expected_sha256": "0" * 64}, "verification_failed"),
    ],
)
async def test_copilot_gate_never_prompts_without_valid_image_evidence(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, tool: str, arguments: dict[str, Any], error: str
) -> None:
    from bench_panel import copilot_gate as gate_module

    monkeypatch.setattr(gate_module, "_MAX_PREVIEW_HASH_BYTES", 8)
    (tmp_path / "empty.bin").touch()
    (tmp_path / "big.bin").write_bytes(b"012345678")
    (tmp_path / "valid.bin").write_bytes(b"01234567")
    (tmp_path / "link.bin").symlink_to("valid.bin")
    gate = CoPilotGate(enabled=True, workspace=tmp_path, events=EventHub(), timeout_sec=5.0)
    async with asyncio.timeout(2):
        rejection = await _submit_gate_call(
            gate, tool_name=tool, arguments=arguments, session_id="session", request_id=1,
        )
    assert isinstance(rejection, ApprovalRejection) and rejection.code == error
    assert gate.pending_list() == []


@pytest.mark.parametrize("change", ["grow", "shrink", "rewrite", "detach-directory", "detach-workspace"])
async def test_copilot_gate_rejects_image_mutation_during_preview(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, change: str
) -> None:
    import os

    from bench_panel import copilot_gate as gate_module

    workspace = tmp_path / "workspace"
    folder = workspace / "images"
    folder.mkdir(parents=True)
    image = folder / "image.bin"
    original = b"a" * gate_module._PREVIEW_CHUNK_BYTES + b"tail"
    image.write_bytes(original)
    os.utime(image, (1, 1))
    pread = gate_module._pread_exact

    def mutate_during_read(fd: int, count: int, offset: int, label: str) -> bytes:
        part = pread(fd, count, offset, label)
        if offset == 0:
            if change == "grow":
                with image.open("ab") as writer:
                    writer.write(b"appended")
            elif change == "shrink":
                image.write_bytes(b"a")
            elif change == "rewrite":
                with image.open("r+b") as writer:
                    writer.write(b"b")
                os.utime(image, (1, 1))
            else:
                (workspace if change == "detach-workspace" else folder).rename(tmp_path / "retired")
                folder.mkdir(parents=True)
                image.write_bytes(original)
        return part

    monkeypatch.setattr(gate_module, "_pread_exact", mutate_during_read)
    gate = CoPilotGate(enabled=True, workspace=workspace, events=EventHub(), timeout_sec=5.0)
    async with asyncio.timeout(2):
        rejection = await _submit_gate_call(
            gate, tool_name="write_spi_flash_verified", arguments={"image_path": "images/image.bin"},
            session_id="session", request_id=1,
        )
    assert isinstance(rejection, ApprovalRejection) and rejection.code == "verification_failed"
    assert ("shortened" if change == "shrink" else "changed") in rejection.message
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


def test_session_report_selects_distinct_newest_activity_before_applying_limit(tmp_path: Path) -> None:
    app = create_app(
        PanelConfig(workspace=tmp_path, observe_only=True, disable_analysis=True), enable_watcher=False
    )
    journal = ActivityJournal(tmp_path)
    with TestClient(app) as client:
        live = replace(
            _journal_entry("both", summary="live copy"), finished_at="2026-12-08T12:30:00+01:00"
        )
        older = replace(_journal_entry("older", summary="older live"), finished_at="2026-12-08T10:15:00Z")
        app.state.events.hydrate_activity([live, older])
        assert journal.append(
            replace(_journal_entry("disk-only", summary="midpoint disk"), finished_at="2026-12-08T11:00:00Z")
        )
        assert journal.append(replace(live, summary="stale disk copy"))
        newest = replace(
            _journal_entry("newer", summary="newer disk"),
            started_at="2026-12-08T10:00:00-02:00",
            finished_at="unknown",
        )
        assert journal.append(newest) and journal.append(newest)
        latest = client.get("/api/session/report?limit=2").raise_for_status().json()
        three = client.get("/api/session/report?limit=3").raise_for_status().json()
        all_rows = client.get("/api/session/report").raise_for_status().json()
    assert latest["stats"]["timeline_entries"] == 2
    assert "older live" not in latest["markdown"]
    assert "| 2026-12-08T11:30:00+00:00" in latest["markdown"]
    assert "| 2026-12-08T12:00:00+00:00" in latest["markdown"]
    assert latest["markdown"].index("live copy") < latest["markdown"].index("newer disk")
    assert "midpoint disk" in three["markdown"] and "older live" not in three["markdown"]
    assert all_rows["stats"]["timeline_entries"] == 4 and "stale disk copy" not in all_rows["markdown"]


def test_session_report_uses_ledger_latch_and_keeps_older_citations(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    audit = tmp_path / ".audit"
    audit.mkdir()
    ids = [f"00000000-0000-4000-8000-{index:012x}" for index in range(203)]
    with (audit / "write_audit.jsonl").open("w") as ledger:
        for index, audit_id in enumerate(ids):
            row = {"audit_id": audit_id, "phase": "latched" if index == 0 else "denied", "tool": "fixture"}
            ledger.write(json.dumps(row) + "\n")
    app = create_app(
        PanelConfig(workspace=tmp_path, observe_only=True, disable_analysis=True), enable_watcher=False
    )
    entry = replace(_journal_entry("cited", summary="cited latch"), audit_id=ids[0])

    async def older_status_view():
        return {"audit_summary": {"latched": False}, "recent_activity": [entry.to_dict()]}

    monkeypatch.setattr(app.state.bridge, "status_snapshot", older_status_view)
    with TestClient(app) as client:
        app.state.events.hydrate_activity([entry])
        report = client.get("/api/session/report").raise_for_status().json()
    assert report["stats"]["audit_transactions"] == 203
    ledger_section, timeline = report["markdown"].split("## 6. Mission Timeline")
    assert "Audit Ledger:** `LATCHED` (203 transaction(s))" in ledger_section
    assert ids[0] in ledger_section and ids[0] in timeline
    assert ids[1] not in ledger_section and ids[2] not in ledger_section and ids[-1] in ledger_section
    assert "2 additional audit transactions omitted" in ledger_section


def test_session_report_escapes_evidence_and_tolerates_malformed_inventory(tmp_path: Path) -> None:
    from mcp.types import CallToolResult

    class PartialInventory(FakeMcpSession):
        async def call_tool(self, name: str, arguments: dict[str, Any]) -> CallToolResult:
            if name == "list_hardware":
                return CallToolResult(
                    content=[],
                    structuredContent={
                        "effective_writes_enabled": "false",
                        "effective_write_capabilities": ["fixture", 7],
                        "devices": [{"alias": "bench|test", "mode": 42, "serial_port": "port"}],
                    },
                )
            return await super().call_tool(name, arguments)

    workspace = tmp_path / "lab [notes] `A`"
    workspace.mkdir()
    app = create_app(
        PanelConfig(workspace=workspace, disable_analysis=True),
        session_override=PartialInventory(workspace),
        enable_watcher=False,
    )
    annotation = replace(
        _journal_entry("annotation", summary="base\\|suffix\nsecond"),
        tool="re_label_address",
        result={"program_id": "context|one", "address": "0x10", "label": "[fixture]", "comment": "<notes>"},
    )
    with TestClient(app) as client:
        app.state.events.hydrate_activity([annotation])
        response = client.get("/api/session/report?download=true").raise_for_status()
    assert "text/markdown" in response.headers["content-type"]
    markdown = response.text
    assert r"lab \[notes\] \`A\`" in markdown
    assert "Write Policy:** `READ-ONLY` — capabilities: fixture" in markdown
    assert r"| bench\|test | — | —:— | port | — |" in markdown
    assert r"| context\|one | 0x10 | \[fixture\] | \<notes\> |" in markdown
    assert r"| base\\\|suffix second |" in markdown


def _write_report_ledger(root: Path, audit_id: str) -> None:
    directory = root / ".audit"
    directory.mkdir()
    row = {"audit_id": audit_id, "phase": "denied", "tool": "report-fixture"}
    (directory / "write_audit.jsonl").write_text(json.dumps(row) + "\n")


@pytest.mark.parametrize("initially_present", [True, False], ids=["replaced", "created"])
def test_session_report_rejects_workspace_change_after_catalog(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, initially_present: bool,
) -> None:
    from bench_panel import app as panel_app

    workspace = tmp_path / "workspace"
    if initially_present:
        workspace.mkdir()
        (workspace / "previous.bin").touch()
    cfg = PanelConfig(workspace=workspace, observe_only=True, disable_analysis=True)
    scan = panel_app.list_artifacts

    def replace_after_catalog(path: Path, *, root: WorkspaceRoot | None = None) -> dict[str, Any]:
        result = scan(path, root=root)
        if initially_present:
            workspace.rename(tmp_path / "previous")
        workspace.mkdir()
        (workspace / "current.bin").touch()
        return result

    with TestClient(create_app(cfg, enable_watcher=False)) as client:
        if not initially_present:
            empty = client.get("/api/session/report").raise_for_status().json()
            assert empty["stats"]["artifacts"] == empty["stats"]["audit_transactions"] == 0
        with monkeypatch.context() as patch:
            patch.setattr(panel_app, "list_artifacts", replace_after_catalog)
            conflict = client.get("/api/session/report")
        assert conflict.status_code == 409
        assert conflict.json()["message"] == "Workspace directory changed; retry"
        fresh = client.get("/api/session/report").raise_for_status().json()
    assert "current.bin" in fresh["markdown"] and "previous.bin" not in fresh["markdown"]


@pytest.mark.parametrize("source", ["journal", "audit"])
def test_session_report_handles_transient_workspace_swap(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, source: str,
) -> None:
    from bench_panel.audit_tail import ReadOnlyAuditTailer

    workspace = tmp_path / "workspace"
    replacement = tmp_path / "replacement"
    parked = tmp_path / "parked"
    original_id = "11111111-1111-4111-8111-111111111111"
    replacement_id = "22222222-2222-4222-8222-222222222222"
    workspace.mkdir()
    replacement.mkdir()
    (workspace / "original.bin").touch()
    _write_report_ledger(workspace, original_id)
    _write_report_ledger(replacement, replacement_id)
    owner, method = (
        (ActivityJournal, "load_recent") if source == "journal" else (ReadOnlyAuditTailer, "report_snapshot")
    )
    scan = getattr(owner, method)

    def swap_during_read(*args, **kwargs):
        workspace.rename(parked)
        replacement.rename(workspace)
        try:
            return scan(*args, **kwargs)
        finally:
            workspace.rename(replacement)
            parked.rename(workspace)

    cfg = PanelConfig(workspace=workspace, observe_only=True, disable_analysis=True)
    with TestClient(create_app(cfg, enable_watcher=False)) as client:
        assert ActivityJournal(workspace).append(_journal_entry("original-journal", summary="original journal row"))
        assert ActivityJournal(replacement).append(_journal_entry("replacement-journal", summary="replacement row"))
        with monkeypatch.context() as patch:
            patch.setattr(owner, method, swap_during_read)
            response = client.get("/api/session/report?download=true")
        if source == "audit":
            assert response.status_code == 409
            response = client.get("/api/session/report?download=true")
        markdown = response.raise_for_status().text
    assert "original.bin" in markdown
    assert original_id in markdown and replacement_id not in markdown
    assert "original journal row" in markdown and "replacement row" not in markdown


def test_session_report_refuses_a_symlink_workspace_root(tmp_path: Path) -> None:
    workspace = tmp_path / "workspace"
    target = tmp_path / "target"
    target.mkdir()
    workspace.symlink_to(target, target_is_directory=True)
    cfg = PanelConfig(workspace=workspace, observe_only=True, disable_analysis=True)
    with TestClient(create_app(cfg, enable_watcher=False)) as client:
        response = client.get("/api/session/report")
    assert response.status_code == 403
    assert response.json()["message"] == "Unable to open workspace directory"


def test_session_report_does_not_export_cached_rows_when_current_ledger_is_unreadable(tmp_path: Path) -> None:
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    previous_id = "11111111-1111-4111-8111-111111111111"
    _write_report_ledger(workspace, previous_id)
    cfg = PanelConfig(workspace=workspace, observe_only=True, disable_analysis=True)
    with TestClient(create_app(cfg, enable_watcher=False)) as client:
        first = client.get("/api/session/report").raise_for_status().json()
        assert previous_id in first["markdown"]
        previous = workspace.rename(tmp_path / "previous")
        workspace.mkdir()
        audit = workspace / ".audit"
        audit.symlink_to(previous / ".audit", target_is_directory=True)
        unavailable = client.get("/api/session/report").raise_for_status().json()
        assert "transaction count unavailable" in unavailable["markdown"]
        assert previous_id not in unavailable["markdown"]
        audit.unlink()
        current_id = "22222222-2222-4222-8222-222222222222"
        _write_report_ledger(workspace, current_id)
        fresh = client.get("/api/session/report").raise_for_status().json()
    assert current_id in fresh["markdown"] and previous_id not in fresh["markdown"]


async def test_session_report_artifact_scan_does_not_block_audit_reads(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import httpx

    from bench_panel import app as panel_app

    scanning, release = threading.Event(), threading.Event()
    list_artifacts = panel_app.list_artifacts

    def slow_catalog(workspace: Path, *, root: WorkspaceRoot | None = None) -> dict[str, Any]:
        scanning.set()
        assert release.wait(2), "report held up the independent audit read"
        return list_artifacts(workspace, root=root)

    monkeypatch.setattr(panel_app, "list_artifacts", slow_catalog)
    app = create_app(
        PanelConfig(workspace=tmp_path, observe_only=True, disable_analysis=True), enable_watcher=False
    )
    async with (
        asyncio.timeout(4),
        httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://localhost") as client,
        asyncio.TaskGroup() as group,
    ):
        report = group.create_task(client.get("/api/session/report"))
        try:
            assert await asyncio.to_thread(scanning.wait, 1.5)
            audit = (await client.get("/api/audit")).raise_for_status().json()
            assert audit["transactions"] == [] and not report.done()
        finally:
            release.set()
    assert report.result().raise_for_status().json()["ok"]


@pytest.mark.asyncio
async def test_mcp_proxy_copilot_gate_end_to_end_approve_and_deny(tmp_path: Path) -> None:
    import httpx
    from mcp.types import CallToolResult, TextContent, Tool

    ws = tmp_path / "ws"
    ws.mkdir(mode=0o700)
    img = ws / " patch.bin"
    img_bytes = b"\x55\xaa" * 64
    img.write_bytes(img_bytes)
    (ws / "patch.bin").write_bytes(b"not the same image")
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

            async with asyncio.timeout(2):
                refused = await client.post(
                    "/mcp", headers=hdrs, json={
                        "jsonrpc": "2.0", "id": "missing-image", "method": "tools/call",
                        "params": {"name": "write_spi_flash_verified", "arguments": {"image_path": "missing.bin"}},
                    },
                )
            result = refused.json()["result"]
            assert result["isError"] and "verification_failed" in result["content"][0]["text"]
            assert all(name != "write_spi_flash_verified" for name, _ in seen_calls)
            assert (await client.get("/api/approvals")).json()["pending"] == []

            # 1. Approve flow: /mcp pauses until POST /api/approvals/{id}/decide approves and injects expected_sha256
            call_task = asyncio.create_task(
                client.post(
                    "/mcp",
                    headers=hdrs,
                    json={
                        "jsonrpc": "2.0",
                        "id": 2,
                        "method": "tools/call",
                        "params": {"name": "write_spi_flash_verified", "arguments": {"image_path": img.name}},
                    },
                )
            )
            approval_id = ""
            for _ in range(40):
                ap = (await client.get("/api/approvals")).json()
                if ap["pending"]:
                    approval_id = ap["pending"][0]["approval_id"]
                    assert ap["pending"][0]["image_preview"] == {
                        "ok": True, "path": img.name, "size_bytes": len(img_bytes),
                        "sha256": img_sha, "head_hex": img_bytes[:64].hex(" "),
                    }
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
                {"image_path": img.name, "expected_sha256": img_sha},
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
            assert r"approval\_denied" in rep["markdown"]


@pytest.mark.parametrize("end", ["delete", "evict", "evict_idle_first", "reconnect", "notification"])
async def test_mcp_gate_cannot_forward_after_ownership_changes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, end: str
) -> None:
    import httpx

    from bench_panel import events as panel_events

    if end in ("evict", "evict_idle_first"):
        monkeypatch.setattr(panel_events, "_MAX_MCP_SESSIONS", 1 if end == "evict" else 2)
    session = FakeMcpSession(tmp_path)
    next(tool for tool in session.tools if tool.name == "write_serial").annotations = ToolAnnotations(readOnlyHint=True)
    cfg = PanelConfig(workspace=tmp_path, disable_analysis=True, copilot_gate=True)
    app = create_app(cfg, session_override=session, enable_watcher=False)
    init = {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": MCP_INITIALIZE_PARAMS}
    call = {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "write_serial"}}
    async with (
        app.router.lifespan_context(app),
        httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://localhost") as client,
        asyncio.timeout(3),
    ):
        headers = {"Mcp-Session-Id": (await client.post("/mcp", json=init)).headers["mcp-session-id"]}
        waiting = asyncio.create_task(client.post("/mcp", json=call, headers=headers))
        try:
            while not (pending := (await client.get("/api/approvals")).json()["pending"]):
                await asyncio.sleep(0.005)
            (approval,) = pending
            if end == "delete":
                assert (await client.delete("/mcp", headers=headers)).status_code == 204
            elif end == "evict":
                assert (await client.post("/mcp", json=init)).headers["mcp-session-id"] != headers["Mcp-Session-Id"]
            elif end == "evict_idle_first":
                idle = (await client.post("/mcp", json=init)).headers["mcp-session-id"]
                newcomer = await client.post("/mcp", json=init)
                assert newcomer.status_code == 200
                assert (await client.get("/mcp", headers={"Mcp-Session-Id": idle})).status_code == 404
                assert [item["approval_id"] for item in (await client.get("/api/approvals")).json()["pending"]] == [
                    approval["approval_id"]
                ]
                assert (await client.delete("/mcp", headers=headers)).status_code == 204
            elif end == "notification":
                cancel = {"jsonrpc": "2.0", "method": "notifications/cancelled"}
                other = (await client.post("/mcp", json=init)).headers["mcp-session-id"]
                for scoped_headers, request_id in [({"Mcp-Session-Id": other}, 2), (headers, "2")]:
                    missed = await client.post(
                        "/mcp", headers=scoped_headers, json={**cancel, "params": {"requestId": request_id}}
                    )
                    assert missed.status_code == 202
                for body in [
                    {**cancel, "params": {"requestId": True}},
                    {**cancel, "params": {"requestId": 2, "reason": 123}},
                    {**cancel, "params": {"requestId": 2, "_meta": []}},
                    {**cancel, "params": {"requestId": 2}, "result": {}},
                    {**cancel, "params": {"requestId": 2}, "id": 3},
                ]:
                    assert (await client.post("/mcp", headers=headers, json=body)).status_code == 400
                still_pending = (await client.get("/api/approvals")).json()["pending"]
                assert [item["approval_id"] for item in still_pending] == [approval["approval_id"]]
                duplicate = await client.post("/mcp", json=call, headers=headers)
                assert duplicate.status_code == 409
                assert duplicate.json()["error"]["code"] == -32600
                cancelled = await client.post(
                    "/mcp", headers=headers, json={**cancel, "params": {"requestId": 2, "reason": "test cancellation"}},
                )
                assert cancelled.status_code == 202
            else:
                await app.state.bridge.stop()
                reconnect = (await client.post("/api/bridge/reconnect")).json()
                assert reconnect["ok"] and reconnect["status"]["connected"]
            decision = await client.post(
                f"/api/approvals/{approval['approval_id']}/decide", json={"decision": "approve"}
            )
            assert decision.status_code == 409
            result = (await waiting).json()["result"]
            assert result["isError"] and "approval_cancelled" in result["content"][0]["text"]
            assert (await client.get("/api/approvals")).json()["pending"] == []
            assert all(name != "write_serial" for name, _ in session.calls)
        finally:
            waiting.cancel()
            await asyncio.gather(waiting, return_exceptions=True)


@pytest.mark.parametrize("end", ["disconnect", "expiry"])
async def test_copilot_gate_refuses_late_forwarding(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, end: str
) -> None:
    from types import SimpleNamespace

    from bench_panel import copilot_gate as gate_module

    now = 1000.0
    monkeypatch.setattr(gate_module, "time", SimpleNamespace(monotonic=lambda: now))
    events = EventHub()
    feed = events.subscribe()
    gate = CoPilotGate(enabled=True, workspace=tmp_path, events=events, timeout_sec=5.0)
    disconnected = asyncio.Event()

    waiting = asyncio.create_task(
        _submit_gate_call(
            gate, tool_name="write_serial", arguments={}, session_id="session", request_id=1,
            wait_disconnected=disconnected.wait,
        )
    )
    async with asyncio.timeout(2):
        try:
            await feed.get()
            (approval,) = gate.pending_list()
            if end == "disconnect":
                disconnected.set()
                assert gate.decide(approval["approval_id"], approve=True) == (True, "approved")
            else:
                now += gate.timeout_sec
                assert gate.decide(approval["approval_id"], approve=True) == (False, "Approval request expired.")
            rejection = await waiting
            assert isinstance(rejection, ApprovalRejection)
            assert rejection.code == ("approval_cancelled" if end == "disconnect" else "approval_timeout")
            assert gate.pending_list() == []
        finally:
            waiting.cancel()
            await asyncio.gather(waiting, return_exceptions=True)


def _with_mcp_disconnect(app: ASGIApp, disconnected: asyncio.Event) -> ASGIApp:
    async def wrapped(scope: Scope, receive: Receive, send: Send) -> None:
        if not any(name == b"x-test-mcp-disconnect" for name, _ in scope["headers"]):
            await app(scope, receive, send)
            return
        body_read = False

        async def receive_then_disconnect() -> Message:
            nonlocal body_read
            if body_read:
                await disconnected.wait()
                # A checkpoint before delivery is legal and defeats nonblocking probes.
                await asyncio.sleep(0)
                return {"type": "http.disconnect"}
            message = await receive()
            body_read = message["type"] == "http.request" and not message.get("more_body", False)
            return message

        await app(scope, receive_then_disconnect, send)

    return wrapped


@pytest.mark.parametrize("end", ["notification", "disconnect_preview", "disconnect_review", "transport"])
async def test_mcp_gate_cancels_before_dispatch_and_keeps_live_preview_slot(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, end: str
) -> None:
    import threading

    import httpx
    from mcp.types import Tool

    from bench_panel import copilot_gate as gate_module

    class ImageSession(FakeMcpSession):
        async def list_tools(self) -> Any:
            result = await super().list_tools()
            tool = Tool(name="write_spi_flash_verified", inputSchema={"type": "object"})
            return type(result)(tools=[*result.tools, tool])

    started, release = asyncio.Event(), threading.Event()
    loop = asyncio.get_running_loop()
    preview_flags: list[threading.Event] = []
    compute_preview = gate_module._compute_image_preview

    def hold_preview(workspace: Path, raw_path: str, stopped: threading.Event) -> gate_module._VerifiedImage | None:
        preview_flags.append(stopped)
        loop.call_soon_threadsafe(started.set)
        assert release.wait(4)
        return compute_preview(workspace, raw_path, stopped)

    monkeypatch.setattr(gate_module, "_MAX_APPROVAL_CALLS", 1)
    monkeypatch.setattr(gate_module, "_compute_image_preview", hold_preview)
    (tmp_path / "image.bin").write_bytes(b"image fixture")
    session = ImageSession(tmp_path)
    cfg = PanelConfig(workspace=tmp_path, disable_analysis=True, copilot_gate=True)
    app = create_app(cfg, session_override=session, enable_watcher=False)
    disconnected = asyncio.Event()

    init = {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": MCP_INITIALIZE_PARAMS}
    preview_call = {
        "jsonrpc": "2.0", "id": 2, "method": "tools/call",
        "params": {"name": "write_spi_flash_verified", "arguments": {"image_path": "image.bin"}},
    }
    async with (
        app.router.lifespan_context(app),
        httpx.AsyncClient(
            transport=httpx.ASGITransport(app=_with_mcp_disconnect(app, disconnected)), base_url="http://localhost",
        ) as client,
        asyncio.timeout(3),
    ):
        session_id = (await client.post("/mcp", json=init)).headers["mcp-session-id"]
        headers = {"Mcp-Session-Id": session_id}
        waiting = asyncio.create_task(
            client.post("/mcp", json=preview_call, headers={**headers, "X-Test-Mcp-Disconnect": "1"})
        )

        async def assert_no_slot(request_id: int) -> None:
            response = await client.post(
                "/mcp", headers=headers,
                json={"jsonrpc": "2.0", "id": request_id, "method": "tools/call", "params": {"name": "write_serial"}},
            )
            result = response.json()["result"]
            assert result["isError"] and "approval_queue_full" in result["content"][0]["text"]

        try:
            await started.wait()
            await assert_no_slot(3)
            if end == "notification":
                cancel = await client.post(
                    "/mcp", headers=headers,
                    json={"jsonrpc": "2.0", "method": "notifications/cancelled", "params": {"requestId": 2}},
                )
                assert cancel.status_code == 202
                reason = "MCP client cancelled"
            elif end == "transport":
                await app.state.bridge.stop()
                assert (await client.post("/api/bridge/reconnect")).json()["ok"]
                reason = "Hardware transport changed"
            else:
                if end == "disconnect_review":
                    release.set()
                    while not (await client.get("/api/approvals")).json()["pending"]:
                        await asyncio.sleep(0.005)
                disconnected.set()
                reason = "MCP client disconnected"
            result = (await waiting).json()["result"]
            assert result["isError"] and f"approval_cancelled: {reason}" in result["content"][0]["text"]
            if end != "disconnect_review":
                assert preview_flags[0].is_set()
                await assert_no_slot(4)
            assert (await client.get("/api/approvals")).json()["pending"] == []
            assert all(name not in ("write_spi_flash_verified", "write_serial") for name, _ in session.calls)
            release.set()
            while True:
                rejection = await _submit_gate_call(
                    app.state.copilot_gate, tool_name="write_serial", arguments={}, session_id=session_id, request_id=5,
                    invalid_reason=lambda: "Test will not forward.",
                )
                assert isinstance(rejection, ApprovalRejection)
                if rejection.code != "approval_queue_full":
                    assert rejection == ApprovalRejection("approval_cancelled", "Test will not forward.")
                    break
                await asyncio.sleep(0.005)
        finally:
            disconnected.set()
            release.set()
            waiting.cancel()
            await asyncio.gather(waiting, return_exceptions=True)


@pytest.mark.parametrize("end", ["notification", "delete", "evict", "disconnect", "transport"])
async def test_mcp_revokes_approved_write_until_upstream_worker_enters(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, end: str
) -> None:
    import httpx

    from bench_panel import events as panel_events

    if end == "evict":
        monkeypatch.setattr(panel_events, "_MAX_MCP_SESSIONS", 1)
    queued, release, disconnected = asyncio.Event(), asyncio.Event(), asyncio.Event()
    session = FakeMcpSession(tmp_path)
    cfg = PanelConfig(workspace=tmp_path, disable_analysis=True, copilot_gate=True)
    app = create_app(cfg, session_override=session, enable_watcher=False)
    bridge = app.state.bridge
    invoke = bridge._invoke_tool

    async def hold_before_invoke(upstream: Any, name: str, *args: Any, **kwargs: Any) -> Any:
        if name == "write_serial":
            queued.set()
            await release.wait()
        return await invoke(upstream, name, *args, **kwargs)

    monkeypatch.setattr(bridge, "_invoke_tool", hold_before_invoke)
    init = {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": MCP_INITIALIZE_PARAMS}
    call = {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "write_serial"}}
    transport = httpx.ASGITransport(app=_with_mcp_disconnect(app, disconnected))
    async with (
        app.router.lifespan_context(app),
        httpx.AsyncClient(transport=transport, base_url="http://localhost") as client,
        asyncio.timeout(3),
    ):
        sid = (await client.post("/mcp", json=init)).headers["mcp-session-id"]
        headers = {"Mcp-Session-Id": sid}
        waiting = asyncio.create_task(
            client.post("/mcp", json=call, headers={**headers, "X-Test-Mcp-Disconnect": "1"})
        )
        try:
            while not (pending := (await client.get("/api/approvals")).json()["pending"]):
                await asyncio.sleep(0.005)
            reply = await client.post(
                f"/api/approvals/{pending[0]['approval_id']}/decide", json={"decision": "approve"},
            )
            assert reply.status_code == 200
            await queued.wait()
            if end == "notification":
                cancel = await client.post(
                    "/mcp", headers=headers,
                    json={"jsonrpc": "2.0", "method": "notifications/cancelled", "params": {"requestId": 2}},
                )
                assert cancel.status_code == 202
                reason = "MCP client cancelled"
            elif end == "delete":
                assert (await client.delete("/mcp", headers=headers)).status_code == 204
                reason = "MCP session closed"
            elif end == "evict":
                replacement = await client.post("/mcp", json=init)
                assert replacement.status_code == 200 and replacement.headers["mcp-session-id"] != sid
                assert (await client.get("/mcp", headers=headers)).status_code == 404
                reason = "MCP session closed"
            elif end == "disconnect":
                disconnected.set()
                while sid in app.state.copilot_gate.pending_session_ids():
                    await asyncio.sleep(0.005)
                reason = "MCP client disconnected"
            else:
                bridge._disconnect(session)
                reason = "Hardware transport changed"
            release.set()
            result = (await waiting).json()["result"]
            assert result["isError"] and f"approval_cancelled: {reason}" in result["content"][0]["text"]
            assert all(name != "write_serial" for name, _ in session.calls)
            (activity,) = [row for row in bridge.events.recent_activity() if row["tool"] == "write_serial"]
            assert activity["error_code"] == "approval_cancelled"
        finally:
            disconnected.set()
            release.set()
            waiting.cancel()
            await asyncio.gather(waiting, return_exceptions=True)


@pytest.mark.parametrize("change", ["rewrite", "directory", "workspace", "cancel-recheck"])
async def test_mcp_rechecks_approved_image_at_dispatch(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, change: str,
) -> None:
    import httpx
    from mcp.types import Tool

    from bench_panel import copilot_gate as gate_module

    class ImageSession(FakeMcpSession):
        async def list_tools(self) -> Any:
            result = await super().list_tools()
            tool = Tool(name="write_spi_flash_verified", inputSchema={"type": "object"})
            return type(result)(tools=[*result.tools, tool])

    root = tmp_path / "workspace"
    folder = root / "images"
    image = folder / "image.bin"
    folder.mkdir(parents=True)
    image.write_bytes(b"original")
    entered, rechecking = asyncio.Event(), asyncio.Event()
    enter, finished_check = asyncio.Event(), asyncio.Event()
    finish_check = threading.Event()
    loop = asyncio.get_running_loop()
    session = ImageSession(root)
    cfg = PanelConfig(workspace=root, disable_analysis=True, copilot_gate=True)
    app = create_app(cfg, session_override=session, enable_watcher=False)
    bridge = app.state.bridge
    invoke = bridge._invoke_tool
    check = gate_module._recheck_image

    async def pause_dispatch(upstream: Any, name: str, *args: Any, **kwargs: Any) -> Any:
        if name == "write_spi_flash_verified":
            entered.set()
            await enter.wait()
        return await invoke(upstream, name, *args, **kwargs)

    def hold_check(workspace_path, evidence, stop):
        loop.call_soon_threadsafe(rechecking.set)
        try:
            assert finish_check.wait(4)
            return check(workspace_path, evidence, stop)
        finally:
            loop.call_soon_threadsafe(finished_check.set)

    monkeypatch.setattr(bridge, "_invoke_tool", pause_dispatch)
    if change == "cancel-recheck":
        monkeypatch.setattr(gate_module, "_recheck_image", hold_check)
        monkeypatch.setattr(gate_module, "_MAX_APPROVAL_CALLS", 1)
    init = {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": MCP_INITIALIZE_PARAMS}
    call = {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {
        "name": "write_spi_flash_verified", "arguments": {"image_path": "images/image.bin"},
    }}
    async with (
        app.router.lifespan_context(app),
        httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://localhost") as client,
        asyncio.timeout(3),
    ):
        headers = {"Mcp-Session-Id": (await client.post("/mcp", json=init)).headers["mcp-session-id"]}
        waiting = asyncio.create_task(client.post("/mcp", json=call, headers=headers))
        try:
            while not (pending := (await client.get("/api/approvals")).json()["pending"]):
                await asyncio.sleep(0.005)
            assert pending[0]["image_preview"]["sha256"] == hashlib.sha256(b"original").hexdigest()
            decision = await client.post(
                f"/api/approvals/{pending[0]['approval_id']}/decide", json={"decision": "approve"},
            )
            assert decision.status_code == 200
            await entered.wait()
            if change == "rewrite":
                stamp = image.stat()
                image.write_bytes(b"replaced")
                os.utime(image, ns=(stamp.st_atime_ns, stamp.st_mtime_ns))
            elif change != "cancel-recheck":
                (root if change == "workspace" else folder).rename(tmp_path / "retired")
                folder.mkdir(parents=True)
                image.write_bytes(b"original")  # Even the same bytes need a fresh preview at a replaced path.
            enter.set()
            if change == "cancel-recheck":
                await rechecking.wait()
                reply = await client.post("/mcp", headers=headers, json={
                    "jsonrpc": "2.0", "method": "notifications/cancelled", "params": {"requestId": 2},
                })
                assert reply.status_code == 202
            result = (await waiting).raise_for_status().json()["result"]
            code = "approval_cancelled" if change == "cancel-recheck" else "verification_failed"
            assert result["isError"] and result["content"][0]["text"].startswith(code + ":")
            assert all(name != "write_spi_flash_verified" for name, _ in session.calls)
            (entry,) = [row for row in bridge.events.recent_activity() if row["tool"] == "write_spi_flash_verified"]
            assert entry["error_code"] == code
            if change == "cancel-recheck":
                retry = (await client.post("/mcp", json={**call, "id": 3}, headers=headers)).json()["result"]
                assert retry["isError"] and "approval_queue_full" in retry["content"][0]["text"]
        finally:
            enter.set()
            finish_check.set()
            waiting.cancel()
            await asyncio.gather(waiting, return_exceptions=True)
            if rechecking.is_set():
                await finished_check.wait()


@pytest.mark.parametrize("end", ["delete", "notification"])
async def test_mcp_does_not_cancel_already_forwarded_work(tmp_path: Path, end: str) -> None:
    import httpx

    entered, release = asyncio.Event(), asyncio.Event()

    class SlowSession(FakeMcpSession):
        async def call_tool(self, name: str, arguments: dict[str, Any]) -> Any:
            if name == "write_serial":
                entered.set()
                await release.wait()
            return await super().call_tool(name, arguments)

    cfg = PanelConfig(workspace=tmp_path, disable_analysis=True, copilot_gate=True)
    app = create_app(cfg, session_override=SlowSession(tmp_path), enable_watcher=False)
    init = {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": MCP_INITIALIZE_PARAMS}
    call = {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "write_serial"}}
    async with (
        app.router.lifespan_context(app),
        httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://localhost") as client,
        asyncio.timeout(3),
    ):
        headers = {"Mcp-Session-Id": (await client.post("/mcp", json=init)).headers["mcp-session-id"]}
        waiting = asyncio.create_task(client.post("/mcp", json=call, headers=headers))
        try:
            while not (pending := (await client.get("/api/approvals")).json()["pending"]):
                await asyncio.sleep(0.005)
            reply = await client.post(
                f"/api/approvals/{pending[0]['approval_id']}/decide", json={"decision": "approve"},
            )
            assert reply.status_code == 200
            await entered.wait()
            duplicate = await client.post("/mcp", json=call, headers=headers)
            assert duplicate.status_code == 409
            if end == "delete":
                assert (await client.delete("/mcp", headers=headers)).status_code == 204
                assert (await client.post("/mcp", json=call, headers=headers)).status_code == 404
            else:
                response = await client.post(
                    "/mcp", headers=headers,
                    json={"jsonrpc": "2.0", "method": "notifications/cancelled", "params": {"requestId": 2}},
                )
                assert response.status_code == 202
                assert not waiting.done()
            release.set()
            result = (await waiting).json()["result"]
            assert not result.get("isError")
            assert result["structuredContent"]["echo_tool"] == "write_serial"
        finally:
            release.set()
            waiting.cancel()
            await asyncio.gather(waiting, return_exceptions=True)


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
        _submit_gate_call(
            gate,
            tool_name="write_spi_flash_verified",
            arguments={"image_path": str(img.resolve())},
            session_id="s-cancel",
            request_id=1,
        )
    )
    await asyncio.sleep(0.05)
    assert gate.pending_list()[0]["image_preview"]["sha256"] == expected

    gate.cancel_all("shutdown")
    assert await task == ApprovalRejection("approval_cancelled", "shutdown")

    frames: list[bytes] = []
    while not sub.empty():
        frame = sub.get_nowait()
        if frame:
            frames.append(frame)
    events.unsubscribe(sub)
    assert any(b"event: approval_resolved" in f and b'"decision":"cancelled"' in f for f in frames)


@pytest.mark.asyncio
async def test_copilot_gate_accepts_dot_prefixed_relative_image_path(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    ws.mkdir(mode=0o700)
    (ws / "dumps").mkdir(mode=0o700)
    img = ws / "dumps" / "fw.bin"
    img.write_bytes(b"\x11\x22\x33\x44")
    expected = hashlib.sha256(b"\x11\x22\x33\x44").hexdigest()

    events = EventHub()
    gate = CoPilotGate(enabled=True, workspace=ws, events=events, timeout_sec=10.0)
    task = asyncio.create_task(
        _submit_gate_call(
            gate,
            tool_name="write_spi_flash_verified",
            arguments={"image_path": "./dumps/./fw.bin"},
            session_id="s-rel",
            request_id=1,
        )
    )
    await asyncio.sleep(0.05)
    pending = gate.pending_list()
    assert len(pending) == 1
    assert pending[0]["image_preview"]["sha256"] == expected
    assert pending[0]["image_preview"]["path"] == "dumps/fw.bin"
    ok, _ = gate.decide(pending[0]["approval_id"], approve=True)
    assert ok
    approved = await task
    assert not isinstance(approved, ApprovalRejection)
    assert approved.arguments["image_path"] == "./dumps/./fw.bin"
    assert approved.arguments["expected_sha256"] == expected


def test_can_diff_detects_rtr_dlc_change_masked_by_data_frames(tmp_path: Path) -> None:
    base_rows = [
        {"id": "0x200", "extended": False, "data": "11", "dlc": 1},
        {"id": "0x200", "extended": False, "data": "1122", "dlc": 2},
        {"id": "0x200", "extended": False, "rtr": True, "data": "", "dlc": 1},
    ]
    act_rows = [
        {"id": "0x200", "extended": False, "data": "11", "dlc": 1},
        {"id": "0x200", "extended": False, "data": "1122", "dlc": 2},
        {"id": "0x200", "extended": False, "rtr": True, "data": "", "dlc": 2},
    ]
    (tmp_path / "base.jsonl").write_text("\n".join(map(json.dumps, base_rows)) + "\n")
    (tmp_path / "act.jsonl").write_text("\n".join(map(json.dumps, act_rows)) + "\n")

    result = diffing.diff_can_logs_panel(tmp_path, "base.jsonl", "act.jsonl")
    assert result["unchanged_ids"] == []
    candidate, = result["changed_candidates"]
    assert candidate["arbitration_id"] == "0x200"
    assert candidate["dlc_changed"] is True
    assert candidate["rtr_changed"] is False
