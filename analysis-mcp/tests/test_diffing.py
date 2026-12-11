"""Tests for streaming binary diff and CAN log A/B differential analysis."""

from __future__ import annotations

import asyncio
import hashlib
import json
from contextlib import contextmanager
from pathlib import Path
from threading import Event
from types import SimpleNamespace

import pytest

from bench_analysis_mcp import diffing
from bench_analysis_mcp.errors import ToolInputError, WorkspaceViolation
from bench_analysis_mcp.server import build_server


def test_diff_workspace_binaries_identical_and_modified(tmp_path: Path) -> None:
    a = tmp_path / "orig.bin"
    b = tmp_path / "patched.bin"
    base = bytearray(b"\x00" * 16384)
    a.write_bytes(base)
    b.write_bytes(base)

    same = diffing.diff_workspace_binaries(tmp_path, "orig.bin", "patched.bin")
    assert same["identical"] is True
    assert same["exact_same_bytes"] is True
    assert same["total_differing_bytes"] == 0
    assert same["total_regions"] == 0
    assert same["entropy_delta"] == 0.0

    patched = bytearray(base)
    patched[100:104] = b"\xde\xad\xbe\xef"
    patched[9000:9002] = b"\x12\x34"
    b.write_bytes(patched)

    res = diffing.diff_workspace_binaries(tmp_path, "orig.bin", "patched.bin")
    assert res["identical"] is False
    assert res["total_differing_bytes"] == 6
    assert res["total_regions"] == 2
    assert res["regions"][0]["offset"] == 100
    assert res["regions"][0]["length"] == 4
    assert res["regions"][0]["b_preview_hex"] == "de ad be ef"
    assert res["regions"][1]["offset"] == 9000
    assert res["regions"][1]["length"] == 2
    assert res["entropy_b"] > res["entropy_a"]
    assert res["entropy_delta"] > 0


def test_diff_workspace_binaries_unequal_and_pad_byte(tmp_path: Path) -> None:
    # Full chip dump has 0xFF erased tail; patched image is shorter
    full = b"\x01\x02\x03\x04" + b"\xff" * 4092
    short_same = b"\x01\x02\x03\x04"
    short_diff = b"\x01\x99\x03\x04"
    (tmp_path / "full.bin").write_bytes(full)
    (tmp_path / "short_same.bin").write_bytes(short_same)
    (tmp_path / "short_diff.bin").write_bytes(short_diff)

    no_pad = diffing.diff_workspace_binaries(tmp_path, "full.bin", "short_same.bin")
    assert no_pad["identical"] is False
    assert no_pad["total_differing_bytes"] == 4092
    assert no_pad["regions"][0]["kind"] == "only_in_a"

    with_pad_same = diffing.diff_workspace_binaries(tmp_path, "full.bin", "short_same.bin", pad_byte=0xFF)
    assert with_pad_same["identical"] is True
    assert with_pad_same["exact_same_bytes"] is False
    assert with_pad_same["total_differing_bytes"] == 0

    with_pad_diff = diffing.diff_workspace_binaries(tmp_path, "full.bin", "short_diff.bin", pad_byte=0xFF)
    assert with_pad_diff["identical"] is False
    assert with_pad_diff["total_differing_bytes"] == 1
    assert with_pad_diff["regions"][0]["offset"] == 1


def test_diff_workspace_binaries_blocks_protected_and_symlinks(tmp_path: Path) -> None:
    (tmp_path / "a.bin").write_bytes(b"aaaa")
    (tmp_path / "link.bin").symlink_to(tmp_path / "a.bin")
    with pytest.raises(WorkspaceViolation):
        diffing.diff_workspace_binaries(tmp_path, "a.bin", "link.bin")
    with pytest.raises(WorkspaceViolation):
        diffing.diff_workspace_binaries(tmp_path, ".audit/write_audit.jsonl", "a.bin")
    with pytest.raises(ToolInputError):
        diffing.diff_workspace_binaries(tmp_path, "a.bin", "a.bin", pad_byte=256)


@pytest.mark.parametrize("other", ["hardlink", "equal", "late-edit"])
def test_binary_diff_hashes_and_counts_entropy_across_common_prefix_and_suffix(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, other: str,
) -> None:
    a, b = tmp_path / "a.bin", tmp_path / "b.bin"
    payload = bytes(48)
    right = payload if other != "late-edit" else bytes(12) + b"\xff" * 24 + bytes(12)
    a.write_bytes(payload)
    if other == "hardlink":
        b.hardlink_to(a)
    else:
        b.write_bytes(right)
    monkeypatch.setattr(diffing, "_DIFF_CHUNK_BYTES", 12)

    result = diffing.diff_workspace_binaries(tmp_path, a.name, b.name)

    assert result["path_a"] == a.name and result["path_b"] == b.name
    assert result["identical"] is (other != "late-edit")
    assert result["sha256_a"] == hashlib.sha256(payload).hexdigest()
    assert result["sha256_b"] == hashlib.sha256(right).hexdigest()
    assert result["entropy_a"] == 0.0
    assert result["entropy_b"] == (1.0 if other == "late-edit" else 0.0)
    assert result["total_differing_bytes"] == (24 if other == "late-edit" else 0)


@pytest.mark.parametrize("phase", [
    "root-between-opens", "parent-between-opens", "same-path-between-opens", "parent-during-read",
])
def test_binary_diff_rejects_inputs_from_replaced_directories(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, phase: str,
) -> None:
    root = tmp_path / "workspace"
    inputs = root / "images"
    inputs.mkdir(parents=True)
    (inputs / "a.bin").write_bytes(b"old A")
    (inputs / "b.bin").write_bytes(b"old B")
    read = diffing._read_exact
    open_input = diffing.open_workspace_ro
    replaced = False

    def replace() -> None:
        nonlocal replaced
        directory = root if phase == "root-between-opens" else inputs
        directory.rename(tmp_path / "retired")
        inputs.mkdir(parents=True)
        (inputs / "a.bin").write_bytes(b"new A")
        (inputs / "b.bin").write_bytes(b"new B")
        replaced = True

    @contextmanager
    def open_and_replace(binding, rel):
        with open_input(binding, rel) as opened:
            if rel == "images/a.bin" and phase.endswith("between-opens") and not replaced:
                replace()
            yield opened

    def read_and_replace(fh, count, rel):
        data = read(fh, count, rel)
        if rel == "images/a.bin" and phase == "parent-during-read" and not replaced:
            replace()
        return data

    monkeypatch.setattr(diffing, "open_workspace_ro", open_and_replace)
    monkeypatch.setattr(diffing, "_read_exact", read_and_replace)
    with pytest.raises(WorkspaceViolation, match="changed"):
        operand_b = "images/a.bin" if phase == "same-path-between-opens" else "images/b.bin"
        diffing.diff_workspace_binaries(root, "images/a.bin", operand_b)
    assert (inputs / "a.bin").read_bytes() == b"new A"
    assert (inputs / "b.bin").read_bytes() == b"new B"


async def test_mcp_binary_diff_cancellation_stops_reads_and_closes_inputs(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    (tmp_path / "a.bin").write_bytes(b"A" * 64)
    (tmp_path / "b.bin").write_bytes(b"B" * 64)
    loop = asyncio.get_running_loop()
    started = asyncio.Event()
    release = Event()
    reads = []
    streams = []
    read = diffing._read_exact
    open_input = diffing.open_workspace_ro

    @contextmanager
    def track_stream(binding, path):
        with open_input(binding, path) as opened:
            streams.append(opened[0])
            yield opened

    def blocked_first_read(fh, count, path):
        reads.append(path)
        if len(reads) == 1:
            loop.call_soon_threadsafe(started.set)
            assert release.wait(3)
        return read(fh, count, path)

    monkeypatch.setattr(diffing, "open_workspace_ro", track_stream)
    monkeypatch.setattr(diffing, "_read_exact", blocked_first_read)
    monkeypatch.setattr(diffing, "_DIFF_CHUNK_BYTES", 16)
    mcp = build_server(tmp_path)
    task = asyncio.create_task(mcp.call_tool("diff_workspace_binaries", {"path_a": "a.bin", "path_b": "b.bin"}))
    try:
        await asyncio.wait_for(started.wait(), 2)
        task.cancel()
        await asyncio.sleep(0)
        await asyncio.sleep(0)
        assert not task.done(), "request completed while the comparison still held both files"
    finally:
        release.set()
        if not task.cancelling():
            task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await asyncio.wait_for(task, 3)
    assert reads == ["a.bin"]
    assert all(fh.closed for fh in streams)


def test_diff_can_logs_isolates_novel_bits_counters_and_new_ids(tmp_path: Path) -> None:
    base_lines = []
    act_lines = []
    # ID 0x100: rolling byte counter in byte 0, constant 0x00 in byte 1 during idle -> flips to 0x04 in action
    # ID 0x200: constant in both (unchanged)
    # ID 0x300: only in baseline
    # ID 0x400: only in action
    for i in range(10):
        t = 1000.0 + i * 0.01
        base_lines.append(
            json.dumps({"ts": t, "id": "0x100", "extended": False, "rtr": False, "dlc": 2, "data": f"{i:02x}00"})
        )
        base_lines.append(
            json.dumps({"ts": t, "id": "0x200", "extended": False, "rtr": False, "dlc": 2, "data": "aa55"})
        )
        base_lines.append(
            json.dumps({"ts": t, "id": "0x300", "extended": False, "rtr": False, "dlc": 1, "data": "11"})
        )
        act_lines.append(
            json.dumps(
                {"ts": t + 10.0, "id": "0x100", "extended": False, "rtr": False, "dlc": 2, "data": f"{(i + 10):02x}04"}
            )
        )
        act_lines.append(
            json.dumps({"ts": t + 10.0, "id": "0x200", "extended": False, "rtr": False, "dlc": 2, "data": "aa55"})
        )
        act_lines.append(
            json.dumps({"ts": t + 10.0, "id": "0x400", "extended": False, "rtr": False, "dlc": 2, "data": "cafe"})
        )
    # Also inject one malformed line to ensure graceful skipping
    act_lines.append("{not valid json")

    (tmp_path / "can_idle.jsonl").write_text("\n".join(base_lines) + "\n", encoding="utf-8")
    (tmp_path / "can_trigger.jsonl").write_text("\n".join(act_lines) + "\n", encoding="utf-8")

    res = diffing.diff_can_logs(tmp_path, "can_idle.jsonl", "can_trigger.jsonl")
    assert res["baseline_frames"] == 30
    assert res["action_frames"] == 30
    assert res["malformed_lines_action"] == 1
    assert [x["arbitration_id"] for x in res["only_in_action"]] == ["0x400"]
    assert [x["arbitration_id"] for x in res["only_in_baseline"]] == ["0x300"]
    assert res["unchanged_count"] == 1
    assert res["unchanged_ids"] == ["0x200"]

    assert len(res["changed_candidates"]) == 1
    cand = res["changed_candidates"][0]
    assert cand["arbitration_id"] == "0x100"
    assert 1 in cand["novel_byte_positions"]
    assert cand["novel_bit_mask"].split()[1] == "04"
    assert any(c["byte"] == 0 and c["kind"] == "byte_counter" for c in cand["counters"])


@pytest.mark.parametrize("replace_root", [False, True], ids=["log-parent", "workspace-root"])
def test_can_diff_rejects_detached_captures(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, replace_root: bool,
) -> None:
    root = tmp_path / "workspace"
    captures = root / "captures"
    captures.mkdir(parents=True)
    row = '{"id":"0x123","extended":false,"data":"01"}\n'
    (captures / "baseline.jsonl").write_text(row)
    (captures / "action.jsonl").write_text(row)
    open_input = diffing.open_workspace_ro

    @contextmanager
    def detach_after_open(binding, rel):
        with open_input(binding, rel) as opened:
            if rel == "captures/action.jsonl":
                (root if replace_root else captures).rename(tmp_path / "retired")
                captures.mkdir(parents=True)
                (captures / "baseline.jsonl").write_text(row.replace("0x123", "0x321"))
                (captures / "action.jsonl").write_text(row.replace("0x123", "0x321"))
            yield opened

    monkeypatch.setattr(diffing, "open_workspace_ro", detach_after_open)
    with pytest.raises(WorkspaceViolation, match="changed"):
        diffing.diff_can_logs(root, "captures/baseline.jsonl", "captures/action.jsonl")
    assert "0x321" in (captures / "baseline.jsonl").read_text()


async def test_mcp_can_diff_cancellation_stops_profiling_and_closes_pair(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    row = '{"id":"0x123","extended":false,"data":"01"}\n'
    for path in ("baseline.jsonl", "action.jsonl"):
        (tmp_path / path).write_text(row * 4)
    loop = asyncio.get_running_loop()
    started = asyncio.Event()
    release = Event()
    reads = []
    handles = []
    open_input = diffing.open_workspace_ro

    @contextmanager
    def pause_first_read(binding, path):
        with open_input(binding, path) as (handle, st, rel):
            handles.append(handle)

            def readline(size):
                reads.append(path)
                if len(reads) == 1:
                    loop.call_soon_threadsafe(started.set)
                    assert release.wait(3)
                return handle.readline(size)

            yield SimpleNamespace(readline=readline), st, rel

    monkeypatch.setattr(diffing, "open_workspace_ro", pause_first_read)
    task = asyncio.create_task(build_server(tmp_path).call_tool(
        "diff_can_logs", {"baseline_path": "baseline.jsonl", "action_path": "action.jsonl"},
    ))
    try:
        await asyncio.wait_for(started.wait(), 2)
        task.cancel()
        await asyncio.sleep(0)
        await asyncio.sleep(0)
        assert not task.done()
    finally:
        release.set()
        if not task.cancelling():
            task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await asyncio.wait_for(task, 3)
    assert reads == ["baseline.jsonl"]
    assert all(handle.closed for handle in handles)


@pytest.mark.parametrize("noise", [b"not JSON\n\n", b" " * 130 + b"\n"], ids=["short-lines", "oversized-row"])
def test_can_diff_record_budget_covers_non_frames_without_claiming_complete_evidence(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, noise: bytes,
) -> None:
    monkeypatch.setattr(diffing, "_MAX_CAN_LINE_BYTES", 72)
    monkeypatch.setattr(diffing, "_MAX_CAN_RECORD_READS_PER_LOG", 4)

    def sample(aid, ts, data):
        return b" \t" + json.dumps({"id": aid, "extended": False, "ts": ts, "data": data}).encode() + b"\n"

    limited = tmp_path / "limited.jsonl"
    complete = tmp_path / "complete.jsonl"
    prefix = sample("0x100", 0, "01") + sample("0x100", 1, "01") + noise
    limited.write_bytes(prefix)
    exact = diffing.diff_can_logs(tmp_path, limited.name, limited.name)
    assert exact["truncated"] is False and exact["unchanged_ids"] == ["0x100"]
    limited.write_bytes(prefix + sample("0x300", 2, "01"))
    complete.write_bytes(sample("0x100", 0, "02") + sample("0x100", 1, "02") + sample("0x200", 2, "02"))

    result = diffing.diff_can_logs(tmp_path, limited.name, complete.name)
    assert result["truncated"] is True and result["baseline_frames"] == 2
    assert result["malformed_lines_baseline"] == 1
    assert result["unchanged_ids"] == result["only_in_action"] == result["changed_candidates"] == []

    result = diffing.diff_can_logs(tmp_path, complete.name, limited.name)
    candidate, = result["changed_candidates"]
    assert (candidate["baseline_hz"], candidate["action_hz"]) == (1.0, None)
    assert candidate["novel_byte_positions"] == [0]
    assert result["only_in_baseline"] == result["unchanged_ids"] == []


def test_diff_can_logs_handles_ts_without_explicit_dlc(tmp_path: Path) -> None:
    (tmp_path / "a.jsonl").write_text(
        json.dumps({"ts": 10.0, "id": "0x123", "extended": False, "data": "01020304"}) + "\n",
        encoding="utf-8",
    )
    (tmp_path / "b.jsonl").write_text(
        json.dumps({"ts": 20.0, "id": "0x123", "extended": False, "data": "0102ff04"}) + "\n",
        encoding="utf-8",
    )
    res = diffing.diff_can_logs(tmp_path, "a.jsonl", "b.jsonl")
    assert res["baseline_frames"] == 1
    assert res["action_frames"] == 1
    assert res["malformed_lines_baseline"] == 0
    assert res["malformed_lines_action"] == 0
    assert res["changed_candidates"][0]["novel_byte_positions"] == [2]


@pytest.mark.parametrize(("filename", "metadata"), [
    ("copy.jsonl", {"submitted": True, "submission_indeterminate": False}),
    ("copy.jsonl", {"submitted": False, "submission_indeterminate": True}),
    ("copy.jsonl", {"submitted": False, "submission_indeterminate": False}),
    ("copy.jsonl", {"dir": "tx"}),
    ("copy.jsonl", {"dir": "rx"}),
    ("can_tx_empty_500000.jsonl", None),
    ("uds_sweep_empty_500000.jsonl", None),
])
def test_diff_can_logs_refuses_procedural_logs_even_when_renamed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, filename: str, metadata: dict[str, object] | None,
) -> None:
    row = {"id": "0x123", "extended": False, "data": "01"}
    (tmp_path / "capture.jsonl").write_text(json.dumps(row) + "\n")
    # A valid passive prefix must not let a receipt pass as traffic, even
    # when the scan has already collected as many frames as allowed.
    records = [row, {**row, **metadata}] if metadata is not None else []
    (tmp_path / filename).write_text("\n".join(" \t" + json.dumps(record) for record in records))
    monkeypatch.setattr(diffing, "_MAX_CAN_FRAMES_PER_LOG", 1)

    for baseline, action in [(filename, "capture.jsonl"), ("capture.jsonl", filename)]:
        with pytest.raises(ToolInputError, match="CAN diffs require passive captures") as error:
            diffing.diff_can_logs(tmp_path, baseline, action)
        assert filename in str(error.value)

    if metadata is None:
        (tmp_path / "alias.jsonl").hardlink_to(tmp_path / filename)
        with pytest.raises(ToolInputError, match=filename):
            diffing.diff_can_logs(tmp_path, "alias.jsonl", filename)


def test_diff_can_logs_rejects_conflicting_dlc_before_counting_frame_budget(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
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
    monkeypatch.setattr(diffing, "_MAX_CAN_FRAMES_PER_LOG", 3)

    result = diffing.diff_can_logs(tmp_path, "a.jsonl", "b.jsonl")
    assert result["baseline_frames"] == 2
    assert result["action_frames"] == 3
    assert result["malformed_lines_action"] == 3
    assert result["truncated"] is False
    assert result["unchanged_ids"] == ["0x123"]
    assert [row["arbitration_id"] for row in result["only_in_action"]] == ["0x125"]
    candidate, = result["changed_candidates"]
    assert candidate["arbitration_id"] == "0x124"
    assert candidate["dlc_changed"] is True
    assert candidate["novel_bit_mask"] == ""


def test_diff_can_logs_detects_new_byte_values_beyond_64_distinct_values(tmp_path: Path) -> None:
    def rows(values: list[int]) -> str:
        return "".join(json.dumps({"id": "0x100", "extended": False, "data": f"{v:02x}"}) + "\n" for v in values)

    values = [*range(64), 0x40, 0x80]
    (tmp_path / "a.jsonl").write_text(rows(values))
    (tmp_path / "b.jsonl").write_text(rows([*values, 0xC0]))
    res = diffing.diff_can_logs(tmp_path, "a.jsonl", "b.jsonl")
    (candidate,) = res["changed_candidates"]
    assert candidate["arbitration_id"] == "0x100"
    assert candidate["novel_bit_mask"] == "00"
    assert candidate["novel_byte_positions"] == [0]


def test_diff_can_logs_rates_require_complete_finite_timing(tmp_path: Path) -> None:
    rows = [
        {"id": aid, "extended": False, "data": "", **fields}
        for aid, timestamps in [
            ("0x100", [{"ts": 10}, {"ts": 11}, {}]),
            ("0x200", [{"ts": 0.0}, {"ts": 5e-324}]),
            ("0x300", [{"ts": -1e308}, {"ts": 1e308}]),
            ("0x400", [{"ts": 10**400}]),
            ("0x500", [{"ts": 1 << 53}, {"ts": 1 << 53}, {"ts": (1 << 53) + 1}]),
        ]
        for fields in timestamps
    ]
    rows.sort(key=lambda row: row.get("ts", 10))
    (tmp_path / "a.jsonl").touch()
    (tmp_path / "b.jsonl").write_text("\n".join(map(json.dumps, rows)))
    res = diffing.diff_can_logs(tmp_path, "a.jsonl", "b.jsonl")
    assert res["malformed_lines_action"] == 1
    assert res["action_frames"] == 10
    assert {row["arbitration_id"]: (row["action_count"], row["action_hz"]) for row in res["only_in_action"]} == {
        "0x100": (3, None),
        "0x200": (2, None),
        "0x300": (2, None),
        "0x500": (3, 2.0),
    }


def test_diff_can_logs_suppresses_rates_after_clock_reversal_even_at_id_cap(tmp_path: Path) -> None:
    def write(path: str, rows: list[tuple[float, str, str]]) -> None:
        (tmp_path / path).write_text("\n".join(
            json.dumps({"ts": ts, "id": aid, "extended": False, "data": data}) for ts, aid, data in rows
        ))

    write("good.jsonl", [(0, "0x100", "01"), (0, "0x200", "01"), (1, "0x100", "01"), (1, "0x200", "01")])
    write("step.jsonl", [
        (10, "0x100", "02"), (10, "0x200", "01"), (0, "0x300", ""),
        (10.1, "0x100", "02"), (10.1, "0x200", "01"),
    ])
    for baseline, action, rates in [
        ("good.jsonl", "step.jsonl", (1.0, None)),
        ("step.jsonl", "good.jsonl", (None, 1.0)),
    ]:
        result = diffing.diff_can_logs(tmp_path, baseline, action, max_ids=2)
        candidate, = result["changed_candidates"]
        assert candidate["arbitration_id"] == "0x100"
        assert (candidate["baseline_hz"], candidate["action_hz"]) == rates
        assert candidate["hz_delta"] is None


@pytest.mark.parametrize("limit", ["ids", "frames"])
def test_diff_can_logs_does_not_infer_absence_from_truncated_profiles(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, limit: str
) -> None:
    def rows(ids: tuple[int, ...]) -> str:
        return "".join(json.dumps({"id": f"0x{aid:03X}", "extended": False, "data": ""}) + "\n" for aid in ids)

    (tmp_path / "a.jsonl").write_text(rows((0x100, 0x200, 0x300)))
    (tmp_path / "b.jsonl").write_text(rows((0x200, 0x300)))
    if limit == "frames":
        monkeypatch.setattr(diffing, "_MAX_CAN_FRAMES_PER_LOG", 2)
    for baseline, action, present, unknown in [
        ("a.jsonl", "b.jsonl", "only_in_baseline", "only_in_action"),
        ("b.jsonl", "a.jsonl", "only_in_action", "only_in_baseline"),
    ]:
        res = diffing.diff_can_logs(tmp_path, baseline, action, max_ids=2)
        assert res["truncated"] is True
        assert res[unknown] == []
        assert [row["arbitration_id"] for row in res[present]] == ["0x100"]
        assert res["unchanged_ids"] == (["0x200"] if limit == "ids" else [])


@pytest.mark.parametrize("limited_side", ["baseline", "action"])
def test_diff_can_logs_frame_cap_keeps_only_supported_changes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, limited_side: str,
) -> None:
    def write(name: str, samples: list[tuple[float, str]]) -> None:
        rows = [{"ts": ts, "id": "0x100", "extended": False, "data": data} for ts, data in samples]
        (tmp_path / name).write_text("\n".join(map(json.dumps, rows)))

    monkeypatch.setattr(diffing, "_MAX_CAN_FRAMES_PER_LOG", 2)
    if limited_side == "baseline":
        write("a.jsonl", [(0.0, "01"), (0.1, "01"), (0.2, "03ff")])
        write("b.jsonl", [(0.0, "01"), (1.0, "03ff")])
    else:
        write("a.jsonl", [(0.0, "01"), (1.0, "01")])
        write("b.jsonl", [(0.0, "01"), (0.1, "03ff"), (0.2, "01")])

    result = diffing.diff_can_logs(tmp_path, "a.jsonl", "b.jsonl")
    assert result["truncated"] is True
    assert result["unchanged_ids"] == []
    if limited_side == "baseline":
        assert result["changed_candidates"] == []
    else:
        candidate, = result["changed_candidates"]
        assert candidate["novel_bit_mask"] == "02 FF"
        assert candidate["dlc_changed"] is True
        assert (candidate["baseline_hz"], candidate["action_hz"], candidate["hz_delta"]) == (1.0, None, None)
        assert candidate["constant_byte_positions"] == []


def test_diff_can_logs_shorter_action_payload_does_not_introduce_new_bits(tmp_path: Path) -> None:
    a = {"id": "0x100", "extended": False, "data": "01ff"}
    b = {**a, "data": "01"}
    (tmp_path / "a.jsonl").write_text(json.dumps(a))
    (tmp_path / "b.jsonl").write_text(json.dumps(b))

    result = diffing.diff_can_logs(tmp_path, "a.jsonl", "b.jsonl")
    candidate, = result["changed_candidates"]
    assert candidate["dlc_changed"] is True
    assert candidate["novel_bit_mask"] == "00 00"
    assert candidate["novel_byte_positions"] == []
    assert candidate["constant_byte_positions"] == [0]
    assert candidate["score"] == 5


def test_diff_binaries_coalesces_across_4k_subblock_and_256k_chunk_boundaries(tmp_path: Path) -> None:
    size = 300_000
    base = bytearray(b"\x11" * size)
    mod = bytearray(base)
    # Span across 4096 sub-block boundary
    for i in range(4090, 4102):
        mod[i] = 0x22
    # Span across 256 KiB chunk boundary
    for i in range(262_140, 262_150):
        mod[i] = 0x33
    (tmp_path / "base.bin").write_bytes(base)
    (tmp_path / "mod.bin").write_bytes(mod)

    res = diffing.diff_workspace_binaries(tmp_path, "base.bin", "mod.bin", max_regions=2)
    assert res["total_regions"] == 2
    assert res["total_differing_bytes"] == 22
    assert res["regions"][0]["offset"] == 4090
    assert res["regions"][0]["length"] == 12
    assert res["regions"][1]["offset"] == 262_140
    assert res["regions"][1]["length"] == 10
    assert res["regions_truncated"] is False


@pytest.mark.parametrize(("pad_byte", "tail_regions", "tail_bytes"), [(None, 1, 3), (0xFF, 2, 2)])
def test_diff_counts_fragmented_regions_after_preview_cap(
    tmp_path: Path, pad_byte: int | None, tail_regions: int, tail_bytes: int
) -> None:
    common = 256 * 1024 + 4
    base = bytes(common)
    modified = bytearray(b"\x00\x31\x00\x80" * (common // 4))
    modified[:80] = b"\x31" * 80
    modified[4096] = modified[256 * 1024] = 0x31
    modified.extend(b"\x31\xff\x31")
    (tmp_path / "base.bin").write_bytes(base)
    (tmp_path / "mod.bin").write_bytes(modified)

    res = diffing.diff_workspace_binaries(tmp_path, "base.bin", "mod.bin", max_regions=1, pad_byte=pad_byte)
    assert res["total_regions"] == common // 2 - 41 + tail_regions
    assert res["total_differing_bytes"] == common // 2 + 42 + tail_bytes
    assert res["regions_truncated"] is True
    assert res["returned_regions"] == 1
    region, = res["regions"]
    assert (region["offset"], region["end_offset"], region["length"], region["kind"]) == (0, 80, 80, "modified")
    assert region["a_preview_hex"] == bytes(64).hex(" ")
    assert region["b_preview_hex"] == (b"\x31" * 64).hex(" ")


def test_diff_reports_which_open_file_shortened(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    (tmp_path / "base.bin").write_bytes(b"unchanged")
    modified = tmp_path / "mod.bin"
    modified.write_bytes(b"original")
    real_open = diffing.open_workspace_ro

    @contextmanager
    def open_then_shorten(workspace: Path, path: str):
        with real_open(workspace, path) as opened:
            if path == modified.name:
                modified.write_bytes(b"short")
            yield opened

    monkeypatch.setattr(diffing, "open_workspace_ro", open_then_shorten)
    with pytest.raises(WorkspaceViolation, match=r"'mod\.bin' changed while being read \(short read\)"):
        diffing.diff_workspace_binaries(tmp_path, "base.bin", "mod.bin")


@pytest.mark.parametrize("overlong", [False, True])
def test_can_diff_does_not_scan_appended_bytes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, overlong: bool
) -> None:
    row = b'{"id":"0x123","extended":false,"data":""}'
    (tmp_path / "baseline.jsonl").write_bytes(row + b"\n")
    action = tmp_path / "action.jsonl"
    original = b" " * 130 if overlong else row
    action.write_bytes(original)
    action_bytes_read = None
    real_open = diffing.open_workspace_ro

    @contextmanager
    def open_then_append(workspace: Path, path: str):
        nonlocal action_bytes_read
        with real_open(workspace, path) as opened:
            if path != action.name:
                yield opened
                return
            with action.open("ab") as log:
                log.write(b"\n" + row + b"\n")
            try:
                yield opened
            finally:
                action_bytes_read = opened[0].tell()

    monkeypatch.setattr(diffing, "_MAX_CAN_LINE_BYTES", 64)
    monkeypatch.setattr(diffing, "open_workspace_ro", open_then_append)
    with pytest.raises(WorkspaceViolation, match=r"'action\.jsonl' changed while being read"):
        diffing.diff_can_logs(tmp_path, "baseline.jsonl", action.name)
    assert action_bytes_read == len(original)


def test_can_diff_discards_overlong_rows_once_and_recovers(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(diffing, "_MAX_CAN_LINE_BYTES", 64)
    row = b'{"id":"0x123","extended":false,"data":""}'
    path = tmp_path / "capture.jsonl"
    other = b'{"id":"0x456","extended":false,"data":""}'
    path.write_bytes(row.ljust(63) + b"\n" + b" " * 130 + other + b"\n" + row.ljust(64))
    res = diffing.diff_can_logs(tmp_path, path.name, path.name)
    assert res["baseline_frames"] == res["action_frames"] == 2
    assert res["malformed_lines_baseline"] == res["malformed_lines_action"] == 1
    assert res["unchanged_ids"] == ["0x123"]


def test_can_diff_reports_short_read_of_open_snapshot(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    action = tmp_path / "action.jsonl"
    action.write_bytes(b'{"id":"0x123","extended":false,"data":""}\n')
    (tmp_path / "baseline.jsonl").touch()
    real_open = diffing.open_workspace_ro

    @contextmanager
    def open_then_truncate(workspace: Path, path: str):
        with real_open(workspace, path) as opened:
            if path == action.name:
                action.write_bytes(b"")
            yield opened

    monkeypatch.setattr(diffing, "open_workspace_ro", open_then_truncate)
    with pytest.raises(WorkspaceViolation, match=r"'action\.jsonl' changed while being read \(short read\)"):
        diffing.diff_can_logs(tmp_path, "baseline.jsonl", action.name)
