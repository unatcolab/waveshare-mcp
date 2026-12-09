"""Tests for streaming binary diff and CAN log A/B differential analysis."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from bench_analysis_mcp import diffing
from bench_analysis_mcp.errors import ToolInputError, WorkspaceViolation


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

    res = diffing.diff_workspace_binaries(tmp_path, "base.bin", "mod.bin")
    assert res["total_regions"] == 2
    assert res["total_differing_bytes"] == 22
    assert res["regions"][0]["offset"] == 4090
    assert res["regions"][0]["length"] == 12
    assert res["regions"][1]["offset"] == 262_140
    assert res["regions"][1]["length"] == 10
