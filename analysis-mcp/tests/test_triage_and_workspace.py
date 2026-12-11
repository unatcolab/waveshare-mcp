from __future__ import annotations

import asyncio
import bz2
import gzip
import hashlib
import io
import json
import lzma
import math
import os
import shutil
import signal
import struct
import subprocess
import sys
import tarfile
import zipfile
import zlib
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager, nullcontext
from pathlib import Path
from random import Random
from threading import Barrier, Event
from uuid import UUID

import pytest
from anyio import CancelScope
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

from bench_analysis_mcp import ghidra_cache, ghidra_client, ghidra_protocol, triage
from bench_analysis_mcp.byte_stats import shannon_entropy
from bench_analysis_mcp.errors import GhidraError, ToolInputError, WorkspaceViolation
from bench_analysis_mcp.ghidra_client import GhidraWorkerClient
from bench_analysis_mcp.lifecycle import WorkCancelled
from bench_analysis_mcp.workspace import file_sha256_ro, open_workspace_ro


def _build_synthetic_firmware() -> bytes:
    """Build a synthetic firmware blob with padding, plaintext, UTF-16LE, gzip, and high-entropy data."""
    parts: list[bytes] = []
    # 0x0000..0x2000: zero padding (8 KiB)
    parts.append(b"\x00" * 8192)
    # 0x2000..0x4000: ASCII + UTF-16LE strings + repeating low-entropy pattern (8 KiB)
    text_block = (
        b"BENCH_FIRMWARE_V1.2.3\x00\x00"
        + "WIDE_UART_TOKEN_42".encode("utf-16-le")
        + b"\x00\x00"
        + b"BOOTLOADER_READY_MSG\x00"
    )
    text_block = (text_block + b"ABCD" * 2048)[:8192]
    parts.append(text_block)
    # 0x4000..0x6000: embedded gzip stream + zero pad to 8 KiB
    gz = gzip.compress(b"EMBEDDED_ROOTFS_PAYLOAD " * 64)
    parts.append(gz + b"\x00" * (8192 - len(gz)))
    # 0x6000..0xA000: 16 KiB high-entropy encrypted-like block (deterministic pseudo-random)
    rng = bytearray()
    state = 0x123456789ABCDEF0
    for _ in range(16384):
        state ^= (state << 13) & 0xFFFFFFFFFFFFFFFF
        state ^= (state >> 7) & 0xFFFFFFFFFFFFFFFF
        state ^= (state << 17) & 0xFFFFFFFFFFFFFFFF
        rng.append((state >> 24) & 0xFF)
    parts.append(bytes(rng))
    return b"".join(parts)


def test_workspace_confinement_blocks_audit_devices_symlinks_and_traversal(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    ws.mkdir(mode=0o700)
    (ws / ".audit").mkdir(mode=0o700)
    (ws / ".audit" / "write_audit.jsonl").write_text("{}\n", encoding="utf-8")
    (ws / "devices.yaml").write_text("devices: []\n", encoding="utf-8")
    (ws / "good.bin").write_bytes(b"HELLO")

    outside = tmp_path / "outside.bin"
    outside.write_bytes(b"SECRET")
    os.symlink(outside, ws / "leaf_link.bin")

    outside_dir = tmp_path / "ext_dir"
    outside_dir.mkdir()
    (outside_dir / "nested.bin").write_bytes(b"SECRET2")
    os.symlink(outside_dir, ws / "dir_link")

    # Valid file works
    with open_workspace_ro(ws, "good.bin") as (fh, st, rel):
        assert rel == "good.bin"
        assert st.st_size == 5
        assert fh.read() == b"HELLO"  # type: ignore[attr-defined]

    # All protected/escape paths must raise WorkspaceViolation
    for bad in (
        ".audit/write_audit.jsonl",
        "devices.yaml",
        "../outside.bin",
        str(outside),
        "leaf_link.bin",
        "dir_link/nested.bin",
    ):
        with pytest.raises(WorkspaceViolation):
            with open_workspace_ro(ws, bad):
                pass

    for malformed in ("bad\udc80.bin", "bad\0.bin", "é" * 2048):
        with pytest.raises(ToolInputError, match="valid UTF-8"):
            with open_workspace_ro(ws, malformed):
                pytest.fail("malformed path was accepted")


def test_list_workspace_files_and_read_workspace_text_confinement_and_paging(tmp_path: Path) -> None:
    import time

    from bench_analysis_mcp.workspace import list_workspace_files, read_workspace_text

    ws = tmp_path / "ws"
    ws.mkdir(mode=0o700)
    (ws / ".audit").mkdir(mode=0o700)
    (ws / ".audit" / "write_audit.jsonl").write_text("SECRET_AUDIT\n", encoding="utf-8")
    (ws / "devices.yaml").write_text("devices: []\n", encoding="utf-8")
    (ws / "analysis_cache" / "scripts" / "r1").mkdir(parents=True, mode=0o700)
    (ws / "analysis_cache" / "scripts" / "r1" / "out.json").write_text('{"ok":true}\n', encoding="utf-8")
    (ws / "analysis_cache" / "ghidra").mkdir(parents=True, mode=0o700)
    (ws / "analysis_cache" / "ghidra" / "internal.db").write_bytes(b"\x00")

    outside = tmp_path / "secret.log"
    outside.write_text("OUTSIDE", encoding="utf-8")
    os.symlink(outside, ws / "evil.log")

    older = ws / "serial_tx_01.bin"
    older.write_bytes(b"LINE1\r\nLINE2\r\nLINE3\r\n")
    os.utime(older, ns=(1_000_000_000, 1_000_000_000))
    dumps = ws / "dumps"
    dumps.mkdir(mode=0o700)
    newer = dumps / "serial_tx_02.bin"
    newer.write_bytes(b"NEW_DATA")
    now_ns = time.time_ns()
    os.utime(newer, ns=(now_ns, now_ns))

    listed = list_workspace_files(ws, glob="serial_tx_*.bin")
    assert [f["rel_path"] for f in listed["files"]] == ["dumps/serial_tx_02.bin", "serial_tx_01.bin"]
    assert listed["has_more"] is False

    # Protected files, symlinks, and cache (by default) are never returned
    all_default = list_workspace_files(ws)
    all_paths = {f["rel_path"] for f in all_default["files"]}
    assert all_paths == {"dumps/serial_tx_02.bin", "serial_tx_01.bin"}

    # include_cache surfaces script/extracted outputs while still skipping ghidra internals
    with_cache = list_workspace_files(ws, include_cache=True)
    cache_paths = {f["rel_path"] for f in with_cache["files"]}
    assert "analysis_cache/scripts/r1/out.json" in cache_paths
    assert "analysis_cache/ghidra/internal.db" not in cache_paths
    assert list_workspace_files(ws, prefix="analysis_cache", include_cache=False)["files"] == []
    assert list_workspace_files(ws, prefix="analysis_cache/scripts", include_cache=False)["files"] == []
    assert list_workspace_files(ws, prefix="analysis_cache/ghidra", include_cache=True)["files"] == []

    # Prefix confinement
    sub = list_workspace_files(ws, prefix="dumps")
    assert [f["rel_path"] for f in sub["files"]] == ["dumps/serial_tx_02.bin"]
    for bad_prefix in ("../", "/etc", ".audit"):
        with pytest.raises(WorkspaceViolation):
            list_workspace_files(ws, prefix=bad_prefix)

    # read_workspace_text pagination & confinement
    p1 = read_workspace_text(ws, "serial_tx_01.bin", offset=0, max_bytes=10)
    assert p1["text"] == "LINE1\r\nLIN"
    assert p1["next_offset"] == 10
    assert p1["has_more"] is True
    p2 = read_workspace_text(ws, "serial_tx_01.bin", offset=p1["next_offset"], max_bytes=64, revision=p1["revision"])
    assert p2["text"] == "E2\r\nLINE3\r\n"
    assert p2["has_more"] is False
    for bad in (".audit/write_audit.jsonl", "devices.yaml", "evil.log", "../secret.log"):
        with pytest.raises(WorkspaceViolation):
            read_workspace_text(ws, bad)


@pytest.mark.parametrize("phase", ["root", "prefix-ancestor", "visited-descendant", "child-open"])
def test_list_workspace_files_rejects_directory_rebinding(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, phase: str,
) -> None:
    from bench_analysis_mcp import workspace

    root = tmp_path / "workspace"
    early, late = root / "a" / "nested", root / "b"
    early.mkdir(parents=True)
    late.mkdir()
    (early / "original.bin").write_bytes(b"original")
    (late / "later.bin").write_bytes(b"later")
    original_scandir = os.scandir
    original_open = os.open
    prefix = "a/nested" if phase == "prefix-ancestor" else ""

    def replace(directory: Path) -> None:
        directory.rename(tmp_path / "detached")
        directory.mkdir()
        if phase == "prefix-ancestor":
            (directory / "nested").mkdir()
        (directory / "replacement.bin").write_bytes(b"replacement")

    @contextmanager
    def scan(fd):
        with original_scandir(fd) as entries:
            active = Path(os.readlink(f"/proc/self/fd/{fd}"))
            if phase == "root" and active == root:
                replace(root)
            elif phase == "prefix-ancestor" and active == early:
                replace(early.parent)
            elif phase == "visited-descendant" and active == late:
                replace(early)
            yield entries

    def open_dir(name, flags, mode=0o777, *, dir_fd=None):
        if phase == "child-open" and dir_fd is not None and name == "a":
            replace(early.parent)
        return original_open(name, flags, mode, dir_fd=dir_fd)

    monkeypatch.setattr(os, "scandir", scan)
    monkeypatch.setattr(os, "open", open_dir)
    with pytest.raises(WorkspaceViolation, match=r"workspace (directory|prefix) changed"):
        workspace.list_workspace_files(root, prefix=prefix)


def test_list_workspace_files_reports_entry_and_result_limits_separately(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    from bench_analysis_mcp import workspace

    for name in ("a", "b", "c"):
        (tmp_path / name).write_bytes(name.encode())
    monkeypatch.setattr(workspace, "_MAX_LIST_SCAN_ENTRIES", 3)
    exact = workspace.list_workspace_files(tmp_path, limit=3)
    assert exact["returned"] == 3 and not exact["scan_truncated"] and not exact["has_more"]
    limited = workspace.list_workspace_files(tmp_path, limit=2)
    assert limited["returned"] == 2 and not limited["scan_truncated"] and limited["has_more"]
    (tmp_path / "d").touch()
    partial = workspace.list_workspace_files(tmp_path, limit=3)
    assert partial["returned"] == 3 and partial["scan_truncated"] and partial["has_more"]


def test_list_workspace_files_depth_limit_does_not_skip_other_branches(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    from bench_analysis_mcp import workspace

    (tmp_path / "a" / "nested").mkdir(parents=True)
    (tmp_path / "b").mkdir()
    (tmp_path / "a" / "nested" / "deeper.bin").touch()
    (tmp_path / "a" / "visible.bin").touch()
    (tmp_path / "b" / "visible.bin").touch()
    monkeypatch.setattr(workspace, "_MAX_LIST_DEPTH", 1)
    partial = workspace.list_workspace_files(tmp_path)
    assert {item["rel_path"] for item in partial["files"]} == {"a/visible.bin", "b/visible.bin"}
    assert partial["scan_truncated"] and partial["has_more"]
    nested = workspace.list_workspace_files(tmp_path, prefix="a/nested")
    assert [item["rel_path"] for item in nested["files"]] == ["a/nested/deeper.bin"]
    assert not nested["scan_truncated"] and not nested["has_more"]


def test_list_workspace_files_reports_unreadable_directory_instead_of_complete_scan(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    from bench_analysis_mcp import workspace

    unreadable = tmp_path / "denied"
    unreadable.mkdir()
    (unreadable / "hidden.bin").touch()
    (tmp_path / "visible.bin").touch()
    denied_st = unreadable.stat()
    scandir = os.scandir

    def restricted_scan(fd):
        if os.path.samestat(os.fstat(fd), denied_st):
            raise PermissionError("directory unavailable")
        return scandir(fd)

    monkeypatch.setattr(os, "scandir", restricted_scan)
    result = workspace.list_workspace_files(tmp_path)
    assert [item["rel_path"] for item in result["files"]] == ["visible.bin"]
    assert result["scan_truncated"] and result["has_more"]


def test_list_workspace_files_ranks_ties_and_omits_unaddressable_names(tmp_path: Path) -> None:
    from bench_analysis_mcp import workspace

    files = {"dir/β.bin": 1, "dir/a.bin": 1, "z.bin": 1, "newer.bin": 2}
    (tmp_path / "dir").mkdir()
    for name, seconds in files.items():
        path = tmp_path / name
        path.write_bytes(name.encode("utf-8"))
        os.utime(path, (seconds, seconds))
    invalid = os.fsencode(tmp_path) + b"/unaddressable-\xff.bin"
    fd = os.open(invalid, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    os.close(fd)
    result = workspace.list_workspace_files(tmp_path, glob="*.bin", limit=3)
    assert [item["rel_path"] for item in result["files"]] == ["newer.bin", "dir/a.bin", "dir/β.bin"]
    assert result["has_more"] and not result["scan_truncated"]
    selected = workspace.list_workspace_files(tmp_path, glob="dir/*")
    assert [item["rel_path"] for item in selected["files"]] == ["dir/a.bin", "dir/β.bin"]
    assert not selected["has_more"]
    complete = workspace.list_workspace_files(tmp_path)
    assert {item["rel_path"] for item in complete["files"]} == set(files)


def test_workspace_rejects_writerless_fifo_without_blocking(tmp_path: Path) -> None:
    os.mkfifo(tmp_path / "pipe.bin")
    code = (
        "from pathlib import Path\n"
        "from sys import argv\n"
        "from bench_analysis_mcp.triage import read_binary_slice\n"
        "from bench_analysis_mcp.errors import WorkspaceViolation\n"
        "try:\n"
        "    read_binary_slice(Path(argv[1]), 'pipe.bin')\n"
        "except WorkspaceViolation:\n"
        "    pass\n"
        "else:\n"
        "    raise AssertionError('FIFO accepted')\n"
    )
    subprocess.run([sys.executable, "-c", code, str(tmp_path)], timeout=3, check=True)


@pytest.mark.parametrize("replacement", [b"012345", b"01", b"STA"])
def test_binary_slice_rejects_mutated_artifacts(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, replacement: bytes
) -> None:
    path = tmp_path / "image.bin"
    path.write_bytes(b"012")
    before = path.stat()
    path.write_bytes(replacement)
    os.utime(path, ns=(before.st_atime_ns, before.st_mtime_ns))
    monkeypatch.setattr(triage, "open_workspace_fd_ro", lambda *_: (os.open(path, os.O_RDONLY), before, path.name))
    with pytest.raises(WorkspaceViolation, match="image.bin.*changed while being read"):
        triage.read_binary_slice(tmp_path, path.name, offset=2)


def test_binary_slice_formats_rows_after_short_positional_reads(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "image.bin"
    body = b"abcde\x00\xffhijklmnopqrs"
    path.write_bytes(b"pre" + body)
    pread = os.pread
    monkeypatch.setattr(triage.os, "pread", lambda fd, size, offset: pread(fd, min(size, 7), offset))

    result = triage.read_binary_slice(tmp_path, path.name, offset=3)
    assert result["length"] == len(body)
    assert result["slice_sha256"] == hashlib.sha256(body).hexdigest()
    assert result["raw_hex"] == body.hex(" ").upper()
    assert result["hex_dump"].splitlines() == [
        f"00000003  {body[:16].hex(' ')}  |abcde..hijklmnop|",
        f"00000013  {body[16:].hex(' '):<47}  |qrs|",
    ]
    empty = triage.read_binary_slice(tmp_path, path.name, offset=1 << 100)
    assert empty["length"] == 0
    assert empty["hex_dump"] == ""


def test_triage_headers_entropy_strings_and_slice_on_synthetic_firmware(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    ws.mkdir(mode=0o700)
    fw = _build_synthetic_firmware()
    (ws / "firmware.bin").write_bytes(fw)

    # 1. inspect_binary_headers
    hdr = triage.inspect_binary_headers(ws, "firmware.bin", run_binwalk=True)
    assert hdr["size_bytes"] == len(fw)
    kinds = {s["kind"] for s in hdr["signatures"]}
    assert "gzip" in kinds
    gz_hit = next(s for s in hdr["signatures"] if s["kind"] == "gzip")
    assert gz_hit["offset"] == 0x4000

    # 2. scan_entropy
    ent = triage.scan_entropy(ws, "firmware.bin", window_size=4096, step=4096)
    assert ent["size_bytes"] == len(fw)
    classes = [r["classification"] for r in ent["regions"]]
    assert "empty_or_padding" in classes
    assert "plaintext_or_code" in classes
    assert "high_entropy_encrypted_or_compressed" in classes
    # First region 0x0..0x2000 must be empty_or_padding
    assert ent["regions"][0]["classification"] == "empty_or_padding"
    assert ent["regions"][0]["start"] == 0
    assert ent["regions"][0]["end"] == 8192
    # Last region must be high entropy (~7.9+ bits/byte)
    assert ent["regions"][-1]["classification"] == "high_entropy_encrypted_or_compressed"
    assert ent["regions"][-1]["avg_entropy"] > 7.5

    # 3. extract_binary_strings (ASCII + UTF-16LE + filter + pagination)
    s_all = triage.extract_binary_strings(ws, "firmware.bin", min_len=6, encoding="ascii_and_utf16le")
    texts = {item["text"]: item["encoding"] for item in s_all["strings"]}
    assert texts.get("BENCH_FIRMWARE_V1.2.3") == "ascii"
    assert texts.get("WIDE_UART_TOKEN_42") == "utf16le"

    s_filt = triage.extract_binary_strings(
        ws, "firmware.bin", min_len=6, encoding="utf16le", filter_substring="uart_token"
    )
    assert len(s_filt["strings"]) == 1
    assert s_filt["strings"][0]["text"] == "WIDE_UART_TOKEN_42"

    # 4. read_binary_slice
    sl = triage.read_binary_slice(ws, "firmware.bin", offset=0x2000, length=21)
    assert sl["length"] == 21
    assert sl["ascii_preview"] == "BENCH_FIRMWARE_V1.2.3"
    assert len(sl["slice_sha256"]) == 64

    with pytest.raises(ToolInputError):
        triage.read_binary_slice(ws, "firmware.bin", offset=0, length=5000)


def test_cortex_m_vector_table_heuristic(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    ws.mkdir(mode=0o700)
    # SP=0x20010000, Reset=0x08000101, NMI=0x08000121, HardFault=0x08000141, ...
    vec = struct.pack(
        "<8I",
        0x20010000,
        0x08000101,
        0x08000121,
        0x08000141,
        0x08000161,
        0x08000181,
        0x080001A1,
        0,
    )
    (ws / "mcu.bin").write_bytes(vec + b"\xff" * 256)
    hdr = triage.inspect_binary_headers(ws, "mcu.bin", run_binwalk=False)
    cm = [s for s in hdr["signatures"] if s["kind"] == "cortex_m_vector_table"]
    assert len(cm) == 1
    assert cm[0]["suggested_language_id"] == "ARM:LE:32:Cortex"
    assert cm[0]["initial_sp"] == "0x20010000"


async def test_stdio_mcp_registers_all_analysis_tools(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    ws.mkdir(mode=0o700)
    (ws / "sample.bin").write_bytes(b"HELLO_ANALYSIS_MCP_WORLD\x00" * 16)

    params = StdioServerParameters(
        command=sys.executable,
        args=["-m", "bench_analysis_mcp", "--workspace", str(ws)],
    )
    async with stdio_client(params) as (read, write):
        async with ClientSession(read, write) as session:
            await session.initialize()
            tools = await session.list_tools()
            names = {t.name for t in tools.tools}
            assert names == {
                "list_workspace_files",
                "read_workspace_text",
                "inspect_binary_headers",
                "scan_entropy",
                "extract_binary_strings",
                "read_binary_slice",
                "unpack_firmware_signatures",
                "diff_workspace_binaries",
                "diff_can_logs",
                "reconstruct_binary_dump",
                "re_list_languages",
                "re_open_binary",
                "re_list_functions",
                "re_get_xrefs",
                "re_decompile_function",
                "re_disassemble_function",
                "re_get_strings_xrefs",
                "re_annotate_function",
                "re_label_address",
                "re_define_struct",
                "re_retype_function",
                "re_define_function",
                "re_read_memory",
                "re_search_bytes",
                "re_analyze_range",
                "run_analysis_python",
            }
            contracts = {tool.name: tool.inputSchema for tool in tools.tools}
            assert contracts["read_binary_slice"]["additionalProperties"] is False
            structure = contracts["re_define_struct"]
            fields = structure["properties"]["fields"]
            assert fields["minItems"] == 1 and fields["maxItems"] == 256
            field = structure["$defs"][fields["items"]["$ref"].rsplit("/", 1)[-1]]
            assert field["required"] == ["name", "type"] and field["additionalProperties"] is False
            listed = await session.call_tool("list_workspace_files", {"glob": "*.bin"})
            assert not listed.isError
            assert [f["rel_path"] for f in listed.structuredContent["files"]] == ["sample.bin"]
            txt = await session.call_tool("read_workspace_text", {"path": "sample.bin", "offset": 0, "max_bytes": 24})
            assert not txt.isError
            assert txt.structuredContent["text"] == "HELLO_ANALYSIS_MCP_WORLD"
            assert txt.structuredContent["has_more"] is True
            next_text = await session.call_tool("read_workspace_text", {
                "path": "sample.bin", "offset": txt.structuredContent["next_offset"], "max_bytes": 6,
                "revision": txt.structuredContent["revision"],
            })
            assert not next_text.isError
            assert next_text.structuredContent["text"] == "\x00HELLO"
            assert next_text.structuredContent["revision"] == txt.structuredContent["revision"]
            stale = await session.call_tool("read_workspace_text", {
                "path": "sample.bin", "offset": txt.structuredContent["next_offset"], "revision": "0" * 64,
            })
            assert stale.isError and stale.content[0].text.startswith("workspace_violation: ")
            assert "changed between text pages" in stale.content[0].text
            res = await session.call_tool("read_binary_slice", {"path": "sample.bin", "offset": 0, "length": 24})
            assert not res.isError
            assert "HELLO_ANALYSIS_MCP_WORLD" in res.content[0].text
            compared = await session.call_tool(
                "diff_workspace_binaries", {"path_a": "sample.bin", "path_b": "sample.bin"},
            )
            assert not compared.isError
            assert compared.structuredContent["exact_same_bytes"] is True
            sample_sha256 = hashlib.sha256((ws / "sample.bin").read_bytes()).hexdigest()
            assert compared.structuredContent["sha256_a"] == sample_sha256
            page = await session.call_tool("extract_binary_strings", {"path": "sample.bin", "offset": 15, "limit": 1})
            assert not page.isError
            assert page.structuredContent["strings"][0]["offset"] == 15 * len(b"HELLO_ANALYSIS_MCP_WORLD\x00")
            assert page.structuredContent["has_more"] is False
            # Optional strings that happen to contain valid JSON must stay literal.
            literal = await session.call_tool("extract_binary_strings", {
                "path": "sample.bin", "filter_substring": "null",
            })
            assert not literal.isError and literal.structuredContent["strings"] == []
            invalid = await session.call_tool(
                "extract_binary_strings", {"path": "sample.bin", "filter_substring": "A" * 4097}
            )
            assert invalid.isError and invalid.content[0].text.startswith("tool_input_error: ")
            assert "4096" in invalid.content[0].text and "A" * 32 not in invalid.content[0].text
            entropy = await session.call_tool(
                "scan_entropy", {"path": "sample.bin", "window_size": 64, "step": 128, "max_windows": 3}
            )
            assert not entropy.isError
            result = entropy.structuredContent
            assert result["windows_sampled"] == 3
            assert result["windows"][-1]["offset"] + result["windows"][-1]["length"] == result["size_bytes"]
            headers = await session.call_tool("inspect_binary_headers", {"path": "sample.bin", "run_binwalk": False})
            assert not headers.isError
            assert headers.structuredContent["sha256"] == sample_sha256
            assert headers.structuredContent["binwalk_output"] is None


async def test_stdio_analysis_rejects_coercion_and_reports_validation_without_input(tmp_path: Path) -> None:
    (tmp_path / "image").write_bytes(b"abcdef")
    hidden_value = "private argument text"
    pid = "0" * 64 + "_" + "0" * 64
    struct = {"program_id": pid, "name": "Example"}
    retype = {"program_id": pid, "address_or_name": "read_value"}
    cases = (
        ("read_binary_slice", {"path": "image", "length": "2"}, "length"),
        ("read_binary_slice", {"path": "image", "length": 2.0}, "length"),
        ("list_workspace_files", {"include_cache": "false"}, "include_cache"),
        ("list_workspace_files", {"limti": 1}, "Unexpected argument"),
        ("list_workspace_files", {f"{hidden_value}_{i}": i for i in range(9)}, "9 validation errors"),
        ("run_analysis_python", {"code": "pass", "input_files": '["image"]'}, "input_files"),
        ("run_analysis_python", {"code": "pass", "timeout_sec": True}, "timeout_sec"),
        ("run_analysis_python", {"timeout_sec": {}, hidden_value: hidden_value}, "code"),
        ("re_define_struct", {**struct, "fields": []}, "fields"),
        ("re_define_struct", {**struct, "fields": [{"name": "a"}]}, "fields"),
        ("re_define_struct", {**struct, "fields": [{"name": "a", "type": "int", "offset": "0"}]}, "fields"),
        ("re_define_struct", {**struct, "fields": [{"name": "a", "type": "int", "offest": 0}]}, "Unexpected"),
        ("re_define_struct", {**struct, "fields": [{"name": "a", "type": "int"}] * 257}, "256"),
        ("re_retype_function", {**retype, "parameters": [{"name": True, "type": "int"}]}, "parameters"),
        ("re_retype_function", {**retype, "parameters": [{"name": "a", "type": "int"}] * 33}, "32"),
        ("re_retype_function", {**retype, "local_renames": {hidden_value: []}}, "local_renames"),
        ("re_retype_function", {**retype, "local_renames": {f"var_{i}": f"arg_{i}" for i in range(33)}}, "32"),
        ("not_a_tool", {}, "Unknown analysis tool"),
    )
    params = StdioServerParameters(
        command=sys.executable, args=["-m", "bench_analysis_mcp", "--workspace", str(tmp_path)],
    )
    async with stdio_client(params) as (read, write), ClientSession(read, write) as session:
        await session.initialize()
        for name, arguments, expected in cases:
            response = await session.call_tool(name, arguments)
            assert response.isError, name
            text = response.content[0].text
            assert text.startswith("tool_input_error: ") and expected in text, (name, text)
            assert hidden_value not in text and "input_value" not in text
        result = await session.call_tool("read_binary_slice", {"path": "image", "length": 2})
        assert not result.isError and result.structuredContent["raw_hex"] == "61 62"


def test_entropy_overlapping_windows_no_double_count_and_empty_file_schema(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    ws.mkdir(mode=0o700)
    (ws / "empty.bin").write_bytes(b"")
    empty_res = triage.scan_entropy(ws, "empty.bin")
    assert empty_res["windows_sampled"] == 0
    assert empty_res["overall_entropy"] == 0.0

    # Construct a 16 KiB image with skewed distribution across halves:
    # overlapping sliding windows (step=1024 < window_size=4096) must compute the EXACT
    # same overall_entropy as non-overlapping windows (step=4096).
    data = (b"\x00" * 8192) + bytes(range(256)) * 32
    (ws / "skew.bin").write_bytes(data)
    non_overlap = triage.scan_entropy(ws, "skew.bin", window_size=4096, step=4096)
    overlap = triage.scan_entropy(ws, "skew.bin", window_size=4096, step=1024)
    assert overlap["overall_entropy"] == non_overlap["overall_entropy"]
    assert overlap["overall_entropy"] == shannon_entropy(data)

    # max_windows=1 must return at most 1 window (never 2)
    single_win = triage.scan_entropy(ws, "skew.bin", window_size=4096, step=4096, max_windows=1)
    assert single_win["windows_sampled"] == 1
    assert len(single_win["windows"]) == 1


def test_entropy_budget_includes_tail_without_joining_unsampled_gaps(tmp_path: Path) -> None:
    # The nominal grid already fills all three slots but leaves three bytes at EOF.
    data = bytearray(b"\xff" * 323)
    expected_starts = [0, 130, 259]
    for value, start in enumerate(expected_starts):
        data[start : start + 64] = bytes([value]) * 64
    (tmp_path / "gapped.bin").write_bytes(data)

    result = triage.scan_entropy(tmp_path, "gapped.bin", window_size=64, step=128, max_windows=3)
    assert [w["offset"] for w in result["windows"]] == expected_starts
    assert [(r["start"], r["end"], r["classification"]) for r in result["regions"]] == [
        (start, start + 64, "empty_or_padding") for start in expected_starts
    ]
    assert result["overall_entropy"] == round(math.log2(3), 4)


@pytest.mark.parametrize("step", [64, 113, 130, 192, 256, 350])
def test_entropy_windows_match_individual_slices_through_wraparound(tmp_path: Path, step: int) -> None:
    data = (bytes(range(256)) * 7 + b"\x00" * 729 + bytes(range(17)) * 31)[3:]
    (tmp_path / "mix.bin").write_bytes(data)
    width = 256
    last = len(data) - width
    offsets = [*range(0, last, step), last]
    slices = [data[off : off + width] for off in offsets]
    covered = {i for off in offsets for i in range(off, off + width)}

    def reference(chunk: bytes) -> float:
        p = [chunk.count(b) / len(chunk) for b in set(chunk)]
        return round(-sum(x * math.log2(x) for x in p), 4)

    result = triage.scan_entropy(tmp_path, "mix.bin", window_size=width, step=step)
    assert [w["offset"] for w in result["windows"]] == offsets
    assert [w["entropy"] for w in result["windows"]] == [reference(chunk) for chunk in slices]
    assert result["overall_entropy"] == reference(bytes(data[i] for i in covered))


def test_entropy_rejects_a_file_shortened_across_the_ring_boundary(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "shrinking.bin"
    path.write_bytes(b"\x00" * 1024)
    before = path.stat()
    path.write_bytes(b"\x00\xff" * 265)
    with path.open("rb") as fh:
        monkeypatch.setattr(triage, "open_workspace_ro", lambda *_: nullcontext((fh, before, path.name)))
        with pytest.raises(WorkspaceViolation, match="shrinking.bin.*changed while being read"):
            triage.scan_entropy(tmp_path, path.name, window_size=256, step=192)


def test_entropy_reads_full_windows_after_partial_readinto(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    path = tmp_path / "partial.bin"
    path.write_bytes(b"\x00\xff" * 512)

    class PartialFile(io.BufferedReader):
        def readinto(self, target: memoryview) -> int:
            return super().readinto(target[:37])

    with PartialFile(io.FileIO(path)) as fh:
        monkeypatch.setattr(triage, "open_workspace_ro", lambda *_: nullcontext((fh, path.stat(), path.name)))
        result = triage.scan_entropy(tmp_path, path.name, window_size=256, step=192)
    assert [(window["offset"], window["length"], window["entropy"]) for window in result["windows"]] == [
        (off, 256, 1.0) for off in range(0, 769, 192)
    ]
    assert result["overall_entropy"] == 1.0


def test_entropy_rejects_in_place_rewrites_with_restored_mtime(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "rewritten.bin"
    path.write_bytes(b"\x00\xff" * 128)
    before = path.stat()
    path.write_bytes(bytes(range(256)))
    os.utime(path, ns=(before.st_atime_ns, before.st_mtime_ns))
    with path.open("rb") as fh:
        monkeypatch.setattr(triage, "open_workspace_ro", lambda *_: nullcontext((fh, before, path.name)))
        with pytest.raises(WorkspaceViolation, match="rewritten.bin.*changed while being read"):
            triage.scan_entropy(tmp_path, path.name, window_size=64)


def test_entropy_small_file_reports_its_effective_width(tmp_path: Path) -> None:
    (tmp_path / "short.bin").write_bytes(b"\xaa\xbb")
    result = triage.scan_entropy(tmp_path, "short.bin")
    assert result["window_size"] == 2
    assert result["windows"] == [
        {"offset": 0, "offset_hex": "0x0", "length": 2, "entropy": 1.0, "classification": "plaintext_or_code"},
    ]


def test_extract_strings_long_boundary_straddle_and_non_ascii_filter(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    ws.mkdir(mode=0o700)
    # Place a 1024-byte ASCII string right across the 256 KiB chunk boundary (262144)
    long_ascii = b"BOUNDARY_START_" + (b"X" * 1000) + b"_BOUNDARY_END"
    ascii_off = (256 * 1024) - 400
    # Place a 600-char UTF-16LE string across the second 256 KiB chunk boundary (524288)
    long_utf16_text = "WIDE_BOUNDARY_" + ("W" * 580) + "_END"
    long_utf16 = long_utf16_text.encode("utf-16-le")
    utf16_off = (512 * 1024) - 500

    buf = bytearray(600 * 1024)
    buf[ascii_off : ascii_off + len(long_ascii)] = long_ascii
    buf[utf16_off : utf16_off + len(long_utf16)] = long_utf16
    (ws / "chunked.bin").write_bytes(bytes(buf))

    res = triage.extract_binary_strings(ws, "chunked.bin", min_len=8, encoding="ascii_and_utf16le")
    by_off = {(s["offset"], s["encoding"]): s for s in res["strings"]}
    assert (ascii_off, "ascii") in by_off
    assert by_off[(ascii_off, "ascii")]["length"] == len(long_ascii)
    assert by_off[(ascii_off, "ascii")]["text"].startswith("BOUNDARY_START_")

    assert (utf16_off, "utf16le") in by_off
    assert by_off[(utf16_off, "utf16le")]["length"] == len(long_utf16_text)
    assert by_off[(utf16_off, "utf16le")]["text"].startswith("WIDE_BOUNDARY_")

    # Non-ASCII filter short-circuits cleanly without error
    non_ascii = triage.extract_binary_strings(ws, "chunked.bin", filter_substring="über_secret")
    assert non_ascii["strings"] == []
    assert non_ascii["returned"] == 0


async def test_ghidra_client_large_line_and_stderr_drain_and_base_address_validation(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    ws.mkdir(mode=0o700)
    (ws / "fw.bin").write_bytes(b"\x00" * 64)

    client = GhidraWorkerClient(workspace=ws)

    # Invalid base_address rejected upfront before spawning JVM
    with pytest.raises(ToolInputError, match="invalid base_address"):
        await client.open_binary("fw.bin", base_address="not-a-hex-address")

    # Normalized base_address produces deterministic program_id regardless of prefix/case
    k1 = _known_image(client, "fw.bin", language_id="ARM:LE:32:Cortex", base_address="0X08000000")
    k2 = _known_image(client, "fw.bin", language_id="ARM:LE:32:Cortex", base_address="8000000")
    assert k1.program_id == k2.program_id
    assert k1.base_address == "0x8000000"

    # Spawn a mock JSON-lines worker that writes >128 KiB to stderr (exceeding 64 KiB pipe)
    # and returns a >128 KiB JSON line on stdout (exceeding asyncio's default 64 KiB StreamReader limit).
    mock_worker = (
        "import json, sys\n"
        "for line in sys.stdin:\n"
        "    req = json.loads(line)\n"
        "    sys.stderr.write('L' * (512 * 1024) + '\\n')\n"
        "    for i in range(400):\n"
        "        sys.stderr.write(f'INFO Ghidra log burst line {i}: ' + ('L' * 350) + '\\n')\n"
        "    sys.stderr.flush()\n"
        "    big = 'A' * 150000\n"
        "    sys.stdout.write(json.dumps({'id': req['id'], 'ok': True, 'result': {'c_code': big}}) + '\\n')\n"
        "    sys.stdout.flush()\n"
    )
    proc = await asyncio.create_subprocess_exec(
        sys.executable,
        "-u",
        "-c",
        mock_worker,
        stdin=asyncio.subprocess.PIPE,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
        limit=256 * 1024,
    )
    client._proc = proc
    client._start_stderr_drain(proc)
    try:
        async with client._lock:
            res = await client._send_locked("decompile_function", {}, timeout_sec=10.0)
        assert len(res["c_code"]) == 150_000
        assert len(client._stderr_tail) > 0
    finally:
        await client.shutdown()


async def test_ghidra_worker_json_line_limits_and_connection_recovery(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(ghidra_protocol, "MAX_REQUEST_BYTES", 512)
    monkeypatch.setattr(ghidra_protocol, "MAX_RESPONSE_BYTES", 256)
    client = GhidraWorkerClient(workspace=tmp_path)
    script = """
import weakref

from bench_analysis_mcp import ghidra_protocol, ghidra_worker
ghidra_protocol.MAX_RESPONSE_BYTES = 256
class Payload(dict):
    pass

previous = None
def echo(self, params):
    global previous
    assert previous is None or previous() is None, "previous reply retained across requests"
    query = params["query"]
    result = Payload(query=float("inf") if query == "invalid-result" else query)
    previous = weakref.ref(result)
    return result
ghidra_worker._WorkerState.op_list_languages = echo
ghidra_worker.main()
"""
    proc = await asyncio.create_subprocess_exec(
        sys.executable,
        "-c",
        script,
        stdin=asyncio.subprocess.PIPE,
        stdout=asyncio.subprocess.PIPE,
        limit=256,
    )
    client._proc = proc
    try:
        async with asyncio.timeout(5):
            with pytest.raises(ToolInputError, match="Ghidra request exceeds 512 bytes"):
                await client.list_languages("a" * 512)
            room = 256 - len(b'{"id":1,"ok":true,"result":{"query":""}}')
            boundary = "é" * (room // 2) + "a" * (room % 2)
            assert (await client.list_languages(boundary))["query"] == boundary
            with pytest.raises(GhidraError, match="Ghidra response exceeds 256 bytes; narrow the query"):
                await client.list_languages("é" * 150)
            with pytest.raises(GhidraError, match="invalid JSON response"):
                await client.list_languages("invalid-result")
            query = "CORTEX\n日本語\udc80"
            assert (await client.list_languages(query))["query"] == query
            assert proc.returncode is None
            assert proc.stdin is not None and proc.stdout is not None
            proc.stdin.write(b'{"id":5,"op":"list_languages","params":{"query":"unterminated"}}')
            await proc.stdin.drain()
            proc.stdin.close()
            assert (await proc.stdout.read()) == b""
    finally:
        await client.shutdown()

@pytest.mark.parametrize("frame", [b" " * 130, b'{"id":false,"op":"list_languages","params":{}}\n'])
async def test_ghidra_worker_closes_promptly_if_frame_cannot_be_correlated(frame: bytes) -> None:
    script = """
from bench_analysis_mcp import ghidra_worker
ghidra_worker.MAX_REQUEST_BYTES = 128
ghidra_worker.main()
"""
    proc = await asyncio.create_subprocess_exec(
        sys.executable, "-c", script, stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE,
    )
    try:
        assert proc.stdin is not None and proc.stdout is not None
        proc.stdin.write(frame)
        await proc.stdin.drain()
        async with asyncio.timeout(3):
            assert await proc.stdout.read() == b""
            assert await proc.wait() == 0
    finally:
        if proc.returncode is None:
            proc.kill()
            await proc.wait()


@pytest.mark.parametrize("fatal_result", ["native", "native_wrapped", "oversized"])
async def test_ghidra_retires_only_on_typed_fatal_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, fatal_result: str,
) -> None:
    if fatal_result in ("native", "native_wrapped"):
        import jpype

        try:
            jpype.getDefaultJVMPath()
        except jpype.JVMNotFoundException:
            pytest.skip("JVM unavailable")
    monkeypatch.setattr(ghidra_protocol, "MAX_RESPONSE_BYTES", 256)
    client = GhidraWorkerClient(workspace=tmp_path)
    script = """
import sys

from bench_analysis_mcp import ghidra_protocol, ghidra_worker
from bench_analysis_mcp.errors import ToolInputError

ghidra_protocol.MAX_RESPONSE_BYTES = 256

def handle(self, params):
    query = params["query"]
    if query == "typed-error":
        raise ToolInputError("ordinary input error")
    if query == "mention":
        raise ValueError("invalid name 'java.lang.OutOfMemoryError'")
    if query == "native":
        import jpype

        jpype.startJVM("-Xmx64m")
        raise jpype.JClass("java.lang.OutOfMemoryError")("fixture VM failure")
    if query == "native_wrapped":
        import jpype

        jpype.startJVM("-Xmx64m")
        cause = jpype.JClass("java.lang.OutOfMemoryError")("fixture wrapped VM failure")
        raise jpype.JClass("java.lang.RuntimeException")("outer wrapper", cause)
    if query == "oversized":
        try:
            raise MemoryError("fixture memory failure")
        except MemoryError:
            raise RuntimeError("x" * 1024) from None
    return {"query": query}

ghidra_worker._WorkerState.op_list_languages = handle
# Hold the process open during shutdown so only the client's explicit retirement can reap it.
ghidra_worker._WorkerState.close_all = lambda self: sys.stdin.buffer.read()
ghidra_worker.main()
"""
    proc = await asyncio.create_subprocess_exec(
        sys.executable, "-c", script, stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE,
        start_new_session=True, limit=256,
    )
    client._proc = proc
    try:
        async with asyncio.timeout(5):
            with pytest.raises(ToolInputError, match="ordinary input error"):
                await client.list_languages("typed-error")
            with pytest.raises(ToolInputError, match="invalid name 'java.lang.OutOfMemoryError'"):
                await client.list_languages("mention")
            assert (await client.list_languages("next"))["query"] == "next"
            expected = (
                "fixture VM failure" if fatal_result == "native"
                else "outer wrapper" if fatal_result == "native_wrapped"
                else "Ghidra response exceeds 256 bytes"
            )
            with pytest.raises(GhidraError, match=expected):
                await client.list_languages(fatal_result)
            assert proc.returncode == -signal.SIGKILL
            assert not client.running
    finally:
        await client.shutdown()


async def test_ghidra_rejects_oversized_request_before_starting_worker(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(ghidra_protocol, "MAX_REQUEST_BYTES", 256)
    client = GhidraWorkerClient(workspace=tmp_path)
    try:
        with pytest.raises(ToolInputError, match="Ghidra request exceeds 256 bytes"):
            await client.list_languages("日本語" * 60)
        assert not client.running
    finally:
        await client.shutdown()


@pytest.mark.parametrize(
    "reply",
    [
        b'{"id":2,"ok":true,"result":{"name":"wrong"}}\n',
        b'{"id":1,"ok":true,"result":{}}',
        b"\xff\n",
        b"[]\n",
        b'{"id":1,"ok":true,"result":{"a":1,"a":2}}\n',
        b'{"id":1,"ok":true,"result":{"number":1e999}}\n',
        b'{"id":1,"ok":false,"error_code":"ghidra_error","error":[]}\n',
        b'{"id":1,"ok":false,"error_code":"ghidra_error","error":"fatal","worker_exiting":1}\n',
        b'{"id":1,"ok":false,"error_code":"tool_input_error","error":"fatal","worker_exiting":true}\n',
        b'{"id":1,"ok":true,"result":{},"worker_exiting":true}\n',
        b'{"id":1,"ok":true,"result":{},"error":"contradictory"}\n',
        b'{"id":1,"ok":true,"result":{"too_deep":' + b"[" * 65 + b"0" + b"]" * 65 + b"}}\n",
    ],
)
async def test_ghidra_client_discards_invalid_response_and_worker(tmp_path: Path, reply: bytes) -> None:
    client = GhidraWorkerClient(workspace=tmp_path)
    client._proc = await asyncio.create_subprocess_exec(
        sys.executable,
        "-c",
        "import os, sys; sys.stdin.readline(); "
        f"sys.stdout.buffer.write({reply!r}); sys.stdout.flush(); os.close(1); sys.stdin.read()",
        stdin=asyncio.subprocess.PIPE,
        stdout=asyncio.subprocess.PIPE,
    )
    try:
        with pytest.raises(GhidraError, match="Invalid response"):
            await client.list_languages()
        assert not client.running
    finally:
        await client.shutdown()


async def test_ghidra_client_cancellation_stops_worker_with_unread_reply(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    client = GhidraWorkerClient(workspace=tmp_path)
    proc = await asyncio.create_subprocess_exec(
        sys.executable,
        "-c",
        "import sys; sys.stdin.readline(); print('received', file=sys.stderr, flush=True); sys.stdin.read()",
        stdin=asyncio.subprocess.PIPE,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
        start_new_session=True,
    )
    client._proc = proc
    retiring = asyncio.Event()
    release = asyncio.Event()
    wait_for_worker = client._wait_for_worker

    async def pause_retirement(worker: asyncio.subprocess.Process) -> None:
        retiring.set()
        await release.wait()
        await wait_for_worker(worker)

    monkeypatch.setattr(client, "_wait_for_worker", pause_retirement)
    request = asyncio.create_task(client.list_languages())
    try:
        assert proc.stderr is not None
        assert await asyncio.wait_for(proc.stderr.readline(), timeout=3) == b"received\n"
        request.cancel()
        await asyncio.wait_for(retiring.wait(), timeout=3)
        request.cancel()
        await asyncio.sleep(0)
        assert not request.done()
        release.set()
        with pytest.raises(asyncio.CancelledError):
            await request
        assert proc.returncode is not None
        assert not client.running
    finally:
        release.set()
        if not request.done():
            request.cancel()
            await asyncio.gather(request, return_exceptions=True)
        await client.shutdown()


@pytest.mark.parametrize("level_cancellation", [False, True], ids=["asyncio", "anyio"])
async def test_ghidra_cancelled_startup_reaps_first_worker_before_restart(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, level_cancellation: bool,
) -> None:
    client = GhidraWorkerClient(workspace=tmp_path)
    original_spawn = asyncio.create_subprocess_exec
    started, release = asyncio.Event(), asyncio.Event()
    workers: list[asyncio.subprocess.Process] = []
    scope = CancelScope()
    echo = (
        "import json, sys\n"
        "for line in sys.stdin:\n"
        "    request = json.loads(line)\n"
        "    print(json.dumps(dict(id=request['id'], ok=True, result=request['params'])), flush=True)\n"
    )

    async def spawn(*cmd, **kwargs):
        if workers:
            assert workers[-1].returncode is not None
        worker = await original_spawn(sys.executable, "-c", echo, **kwargs)
        workers.append(worker)
        if len(workers) == 1:
            started.set()
            await release.wait()
        return worker

    async def initial_request() -> None:
        with scope:
            await client.list_languages("cancelled")
            pytest.fail("cancelled startup returned a reply")

    monkeypatch.setattr(ghidra_client, "discover_ghidra_dir", lambda _: tmp_path)
    monkeypatch.setattr(asyncio, "create_subprocess_exec", spawn)
    request = asyncio.create_task(initial_request())
    try:
        async with asyncio.timeout(3):
            await started.wait()
            if level_cancellation:
                scope.cancel()
            else:
                request.cancel()
            await asyncio.sleep(0)
            release.set()
            if level_cancellation:
                await request
                assert scope.cancelled_caught
            else:
                with pytest.raises(asyncio.CancelledError):
                    await request
            assert workers[0].returncode is not None
            assert (await client.list_languages("fresh"))["query"] == "fresh"
            assert len(workers) == 2
    finally:
        release.set()
        if not request.done():
            request.cancel()
            await asyncio.gather(request, return_exceptions=True)
        await client.shutdown()
        for worker in workers:
            if worker.returncode is None:
                worker.kill()
                await worker.communicate()


async def test_ghidra_precancelled_warm_request_does_not_dispatch(tmp_path: Path) -> None:
    client = GhidraWorkerClient(workspace=tmp_path)
    proc = await asyncio.create_subprocess_exec(
        sys.executable,
        "-c",
        "import sys; print(sum(1 for _ in sys.stdin))",
        stdin=asyncio.subprocess.PIPE,
        stdout=asyncio.subprocess.PIPE,
        start_new_session=True,
    )
    client._proc = proc
    try:
        with CancelScope() as scope:
            scope.cancel()
            await client.list_languages()
        assert scope.cancelled_caught
        assert client.running
        assert proc.stdin is not None and proc.stdout is not None
        proc.stdin.close()
        async with asyncio.timeout(3):
            assert await proc.stdout.readline() == b"0\n"
    finally:
        await client.shutdown()


async def test_ghidra_request_deadline_includes_writing_to_stdin(tmp_path: Path) -> None:
    client = GhidraWorkerClient(workspace=tmp_path)
    client._proc = await asyncio.create_subprocess_exec(
        sys.executable,
        "-c",
        "import time; time.sleep(10)",
        stdin=asyncio.subprocess.PIPE,
        stdout=asyncio.subprocess.PIPE,
    )
    try:
        with pytest.raises(GhidraError, match="timed out"):
            async with asyncio.timeout(3), client._lock:
                await client._send_locked("annotate_function", {"comment": "x" * (256 * 1024)}, timeout_sec=0.25)
        assert not client.running
    finally:
        await client.shutdown()


@pytest.mark.parametrize("cancelled", [False, True], ids=["normal", "cancelled-anyio-scope"])
async def test_ghidra_client_drains_stdout_during_shutdown(tmp_path: Path, cancelled: bool) -> None:
    client = GhidraWorkerClient(workspace=tmp_path)
    proc = await asyncio.create_subprocess_exec(
        sys.executable,
        "-c",
        "import sys; sys.stdin.read(); sys.stdout.buffer.write(b'x' * (512 * 1024))",
        stdin=asyncio.subprocess.PIPE,
        stdout=asyncio.subprocess.PIPE,
        limit=8192,
    )
    client._proc = proc
    try:
        async with asyncio.timeout(3):
            with CancelScope() as scope:
                if cancelled:
                    scope.cancel()
                await client.shutdown()
        assert proc.returncode == 0
        assert not client.running
    finally:
        if proc.returncode is None:
            proc.kill()
            await proc.communicate()


async def test_ghidra_client_cancelled_shutdown_reaps_worker(tmp_path: Path) -> None:
    client = GhidraWorkerClient(workspace=tmp_path)
    proc = await asyncio.create_subprocess_exec(
        sys.executable,
        "-c",
        "import sys, time; sys.stdin.read(); print('closing', file=sys.stderr, flush=True); time.sleep(30)",
        stdin=asyncio.subprocess.PIPE,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    client._proc = proc
    shutdown = asyncio.create_task(client.shutdown())
    try:
        assert proc.stderr is not None
        assert await asyncio.wait_for(proc.stderr.readline(), timeout=3) == b"closing\n"
        shutdown.cancel()
        with pytest.raises(asyncio.CancelledError):
            await shutdown
        assert proc.returncode is not None
        assert not client.running
    finally:
        if not shutdown.done():
            shutdown.cancel()
            await asyncio.gather(shutdown, return_exceptions=True)
        if proc.returncode is None:
            proc.kill()
            await proc.wait()


@pytest.mark.parametrize("cancelled", [False, True], ids=["graceful", "cancelled-while-queued"])
async def test_ghidra_shutdown_joins_active_request_and_rejects_queued_work(tmp_path: Path, cancelled: bool) -> None:
    client = GhidraWorkerClient(workspace=tmp_path)
    script = (
        "import json, os, sys\n"
        "req = json.loads(sys.stdin.readline())\n"
        "print('active', file=sys.stderr, flush=True)\n"
        "os.read(int(sys.argv[1]), 1)\n"
        "print(json.dumps(dict(id=req['id'], ok=True, result=req['params'])), flush=True)\n"
        "sys.stdin.read()\n"
    )
    gate_read, gate_write = os.pipe()
    with os.fdopen(gate_read, "rb") as gate, os.fdopen(gate_write, "wb", buffering=0) as release:
        proc = await asyncio.create_subprocess_exec(
            sys.executable, "-c", script, str(gate.fileno()), pass_fds=(gate.fileno(),), start_new_session=True,
            stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE,
        )
        client._proc = proc
        request = asyncio.create_task(client.list_languages("active"))
        tasks = [request]
        try:
            async with asyncio.timeout(3):
                assert proc.stderr is not None and await proc.stderr.readline() == b"active\n"
                shutdown = asyncio.create_task(client.shutdown())
                tasks.append(shutdown)
                await asyncio.sleep(0)
                if cancelled:
                    shutdown.cancel()
                    await asyncio.sleep(0)
                    shutdown.cancel()
                queued = asyncio.create_task(client.list_languages("queued"))
                tasks.append(queued)
                await asyncio.sleep(0)
                assert not shutdown.done()
                release.write(b"!")
                assert (await request)["query"] == "active"
                if cancelled:
                    with pytest.raises(asyncio.CancelledError):
                        await shutdown
                else:
                    await shutdown
                assert proc.returncode == (-signal.SIGKILL if cancelled else 0)
                with pytest.raises(GhidraError, match="client is shut down"):
                    await queued
        finally:
            release.close()
            for task in tasks:
                if not task.done():
                    task.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)
            await client.shutdown()


async def test_ghidra_staged_import_cannot_restart_a_closed_client(tmp_path: Path, monkeypatch) -> None:
    (tmp_path / "fw.bin").write_bytes(b"sample")
    client = GhidraWorkerClient(workspace=tmp_path)
    snapshot_ready, release = Event(), Event()
    snapshots = []
    snapshot = ghidra_client.snapshot_workspace_file

    def pause_snapshot(*args):
        result = snapshot(*args)
        snapshots.append(result[0])
        snapshot_ready.set()
        assert release.wait(3)
        return result

    monkeypatch.setattr(ghidra_client, "snapshot_workspace_file", pause_snapshot)
    opening = asyncio.create_task(client.open_binary("fw.bin"))
    try:
        async with asyncio.timeout(4):
            assert await asyncio.to_thread(snapshot_ready.wait, 3)
            await client.shutdown()
            release.set()
            with pytest.raises(GhidraError, match="client is shut down"):
                await opening
        assert not client.running
        assert not snapshots[0].exists()
        assert not (tmp_path / "analysis_cache").exists()
    finally:
        release.set()
        await asyncio.gather(opening, return_exceptions=True)
        await client.shutdown()


async def test_ghidra_query_unknown_program_does_not_start_worker(tmp_path: Path) -> None:
    client = GhidraWorkerClient(workspace=tmp_path)
    try:
        with pytest.raises(ToolInputError, match="unknown program_id"):
            await client.list_functions("0" * 64 + "_" + "0" * 64)
        assert not client.running
    finally:
        await client.shutdown()


def _known_image(
    client: GhidraWorkerClient, path: str, *, language_id: str | None = None, base_address: str | None = None
) -> ghidra_client._KnownProgram:
    lang, base = ghidra_client._normalize_open_options(language_id, base_address)
    source = file_sha256_ro(client.workspace, path)
    return ghidra_client._describe_program(client.workspace, source, lang, base)


def _write_known_program_metadata(known: ghidra_client._KnownProgram) -> Path:
    directory = Path(known.project_dir)
    directory.mkdir(parents=True, exist_ok=True)
    fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
    try:
        ghidra_cache.publish_project_metadata(
            fd, known.program_id, known.rel_path, known.language_id, known.base_address,
        )
    finally:
        os.close(fd)
    return directory / ghidra_cache.METADATA_FILENAME


def test_ghidra_metadata_reuses_unchanged_record_and_publishes_to_owned_directory(tmp_path: Path) -> None:
    (tmp_path / "image").write_bytes(b"input bytes")
    client = GhidraWorkerClient(workspace=tmp_path)
    known = _known_image(client, "image")
    meta = _write_known_program_metadata(known)
    original = meta.stat()
    _write_known_program_metadata(known)
    assert os.path.samestat(meta.stat(), original)

    directory = meta.parent
    fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
    try:
        moved = directory.rename(tmp_path / "original_project")
        directory.mkdir()
        ghidra_cache.publish_project_metadata(fd, known.program_id, "renamed", known.language_id, known.base_address)
        assert json.loads((moved / meta.name).read_bytes())["rel_path"] == "renamed"
        assert not meta.exists()
        with pytest.raises(GhidraError, match="metadata exceeds"):
            ghidra_cache.publish_project_metadata(fd, known.program_id, "x" * 32768, None, None)
        assert json.loads((moved / meta.name).read_bytes())["rel_path"] == "renamed"
    finally:
        os.close(fd)


@pytest.mark.parametrize("bad_metadata", [b"[]", b"\xff", b" " * 32769, b'{"program_id":"wrong","rel_path":"input"}'])
def test_ghidra_disk_cache_refuses_invalid_metadata(tmp_path: Path, bad_metadata: bytes) -> None:
    (tmp_path / "input").write_bytes(b"input bytes")
    client = GhidraWorkerClient(workspace=tmp_path)
    known = _known_image(client, "input")
    meta = _write_known_program_metadata(known)
    assert client._load_known_from_disk_cache(known.program_id) == known

    meta.write_bytes(bad_metadata)
    assert client._load_known_from_disk_cache(known.program_id) is None


def test_ghidra_disk_cache_refuses_valid_metadata_rewritten_after_open(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from bench_analysis_mcp import workspace

    (tmp_path / "input").write_bytes(b"input bytes")
    client = GhidraWorkerClient(workspace=tmp_path)
    known = _known_image(client, "input")
    meta = _write_known_program_metadata(known)
    os.utime(meta, (1, 1))
    with meta.open("rb") as fh:
        before = os.fstat(fh.fileno())
        meta.write_bytes(meta.read_bytes().replace(b'"input"', b'"other"'))
        monkeypatch.setattr(workspace, "open_workspace_ro", lambda *_, **__: nullcontext((fh, before, "meta.json")))
        assert client._load_known_from_disk_cache(known.program_id) is None


def test_ghidra_disk_cache_refuses_options_that_no_longer_match_the_project_id(tmp_path: Path) -> None:
    (tmp_path / "input").write_bytes(b"input bytes")
    client = GhidraWorkerClient(workspace=tmp_path)
    known = _known_image(client, "input")
    meta = _write_known_program_metadata(known)
    original = meta.read_bytes()
    meta.write_bytes(original.rstrip()[:-1] + b', "rel_path": "input"}')
    assert client._load_known_from_disk_cache(known.program_id) is None
    changed = json.loads(original)
    changed["base_address"] = "0x1000"
    meta.write_text(json.dumps(changed), encoding="utf-8")
    assert client._load_known_from_disk_cache(known.program_id) is None


def test_ghidra_disk_cache_refuses_symlinked_parent(tmp_path: Path) -> None:
    root = tmp_path / "ws"
    root.mkdir()
    (root / "image").write_bytes(b"input bytes")
    client = GhidraWorkerClient(workspace=root)
    known = _known_image(client, "image")
    _write_known_program_metadata(known)
    cache = root / "analysis_cache"
    moved = cache.rename(tmp_path / "moved_cache")
    cache.symlink_to(moved, target_is_directory=True)
    assert client._load_known_from_disk_cache(known.program_id) is None


@pytest.mark.parametrize("changed_size", [2, 4, 8])
def test_ghidra_import_rejects_a_source_changed_during_hashing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, changed_size: int
) -> None:
    from bench_analysis_mcp import workspace

    path = tmp_path / "image"
    path.write_bytes(b"1234")
    os.utime(path, (1, 1))
    before = path.stat()
    path.write_bytes(b"A" * changed_size)
    with path.open("rb") as fh:
        monkeypatch.setattr(workspace, "open_workspace_ro", lambda *_, **__: nullcontext((fh, before, path.name)))
        with pytest.raises(WorkspaceViolation, match="while being read"):
            workspace.file_sha256_ro(tmp_path, path.name)


async def test_ghidra_cold_import_rejects_replacement_between_fingerprint_and_snapshot(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "image"
    path.write_bytes(b"original")
    client = GhidraWorkerClient(workspace=tmp_path)
    (tmp_path / "analysis_cache" / "ghidra").mkdir(parents=True)

    def hash_then_replace(workspace, raw_path):
        prepared = file_sha256_ro(workspace, raw_path)
        path.rename(tmp_path / "original")
        path.write_bytes(b"replaced")
        return prepared

    monkeypatch.setattr(ghidra_client, "file_sha256_ro", hash_then_replace)
    with pytest.raises(WorkspaceViolation, match="changed before Ghidra import"):
        await client.open_binary(path.name)
    assert not client.running


def test_ghidra_cache_distinguishes_auto_selection_from_literal_language_id(tmp_path: Path) -> None:
    (tmp_path / "image").write_bytes(b"original")
    client = GhidraWorkerClient(workspace=tmp_path)
    automatic = _known_image(client, "image")
    named = _known_image(client, "image", language_id="auto")
    assert automatic.program_id != named.program_id
    assert automatic.project_dir != named.project_dir


def _uimage_header(payload: bytes, *, image_type: int = 2, declared_size: int | None = None) -> bytes:
    header = struct.pack(
        ">7I4B32s",
        0x27051956, 0, 12345, len(payload) if declared_size is None else declared_size,
        0x80008000, 0x80008000, zlib.crc32(payload), 5, 2, image_type, 0, b"bench-kernel",
    )
    return header[:4] + struct.pack(">I", zlib.crc32(header)) + header[8:]


def test_uimage_and_gzip_validation_and_long_string_filter(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    ws = tmp_path / "ws"
    ws.mkdir(mode=0o700)

    # Bogus gzip header with reserved FLG bit (0xE0) vs valid gzip stream
    bogus_gzip = b"\x1f\x8b\x08\xe0" + b"\x00" * 16
    valid_gzip = gzip.compress(b"Embedded gzip member", mtime=0)

    payload = (bogus_gzip + valid_gzip).ljust(512, b"\x00")
    valid_uimage = _uimage_header(payload)
    corrupt_header = valid_uimage[:-1] + b"!"
    prefix = corrupt_header + _uimage_header(b"", declared_size=4096)
    image = prefix + valid_uimage + payload
    (ws / "fw_hdr.bin").write_bytes(image)
    hdr = triage.inspect_binary_headers(ws, "fw_hdr.bin", run_binwalk=False)
    uimgs = [s for s in hdr["signatures"] if s["kind"] == "uimage"]
    assert [(hit["offset"], hit["details"]["name"], hit["details"]["data_size"]) for hit in uimgs] == [
        (len(prefix), "bench-kernel", len(payload)),
    ]
    assert uimgs[0]["details"]["payload_checksum_verified"] is True

    gzips = [s for s in hdr["signatures"] if s["kind"] == "gzip"]
    assert len(gzips) == 1
    assert gzips[0]["offset"] == len(prefix) + len(valid_uimage) + len(bogus_gzip)

    # A complete header can be validated when its data extends beyond the scan prefix.
    monkeypatch.setattr(triage, "MAX_INSPECT_SCAN_BYTES", len(prefix) + len(valid_uimage))
    report = triage.inspect_binary_headers(ws, "fw_hdr.bin", run_binwalk=False)
    assert [
        (hit["offset"], hit["details"]["payload_checksum_verified"])
        for hit in report["signatures"] if hit["kind"] == "uimage"
    ] == [(len(prefix), False)]

    # Long string (>256 chars) with searched keyword at char 310 must still match filter_substring
    long_str = (b"A" * 300) + b"NEEDLE_AT_TAIL_310" + (b"B" * 20)
    (ws / "longstr.bin").write_bytes(b"\x00\x00" + long_str + b"\x00\x00")
    sres = triage.extract_binary_strings(ws, "longstr.bin", encoding="ascii", filter_substring="needle_at_tail")
    assert sres["returned"] == 1
    assert sres["strings"][0]["offset"] == 2
    assert sres["strings"][0]["length"] == len(long_str)


@pytest.mark.parametrize("image_type", [4, 6])
def test_uimage_component_bounds_and_payload_checksum(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, image_type: int
) -> None:
    payload = struct.pack(">3I", 3, 1, 0) + b"foo\0x"
    header = _uimage_header(payload, image_type=image_type)
    invalid_layouts = (
        struct.pack(">I", 0),
        struct.pack(">3I", 3, 0xFFFF_FFFF, 0) + b"foo\0x",
        struct.pack(">3I", 3, 1, 1) + b"foo\0x",
        struct.pack(">3I", 3, 1, 0) + b"foox",  # Missing padding between components.
        payload + b"\0",  # Last component does not account for the payload.
    )
    invalid = b"".join(_uimage_header(p, image_type=image_type) + p for p in invalid_layouts)
    invalid += header + payload[:-1] + b"y"  # Valid geometry, bad payload CRC.
    fixture = tmp_path / "components.img"
    fixture.write_bytes(invalid + header + payload + b"unrelated suffix")

    def hits() -> list[dict]:
        report = triage.inspect_binary_headers(tmp_path, fixture.name, run_binwalk=False)
        return [hit for hit in report["signatures"] if hit["kind"] == "uimage"]

    assert [(h["offset"], h["details"]["component_count"]) for h in hits()] == [(len(invalid), 2)]
    # The bad CRC preceding the valid image is still visible; only the accepted image is clipped.
    monkeypatch.setattr(triage, "MAX_INSPECT_SCAN_BYTES", len(invalid) + len(header) + 12)
    assert [
        (h["offset"], h["details"]["component_count"], h["details"]["payload_checksum_verified"]) for h in hits()
    ] == [(len(invalid), 2, False)]
    monkeypatch.setattr(triage, "MAX_INSPECT_SCAN_BYTES", len(invalid) + len(header) + 10)
    assert [(h["offset"], h["details"]["component_count"]) for h in hits()] == [(len(invalid), None)]


def test_uimage_ivt_excludes_reserved_csf_from_artifact_extent(tmp_path: Path) -> None:
    ivt = b"\xd1\x00\x20\x40" + bytes(28)
    payload = b"Firmware with HAB image vector" + ivt
    header = _uimage_header(payload, image_type=32, declared_size=len(payload) + 0x2040)
    invalid = _uimage_header(payload, image_type=32, declared_size=len(payload)) + payload
    fixture = tmp_path / "firmware.img"
    fixture.write_bytes(invalid + header + payload)
    report = triage.inspect_binary_headers(tmp_path, fixture.name, run_binwalk=False)
    assert [
        (h["offset"], h["details"]["data_size"], h["details"]["payload_checksum_verified"])
        for h in report["signatures"] if h["kind"] == "uimage"
    ] == [(len(invalid), len(payload), True)]


def test_gzip_probe_walks_optional_fields_and_excludes_corrupt_members(tmp_path: Path) -> None:
    content = b"Short firmware resource"
    wrapped = gzip.compress(content, mtime=0)
    extra = b"FW" + struct.pack("<H", 48 * 1024) + bytes(48 * 1024) + b"ID\x00\x00"
    header = (
        wrapped[:3] + b"\x1e" + wrapped[4:10] + struct.pack("<H", len(extra)) + extra + b"name.bin\0a comment\0"
    )
    valid = header + struct.pack("<H", zlib.crc32(header) & 0xFFFF) + wrapped[10:]
    bad_header_crc = valid[:len(header)] + bytes([valid[len(header)] ^ 1]) + valid[len(header) + 1:]
    bad_payload_crc = wrapped[:-8] + bytes([wrapped[-8] ^ 1]) + wrapped[-7:]
    bad_size = wrapped[:-1] + bytes([wrapped[-1] ^ 1])
    decoys = bad_header_crc + bad_payload_crc + bad_size

    path = tmp_path / "members.bin"
    path.write_bytes(decoys + valid + wrapped)
    hits = triage.inspect_binary_headers(tmp_path, path.name, run_binwalk=False)["signatures"]
    assert [hit["offset"] for hit in hits if hit["kind"] == "gzip"] == [len(decoys), len(decoys) + len(valid)]


@pytest.mark.parametrize("level", [0, 6])
def test_gzip_probe_requires_extra_subfields_to_fit_xlen(tmp_path: Path, level: int) -> None:
    wrapped = gzip.compress(b"a section with optional metadata", compresslevel=level, mtime=0)

    def member(extra: bytes) -> bytes:
        header = wrapped[:3] + b"\x06" + wrapped[4:10] + struct.pack("<H", len(extra)) + extra
        return header + struct.pack("<H", zlib.crc32(header) & 0xFFFF) + wrapped[10:]

    # Valid header CRCs do not excuse an extra subfield that runs past XLEN.
    valid = member(b"FW\x02\x00okID\x00\x00")
    invalid = (
        member(b"FW\x03\x00ok")
        + member(b"FW\x02\x00okX")
        + member(b"FW\x02\x00okID\x01\x00")
    )
    path = tmp_path / "optional.gz"
    path.write_bytes(invalid + valid)
    assert gzip.decompress(valid) == b"a section with optional metadata"
    result = triage.inspect_binary_headers(tmp_path, path.name, run_binwalk=False)
    assert [h["offset"] for h in result["signatures"] if h["kind"] == "gzip"] == [len(invalid)]


def test_gzip_probe_preserves_short_named_members_after_overlapping_fields(tmp_path: Path) -> None:
    wrapped = gzip.compress(b"embedded content", mtime=0)
    # Every decoy treats the remaining headers as part of its unterminated name.
    decoy = b"\x1f\x8b\x08\x08" + b"\xff" * 6
    prefix = decoy * 120 + b"x" * 16384 + b"\0\x07" + bytes(8)
    named = wrapped[:3] + b"\x08" + wrapped[4:10] + b"resource.bin\0" + wrapped[10:]
    path = tmp_path / "overlap.gz"
    path.write_bytes(prefix + named)
    result = triage.inspect_binary_headers(tmp_path, path.name, run_binwalk=False)
    assert [h["offset"] for h in result["signatures"] if h["kind"] == "gzip"] == [len(prefix)]


def test_gzip_probe_detects_stored_member_with_payload_beyond_the_scan_prefix(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(triage, "MAX_INSPECT_SCAN_BYTES", 8192)
    path = tmp_path / "stored.bin"
    path.write_bytes(gzip.compress(Random(7).randbytes(16 * 1024), compresslevel=0, mtime=0))
    hits = triage.inspect_binary_headers(tmp_path, path.name, run_binwalk=False)["signatures"]
    assert [hit["offset"] for hit in hits if hit["kind"] == "gzip"] == [0]


@pytest.mark.parametrize("kind", ["gzip", "zlib"])
def test_stored_deflate_wrappers_check_later_blocks_and_visible_trailers(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, kind: str
) -> None:
    def stored(content: bytes, final: bool) -> bytes:
        return struct.pack("<BHH", final, len(content), len(content) ^ 0xFFFF) + content

    def trailer(content: bytes) -> bytes:
        if kind == "gzip":
            return struct.pack("<II", zlib.crc32(content), len(content))
        return struct.pack(">I", zlib.adler32(content))

    if kind == "gzip":
        fixed = b"\x1f\x8b\x08\x0a" + bytes(6) + b"resource\x00"
        head = fixed + struct.pack("<H", zlib.crc32(fixed) & 0xFFFF)
    else:
        head = b"\x78\x01"
    left, right = b"A" * 5000, b"B" * 6000
    first = stored(left, False)
    last = stored(right, True)
    payload_end = len(head + first + last)
    valid = head + first + last + trailer(left + right)
    assert zlib.decompress(valid, wbits=31 if kind == "gzip" else 15) == left + right
    bad_checksum = valid[:payload_end] + bytes([valid[payload_end] ^ 1]) + valid[payload_end + 1:]
    last_offset = len(head + first)
    broken_length = valid[:last_offset + 3] + bytes([valid[last_offset + 3] ^ 1]) + valid[last_offset + 4:]
    cases = [
        (valid, len(head) + 4, False),
        (valid, len(head) + 5, True),
        (valid, last_offset + 4, True),
        (valid, len(valid), True),
        (broken_length, last_offset + 4, False),
        (head + first + stored(right, False) + b"\x07" + bytes(10), payload_end + 1, False),
        (bad_checksum, payload_end + 1, False),
        (bad_checksum, len(bad_checksum), False),
        (valid[:-1], len(valid) - 1, False),
    ]
    if kind == "gzip":
        cases.extend((
            (valid[:len(head) - 1] + bytes([valid[len(head) - 1] ^ 1]) + valid[len(head):], len(valid), False),
            (valid[:payload_end + 4] + bytes([valid[payload_end + 4] ^ 1]) + valid[payload_end + 5:],
             payload_end + 5, False),
        ))
    prefix = b"embedded:"
    path = tmp_path / "stored-chain.bin"
    for blob, visible, detected in cases:
        path.write_bytes(prefix + blob)
        monkeypatch.setattr(triage, "MAX_INSPECT_SCAN_BYTES", len(prefix) + visible)
        hits = triage.inspect_binary_headers(tmp_path, path.name, run_binwalk=False)["signatures"]
        assert [hit["offset"] for hit in hits if hit["kind"] == kind] == ([len(prefix)] if detected else [])


@pytest.mark.parametrize("kind", ["gzip", "zlib"])
def test_stored_deflate_does_not_accept_large_members_with_corrupt_visible_checksums(
    tmp_path: Path, kind: str,
) -> None:
    payload = b"stored payload" * 10_000  # Cross the old per-member verification ceiling.
    if kind == "gzip":
        good = gzip.compress(payload, compresslevel=0, mtime=0)
        checksum_start = len(good) - 8
    else:
        good = zlib.compress(payload, level=0)
        checksum_start = len(good) - 4
    corrupt = good[:checksum_start] + bytes([good[checksum_start] ^ 1]) + good[checksum_start + 1:]
    path = tmp_path / "stored-large.bin"
    path.write_bytes(corrupt + good)
    result = triage.inspect_binary_headers(tmp_path, path.name, run_binwalk=False)
    assert [hit["offset"] for hit in result["signatures"] if hit["kind"] == kind] == [len(corrupt)]


@pytest.mark.parametrize("kind", ["gzip", "zlib"])
def test_stored_deflate_preserves_short_members_after_overlapping_long_decoys(tmp_path: Path, kind: str) -> None:
    size = 4096
    gzip_kind = kind == "gzip"
    wrapper = b"\x1f\x8b\x08" + bytes(7) if gzip_kind else b"\x78\x01"
    header = wrapper + struct.pack("<BHH", 1, size, size ^ 0xFFFF)
    bad_trailer = struct.pack("<II", 0, size) if gzip_kind else bytes(4)
    starts = range(0, 1024, 32)
    decoys = bytearray(starts[-1] + len(header) + size + len(bad_trailer))
    for off in starts:
        decoys[off : off + len(header)] = header
        end = off + len(header) + size
        decoys[end : end + len(bad_trailer)] = bad_trailer
    real = gzip.compress(b"ok", compresslevel=0, mtime=0) if gzip_kind else zlib.compress(b"ok", level=0)
    path = tmp_path / "stored-overlap.bin"
    path.write_bytes(decoys + real)
    result = triage.inspect_binary_headers(tmp_path, path.name, run_binwalk=False)
    assert [hit["offset"] for hit in result["signatures"] if hit["kind"] == kind] == [len(decoys)]


@pytest.mark.parametrize("endian", ["<", ">"])
def test_header_probe_validates_elf64_and_parses_embedded_entry(tmp_path: Path, endian: str) -> None:
    ident = b"\x7fELF" + bytes([2, 1 if endian == "<" else 2, 1]) + bytes(9)
    header = ident + struct.pack(endian + "HHIQQQIHHHHHH", 2, 0xB7, 1, 0x1234567887654321, 0, 0, 0, 64, 0, 0, 0, 0, 0)
    path = tmp_path / "elf.bin"
    path.write_bytes(header[:-1])
    report = triage.inspect_binary_headers(tmp_path, path.name, run_binwalk=False)
    assert report["elf"] is None
    assert all(hit["kind"] != "elf" for hit in report["signatures"])

    bad = bytearray(header)
    bad[6] = 0
    path.write_bytes(bad + header)
    report = triage.inspect_binary_headers(tmp_path, path.name, run_binwalk=False)
    assert report["elf"] is None
    assert [(hit["offset"], hit["details"]["entry_point"]) for hit in report["signatures"] if hit["kind"] == "elf"] == [
        (len(bad), "0x1234567887654321"),
    ]

    path.write_bytes(header)
    report = triage.inspect_binary_headers(tmp_path, path.name, run_binwalk=False)
    assert report["elf"]["endianness"] == ("little" if endian == "<" else "big")
    assert report["elf"]["bits"] == 64


@pytest.mark.parametrize("bits", [32, 64])
@pytest.mark.parametrize("endian", ["<", ">"])
def test_header_probe_checks_elf_table_geometry_beyond_the_scan_prefix(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, bits: int, endian: str
) -> None:
    body = struct.Struct(endian + ("HHIQQQI6H" if bits == 64 else "HH5I6H"))
    ident = b"\x7fELF" + bytes([bits // 32, 1 if endian == "<" else 2, 1]) + bytes(9)
    fixed_header_size = len(ident) + body.size
    ph_size, sh_size = (56, 64) if bits == 64 else (32, 40)
    offset = fixed_header_size + 8  # The ELF header may grow beyond the standard fields.
    section_offset = offset + ph_size
    extent = section_offset + sh_size * 2
    prefix = b"elf resource:"
    path = tmp_path / "elf-tables.bin"

    def image(*, phoff=offset, shoff=section_offset, phent=ph_size, shent=sh_size, name=1, zero_type=0):
        machine = 258 if bits == 64 else 87
        fields = body.pack(2, machine, 1, 0x123400, phoff, shoff, 0, offset, phent, 1, shent, 2, name)
        content = bytearray((ident + fields).ljust(extent, b"\x00"))
        struct.pack_into(endian + "I", content, section_offset + 4, zero_type)
        return content

    for contents, visible, detected in (
        (image(), fixed_header_size - 1, False),
        (image(), fixed_header_size, True),
        (image(), extent, True),
        (image()[:-1], fixed_header_size, False),
        (image(phoff=offset - 1), fixed_header_size, False),
        (image(phoff=extent), fixed_header_size, False),
        (image(shoff=0), fixed_header_size, False),
        (image(shoff=offset + ph_size - 1), fixed_header_size, False),
        (image(phent=ph_size - 1), fixed_header_size, False),
        (image(shent=sh_size - 1), fixed_header_size, False),
        (image(name=2), fixed_header_size, False),
        (image(zero_type=1), extent, False),
    ):
        path.write_bytes(prefix + contents)
        monkeypatch.setattr(triage, "MAX_INSPECT_SCAN_BYTES", len(prefix) + visible)
        report = triage.inspect_binary_headers(tmp_path, path.name, run_binwalk=False)
        assert [(hit["offset"], hit["details"]["machine"]) for hit in report["signatures"] if hit["kind"] == "elf"] == (
            [(len(prefix), "LoongArch" if bits == 64 else "V850")] if detected else []
        )


def test_header_probe_resolves_elf_extended_counts_when_section_zero_is_visible(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    sections, programs, name_index = 0xFF01, 0xFFFF, 0xFF00
    sh_offset = 64
    ph_offset = sh_offset + 64 * sections
    extent = ph_offset + 56 * programs
    ident = b"\x7fELF\x02\x02\x01" + bytes(9)
    header = ident + struct.pack(
        ">HHIQQQI6H", 4, 0xB7, 1, 0, ph_offset, sh_offset, 0, 64, 56, 0xFFFF, 64, 0, 0xFFFF,
    )
    prefix = b"\xffembedded:"
    path = tmp_path / "extended-core.bin"
    for section_count, names, program_count, size, visible, detected in (
        (sections, name_index, programs, extent, 64, True),
        (sections, name_index, programs, extent, 128, True),
        (sections, name_index, programs, extent - 1, 64, False),
        (sections, sections, programs, extent, 64, True),
        (sections, sections, programs, extent, 128, False),
        (sections, name_index, programs + 1, extent, 128, False),
        (sections - 2, name_index, programs, extent, 128, False),
    ):
        zero = struct.pack(">4xI24xQII16x", 0, section_count, names, program_count)
        with path.open("wb") as stream:
            stream.write(prefix + header + zero)
            stream.truncate(len(prefix) + size)
        monkeypatch.setattr(triage, "MAX_INSPECT_SCAN_BYTES", len(prefix) + visible)
        report = triage.inspect_binary_headers(tmp_path, path.name, run_binwalk=False)
        assert [hit["offset"] for hit in report["signatures"] if hit["kind"] == "elf"] == (
            [len(prefix)] if detected else []
        )


def test_header_probe_validates_fdt_visible_sections(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    root = struct.pack(">2I", 1, 0)
    child = struct.pack(">I8sI", 1, b"child@1", 2)
    prop = struct.pack(">3I4s", 3, 1, 1, b"\x7f")
    end = struct.pack(">2I", 2, 9)
    tree = struct.pack(">I", 4) + root + prop + child + end
    reservation_end = bytes(16)
    reserved = struct.pack(">2Q", 0x12340000, 4096)

    def fdt(
        *,
        reservation_map=reserved + reservation_end,
        structure=tree,
        strings=b"label\x00",
        tree_delta=0,
        strings_delta=0,
        total_delta=0,
        version=17,
        compatible=16,
    ):
        tree_offset = 40 + len(reservation_map)
        strings_offset = tree_offset + len(structure)
        fields = (
            0xD00DFEED, strings_offset + len(strings) + total_delta, tree_offset + tree_delta,
            strings_offset + strings_delta, 40, version, compatible, 0, len(strings), len(structure),
        )
        return struct.pack(">10I", *fields) + reservation_map + structure + strings

    invalid = b"".join((
        fdt(tree_delta=1),
        fdt(strings_delta=-4),
        fdt(version=18, compatible=18),
        fdt(structure=tree[:-4] + bytes(4)),
        fdt(reservation_map=reserved),
        fdt(reservation_map=struct.pack(">4Q", 0x100, 0, 0, 0x100)),
        fdt(structure=struct.pack(">I4s", 1, b"bad") + end),
        fdt(structure=struct.pack(">2I", 1, 1) + end),
        fdt(structure=root + end[:4] + root + end),
        fdt(structure=root + child + prop + end),
        fdt(structure=root + struct.pack(">3I", 3, 1024, 0) + end),
        fdt(structure=root + struct.pack(">3I", 3, 0, 6) + end),
        fdt(structure=root + struct.pack(">3I", 3, 0, 5) + end),  # Name points to the terminator.
        fdt(structure=root + struct.pack(">3I4s", 3, 1, 0, b"x\xff") + end),
        fdt(structure=root + struct.pack(">I4sI", 1, b"x\0\xff", 2) + end),
        fdt(structure=root + root + end[:4] + end),  # Empty non-root node name.
        fdt(strings=b"label!"),
    ))
    valid = fdt(reservation_map=reserved + reservation_end + b"\xff" * 4)
    path = tmp_path / "tree.bin"
    offset = len(invalid) + 1
    path.write_bytes(invalid + b"\xff" + valid + fdt(total_delta=1))
    for visible in (40, 40 + 16, 40 + 36 + 4 + len(root) + 4, len(valid), len(valid) * 2):
        monkeypatch.setattr(triage, "MAX_INSPECT_SCAN_BYTES", offset + visible)
        hits = triage.inspect_binary_headers(tmp_path, path.name, run_binwalk=False)["signatures"]
        assert [(hit["offset"], hit["details"]) for hit in hits if hit["kind"] == "fdt_fit"] == [
            (offset, {"total_size": len(valid), "version": 17, "last_compatible_version": 16})
        ]


def test_fdt_rejects_impossible_partial_reservation_token_and_property_fields(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    reservation_offset, tree_offset = 48, 64
    # Root with a one-byte property, then the end of the root and the tree.
    tree = struct.pack(">5I4s2I", 1, 0, 3, 1, 0, b"\xff", 2, 9)
    strings_offset = tree_offset + len(tree)
    strings = b"label\0"
    total = strings_offset + len(strings)
    header = struct.pack(
        ">10I", 0xD00DFEED, total, tree_offset, strings_offset, reservation_offset, 17, 16, 0, len(strings), len(tree)
    )
    valid = header + b"\xff" * 8 + bytes(16) + tree + strings
    path = tmp_path / "partial.dtb"

    def found(blob: bytes, limit: int) -> bool:
        path.write_bytes(blob)
        monkeypatch.setattr(triage, "MAX_INSPECT_SCAN_BYTES", limit)
        result = triage.inspect_binary_headers(tmp_path, path.name, run_binwalk=False)
        return any(hit["kind"] == "fdt_fit" for hit in result["signatures"])

    assert found(valid, len(header) + 4)  # The gap before the reservation map is not part of the map.
    assert found(valid, tree_offset + 22)  # Raw property bytes need not be zero.
    for corrupt_byte in (
        reservation_offset,  # No later slot for a terminator.
        tree_offset + 1,  # Nonzero leading byte of the root token.
        tree_offset + 12,  # Property length already exceeds the available structure.
        tree_offset + 16,  # Property name offset already exceeds the strings block.
        strings_offset - 4,  # Impossible prefix of the mandatory final token.
    ):
        assert found(valid, corrupt_byte + 1)
        assert not found(valid[:corrupt_byte] + b"\xff" + valid[corrupt_byte + 1 :], corrupt_byte + 1)


def test_header_probe_keeps_large_fdt_candidates_past_probe_budget(tmp_path: Path) -> None:
    reservation_map = b"".join(struct.pack(">2Q", 0x1000 + i * 16, 16) for i in range(4096)) + bytes(16)
    nops = struct.pack(">I", 4) * 16384
    tree_offset = 40 + len(reservation_map)

    def fdt(tree: bytes) -> bytes:
        total = tree_offset + len(tree)
        header = struct.pack(">10I", 0xD00DFEED, total, tree_offset, total, 40, 17, 16, 0, 0, len(tree))
        return header + reservation_map + tree

    invalid = fdt(nops + struct.pack(">I", 9))
    valid = fdt(nops + struct.pack(">4I", 1, 0, 2, 9))
    path = tmp_path / "large-fdt.bin"
    path.write_bytes(invalid + valid)
    hits = triage.inspect_binary_headers(tmp_path, path.name, run_binwalk=False)["signatures"]
    assert [hit["offset"] for hit in hits if hit["kind"] == "fdt_fit"] == [len(invalid)]


def test_header_probe_counts_zlib_and_lzma_signatures_per_kind(tmp_path: Path) -> None:
    contents = bytearray(b"\x78\x01\x07" + bytes(10))  # Reserved DEFLATE block type.
    zlib_offsets = []
    for level in (0, 2, 6, 9, 1, 7):
        zlib_offsets.append(len(contents))
        contents.extend(zlib.compress(b"sample" * 40, level=level))
    lzma_offsets = []
    for idx in range(20):
        lzma_offsets.append(len(contents))
        filters = [{"id": lzma.FILTER_LZMA1, "dict_size": (8 if idx % 2 else 16) * 1024 * 1024}]
        contents.extend(lzma.compress(b"sample", format=lzma.FORMAT_ALONE, filters=filters))
    path = tmp_path / "compressed.bin"
    path.write_bytes(contents)

    hits = triage.inspect_binary_headers(tmp_path, path.name, run_binwalk=False)["signatures"]
    assert [r["offset"] for r in hits if r["kind"] == "zlib"] == zlib_offsets[:4]
    assert [r["offset"] for r in hits if r["kind"] == "lzma"] == lzma_offsets[:16]


@pytest.mark.parametrize("byte", [0x00, 0xFF])
def test_padded_binary_hashes_all_bytes_without_giving_signature_hits(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, byte: int
) -> None:
    monkeypatch.setattr(triage, "MAX_INSPECT_SCAN_BYTES", 4096)
    contents = bytes([byte]) * (4096 + 256 * 1024 + 7)
    path = tmp_path / "pad.bin"
    path.write_bytes(contents)
    report = triage.inspect_binary_headers(tmp_path, path.name, run_binwalk=False)
    assert report["sha256"] == hashlib.sha256(contents).hexdigest()
    assert report["overall_entropy"] == 0.0
    assert report["signatures"] == []


@pytest.mark.parametrize("wbits", [9, 10, 12, 15])
def test_header_probe_detects_zlib_window_sizes(tmp_path: Path, wbits: int) -> None:
    payload = b"portable firmware resource contents" * 2
    compressor = zlib.compressobj(wbits=wbits)
    stream = compressor.compress(payload) + compressor.flush()
    # For wbits=10, 0x58 + the actual CMF forms a different RFC 1950 candidate.
    path = tmp_path / "stream.bin"
    path.write_bytes(b"\x58" + stream)
    report = triage.inspect_binary_headers(tmp_path, path.name, run_binwalk=False)
    assert [hit["offset"] for hit in report["signatures"] if hit["kind"] == "zlib"] == [1]


def test_zlib_noise_does_not_hide_an_embedded_stream(tmp_path: Path) -> None:
    noise = Random(1).randbytes(1024 * 1024)
    stream = zlib.compress(b"embedded payload" * 10)
    path = tmp_path / "embedded.bin"
    path.write_bytes(noise + stream)
    report = triage.inspect_binary_headers(tmp_path, path.name, run_binwalk=False)
    assert [hit["offset"] for hit in report["signatures"] if hit["kind"] == "zlib"] == [len(noise)]


@pytest.mark.parametrize("level", [0, 6])
def test_header_probe_rejects_bad_complete_zlib_checksums(tmp_path: Path, level: int) -> None:
    stream = zlib.compress(b"plain bytes to check", level)
    bad = stream[:-1] + bytes([stream[-1] ^ 1])
    path = tmp_path / "checksum.bin"
    path.write_bytes(bad + stream)
    report = triage.inspect_binary_headers(tmp_path, path.name, run_binwalk=False)
    assert [hit["offset"] for hit in report["signatures"] if hit["kind"] == "zlib"] == [len(bad)]


def test_header_probe_validates_zlib_stream_after_a_nonfinal_stored_block(tmp_path: Path) -> None:
    def stored(payload: bytes, *, final: bool) -> bytes:
        return struct.pack("<BHH", final, len(payload), 0xFFFF ^ len(payload)) + payload

    first = b"\x78\x01" + stored(b"alpha", final=False)
    final = stored(b"omega", final=True) + struct.pack(">I", zlib.adler32(b"alphaomega"))
    valid = first + final
    invalid = first + b"\x07" + bytes(6) + valid[:-1] + bytes([valid[-1] ^ 1])
    path = tmp_path / "stored.bin"
    path.write_bytes(invalid + valid)

    hits = triage.inspect_binary_headers(tmp_path, path.name, run_binwalk=False)["signatures"]
    assert [hit["offset"] for hit in hits if hit["kind"] == "zlib"] == [len(invalid)]


def test_header_probe_checks_stored_zlib_length_without_requiring_payload_in_prefix(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    truncated = b"\x78\x01\x01" + struct.pack("<HH", 4096, 4096 ^ 0xFFFF) + bytes(8)
    stream = zlib.compress(bytes(256), level=0)
    path = tmp_path / "stored.bin"
    path.write_bytes(truncated + stream)
    monkeypatch.setattr(triage, "MAX_INSPECT_SCAN_BYTES", len(truncated) + 7)

    hits = triage.inspect_binary_headers(tmp_path, path.name, run_binwalk=False)["signatures"]
    assert [h["offset"] for h in hits if h["kind"] == "zlib"] == [len(truncated)]


@pytest.mark.parametrize("kind", ["zlib", "gzip", "bzip2", "lzma"])
def test_header_probe_distinguishes_exact_output_budget_from_real_eof(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, kind: str
) -> None:
    payload = b"a" * 4096
    if kind == "zlib":
        stream = zlib.compress(payload)
    elif kind == "gzip":
        stream = gzip.compress(payload, mtime=0)
    elif kind == "bzip2":
        stream = bz2.compress(payload)
    else:
        stream = lzma.compress(payload, format=lzma.FORMAT_ALONE)
    path = tmp_path / "member.bin"
    prefix = b"firmware resource\x00"
    truncated = prefix + stream[:-1]
    path.write_bytes(truncated)
    hits = triage.inspect_binary_headers(tmp_path, path.name, run_binwalk=False)["signatures"]
    assert not any(hit["kind"] == kind for hit in hits)

    path.write_bytes(prefix + stream)
    for scan_limit in (len(truncated), path.stat().st_size):
        monkeypatch.setattr(triage, "MAX_INSPECT_SCAN_BYTES", scan_limit)
        hits = triage.inspect_binary_headers(tmp_path, path.name, run_binwalk=False)["signatures"]
        assert [hit["offset"] for hit in hits if hit["kind"] == kind] == [len(prefix)]


def test_header_probe_keeps_offset_order_across_sparse_signature_sources(tmp_path: Path) -> None:
    compressor = zlib.compressobj(wbits=10)
    zstream = compressor.compress(b"firmware") + compressor.flush()
    pem = b"-----BEGIN CERTIFICATE-----\nYQ==\n-----END CERTIFICATE-----\n"
    archive = bz2.compress(b"archive resource")
    pad = b"x" * 262144
    data = pad + pem + b"\x58" + zstream * 6 + archive
    path = tmp_path / "mixed.bin"
    path.write_bytes(data)
    hits = triage.inspect_binary_headers(tmp_path, path.name, run_binwalk=False)["signatures"]
    assert [(hit["kind"], hit["offset"]) for hit in hits if hit["kind"] in {"pem", "zlib", "bzip2"}] == [
        ("pem", len(pad)),
        *(("zlib", len(pad + pem) + 1 + i * len(zstream)) for i in range(4)),
        ("bzip2", len(data) - len(archive)),
    ]


def test_header_probe_checks_jffs2_length_against_whole_artifact(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    prefix = b"odd-size flash prefix"
    monkeypatch.setattr(triage, "MAX_INSPECT_SCAN_BYTES", len(prefix) + 12)
    node = struct.pack("<HHI", 0x1985, 0xE002, 80)
    header = node + struct.pack("<I", zlib.crc32(node, 0xFFFFFFFF) ^ 0xFFFFFFFF)
    path = tmp_path / "jffs2.bin"
    for size in (79, 80):
        path.write_bytes(prefix + header.ljust(size, b"\x00"))
        hits = triage.inspect_binary_headers(tmp_path, path.name, run_binwalk=False)["signatures"]
        assert [hit["offset"] for hit in hits if hit["kind"] == "jffs2"] == ([len(prefix)] if size == 80 else [])


@pytest.mark.parametrize("fmt", [tarfile.USTAR_FORMAT, tarfile.GNU_FORMAT])
def test_header_probe_finds_embedded_tar_with_checksum_and_bounded_payload(
    tmp_path: Path, fmt: int, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "archive.bin"
    member = tarfile.TarInfo("notes.txt")
    zero_header = member.tobuf(format=fmt)
    member.size = 512
    header = member.tobuf(format=fmt)
    member.size = 1
    short_header = member.tobuf(format=fmt)
    member.size = 16384
    oversized = member.tobuf(format=fmt)
    prefix = b"unrelated bytes" + b"N" + zero_header[1:] + oversized
    payload = b"contents".ljust(512, b"\x00")
    for contents, scan_limit, offsets in (
        (zero_header, 512, [0]),
        (prefix + header[:511], len(prefix) + 511, []),
        (prefix + header + payload[:-1], len(prefix) + 512, []),
        (prefix + header + payload, len(prefix) + 512, [len(prefix)]),
        (short_header + b"x", 512, []),
        (short_header + payload, 512, [0]),
        (prefix + header + payload + zero_header, len(prefix) + 1536, [len(prefix)]),
    ):
        monkeypatch.setattr(triage, "MAX_INSPECT_SCAN_BYTES", scan_limit)
        path.write_bytes(contents)
        hits = triage.inspect_binary_headers(tmp_path, path.name, run_binwalk=False)["signatures"]
        assert [hit["offset"] for hit in hits if hit["kind"] == "tar"] == offsets


@pytest.mark.parametrize("fmt", [tarfile.USTAR_FORMAT, tarfile.GNU_FORMAT])
def test_header_probe_recognizes_signed_tar_checksums(tmp_path: Path, fmt: int) -> None:
    header = bytearray(tarfile.TarInfo("café.txt").tobuf(format=fmt, encoding="latin-1"))
    header[148:156] = b" " * 8
    signed = sum(byte if byte < 128 else byte - 256 for byte in header)
    assert signed != sum(header)
    header[148:156] = f"{signed:06o}\x00 ".encode()
    header = bytes(header)
    assert tarfile.TarInfo.frombuf(header, "latin-1", "strict").name == "café.txt"

    wrong = b"d" + header[1:]
    path = tmp_path / "embedded.tar"
    path.write_bytes(wrong + header)
    report = triage.inspect_binary_headers(tmp_path, path.name, run_binwalk=False)
    assert [hit["offset"] for hit in report["signatures"] if hit["kind"] == "tar"] == [len(wrong)]


def _cpio_entry(
    name: bytes, payload: bytes = b"", *, magic: bytes = b"070701", mode: int = 0o100644,
    size: int | None = None, checksum: int | None = None,
) -> bytes:
    name += b"\0"
    size = len(payload) if size is None else size
    if checksum is None:
        checksum = sum(payload) if magic != b"070701" else 0
    fields = (1, mode, 0, 0, 1, 0, size & 0xFFFFFFFF, 0, 0, size >> 32, 0, len(name), checksum)
    header = magic + b"".join(f"{field:08x}".encode() for field in fields) + name
    return header + bytes(-len(header) & 3) + payload + bytes(-len(payload) & 3)


def test_cpio_groups_members_without_hiding_nested_or_concatenated_archives(tmp_path: Path) -> None:
    trailer = _cpio_entry(b"TRAILER!!!", mode=0)
    nested = _cpio_entry(b"resource", b"nested firmware") + trailer
    first = _cpio_entry(b"initramfs", nested, magic=b"070702")
    symlink = _cpio_entry(b"init", b"bin/init", mode=0o120777, magic=b"070702", checksum=0)
    archive = first + _cpio_entry(b"bin\0\0", mode=0o40755) + symlink + trailer
    prefix = b"\xffflash:07"
    path = tmp_path / "firmware.img"
    path.write_bytes(prefix + archive + bytes(12) + trailer)
    report = triage.inspect_binary_headers(tmp_path, path.name, run_binwalk=False)
    assert [(h["offset"], h["details"]) for h in report["signatures"] if h["kind"] == "cpio"] == [
        (len(prefix), {"format": "crc", "record": "member", "data_size": len(nested), "checksum_verified": True}),
        (len(prefix + first) - len(nested), {"format": "newc", "record": "member", "data_size": 15}),
        (len(prefix + archive) + 12, {"format": "newc", "record": "trailer", "data_size": 0}),
    ]


def test_cpio_rejects_malformed_metadata_and_checks_crc_when_visible(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    valid = _cpio_entry(b"abc", b"content", magic=b"070702")
    invalid = b"".join((
        valid[:30] + b"z" + valid[31:],  # Hex fields not otherwise read must still be valid.
        valid[:113] + b"x" + valid[114:],  # No name terminator; alignment padding is not part of the name.
        valid[:114] + b"x" + valid[115:],  # Nonzero name padding.
        valid[:-1] + b"x",  # Nonzero data padding.
        _cpio_entry(b"a\0b", b"content", magic=b"070702"),
        _cpio_entry(b"file", b"content", magic=b"070702", checksum=1),
        _cpio_entry(b"file", b"content", checksum=1),
        _cpio_entry(b"dir", b"content", mode=0o40755),
        _cpio_entry(b"TRAILER!!!", b"unexpected", mode=0),
    ))
    path = tmp_path / "checks.cpio"
    path.write_bytes(invalid + valid + valid[:-2])  # Last record is truncated even as a whole artifact.
    for length, expected in ((115, []), (116, [False]), (len(valid), [True]), (path.stat().st_size, [True])):
        monkeypatch.setattr(triage, "MAX_INSPECT_SCAN_BYTES", len(invalid) + length)
        report = triage.inspect_binary_headers(tmp_path, path.name, run_binwalk=False)
        assert [
            (h["offset"], h["details"]["checksum_verified"])
            for h in report["signatures"] if h["kind"] == "cpio"
        ] == [(len(invalid), verified) for verified in expected]


def test_cpio_swupdate_requires_checksum_for_symlink_payload(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    valid = _cpio_entry(b"init", b"bin/init", magic=b"070704", mode=0o120777)
    missing = _cpio_entry(b"init", b"bin/init", magic=b"070704", mode=0o120777, checksum=0)
    prefix = missing + b"\0" * 4
    path = tmp_path / "update.swu"
    path.write_bytes(prefix + valid)
    for end, verified in ((len(valid) - 1, False), (len(valid), True)):
        monkeypatch.setattr(triage, "MAX_INSPECT_SCAN_BYTES", len(prefix) + end)
        hits = triage.inspect_binary_headers(tmp_path, path.name, run_binwalk=False)["signatures"]
        assert [(hit["offset"], hit["details"]["checksum_verified"]) for hit in hits if hit["kind"] == "cpio"] == [
            (len(prefix), verified),
        ]


def test_cpio_swupdate_checks_large_members_against_the_full_artifact_extent() -> None:
    size = (1 << 32) + 4
    header = _cpio_entry(b"image", magic=b"070704", size=size, checksum=1)
    end = len(header) + size
    assert not list(triage._cpio_records(header, end - 1, cancel=None))
    assert list(triage._cpio_records(header, end, cancel=None)) == [
        (0, {"format": "swupdate", "record": "member", "data_size": size, "checksum_verified": False}),
    ]


def test_header_probe_checks_gnu_tar_sparse_extension_extent(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    member = tarfile.TarInfo("sparse")
    member.type = tarfile.GNUTYPE_SPARSE
    member.size = 1
    header = bytearray(member.tobuf(format=tarfile.GNU_FORMAT))
    header[124:136] = b"\x80" + (1).to_bytes(11, "big")
    header[482] = 1
    header[148:156] = b" " * 8
    header[148:156] = f"{sum(header):06o}\x00 ".encode("ascii")
    extension = bytes(512)
    more = bytearray(extension)
    more[504] = 1
    payload = b"x".ljust(512, b"\x00")
    path = tmp_path / "gnu-sparse.tar"
    for contents, visible, expected in (
        (header + payload, 512, []),
        (header + extension + payload, 512, [0]),
        (header + more + payload, 1016, [0]),
        (header + more + payload, 1017, []),
        (header + more + extension + payload, 1017, [0]),
    ):
        path.write_bytes(contents)
        monkeypatch.setattr(triage, "MAX_INSPECT_SCAN_BYTES", visible)
        hits = triage.inspect_binary_headers(tmp_path, path.name, run_binwalk=False)["signatures"]
        assert [hit["offset"] for hit in hits if hit["kind"] == "tar"] == expected


@pytest.mark.parametrize("kind", ["cpio", "tar"])
def test_archive_scan_cancels_before_validating_another_member(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, kind: str,
) -> None:
    cancel = Event()
    checked = []

    if kind == "cpio":
        member = _cpio_entry(b"resource", b"notes")

        class Fields:
            def fullmatch(self, _data, start, _end):
                checked.append(start)
                cancel.set()
                return None

        monkeypatch.setattr(triage, "_CPIO_HEX_FIELDS", Fields())
        first = 6
    else:
        member = tarfile.TarInfo("resource").tobuf(format=tarfile.USTAR_FORMAT)

        def reject(_data, off, *_args, **_kwargs):
            checked.append(off)
            cancel.set()
            return False

        monkeypatch.setattr(triage, "_tar_member_fits", reject)
        first = 0

    path = tmp_path / "archive.bin"
    path.write_bytes(member * 2)
    with pytest.raises(WorkCancelled):
        triage.inspect_binary_headers(tmp_path, path.name, run_binwalk=False, cancel=cancel)
    assert checked == [first]


@pytest.mark.parametrize("endian", ["<", ">"])
def test_header_probe_checks_jffs2_node_crc_and_length(tmp_path: Path, endian: str) -> None:
    def marker(byte_order: str, node_type: int = 0x2003, size: int = 12) -> bytes:
        node = struct.pack(byte_order + "HHI", 0x1985, node_type | 0x2000, size)
        crc = zlib.crc32(node, 0xFFFFFFFF) ^ 0xFFFFFFFF
        return struct.pack(byte_order + "HHII", 0x1985, node_type, size, crc)

    cleanmarker = marker(endian)
    other_marker = marker(">" if endian == "<" else "<")
    # The byte immediately before the valid header also forms an opposite-endian magic.
    decoy = cleanmarker[:-1] + b"\xff" + other_marker[:1]
    path = tmp_path / "jffs2.bin"
    obsolete = marker(endian, 3)
    short_inode = marker(endian, 0xE002)
    wrong_obsolete_crc = obsolete[:8] + struct.pack(endian + "I", zlib.crc32(obsolete[:8], 0xFFFFFFFF) ^ 0xFFFFFFFF)
    for contents, offsets in (
        (cleanmarker, [0]),
        (cleanmarker[:-1] + b"\xff", []),
        (obsolete, [0]),
        (short_inode + wrong_obsolete_crc + obsolete, [len(short_inode + wrong_obsolete_crc)]),
        (obsolete + other_marker, [0]),
        (cleanmarker[:-1], []),
        (decoy + cleanmarker + other_marker, [len(decoy)]),
    ):
        path.write_bytes(contents)
        hits = triage.inspect_binary_headers(tmp_path, path.name, run_binwalk=False)["signatures"]
        assert [hit["offset"] for hit in hits if hit["kind"] == "jffs2"] == offsets


def test_header_probe_validates_ubi_crc_and_geometry(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    def erase_header(*, version=1, counter=12, vid=512, data=2048, sequence=345):
        prefix = struct.pack(">4sB3xQIII32x", b"UBI#", version, counter, vid, data, sequence)
        return prefix + struct.pack(">I", zlib.crc32(prefix) ^ 0xFFFFFFFF)

    valid = erase_header()
    bad_crc = valid[:-1] + bytes([valid[-1] ^ 1])
    decoys = b"flash dump" + bad_crc * 20 + b"".join((
        erase_header(version=2),
        erase_header(counter=1 << 31),
        erase_header(vid=63),
        erase_header(vid=512, data=575),
        erase_header(data=1536),  # Cannot be the next aligned offset after byte 576.
        erase_header(data=2049),
        erase_header(data=1 << 24),
    ))
    path = tmp_path / "ubi.bin"
    path.write_bytes(decoys + valid.ljust(2048, b"\xff"))
    for visible, count in ((len(valid) - 1, 0), (len(valid), 1), (2048, 1)):
        monkeypatch.setattr(triage, "MAX_INSPECT_SCAN_BYTES", len(decoys) + visible)
        hits = triage.inspect_binary_headers(tmp_path, path.name, run_binwalk=False)["signatures"]
        ubi = [hit for hit in hits if hit["kind"] == "ubi"]
        assert [hit["offset"] for hit in ubi] == [len(decoys)] * count
        if ubi:
            assert ubi[0]["details"] == {
                "version": 1, "erase_counter": 12, "vid_header_offset": 512, "data_offset": 2048, "image_sequence": 345,
            }
    # NOR can use a one-byte I/O unit; custom offsets need not be multiples of four.
    custom = erase_header(vid=65, data=129)
    monkeypatch.setattr(triage, "MAX_INSPECT_SCAN_BYTES", len(custom))
    path.write_bytes(custom.ljust(129, b"\xff"))
    hits = triage.inspect_binary_headers(tmp_path, path.name, run_binwalk=False)["signatures"]
    assert [hit["details"]["data_offset"] for hit in hits if hit["kind"] == "ubi"] == [129]


def _ubifs_node(node_type: int, body: bytes, *, group: int = 0, size: int | None = None) -> bytes:
    common = struct.pack("<QIBB2x", 1, 24 + len(body) if size is None else size, node_type, group)
    payload = common + body
    crc = zlib.crc32(payload) ^ 0xFFFFFFFF
    return struct.pack("<II", 0x06101831, crc) + payload


def test_header_probe_checks_ubifs_node_types_sizes_and_crc(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    data_body = struct.pack("<16sIHH", b"", 1, 0, 0) + b"x"
    valid = _ubifs_node(1, data_body, group=2)
    decoys = b"nand dump" + b"".join((
        _ubifs_node(14, data_body),
        _ubifs_node(1, data_body, group=3),
        _ubifs_node(1, b"too short"),
        _ubifs_node(5, bytes(8)),  # Padding node has a fixed 28-byte length.
        _ubifs_node(1, data_body, size=0xFFFFFFFF),
        valid[:-1] + b"y",
    ))
    path = tmp_path / "ubifs.bin"
    path.write_bytes(decoys + valid)
    for visible, offsets in ((len(valid) - 1, []), (len(valid), [len(decoys)])):
        monkeypatch.setattr(triage, "MAX_INSPECT_SCAN_BYTES", len(decoys) + visible)
        hits = triage.inspect_binary_headers(tmp_path, path.name, run_binwalk=False)["signatures"]
        ubifs = [hit for hit in hits if hit["kind"] == "ubifs"]
        assert [hit["offset"] for hit in ubifs] == offsets
        if ubifs:
            assert ubifs[0]["details"] == {"node_type": "data", "size_bytes": 49}


def test_header_probe_checks_ubifs_variable_node_layouts(tmp_path: Path) -> None:
    entry = struct.pack("<16sQBBHI", b"", 64, 0, 0, 3, 0)
    branch = struct.pack("<III8s", 9, 0, 160, b"")
    index = struct.pack("<HH", 2, 0) + branch * 2
    signature = struct.pack("<II32x", 1, 3) + b"sig"
    wrong_fields = b"".join((
        _ubifs_node(2, entry + b"ab\x00"),
        _ubifs_node(2, entry + b"abcx"),
        _ubifs_node(3, entry + b"a\x00b\x00"),
        _ubifs_node(9, struct.pack("<HH", 0, 0) + branch),
        _ubifs_node(9, index + b"x"),
        _ubifs_node(11, bytes(17)),
        _ubifs_node(13, struct.pack("<II32x", 1, 4) + b"sig"),
    ))
    records = [
        (_ubifs_node(2, entry + b"abc\x00"), "directory_entry"),
        (_ubifs_node(3, entry + b"abc\x00"), "extended_attribute"),
        (_ubifs_node(9, index), "index"),
        (_ubifs_node(13, signature), "signature"),
    ]
    image = bytearray(wrong_fields)
    expected = []
    for record, kind in records:
        expected.append((len(image), kind, len(record)))
        image.extend(record)
    path = tmp_path / "ubifs-layout.bin"
    path.write_bytes(image)
    hits = triage.inspect_binary_headers(tmp_path, path.name, run_binwalk=False)["signatures"]
    assert [(hit["offset"], hit["details"]["node_type"], hit["details"]["size_bytes"])
            for hit in hits if hit["kind"] == "ubifs"] == expected


def test_header_probe_checks_ubifs_inode_and_data_payload_geometry(tmp_path: Path) -> None:
    def inode(links: int, inline_size: int, payload: bytes = b"", *, compression: int = 0) -> bytes:
        body = struct.pack("<68xI16xI16xH26x", links, inline_size, compression)
        return _ubifs_node(0, body + payload)

    def data(unpacked: int, payload: bytes, *, compression: int = 0, compressed: int = 0) -> bytes:
        return _ubifs_node(1, struct.pack("<16xIHH", unpacked, compression, compressed) + payload)

    invalid = b"".join((
        inode(1, 5),
        inode(0, 5, b"bad"),  # Deletion nodes may omit the entire payload, not part of it.
        inode(0, 4097),
        inode(1, 0, compression=4),
        data(0, b"x"),
        data(4097, b"x"),
        data(1, b""),
        data(1, b"x", compression=4),
        data(2, b"x"),
        data(2, bytes(16), compressed=3),
        data(2, bytes(15), compressed=2),
    ))
    payload = b"x" * 1024
    records = (
        (inode(1, 5, b"abcde"), "inode"),
        (inode(0, 5), "inode"),
        (data(1, b"x"), "data"),
        (data(2, bytes(16), compressed=2), "data"),
        (data(len(payload), zlib.compress(payload), compression=2), "data"),
    )
    image = bytearray(invalid)
    expected = []
    for node, kind in records:
        expected.append((len(image), kind, len(node)))
        image.extend(node)
    path = tmp_path / "node-geometry.bin"
    path.write_bytes(image)
    hits = triage.inspect_binary_headers(tmp_path, path.name, run_binwalk=False)["signatures"]
    assert [
        (hit["offset"], hit["details"]["node_type"], hit["details"]["size_bytes"])
        for hit in hits if hit["kind"] == "ubifs"
    ] == expected


@pytest.mark.parametrize("kind", ["ubi", "ubifs", "jffs2"])
def test_flash_scan_cancels_between_candidates(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, kind: str) -> None:
    if kind == "ubi":
        header = struct.pack(">4sB3xQIII36x", b"UBI#", 1, 1, 64, 128, 0).ljust(128, b"\xff")
    elif kind == "ubifs":
        header = _ubifs_node(5, bytes(4))
    else:
        header = struct.pack("<HHII", 0x1985, 0x2003, 12, 0)
    path = tmp_path / "flash.bin"
    path.write_bytes(header * 2)
    cancel = Event()
    calls = 0

    def reject(_view, _initial_state):
        nonlocal calls
        calls += 1
        cancel.set()
        return -1  # Ensure the current candidate is rejected before iteration continues.

    monkeypatch.setattr(triage, "_raw_crc32", reject)
    with pytest.raises(WorkCancelled):
        triage.inspect_binary_headers(tmp_path, path.name, run_binwalk=False, cancel=cancel)
    assert calls == 1


def test_header_probe_verifies_large_ubifs_nodes_and_preserves_small_hits(tmp_path: Path) -> None:
    body = struct.pack("<Q", 1 << 63) + b"".join(struct.pack("<Q", n) for n in range(64, 9000))
    orphan = _ubifs_node(11, body)
    padding = _ubifs_node(5, bytes(4))
    path = tmp_path / "ubifs.bin"
    corrupt = orphan[:-1] + bytes([orphan[-1] ^ 1])
    # Malformed overlapping nodes must not consume the CRC budget ahead of real nodes.
    data = corrupt + orphan + padding
    malformed = []
    for i in range(3):
        size = len(data) + (3 - i) * 64
        malformed.append(_ubifs_node(13, struct.pack("<II32x", 1, size), size=size))
    prefix = b"".join(malformed)
    path.write_bytes(prefix + data)
    hits = triage.inspect_binary_headers(tmp_path, path.name, run_binwalk=False)["signatures"]
    assert [(hit["offset"], hit["details"]["node_type"]) for hit in hits if hit["kind"] == "ubifs"] == [
        (len(prefix) + len(corrupt), "orphan"),
        (len(prefix) + len(corrupt) + len(orphan), "padding"),
    ]


def _sparse_image(
    chunks: list[tuple[int, int, bytes]], blocks: int, *, block_size: int = 4096, extended: bool = False,
) -> bytes:
    file_extension = b"head" if extended else b""
    chunk_extension = b"xhdr" if extended else b""
    chunk_header_size = 12 + len(chunk_extension)
    header = struct.pack(
        "<I4H4I", 0xED26FF3A, 1, int(extended), 28 + len(file_extension), chunk_header_size,
        block_size, blocks, len(chunks), 0,
    )
    return header + file_extension + b"".join(
        struct.pack("<HHII", kind, 0, size, chunk_header_size + len(payload)) + chunk_extension + payload
        for kind, size, payload in chunks
    )


@pytest.mark.parametrize("extended", [False, True])
def test_android_sparse_recognizes_embedded_chunk_layout_and_clipped_prefix(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, extended: bool,
) -> None:
    raw = b"firmware" * 512
    fill = b"\x01\x02\x03\x04"
    crc = struct.pack("<I", zlib.crc32(raw + b"\0" * 8192 + fill * 1024))
    blob = _sparse_image(
        [(0xCAC1, 1, raw), (0xCAC3, 2, b""), (0xCAC2, 1, fill), (0xCAC4, 0, crc)], 4, extended=extended,
    )
    prefix = b"firmware:"
    path = tmp_path / "sparse.img"
    path.write_bytes(prefix + blob + b"unrelated data")
    for visible, verified in ((28, False), (128, False), (len(blob) - 4, True), (len(blob), True)):
        monkeypatch.setattr(triage, "MAX_INSPECT_SCAN_BYTES", len(prefix) + visible)
        report = triage.inspect_binary_headers(tmp_path, path.name, run_binwalk=False)
        assert [(h["offset"], h["details"]) for h in report["signatures"] if h["kind"] == "android_sparse"] == [
            (len(prefix), {
                "minor_version": int(extended), "block_size": 4096, "chunk_count": 4,
                "expanded_size_bytes": 16384, "stored_size_bytes": len(blob) if verified else None,
                "structure_verified": verified,
            })
        ]


def test_android_sparse_rejects_inconsistent_sizes_and_never_expands_holes(tmp_path: Path) -> None:
    path = tmp_path / "sparse.img"
    raw = _sparse_image([(0xCAC1, 1, bytes(16))], 1, block_size=16)
    invalid = b"".join((
        _sparse_image([(0xCAC1, 1, bytes(12))], 1, block_size=16),
        _sparse_image([(0xCAC2, 1, bytes(3))], 1),
        _sparse_image([(0xCAC3, 1, b"x")], 1),
        _sparse_image([(0xCAC4, 1, bytes(4))], 1),
        _sparse_image([(0xCAC3, 3, b"")], 1),
        _sparse_image([(0xCAC3, 1, b"")], 3),
        _sparse_image([(0xCAC3, 1, b"")], 1, block_size=4095),
        _sparse_image([(0xCACF, 1, b"")], 1),
        _sparse_image([], 1),
        raw[:4] + b"\x02\0" + raw[6:],
        raw[:20] + struct.pack("<I", 0xFFFFFFFF) + raw[24:],
    ))
    blocks = 0xFFFFFFFF
    hole = _sparse_image([(0xCAC3, blocks, b"")], blocks)
    path.write_bytes(invalid + hole + raw[:-1])
    report = triage.inspect_binary_headers(tmp_path, path.name, run_binwalk=False)
    assert [
        (h["offset"], h["details"]["expanded_size_bytes"], h["details"]["stored_size_bytes"])
        for h in report["signatures"] if h["kind"] == "android_sparse"
    ] == [(len(invalid), blocks * 4096, len(hole))]


def test_android_sparse_preserves_scan_work_after_incomplete_candidates(tmp_path: Path) -> None:
    image = _sparse_image([(0xCAC3, 1, b"")] * 32, 32)
    headers = image[:28] * 129
    path = tmp_path / "sparse.img"
    path.write_bytes(headers + image)
    hits = triage.inspect_binary_headers(tmp_path, path.name, run_binwalk=False)["signatures"]
    assert [
        (hit["offset"], hit["details"]["stored_size_bytes"])
        for hit in hits if hit["kind"] == "android_sparse"
    ] == [(len(headers), len(image))]


@pytest.mark.parametrize(("version", "kernel", "has_ramdisk", "signature"), [
    (3, b"kernel", True, b""), (4, b"kernel", True, b"signature"), (4, b"", True, b""),
    (4, b"kernel", False, b""),
])
def test_android_boot_validates_modern_component_extents_and_clipped_scan(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, version: int, kernel: bytes, has_ramdisk: bool, signature: bytes,
) -> None:
    ramdisk = _cpio_entry(b"init", b"initramfs content") if has_ramdisk else b""
    header_size = 1584 if version == 4 else 1580
    header = struct.pack(
        "<8s9I1536s", b"ANDROID!", len(kernel), len(ramdisk), 0, header_size, 0, 0, 0, 0, version, b"console=tty0",
    )
    if version == 4:
        header += struct.pack("<I", len(signature))
    image = header.ljust(4096, b"\0") + kernel
    if ramdisk:
        image += bytes(-len(image) % 4096) + ramdisk
    if signature:
        image += bytes(-len(image) % 4096) + signature
    decoys = (
        header[:24] + b"\x01" + header[25:] + header[:20] + bytes(4) + header[24:]
        + header[:40] + b"\x02\0\0\0" + header[44:]
    )
    prefix = decoys + b"\xff"
    path = tmp_path / "boot.img"
    expected = {
        "header_version": version, "page_size": 4096, "kernel_size_bytes": len(kernel),
        "ramdisk_size_bytes": len(ramdisk), "signature_size_bytes": len(signature),
        "component_extent_bytes": len(image),
    }
    path.write_bytes(prefix + image)
    for cut in (header_size - 1, header_size, len(image)):
        monkeypatch.setattr(triage, "MAX_INSPECT_SCAN_BYTES", len(prefix) + cut)
        report = triage.inspect_binary_headers(tmp_path, path.name, run_binwalk=False)
        assert [(h["offset"], h["details"]) for h in report["signatures"] if h["kind"] == "android_boot"] == (
            [(len(prefix), expected)] if cut >= header_size else []
        )
        if cut == len(image) and has_ramdisk:
            assert [h["offset"] for h in report["signatures"] if h["kind"] == "cpio"] == [
                len(prefix) + (8192 if kernel else 4096)
            ]
    path.write_bytes(prefix + image[:-1])
    report = triage.inspect_binary_headers(tmp_path, path.name, run_binwalk=False)
    assert not any(h["kind"] == "android_boot" for h in report["signatures"])


def _vendor_boot_header(version: int, page: int, ramdisk: bytes, dtb: bytes) -> bytes:
    return struct.pack(
        "<8s5I2048sI16s2IQ", b"VNDRBOOT", version, page, 0, 0, len(ramdisk), b"", 0, b"board",
        2128 if version == 4 else 2112, len(dtb), 0,
    )


def test_android_vendor_boot_v3_can_span_multiple_header_pages(tmp_path: Path) -> None:
    header = _vendor_boot_header(3, 2048, b"init", b"dtb")
    image = header.ljust(4096, b"\0") + b"init".ljust(2048, b"\0") + b"dtb"
    path = tmp_path / "vendor_boot.img"
    path.write_bytes(image)
    report = triage.inspect_binary_headers(tmp_path, path.name, run_binwalk=False)
    assert [(h["offset"], h["details"]) for h in report["signatures"] if h["kind"] == "android_vendor_boot"] == [
        (0, {"header_version": 3, "page_size": 2048, "ramdisk_size_bytes": 4, "dtb_size_bytes": 3,
             "component_extent_bytes": len(image)}),
    ]
    path.write_bytes(image[:-1])
    report = triage.inspect_binary_headers(tmp_path, path.name, run_binwalk=False)
    assert not any(h["kind"] == "android_vendor_boot" for h in report["signatures"])


def test_android_vendor_boot_v4_checks_fragment_coverage_names_and_table_bounds(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    page = 8192
    ramdisk, dtb, bootconfig = b"0123456789", b"tree", b"config\n"
    stride = 112

    def entry(size: int, offset: int, name: bytes, kind: int = 1) -> bytes:
        return struct.pack("<3I32s68x", size, offset, kind, name)

    def image(table: bytes, *, bytes_declared: int = stride * 2, page_declared: int = page) -> bytes:
        header = _vendor_boot_header(4, page_declared, ramdisk, dtb)
        header += struct.pack("<4I", bytes_declared, 2, stride, len(bootconfig))
        return (
            header.ljust(page, b"\0") + ramdisk.ljust(page, b"\0") + dtb.ljust(page, b"\0")
            + table.ljust(page, b"\0") + bootconfig
        )

    valid_table = entry(3, 7, b"dlkm", 3) + entry(7, 0, b"platform")
    valid = image(valid_table)
    invalid = b"".join((
        image(entry(4, 7, b"dlkm") + entry(7, 0, b"platform")),  # Beyond the ramdisk section.
        image(entry(4, 6, b"dlkm") + entry(7, 0, b"platform")),  # Overlap within the section.
        image(entry(3, 7, b"dlkm") + entry(6, 0, b"platform")),  # Unaccounted byte.
        image(entry(3, 7, b"platform") + entry(7, 0, b"platform")),
        image(entry(3, 7, b"x" * 32) + entry(7, 0, b"platform")),
        image(entry(3, 7, b"dlkm", 4) + entry(7, 0, b"platform")),
        image(valid_table, bytes_declared=len(valid_table) - 1),
        image(valid_table, page_declared=page - 1),
    ))
    prefix = invalid + b"embed:"
    path = tmp_path / "vendor_boot.img"
    path.write_bytes(prefix + valid)
    table_start = 3 * page
    for cut in (2128, table_start + stride, table_start + stride + 44, table_start + 2 * stride, len(valid)):
        monkeypatch.setattr(triage, "MAX_INSPECT_SCAN_BYTES", len(prefix) + cut)
        report = triage.inspect_binary_headers(tmp_path, path.name, run_binwalk=False)
        assert [(h["offset"], h["details"]) for h in report["signatures"] if h["kind"] == "android_vendor_boot"] == [
            (len(prefix), {
                "header_version": 4, "page_size": page, "ramdisk_size_bytes": len(ramdisk), "dtb_size_bytes": len(dtb),
                "component_extent_bytes": len(valid), "bootconfig_size_bytes": len(bootconfig),
                "ramdisk_table_entries": 2, "ramdisk_table_verified": cut >= table_start + len(valid_table),
            }),
        ]
    path.write_bytes(prefix + valid[:-1])
    report = triage.inspect_binary_headers(tmp_path, path.name, run_binwalk=False)
    assert not any(h["kind"] == "android_vendor_boot" for h in report["signatures"])

    for table, cut in (
        (entry(4, 7, b"dlkm") + entry(7, 0, b"platform"), table_start + 44),
        (entry(3, 7, b"platform") + entry(7, 0, b"platform"), table_start + stride + 44),
    ):
        path.write_bytes(image(table))
        monkeypatch.setattr(triage, "MAX_INSPECT_SCAN_BYTES", cut)
        hits = triage.inspect_binary_headers(tmp_path, path.name, run_binwalk=False)["signatures"]
        assert not any(hit["kind"] == "android_vendor_boot" for hit in hits)


@pytest.mark.parametrize("kind", ["sparse", "boot", "vendor"])
def test_android_image_scan_stops_between_candidates(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, kind: str,
) -> None:
    if kind == "sparse":
        image = _sparse_image([(0xCAC3, 1, b"")], 1)
        field = "_ANDROID_SPARSE_HEADER"
    elif kind == "boot":
        header = struct.pack("<8s9I", b"ANDROID!", 1, 0, 0, 1580, 0, 0, 0, 0, 3)
        image = header.ljust(4096, b"\0") + b"k"
        field = "_ANDROID_BOOT_FIELDS"
    else:
        image = _vendor_boot_header(3, 4096, b"init", b"").ljust(4096, b"\0") + b"init"
        field = "_ANDROID_VENDOR_BOOT_FIELDS"
    path = tmp_path / "images.bin"
    path.write_bytes(image * 2)
    cancel = Event()
    offsets = []
    fields = getattr(triage, field)

    class ObservedHeader:
        size = fields.size

        def unpack_from(self, data, off):
            offsets.append(off)
            result = fields.unpack_from(data, off)
            cancel.set()
            return result

    monkeypatch.setattr(triage, field, ObservedHeader())
    with pytest.raises(WorkCancelled):
        triage.inspect_binary_headers(tmp_path, path.name, run_binwalk=False, cancel=cancel)
    assert offsets == [0]


def _avb_meta_fixture(descriptors: bytes, *, signed: bool = False) -> bytes:
    auth = bytes(320) if signed else b""
    key = struct.pack(">I4x512x", 2048) if signed else b""
    aux = descriptors + key
    aux += bytes(-len(aux) % 64)
    header = struct.pack(
        ">4sIIQQI11QII48s80x", b"AVB0", 1, 0, len(auth), len(aux), int(signed),
        0, 32 if signed else 0, 32 if signed else 0, 256 if signed else 0,
        len(descriptors), len(key), 0, 0, 0, len(descriptors), 0, 0, 0, b"fixture",
    )
    return header + auth + aux


def _avb_partition_fixture(metadata: bytes) -> bytes:
    footer = struct.pack(">4s2I3Q28x", b"AVBf", 1, 0, 4096, 8192, len(metadata))
    return (bytes(8192) + metadata).ljust(16384 - len(footer), b"\0") + footer


def test_avb_vbmeta_checks_visible_descriptor_framing_and_auth_extents(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    property_field = struct.pack(">4Q8s", 0, 24, 2, 4, b"id\0test\0")
    unknown = struct.pack(">2Q8s", 9000, 8, b"future")
    valid = _avb_meta_fixture(property_field + unknown, signed=True)
    invalid = b"".join((
        _avb_meta_fixture(property_field[:-1] + b"!"),
        _avb_meta_fixture(struct.pack(">2Q", 0, 0)),
        _avb_meta_fixture(struct.pack(">2Q2I", 3, 8, 0, 39)),
        _avb_meta_fixture(struct.pack(">2Q8s", 9000, 7, b"future")),
        valid[:48] + struct.pack(">Q", 8) + valid[56:],  # Hash/signature overlap.
        valid[:80] + struct.pack(">2Q", len(property_field + unknown), 8) + valid[96:],
        valid[:176] + b"!" + valid[177:],
        valid[:640] + struct.pack(">I", 4096) + valid[644:],  # RSA bits disagree with the algorithm.
    ))
    prefix = invalid + b"\xff"
    path = tmp_path / "vbmeta.bin"
    path.write_bytes(prefix + valid)
    for cut, count in ((255, None), (256, None), (600, None), (640, 2), (len(valid), 2)):
        monkeypatch.setattr(triage, "MAX_INSPECT_SCAN_BYTES", len(prefix) + cut)
        report = triage.inspect_binary_headers(tmp_path, path.name, run_binwalk=False)
        hits = [(h["offset"], h["details"]) for h in report["signatures"] if h["kind"] == "avb_vbmeta"]
        assert hits == ([(len(prefix), {
            "required_libavb_version": "1.0", "algorithm": "SHA256_RSA2048", "flags": 0,
            "vbmeta_size_bytes": len(valid), "descriptor_count": count,
        })] if cut >= 256 else [])


def test_avb_preserves_descriptor_budget_after_incomplete_metadata(tmp_path: Path) -> None:
    descriptor = struct.pack(">2Q8s", 9000, 8, b"future")
    metadata = _avb_meta_fixture(descriptor * 48)
    headers = metadata[:256] * 8
    path = tmp_path / "vbmeta.bin"
    path.write_bytes(headers + metadata)
    hits = triage.inspect_binary_headers(tmp_path, path.name, run_binwalk=False)["signatures"]
    assert [(hit["offset"], hit["details"]["descriptor_count"]) for hit in hits if hit["kind"] == "avb_vbmeta"] == [
        (len(headers), 48),
    ]


def test_avb_cancels_between_metadata_candidates(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    path = tmp_path / "vbmeta.bin"
    path.write_bytes(_avb_meta_fixture(b"") * 2)
    cancel = Event()
    offsets = []
    parse = triage._parse_avb_vbmeta

    def parse_then_cancel(data, off, *args, **kwargs):
        offsets.append(off)
        details = parse(data, off, *args, **kwargs)
        cancel.set()
        return details

    monkeypatch.setattr(triage, "_parse_avb_vbmeta", parse_then_cancel)
    with pytest.raises(WorkCancelled):
        triage.inspect_binary_headers(tmp_path, path.name, run_binwalk=False, cancel=cancel)
    assert offsets == [0]


def test_avb_footer_follows_bounded_link_beyond_uniform_prefix_without_duplicate(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    metadata = _avb_meta_fixture(struct.pack(">2Q2I8s", 3, 16, 0, 4, b"boot"))
    image = _avb_partition_fixture(metadata)
    path = tmp_path / "partition.img"
    path.write_bytes(image)
    for cap in (512, 8192 + 256, len(image)):
        monkeypatch.setattr(triage, "MAX_INSPECT_SCAN_BYTES", cap)
        report = triage.inspect_binary_headers(tmp_path, path.name, run_binwalk=False)
        assert report["sha256"] == hashlib.sha256(image).hexdigest() and report["scanned_bytes"] == cap
        assert [(h["offset"], h["kind"]) for h in report["signatures"] if h["kind"].startswith("avb_")] == [
            (8192, "avb_vbmeta"), (len(image) - 64, "avb_footer"),
        ]
        hit, footer = [h["details"] for h in report["signatures"] if h["kind"].startswith("avb_")]
        assert hit["descriptor_count"] == 1
        assert footer == {
            "footer_version": "1.0", "original_image_size_bytes": 4096,
            "vbmeta_offset": 8192, "vbmeta_size_bytes": len(metadata),
        }
    for corrupt in (
        image[:-44] + struct.pack(">Q", 8200) + image[-36:],
        image[:-36] + struct.pack(">Q", len(metadata) + 1) + image[-28:],
        image[:-1] + b"!",
        image + b"\xFF",
    ):
        path.write_bytes(corrupt)
        report = triage.inspect_binary_headers(tmp_path, path.name, run_binwalk=False)
        assert [(h["offset"], h["kind"]) for h in report["signatures"] if h["kind"].startswith("avb_")] == [
            (8192, "avb_vbmeta"),
        ]


@pytest.mark.parametrize("stop_at", ["invalid_footer", "footer", "metadata"])
def test_avb_tail_cancels_between_reads_and_parsing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, stop_at: str,
) -> None:
    path = tmp_path / "partition.img"
    image = _avb_partition_fixture(_avb_meta_fixture(b""))
    if stop_at == "invalid_footer":
        image = image[:-1] + b"x"
    path.write_bytes(image)
    footer = len(image) - 64
    vbmeta = 8192
    cancelled_offset = vbmeta if stop_at == "metadata" else footer
    reads = []
    cancel = Event()
    pread = triage._pread_exact

    def read_then_cancel(fd: int, size: int, offset: int, clean_rel: str) -> bytes:
        reads.append(offset)
        data = pread(fd, size, offset, clean_rel)
        if offset == cancelled_offset:
            cancel.set()
        return data

    monkeypatch.setattr(triage, "MAX_INSPECT_SCAN_BYTES", 512)
    monkeypatch.setattr(triage, "_pread_exact", read_then_cancel)
    monkeypatch.setattr(triage, "_parse_avb_vbmeta", lambda *_args: pytest.fail("parsed metadata after cancellation"))
    with pytest.raises(WorkCancelled):
        triage.inspect_binary_headers(tmp_path, path.name, run_binwalk=False, cancel=cancel)
    assert reads == ([footer, vbmeta] if stop_at == "metadata" else [footer])


def test_avb_tail_probe_is_covered_by_stable_file_check(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    path = tmp_path / "partition.img"
    image = _avb_partition_fixture(_avb_meta_fixture(b""))
    path.write_bytes(image)
    monkeypatch.setattr(triage, "MAX_INSPECT_SCAN_BYTES", 512)
    pread = triage._pread_exact

    def read_then_grow(fd: int, size: int, offset: int, clean_rel: str) -> bytes:
        data = pread(fd, size, offset, clean_rel)
        if offset == len(image) - 64:
            with path.open("ab") as output:
                output.write(b"x")
        return data

    monkeypatch.setattr(triage, "_pread_exact", read_then_grow)
    with pytest.raises(WorkspaceViolation, match="partition.img.*changed while being read"):
        triage.inspect_binary_headers(tmp_path, path.name, run_binwalk=False)


def _fixture_crc32(blob: bytes | bytearray, state: int = 0xFFFFFFFF, polynomial: int = 0x82F63B78) -> int:
    for octet in blob:
        state ^= octet
        for _ in range(8):
            state = (state >> 1) ^ (polynomial if state & 1 else 0)
    return state


def _ext4_fixture(csum_seed: int | None = None, *, metadata_csum: bool = False) -> bytes:
    sb = bytearray(1024)
    # A single 32-block group, 16 inodes and 4096-byte blocks.
    struct.pack_into("<11I", sb, 0, 16, 32, 0, 16, 5, 0, 2, 2, 32, 32, 16)
    struct.pack_into("<H", sb, 56, 0xEF53)
    struct.pack_into("<I", sb, 76, 1)
    struct.pack_into(
        "<IHHIII", sb, 84, 11, 256, 0, 0, 0xC0 | (0x2000 if csum_seed is not None else 0),
        0x400 if metadata_csum else 0,
    )
    struct.pack_into("<H", sb, 0xFE, 64)
    sb[0x68:0x78] = b"volume-identity!"
    gd = bytearray(struct.pack("<3I52x", 2, 3, 4))
    if metadata_csum:
        sb[0x175] = 1
        seed = _fixture_crc32(sb[0x68:0x78]) if csum_seed is None else csum_seed
        if csum_seed is not None:
            struct.pack_into("<I", sb, 0x270, csum_seed)
        struct.pack_into("<I", sb, 1020, _fixture_crc32(sb[:-4]))
        struct.pack_into("<H", gd, 30, _fixture_crc32(bytes(4) + gd, seed) & 0xFFFF)
    prefix = (bytes(1024) + sb).ljust(4096, b"\0")
    return (prefix + gd).ljust(32 * 4096, b"\0")


@pytest.mark.parametrize("csum_seed", [None, 0x12345678])
def test_ext4_checks_primary_and_group0_checksums_at_their_scan_boundaries(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, csum_seed: int | None,
) -> None:
    image = _ext4_fixture(csum_seed, metadata_csum=True)
    bad_super = image[:1024 + 400] + b"\x01" + image[1024 + 401:]
    bad_descriptor = image[:4096 + 31] + bytes([image[4096 + 31] ^ 1]) + image[4096 + 32:]
    header = _ext4_fixture()
    backup = header[:1024 + 90] + b"\x01" + header[1024 + 91:]
    prefix = bad_super + bad_descriptor + backup + b"\xff"
    path = tmp_path / "embedded.ext4"
    path.write_bytes(prefix + image)
    for limit, expected in (
        (1024 + 0x15B, []), (1024 + 0x15C, [(False, False)]),
        (2048, [(True, False)]), (4096 + 63, [(True, False)]), (4096 + 64, [(True, True)]),
    ):
        monkeypatch.setattr(triage, "MAX_INSPECT_SCAN_BYTES", len(prefix) + limit)
        result = triage.inspect_binary_headers(tmp_path, path.name, run_binwalk=False)
        assert [(h["offset"], h["details"]) for h in result["signatures"] if h["kind"] == "ext4"] == [
            (len(prefix), {
                "size_bytes": len(image), "block_size": 4096, "cluster_size": 4096, "inode_count": 16,
                "block_group_count": 1, "superblock_checksum_verified": super_ok, "group0_descriptor_checked": group_ok,
            })
            for super_ok, group_ok in expected
        ]


@pytest.mark.parametrize("desc_size", [32, 64])
def test_ext4_checks_gdt_crc16_at_descriptor_boundary(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, desc_size: int,
) -> None:
    image = bytearray(_ext4_fixture())
    struct.pack_into("<II", image, 1024 + 0x60, 0xC0 if desc_size == 64 else 0x40, 0x10)
    descriptor = 4096
    checksum = descriptor + 30
    crc_input = image[1024 + 0x68:1024 + 0x78] + bytes(4) + image[descriptor:checksum]
    crc_input += image[checksum + 2:descriptor + desc_size]
    struct.pack_into("<H", image, checksum, _fixture_crc32(crc_input, state=0xFFFF, polynomial=0xA001))
    damaged = image.copy()
    # For the 64-byte case change a byte after the checksum field but outside the address fields.
    damaged[descriptor + (44 if desc_size == 64 else 24)] ^= 1
    path = tmp_path / "gdt-crc.ext4"
    path.write_bytes(damaged + image)
    for end, checked in ((descriptor + desc_size - 1, False), (descriptor + desc_size, True)):
        monkeypatch.setattr(triage, "MAX_INSPECT_SCAN_BYTES", len(image) + end)
        hits = triage.inspect_binary_headers(tmp_path, path.name, run_binwalk=False)["signatures"]
        assert [(h["offset"], h["details"]["group0_descriptor_checked"]) for h in hits if h["kind"] == "ext4"] == [
            (len(image), checked),
        ]


@pytest.mark.parametrize("flex", [False, True])
@pytest.mark.parametrize("location", [(32, 33, 34), (2, 3, 31)])
def test_ext4_checks_visible_group0_addresses_against_group_boundary(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, flex: bool, location: tuple[int, int, int],
) -> None:
    image = bytearray(_ext4_fixture())
    image.extend(bytes(len(image)))
    struct.pack_into("<2I", image, 1024, 64, 64)
    struct.pack_into("<I", image, 1024 + 0x28, 32)
    struct.pack_into("<I", image, 1024 + 0x60, 0xC0 | (0x200 if flex else 0))
    struct.pack_into("<3I", image, 4096, *location)
    path = tmp_path / "group0.ext4"
    path.write_bytes(image)
    for cut, expected in ((43, [False]), (44, [False] if flex else []), (64, [True] if flex else [])):
        monkeypatch.setattr(triage, "MAX_INSPECT_SCAN_BYTES", 4096 + cut)
        hits = triage.inspect_binary_headers(tmp_path, path.name, run_binwalk=False)["signatures"]
        assert [h["details"]["group0_descriptor_checked"] for h in hits if h["kind"] == "ext4"] == expected


def test_ext4_stops_between_superblock_candidates(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    path = tmp_path / "embedded.ext4"
    path.write_bytes(_ext4_fixture() * 2)
    cancel = Event()
    slots = []
    validate = triage._has_ext4_group0

    def validate_then_cancel(data, slot, *args):
        slots.append(slot)
        result = validate(data, slot, *args)
        cancel.set()
        return result

    monkeypatch.setattr(triage, "_has_ext4_group0", validate_then_cancel)
    with pytest.raises(WorkCancelled):
        triage.inspect_binary_headers(tmp_path, path.name, run_binwalk=False, cancel=cancel)
    assert slots == [4096]


def test_ext4_rejects_impossible_inode_bitmap_and_image_extents(tmp_path: Path) -> None:
    image = _ext4_fixture()
    odd_inode_count = bytearray(image)
    struct.pack_into("<I", odd_inode_count, 1024, 17)
    struct.pack_into("<I", odd_inode_count, 1024 + 0x28, 17)
    struct.pack_into("<H", odd_inode_count, 1024 + 0x58, 4096)
    invalid = b"".join((
        image[:1024] + struct.pack("<I", 17) + image[1028:],  # Group and total inode counts disagree.
        image[:4096] + struct.pack("<I", 4) + image[4100:],  # Block bitmap overlaps the inode table.
        image[:4096 + 36] + struct.pack("<I", 1) + image[4096 + 40:],  # Inode bitmap beyond the image.
        image[:1024 + 0xFE] + struct.pack("<H", 48) + image[1024 + 0x100:],  # Too small for a 64-bit descriptor.
        odd_inode_count,  # The inode bitmap needs a whole number of bytes.
    ))
    path = tmp_path / "bad.ext4"
    path.write_bytes(invalid + image + image[:-1])
    result = triage.inspect_binary_headers(tmp_path, path.name, run_binwalk=False)
    assert [
        (h["offset"], h["details"]["superblock_checksum_verified"])
        for h in result["signatures"] if h["kind"] == "ext4"
    ] == [(len(invalid), None)]


def test_ext4_uses_high_block_count_with_a_clipped_64bit_superblock() -> None:
    prefix = bytearray(_ext4_fixture()[:1024 + 0x15C])
    blocks, groups = (1 << 32) + 32, (1 << 17) + 1
    struct.pack_into("<I", prefix, 1024, groups * 16)
    struct.pack_into("<2I", prefix, 1024 + 0x20, 32768, 32768)
    struct.pack_into("<I", prefix, 1024 + 0x150, 1)
    size = blocks * 4096
    assert not list(triage._ext4_filesystems(bytes(prefix), size - 1, cancel=None))
    (offset, info), = triage._ext4_filesystems(bytes(prefix), size, cancel=None)
    assert offset == 0 and info["size_bytes"] == size and info["block_group_count"] == groups


_EROFS_UUID = UUID("b291516a-6806-45b3-be62-df39782c3b82")


def _erofs_fixture(block_size: int = 4096, *, checksum: bool = False) -> tuple[bytearray, int, int]:
    root_meta = max(block_size, 2048)
    image = bytearray(root_meta + block_size)
    root = root_meta + 32
    sb = 1024
    struct.pack_into("<IIIBBHQ", image, sb, 0xE0F5E1E2, 0, int(checksum), block_size.bit_length() - 1, 0, 1, 2)
    struct.pack_into("<III", image, sb + 36, len(image) // block_size, root_meta // block_size, 0)
    image[sb + 48 : sb + 64] = _EROFS_UUID.bytes
    image[sb + 64 : sb + 80] = b"system-rootfs-01"
    struct.pack_into("<HHH", image, root, 5, 1, 0o40755)  # Extended inline directory with a 12-byte xattr body.
    struct.pack_into("<Q", image, root + 8, 24)
    checksum_end = block_size if block_size > 1024 else sb + block_size
    if checksum:
        struct.pack_into("<I", image, sb + 4, _fixture_crc32(image[sb:checksum_end]))
    return image, root, checksum_end


@pytest.mark.parametrize("block_size", [512, 1024, 2048, 4096, 65536])
def test_erofs_verifies_crc_and_root_inode_at_independent_scan_boundaries(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, block_size: int,
) -> None:
    image, root, checksum_end = _erofs_fixture(block_size, checksum=True)
    corrupted = bytearray(image)
    corrupted[1024 + 119] ^= 1
    path = tmp_path / "embedded.erofs"
    prefix = corrupted + b"no-alignment"
    path.write_bytes(prefix + image)
    for limit, expected in (
        (1151, None), (1152, (False, False)), (checksum_end - 1, (False, False)),
        (checksum_end, (True, False)), (root + 99, (True, False)), (root + 100, (True, True)),
    ):
        monkeypatch.setattr(triage, "MAX_INSPECT_SCAN_BYTES", len(prefix) + limit)
        result = triage.inspect_binary_headers(tmp_path, path.name, run_binwalk=False)
        hits = [h for h in result["signatures"] if h["kind"] == "erofs"]
        if expected is None:
            assert not hits
            continue
        (hit,) = hits
        assert hit["offset"] == len(prefix)
        assert hit["details"] == {
            "size_bytes": len(image), "block_size": block_size, "inode_count": 2,
            "uuid": str(_EROFS_UUID), "label": "system-rootfs-01", "external_device_count": 0,
            "superblock_checksum_verified": expected[0], "root_inode_checked": expected[1],
        }


@pytest.mark.parametrize(
    "corruption", ["format", "mode", "xattrs", "extslot", "feature", "inode_pointer", "negative_size", "truncated"],
)
def test_erofs_rejects_bad_root_superblock_or_extent_without_relying_on_crc(corruption: str) -> None:
    image, root, _ = _erofs_fixture()
    if corruption == "truncated":
        del image[-1:]
    else:
        off, fmt, value = {
            "format": (root, "<H", 14),
            "mode": (root + 4, "<H", 0o100644),
            "xattrs": (root + 2, "<H", 0xFFFF),
            "extslot": (1024 + 13, "<B", 255),  # Extended superblock overlaps the root inode.
            "feature": (1024 + 80, "<I", 0x200),
            "inode_pointer": (1024 + 40, "<I", 2),
            "negative_size": (root + 8, "<Q", 1 << 63),
        }[corruption]
        struct.pack_into(fmt, image, off, value)
    assert not list(triage._erofs_filesystems(bytes(image), len(image), cancel=None))


def test_erofs_bounds_external_device_table_without_requiring_external_payload() -> None:
    image, _, _ = _erofs_fixture()
    struct.pack_into("<I2xHH", image, 1024 + 80, 8, 2, 9)
    (_, info), = triage._erofs_filesystems(bytes(image), len(image), cancel=None)
    assert info["external_device_count"] == 2
    assert info["size_bytes"] == len(image)
    struct.pack_into("<H", image, 1024 + 86, 100)
    assert not list(triage._erofs_filesystems(bytes(image), len(image), cancel=None))


@pytest.mark.parametrize("limit_kind", ["block", "device_table"])
def test_erofs_root_inline_tail_must_fit_available_metadata_space(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, limit_kind: str,
) -> None:
    image, root, _ = _erofs_fixture()
    limit = len(image)
    if limit_kind == "device_table":
        limit = 4224
        struct.pack_into("<I2xHH", image, 1024 + 80, 8, 1, limit // 128)
    root_end = root + 76  # Extended inode and 12-byte xattr body.
    struct.pack_into("<Q", image, root + 8, limit - root_end)
    path = tmp_path / "inline.erofs"
    padding = b"unaligned"
    path.write_bytes(padding + image)
    for visible, checked in ((limit - 1, False), (limit, True)):
        monkeypatch.setattr(triage, "MAX_INSPECT_SCAN_BYTES", len(padding) + visible)
        hits = triage.inspect_binary_headers(tmp_path, path.name, run_binwalk=False)["signatures"]
        assert [(hit["offset"], hit["details"]["root_inode_checked"]) for hit in hits if hit["kind"] == "erofs"] == [
            (len(padding), checked),
        ]
    # Include actual backing bytes in the block case so the test distinguishes block and file bounds.
    if limit_kind == "block":
        image.extend(bytes(4096))
        struct.pack_into("<I", image, 1024 + 36, len(image) // 4096)
    struct.pack_into("<Q", image, root + 8, limit - root_end + 1)
    assert not list(triage._erofs_filesystems(bytes(image), len(image), cancel=None))


def test_erofs_cancels_between_candidates(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    image, _, _ = _erofs_fixture()
    path = tmp_path / "embedded.erofs"
    path.write_bytes(image + image)
    cancel = Event()
    positions = []
    read_inode = triage._erofs_inode

    def cancel_after_inode(data, pos, *args):
        positions.append(pos)
        value = read_inode(data, pos, *args)
        cancel.set()
        return value

    monkeypatch.setattr(triage, "_erofs_inode", cancel_after_inode)
    with pytest.raises(WorkCancelled):
        triage.inspect_binary_headers(tmp_path, path.name, run_binwalk=False, cancel=cancel)
    assert positions == [4096 + 32]


def test_erofs_reports_unknown_counts_and_checks_a_wide_root_nid() -> None:
    image, _, _ = _erofs_fixture()
    struct.pack_into("<Q", image, 1024 + 16, 0)
    struct.pack_into("<I", image, 1024 + 36, 0)
    (_, info), = triage._erofs_filesystems(bytes(image), len(image), cancel=None)
    assert info["inode_count"] is None and info["size_bytes"] is None and info["root_inode_checked"]

    struct.pack_into("<I", image, 1024 + 80, 0x80)
    struct.pack_into("<Q", image, 1024 + 112, (1 << 16) + 1)
    size = (1 << 32) * 4096  # High block count comes from the old 16-bit root NID field.
    (_, info), = triage._erofs_filesystems(bytes(image), size, cancel=None)
    assert info["size_bytes"] == size and not info["root_inode_checked"]
    assert not list(triage._erofs_filesystems(bytes(image), size - 1, cancel=None))


@pytest.mark.parametrize("corrupt", ["type", "recursive", "short"])
def test_erofs_bounds_metabox_root_without_decoding_metadata(corrupt: str) -> None:
    image, box, _ = _erofs_fixture()
    image[1024 + 13] = 1
    struct.pack_into("<H", image, 1024 + 14, 0)  # Wide roots repurpose this field for the block count high word.
    struct.pack_into("<I", image, 1024 + 80, 0x180)
    struct.pack_into("<QQQ", image, 1024 + 112, (1 << 63) | 5, 0, 1)
    struct.pack_into("<4HI", image, box, 2, 0, 0o100644, 1, 6 * 32)
    for scan_end in (1159, box + 11, len(image)):
        (_, info), = triage._erofs_filesystems(bytes(image[:scan_end]), len(image), cancel=None)
        assert not info["root_inode_checked"]
    if corrupt == "type":
        struct.pack_into("<H", image, box + 4, 0o40755)
    elif corrupt == "recursive":
        struct.pack_into("<Q", image, 1024 + 128, (1 << 63) | 1)
    else:
        struct.pack_into("<I", image, box + 8, 6 * 32 - 1)
    assert not list(triage._erofs_filesystems(bytes(image), len(image), cancel=None))


_F2FS_FIXTURE_UUID = UUID("d8543408-4382-46cf-98f8-36a29869f3ce")


def _f2fs_fixture(block: int = 4096, *, checksum: bool = True, devices: tuple[int, ...] = ()) -> tuple[bytearray, int]:
    sb = bytearray(3072)
    blocks = 2 + 9 * 512 + 6
    struct.pack_into("<IHH7IQ", sb, 0, 0xF2F52010, 1, 15, 9, block.bit_length() - 10, block.bit_length() - 1,
                     9, 1, 1, 3068 if checksum else 0, blocks)
    struct.pack_into("<16I", sb, 44, 2, 9, 2, 2, 2, 1, 2,
                     2, 2, 1026, 2050, 3074, 3586, 3, 1, 2)
    sb[108:124] = _F2FS_FIXTURE_UUID.bytes
    label = "用户数据".encode("utf-16-le")
    sb[124:124 + len(label)] = label
    for i, segments in enumerate(devices):
        struct.pack_into("<64sI", sb, 2201 + i * 68, f"device{i}".encode(), segments)
    if checksum:
        struct.pack_into("<I", sb, 2180, 0x800)
        struct.pack_into("<I", sb, 3068, _fixture_crc32(sb[:-4], 0xF2F52010, 0xEDB88320))
    prefix = bytearray(block * 2)
    prefix[1024:4096] = sb
    prefix[block + 1024:block + 4096] = sb
    return prefix, blocks * block


def _f2fs_fixture_write_checkpoint(
    prefix: bytearray, block: int, at: int, *, early_crc: bool, footer_version: int = 11, summary: int = 1,
) -> None:
    pack = 6
    prefix.extend(bytes(max(0, at + pack * block - len(prefix))))
    offset = 192 if early_crc else block - 4
    for start, version in ((at, 11), (at + (pack - 1) * block, footer_version)):
        struct.pack_into("<Q", prefix, start, version)
        struct.pack_into("<II", prefix, start + 136, pack, summary)
        struct.pack_into("<I", prefix, start + 164, offset)
        covered = prefix[start:start + offset] + prefix[start + offset + 4:start + block]
        struct.pack_into("<I", prefix, start + offset, _fixture_crc32(covered, 0xF2F52010, 0xEDB88320))


@pytest.mark.parametrize(("block", "checksum"), [(4096, True), (16384, False), (65536, True)])
def test_f2fs_reports_one_hit_for_embedded_mirrors_and_requires_a_full_superblock(block: int, checksum: bool) -> None:
    prefix, size = _f2fs_fixture(block, checksum=checksum)
    artifact = b"header!" + prefix
    assert not list(triage._f2fs_filesystems(artifact[:7 + 4095], 7 + size))
    for limit in (7 + 4096, len(artifact)):
        (base, info), = triage._f2fs_filesystems(artifact[:limit], 7 + size)
        assert base == 7
        assert info == {
            "size_bytes": size, "volume_size_bytes": size, "minimum_primary_size_bytes": None, "block_size": block,
            "sector_size": 512, "version": "1.15", "segment_count": 9, "uuid": str(_F2FS_FIXTURE_UUID),
            "label": "用户数据", "device_count": 1, "superblock_copy": "primary",
            "superblock_checksum_verified": True if checksum else None,
        }


def test_f2fs_uses_the_visible_mirror_geometry_when_the_checkpoint_is_not_scanned() -> None:
    prefix, size = _f2fs_fixture()
    base = 4096 + 19
    artifact = bytes(base) + prefix
    mirror_header_end = base + 5120 + 124
    assert not list(triage._f2fs_filesystems(artifact[:mirror_header_end - 1], base + size))
    (offset, info), = triage._f2fs_filesystems(artifact[:mirror_header_end], base + size)
    assert offset == base and info["superblock_copy"] == "primary" and info["superblock_checksum_verified"]


@pytest.mark.parametrize(("second_pack", "early_crc"), [(False, False), (True, True)])
def test_f2fs_locates_a_lone_backup_in_a_padded_artifact_using_either_checkpoint(
    second_pack: bool, early_crc: bool,
) -> None:
    block = 4096
    prefix, size = _f2fs_fixture(block)
    prefix[:block] = bytes(block)
    at = (2 + (512 if second_pack else 0)) * block
    _f2fs_fixture_write_checkpoint(prefix, block, at, early_crc=early_crc)
    extra = b"prefix"
    file_size = len(extra) + size + 2 * block
    artifact = extra + prefix
    assert not list(triage._f2fs_filesystems(artifact[:-1], file_size))
    (base, info), = triage._f2fs_filesystems(artifact, file_size)
    assert base == len(extra) and info["superblock_copy"] == "backup" and info["superblock_checksum_verified"]
    prefix[at] ^= 1
    assert not list(triage._f2fs_filesystems(extra + prefix, file_size))


@pytest.mark.parametrize("fault", ["footer_crc", "footer_version", "summary_in_payload"])
def test_f2fs_rejects_uncommitted_checkpoint_evidence(fault: str) -> None:
    block = 4096
    prefix, size = _f2fs_fixture(block, checksum=False)
    prefix[:block] = bytes(block)
    if fault == "summary_in_payload":
        struct.pack_into("<I", prefix, block + 1024 + 1664, 1)
    at = 2 * block
    _f2fs_fixture_write_checkpoint(
        prefix, block, at, early_crc=False, footer_version=12 if fault == "footer_version" else 11,
    )
    if fault == "footer_crc":
        prefix[at + 6 * block - 1] ^= 1
    assert not list(triage._f2fs_filesystems(bytes(prefix), size + 2 * block))
    if fault == "summary_in_payload":
        _f2fs_fixture_write_checkpoint(prefix, block, at, early_crc=False, summary=2)
        (offset, info), = triage._f2fs_filesystems(bytes(prefix), size + 2 * block)
        assert offset == 0 and info["superblock_copy"] == "backup"


def test_f2fs_does_not_choose_between_two_complete_checkpoint_placements() -> None:
    block = 4096
    prefix, size = _f2fs_fixture(block)
    prefix[:block] = bytes(block)
    _f2fs_fixture_write_checkpoint(prefix, block, 2 * block, early_crc=True)
    (offset, info), = triage._f2fs_filesystems(bytes(prefix), size + 2 * block)
    assert offset == 0 and info["superblock_copy"] == "backup"
    _f2fs_fixture_write_checkpoint(prefix, block, 3 * block, early_crc=False)
    assert not list(triage._f2fs_filesystems(bytes(prefix), size + 2 * block))


def test_f2fs_checkpoint_inference_never_uses_bytes_beyond_the_declared_primary_device() -> None:
    block = 4096
    prefix, _ = _f2fs_fixture(block, devices=(1, 8))
    prefix[:block] = bytes(block)
    primary_size = (2 + 512) * block
    _f2fs_fixture_write_checkpoint(prefix, block, primary_size, early_crc=True)
    assert not list(triage._f2fs_filesystems(bytes(prefix), len(prefix) + block))
    _f2fs_fixture_write_checkpoint(prefix, block, 2 * block, early_crc=False)
    (offset, info), = triage._f2fs_filesystems(bytes(prefix), len(prefix) + block)
    assert offset == 0 and info["superblock_copy"] == "backup" and info["minimum_primary_size_bytes"] == primary_size


def test_f2fs_does_not_mistake_a_truncated_embedded_primary_for_a_backup() -> None:
    prefix, size = _f2fs_fixture(checksum=False)
    embedded_at = 4096 + 19
    artifact = bytes(embedded_at) + prefix[:4096]
    assert not list(triage._f2fs_filesystems(artifact, embedded_at + size - 1))


def test_f2fs_rejects_broken_segment_boundary_device_count_and_superblock_crc() -> None:
    for off, value in [(68, 500), (76, 3), (100, 8), (1664, 504)]:
        prefix, size = _f2fs_fixture(checksum=False)
        for sb in (1024, 5120):
            struct.pack_into("<I", prefix, sb + off, value)
        assert not list(triage._f2fs_filesystems(bytes(prefix), size))

    prefix, size = _f2fs_fixture()
    prefix[1024 + 3068] ^= 1
    with_backup = bytes(prefix)
    (base, info), = triage._f2fs_filesystems(with_backup, size)
    assert base == 0 and info["superblock_copy"] == "backup"
    prefix[5120 + 3068] ^= 1
    assert not list(triage._f2fs_filesystems(bytes(prefix), size))


def test_f2fs_bounds_multidevice_images_against_the_primary_extent() -> None:
    prefix, volume_size = _f2fs_fixture(devices=(5, 4))
    primary_size = (2 + 5 * 512) * 4096
    (base, info), = triage._f2fs_filesystems(bytes(prefix), primary_size)
    assert base == 0 and info["device_count"] == 2 and info["size_bytes"] is None
    assert info["minimum_primary_size_bytes"] == primary_size and info["volume_size_bytes"] == volume_size
    assert not list(triage._f2fs_filesystems(bytes(prefix), primary_size - 1))
    bad, _ = _f2fs_fixture(checksum=False, devices=(5, 3))
    assert not list(triage._f2fs_filesystems(bytes(bad), primary_size))


def test_header_inspection_finds_f2fs_in_sparse_artifact(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    prefix, size = _f2fs_fixture()
    path = tmp_path / "vendor.img"
    with path.open("wb") as stream:
        stream.write(b"padding" + prefix)
        stream.truncate(7 + size)
    monkeypatch.setattr(triage, "MAX_INSPECT_SCAN_BYTES", 7 + len(prefix))
    result = triage.inspect_binary_headers(tmp_path, path.name, run_binwalk=False)
    (hit,) = [h for h in result["signatures"] if h["kind"] == "f2fs"]
    assert hit["offset"] == 7 and hit["details"]["size_bytes"] == size


def test_f2fs_cancels_between_signature_candidates(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    prefix, size = _f2fs_fixture()
    path = tmp_path / "vendor.img"
    with path.open("wb") as stream:
        stream.write(prefix + prefix)
        stream.truncate(size + len(prefix))
    monkeypatch.setattr(triage, "MAX_INSPECT_SCAN_BYTES", 2 * len(prefix))
    cancel = Event()
    locations = []
    read_devices = triage._f2fs_devices

    def cancel_after_first(data, sb, segments):
        locations.append(sb)
        devices = read_devices(data, sb, segments)
        cancel.set()
        return devices

    monkeypatch.setattr(triage, "_f2fs_devices", cancel_after_first)
    with pytest.raises(WorkCancelled):
        triage.inspect_binary_headers(tmp_path, path.name, run_binwalk=False, cancel=cancel)
    assert locations == [1024]


_BTRFS_FIXTURE_FSID = UUID("4e12fbfe-8349-4277-84d0-73aa94eaeafa")
_BTRFS_FIXTURE_DEVICE = UUID("7599d691-76cd-403d-8680-91a091112fc3")


def _seal_btrfs_fixture(sb: bytearray, algorithm: int) -> None:
    body = sb[32:]
    if algorithm == 0:
        digest = struct.pack("<I", _fixture_crc32(body) ^ 0xFFFFFFFF)
    elif algorithm == 2:
        digest = hashlib.sha256(body).digest()
    elif algorithm == 3:
        digest = hashlib.blake2b(body, digest_size=32).digest()
    else:
        raise ValueError(algorithm)
    sb[:len(digest)] = digest


def _btrfs_fixture(
    physical: int = 65536, size: int = 8 << 20, *, algorithm: int = 2, multi: bool = False,
) -> bytearray:
    sb = bytearray(4096)
    sb[32:48] = _BTRFS_FIXTURE_FSID.bytes
    sb[64:72] = b"_BHRfS_M"
    struct.pack_into("<Q", sb, 48, physical)
    # Logical block addresses need not fall inside the physical image.
    struct.pack_into("<4Q", sb, 72, 17, 1 << 43, 1 << 42, 0)
    struct.pack_into("<4Q5I", sb, 112, size * (3 if multi else 1), 7 * 16384, 6, (2 if multi else 1),
                     4096, 16384, 16384, 4096, (129 if multi else 97))
    struct.pack_into("<H", sb, 196, algorithm)
    struct.pack_into("<3Q", sb, 201, 1, size, 2 << 20)
    sb[267:283] = _BTRFS_FIXTURE_DEVICE.bytes
    sb[283:299] = _BTRFS_FIXTURE_FSID.bytes
    sb[299:308] = b"firmware!"
    off = 0x32B
    struct.pack_into("<QBQ4Q3I2H", sb, off, 256, 228, 1 << 42,
                     1 << 20, 2, 65536, (18 if multi else 2), 65536, 65536, 4096, (2 if multi else 1), 1)
    struct.pack_into("<2Q16s", sb, off + 65, 1, 1 << 20, _BTRFS_FIXTURE_DEVICE.bytes)
    if multi:
        # A stripe on a different device need not fit the local device's extent.
        struct.pack_into("<2Q16s", sb, off + 97, 2, size + (1 << 20), UUID(int=2).bytes)
    _seal_btrfs_fixture(sb, algorithm)
    return sb


@pytest.mark.parametrize(("algorithm", "name"), [(0, "crc32c"), (2, "sha256"), (3, "blake2b")])
def test_btrfs_accepts_only_complete_checksummed_embedded_superblocks(algorithm: int, name: str) -> None:
    physical = 65536
    sb = _btrfs_fixture(algorithm=algorithm)
    prefix = b"odd-offset" + bytes(physical)
    image = prefix + sb
    size = 8 << 20
    assert not list(triage._btrfs_embedded(image[:-1], 10 + size))
    assert not list(triage._btrfs_embedded(image, 10 + size - 1))
    (base, info), = triage._btrfs_embedded(image, 10 + size)
    assert base == 10 and info["checksum"] == name and info["superblock_offset"] == physical
    assert info["size_bytes"] == info["volume_size_bytes"] == size
    assert info["device_uuid"] == str(_BTRFS_FIXTURE_DEVICE) and info["uuid"] == str(_BTRFS_FIXTURE_FSID)
    assert info["label"] == "firmware!" and info["system_chunk_count"] == 1
    sb[-1] ^= 1
    assert not list(triage._btrfs_embedded(prefix + sb, 10 + size))


@pytest.mark.parametrize(("payload", "expected"), [(b"", 0xEF46DB3751D8E999), (b"hello", 0x26C7827D889F6DA3)])
def test_xxhash64_matches_reference_vectors(payload: bytes, expected: int) -> None:
    assert triage._xxh64(memoryview(payload)) == expected


@pytest.mark.parametrize("corruption", ["array", "profile", "uuid", "logical_gap", "stripe_end", "metadata_uuid"])
def test_btrfs_rejects_invalid_system_chunks_even_with_a_valid_checksum(corruption: str) -> None:
    size = 8 << 20
    sb = _btrfs_fixture(multi=True)
    if corruption == "uuid":
        sb[0x32B + 65 + 16] ^= 1
    else:
        off, fmt, value = {
            "array": (160, "<I", 128),  # The last stripe crosses the system array boundary.
            "profile": (0x32B + 41, "<Q", 34),  # DUP cannot substitute for a remote RAID1 device.
            "logical_gap": (88, "<Q", (1 << 42) + (1 << 20) - 4096),
            "stripe_end": (0x32B + 65 + 8, "<Q", size),
            "metadata_uuid": (188, "<Q", 1 << 10),
        }[corruption]
        struct.pack_into(fmt, sb, off, value)
    _seal_btrfs_fixture(sb, 2)
    assert not list(triage._btrfs_embedded(bytes(65537) + sb, 1 + size))


def test_btrfs_accepts_raid0_with_one_stripe() -> None:
    size = 8 << 20
    sb = _btrfs_fixture(size=size)
    struct.pack_into("<Q", sb, 0x32B + 41, 2 | (1 << 3))
    _seal_btrfs_fixture(sb, 2)
    (offset, info), = triage._btrfs_embedded(bytes(65537) + sb, 1 + size)
    assert offset == 1 and info["system_chunk_count"] == info["device_count"] == 1


def test_btrfs_rejects_overlapping_local_stripes_in_distinct_system_chunks() -> None:
    size = 8 << 20
    sb = _btrfs_fixture(size=size)
    start, chunk_size = 0x32B, 97
    second = start + chunk_size
    sb[second : second + chunk_size] = sb[start:second]
    struct.pack_into("<I", sb, 160, chunk_size * 2)
    struct.pack_into("<Q", sb, second + 9, (1 << 42) + (1 << 20))
    struct.pack_into("<Q", sb, start + 73, 2 << 20)  # Physical order differs from logical order.
    _seal_btrfs_fixture(sb, 2)
    (_, info), = triage._btrfs_embedded(bytes(65537) + sb, 1 + size)
    assert info["system_chunk_count"] == 2
    struct.pack_into("<Q", sb, second + 73, (1 << 20) + 4096)
    _seal_btrfs_fixture(sb, 2)
    assert not list(triage._btrfs_embedded(bytes(65537) + sb, 1 + size))


def test_btrfs_dup_rejects_different_device_uuids_even_on_a_remote_device() -> None:
    size = 8 << 20
    sb = _btrfs_fixture(size=size, multi=True)
    struct.pack_into("<Q", sb, 0x32B + 41, 2 | (1 << 5))
    remote = UUID(int=2).bytes
    struct.pack_into("<2Q16s", sb, 0x32B + 65, 2, 1 << 20, remote)
    struct.pack_into("<2Q16s", sb, 0x32B + 97, 2, 2 << 20, remote)
    _seal_btrfs_fixture(sb, 2)
    (_, info), = triage._btrfs_embedded(bytes(65537) + sb, 1 + size)
    assert info["system_chunk_count"] == 1 and info["device_count"] == 2
    sb[0x32B + 97 + 16] ^= 1
    _seal_btrfs_fixture(sb, 2)
    assert not list(triage._btrfs_embedded(bytes(65537) + sb, 1 + size))


def test_btrfs_distinguishes_device_extent_and_metadata_uuid_on_a_multi_device_filesystem() -> None:
    size = 8 << 20
    sb = _btrfs_fixture(multi=True)
    struct.pack_into("<Q", sb, 188, 1 << 10)
    metadata = UUID(int=3).bytes
    sb[0x23B:0x24B] = metadata
    sb[283:299] = metadata
    _seal_btrfs_fixture(sb, 2)
    (base, info), = triage._btrfs_embedded(bytes(65537) + sb, 1 + size)
    assert base == 1 and info["device_count"] == 2
    assert info["uuid"] == str(_BTRFS_FIXTURE_FSID)
    assert info["size_bytes"] == size and info["volume_size_bytes"] == 3 * size


@pytest.mark.parametrize("has_primary", [False, True])
def test_btrfs_checks_fixed_copies_in_priority_order_beyond_the_prefix(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, has_primary: bool,
) -> None:
    mirror = 64 << 20
    size = mirror + 8192
    path = tmp_path / "mirror.img"
    with path.open("wb") as stream:
        if has_primary:
            stream.seek(65536)
            stream.write(_btrfs_fixture(size=size))
        stream.seek(mirror)
        stream.write(_btrfs_fixture(mirror, size))
        stream.truncate(size)
    monkeypatch.setattr(triage, "MAX_INSPECT_SCAN_BYTES", 512)
    pread = triage._pread_exact
    probes = []

    def record_probe(fd, length, offset, path):
        if offset in (65536, mirror) and length == 4096:
            probes.append(offset)
        return pread(fd, length, offset, path)

    monkeypatch.setattr(triage, "_pread_exact", record_probe)
    result = triage.inspect_binary_headers(tmp_path, path.name, run_binwalk=False)
    (hit,) = [h for h in result["signatures"] if h["kind"] == "btrfs"]
    assert result["scanned_bytes"] == 512 and hit["offset"] == 0
    assert hit["details"]["superblock_offset"] == (65536 if has_primary else mirror)
    assert hit["details"]["size_bytes"] == size
    assert probes == ([65536] if has_primary else [65536, mirror])


def test_btrfs_mirror_probe_is_covered_by_stable_file_check(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    mirror = 64 << 20
    path = tmp_path / "changing.img"
    with path.open("wb") as stream:
        stream.seek(mirror)
        stream.write(_btrfs_fixture(mirror, mirror + 4096))
    monkeypatch.setattr(triage, "MAX_INSPECT_SCAN_BYTES", 512)
    pread = triage._pread_exact

    def read_then_grow(fd: int, size: int, offset: int, clean_rel: str) -> bytes:
        data = pread(fd, size, offset, clean_rel)
        if offset == mirror:
            with path.open("ab") as output:
                output.write(b"x")
        return data

    monkeypatch.setattr(triage, "_pread_exact", read_then_grow)
    with pytest.raises(WorkspaceViolation, match="changing.img.*changed while being read"):
        triage.inspect_binary_headers(tmp_path, path.name, run_binwalk=False)


def test_btrfs_cancellation_stops_fixed_copy_probes(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    mirror = 64 << 20
    path = tmp_path / "mirrors.img"
    with path.open("wb") as stream:
        stream.truncate(mirror + 4096)
    monkeypatch.setattr(triage, "MAX_INSPECT_SCAN_BYTES", 512)
    pread = triage._pread_exact
    cancel = Event()
    probes = []

    def cancel_after_primary(fd, length, offset, path):
        raw = pread(fd, length, offset, path)
        if offset in (65536, mirror) and length == 4096:
            probes.append(offset)
            cancel.set()
        return raw

    monkeypatch.setattr(triage, "_pread_exact", cancel_after_primary)
    with pytest.raises(WorkCancelled):
        triage.inspect_binary_headers(tmp_path, path.name, run_binwalk=False, cancel=cancel)
    assert probes == [65536]


def test_btrfs_cancellation_stops_embedded_candidates() -> None:
    size = 8 << 20
    candidate = bytes(65536) + _btrfs_fixture(size=size)
    cancel = Event()
    results = triage._btrfs_embedded(b"x" + candidate * 2, 1 + len(candidate) + size, cancel=cancel)
    assert next(results)[0] == 1
    cancel.set()
    with pytest.raises(WorkCancelled):
        next(results)


_XFS_FIXTURE_UUID = UUID("79e68ee0-b594-427e-b3ee-63b2cc44fdab")
_XFS_FIXTURE_META = UUID("6e023767-e383-4bb5-a021-f1355f0b5e2d")


def _seal_xfs_sector(data: bytearray, pos: int, sector: int, word: int) -> None:
    struct.pack_into("<I", data, pos + word, 0)
    struct.pack_into("<I", data, pos + word, _fixture_crc32(data[pos:pos + sector]) ^ 0xFFFFFFFF)


def _xfs_fixture(
    *, block: int = 4096, sector: int = 512, group: int = 0, metadata_uuid: bool = False,
    external: bool = False,
) -> tuple[bytearray, int, int]:
    ag_blocks = (16 << 20) // block + 3
    blocks = 2 * ag_blocks + ag_blocks // 2
    ag_len = min(ag_blocks, blocks - group * ag_blocks)
    block_log, sector_log, ag_log = block.bit_length() - 1, sector.bit_length() - 1, (ag_blocks - 1).bit_length()
    inodes_per_block = block // 512
    image = bytearray(4 * sector)
    root = 16 * inodes_per_block + 2 if group == 0 else (1 << 64) - 1
    rt_extent = 65536 // block
    struct.pack_into(
        ">4sI3Q16s4Q5I4H", image, 0, b"XFSB", block, blocks, 8 * rt_extent if external else 0,
        8 if external else 0, _XFS_FIXTURE_UUID.bytes, 0 if external else (1 << ag_log) + 12, root, 0, 0,
        rt_extent, ag_blocks, 3, int(external), 128, 0xB4A5, sector, 512, inodes_per_block,
    )
    image[108:120] = b"xfs-firmware"
    struct.pack_into(">8B", image, 120, block_log, sector_log, 9, block_log - 9, ag_log, 0, int(bool(group)), 25)
    uuid = _XFS_FIXTURE_META if metadata_uuid else _XFS_FIXTURE_UUID
    if metadata_uuid:
        struct.pack_into(">I", image, 216, 4)
        image[248:264] = uuid.bytes
    struct.pack_into(">4s15I16s", image, sector, b"XAGF", 1, group, ag_len, 5, 6, 0, 1, 1, 0,
                     0, 0, 0, 40, 33, 0, uuid.bytes)
    struct.pack_into(">4s7I", image, 2 * sector, b"XAGI", 1, group, ag_len, 64, 7, 1, 62)
    image[2 * sector + 296 : 2 * sector + 312] = uuid.bytes
    struct.pack_into(">4sI16s", image, 3 * sector, b"XAFL", group, uuid.bytes)
    for i, crc_at in enumerate((224, 216, 312, 32)):
        _seal_xfs_sector(image, i * sector, sector, crc_at)
    return image, blocks * block, ag_blocks * block


@pytest.mark.parametrize(("block", "sector"), [(1024, 512), (4096, 4096), (65536, 32768)])
def test_xfs_validates_each_visible_sector_and_preserves_the_embedded_base(block: int, sector: int) -> None:
    image, size, _ = _xfs_fixture(block=block, sector=sector, metadata_uuid=True)
    prefix = b"unaligned"
    assert not list(triage._xfs_filesystems(prefix + image[:sector - 1], len(prefix) + size, skip_root=False))
    for limit in (sector, 2 * sector - 1, 2 * sector, 3 * sector, 4 * sector):
        (base, info), = triage._xfs_filesystems(prefix + image[:limit], len(prefix) + size, skip_root=False)
        assert base == len(prefix) and info["size_bytes"] == size and info["allocation_group_count"] == 3
        assert info["allocation_group_headers_verified"] == limit // sector - 1
        assert info["block_size"] == block and info["sector_size"] == sector and info["label"] == "xfs-firmware"
        assert info["uuid"] == str(_XFS_FIXTURE_UUID) and info["superblock_group"] == 0
    assert not list(triage._xfs_filesystems(prefix + image, len(prefix) + size - 1, skip_root=False))


@pytest.mark.parametrize(
    "corruption", ["v4", "crc", "ag_crc", "ag_length", "ag_inode_tree", "shared_tree_root", "agfl_uuid", "log"],
)
def test_xfs_rejects_corrupt_geometry_and_visible_group_metadata(corruption: str) -> None:
    image, size, _ = _xfs_fixture()
    if corruption == "crc":
        image[511] ^= 1
    elif corruption == "ag_crc":
        image[1023] ^= 1
    else:
        pos, field, fmt, value, crc = {
            "v4": (0, 100, ">H", 0xB4A4, 224),
            "ag_length": (512, 12, ">I", 50, 216),
            "ag_inode_tree": (1024, 20, ">I", 0, 312),
            "shared_tree_root": (1024, 20, ">I", 5, 312),
            "agfl_uuid": (1536, 8, ">I", 1, 32),
            "log": (0, 48, ">Q", (1 << 13) + 4099, 224),
        }[corruption]
        struct.pack_into(fmt, image, pos + field, value)
        _seal_xfs_sector(image, pos, 512, crc)
    assert not list(triage._xfs_filesystems(b"x" + image, 1 + size, skip_root=False))


def test_xfs_requires_at_least_64_blocks_in_the_final_allocation_group() -> None:
    sector, block = 512, 4096
    image, _, stride = _xfs_fixture(group=2)
    prefix = bytes(2 * stride + 1)
    for length in (64, 63):
        struct.pack_into(">Q", image, 8, 2 * (stride // block) + length)
        for pos, crc in ((sector, 216), (2 * sector, 312)):
            struct.pack_into(">I", image, pos + 12, length)
            _seal_xfs_sector(image, pos, sector, crc)
        _seal_xfs_sector(image, 0, sector, 224)
        hits = list(triage._xfs_filesystems(prefix + image, len(prefix) + length * block, skip_root=False))
        assert [(base, info["superblock_group"]) for base, info in hits] == ([(1, 2)] if length == 64 else [])


@pytest.mark.parametrize("fault", ["bad_count", "null", "duplicate", "reserved", "tree", "outside"])
def test_xfs_validates_active_freelist_ring_and_block_ownership(fault: str) -> None:
    image, size, stride = _xfs_fixture(group=2)
    sector, header = 512, 36
    agf, agfl = sector, 3 * sector
    last_slot = (sector - header) // 4 - 1
    struct.pack_into(">III", image, agf + 40, last_slot, 0, 2)
    struct.pack_into(">I", image, agfl + header + last_slot * 4, 20)
    struct.pack_into(">II", image, agfl + header, 21, 20)  # The inactive duplicate is irrelevant.
    _seal_xfs_sector(image, agf, sector, 216)
    _seal_xfs_sector(image, agfl, sector, 32)
    prefix = bytes(2 * stride + 1)
    for end in (len(image) - 1, len(image)):
        (base, info), = triage._xfs_filesystems(prefix + image[:end], 1 + size, skip_root=False)
        assert base == 1 and info["allocation_group_headers_verified"] == end // sector - 1
    if fault == "bad_count":
        struct.pack_into(">I", image, agf + 48, 3)
        _seal_xfs_sector(image, agf, sector, 216)
    else:
        ag_length = (size - 2 * stride) // 4096
        value = {"null": 0xFFFFFFFF, "duplicate": 20, "reserved": 0, "tree": 7, "outside": ag_length}[fault]
        struct.pack_into(">I", image, agfl + header, value)
        _seal_xfs_sector(image, agfl, sector, 32)
    assert not list(triage._xfs_filesystems(prefix + image, 1 + size, skip_root=False))


def test_xfs_accepts_legacy_118_slot_wrapped_agfl_on_512b_sectors() -> None:
    image, size, stride = _xfs_fixture(group=2)
    sector, header = 512, 36
    agf, agfl = sector, 3 * sector
    # Pre-Linux-4.5 64-bit kernels used 118 AGFL slots (indices 0..117) on 512 B sectors.
    struct.pack_into(">III", image, agf + 40, 117, 0, 2)
    struct.pack_into(">I", image, agfl + header + 117 * 4, 20)
    struct.pack_into(">I", image, agfl + header, 21)
    struct.pack_into(">I", image, agfl + header + 118 * 4, 0xFFFFFFFF)  # Unused 119th slot.
    _seal_xfs_sector(image, agf, sector, 216)
    _seal_xfs_sector(image, agfl, sector, 32)
    prefix = bytes(2 * stride + 1)
    (base, info), = triage._xfs_filesystems(prefix + image, 1 + size, skip_root=False)
    assert base == 1 and info["allocation_group_headers_verified"] == 3


def test_xfs_uses_the_checksummed_sequence_number_to_locate_a_secondary() -> None:
    secondary, size, stride = _xfs_fixture(group=1)
    prefix = bytes(stride + 5)
    assert not list(triage._xfs_filesystems(prefix + secondary[:1023], size + 5, skip_root=False))
    (base, info), = triage._xfs_filesystems(prefix + secondary, size + 5, skip_root=False)
    assert base == 5 and info["superblock_group"] == 1 and info["allocation_group_headers_verified"] == 3
    assert info["root_inode"] is None


@pytest.mark.parametrize("mutate", [False, True])
def test_xfs_recovers_an_outer_secondary_beyond_the_scan_prefix(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, mutate: bool,
) -> None:
    primary, size, stride = _xfs_fixture(external=True)
    secondary, _, _ = _xfs_fixture(group=1, external=True)
    primary[511] ^= 1
    path = tmp_path / "image.xfs"
    with path.open("wb") as stream:
        stream.write(primary)
        stream.seek(stride)
        stream.write(secondary)
        stream.truncate(size)
    monkeypatch.setattr(triage, "MAX_INSPECT_SCAN_BYTES", len(primary))
    if mutate:
        pread = triage._pread_exact

        def read_then_grow(fd: int, count: int, offset: int, clean_rel: str) -> bytes:
            data = pread(fd, count, offset, clean_rel)
            if offset == stride:
                with path.open("ab") as stream:
                    stream.write(b"x")
            return data

        monkeypatch.setattr(triage, "_pread_exact", read_then_grow)
        with pytest.raises(WorkspaceViolation, match="image.xfs.*changed while being read"):
            triage.inspect_binary_headers(tmp_path, path.name, run_binwalk=False)
        return
    result = triage.inspect_binary_headers(tmp_path, path.name, run_binwalk=False)
    (hit,) = [h for h in result["signatures"] if h["kind"] == "xfs"]
    assert hit["offset"] == 0 and hit["details"]["superblock_group"] == 1
    assert hit["details"]["size_bytes"] == size and hit["details"]["external_log"]
    assert hit["details"]["external_realtime"] and hit["details"]["realtime_size_bytes"] == 8 * 65536
    assert result["scanned_bytes"] == len(primary)


def test_xfs_cancellation_stops_outer_secondary_probes(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    primary, size, stride = _xfs_fixture()
    primary[511] ^= 1
    path = tmp_path / "image.xfs"
    with path.open("wb") as stream:
        stream.write(primary)
        stream.truncate(size)
    monkeypatch.setattr(triage, "MAX_INSPECT_SCAN_BYTES", len(primary))
    pread = triage._pread_exact
    cancel = Event()
    probes = []

    def cancel_after_probe(fd, count, offset, path):
        raw = pread(fd, count, offset, path)
        if offset in (stride, 2 * stride) and count == len(primary):
            probes.append(offset)
            cancel.set()
        return raw

    monkeypatch.setattr(triage, "_pread_exact", cancel_after_probe)
    with pytest.raises(WorkCancelled):
        triage.inspect_binary_headers(tmp_path, path.name, run_binwalk=False, cancel=cancel)
    assert probes == [stride]


def test_xfs_cancellation_stops_embedded_candidates() -> None:
    image, size, _ = _xfs_fixture()
    cancel = Event()
    hits = triage._xfs_filesystems(b"x" + image * 2, 1 + len(image) + size, skip_root=False, cancel=cancel)
    assert next(hits)[0] == 1
    cancel.set()
    with pytest.raises(WorkCancelled):
        next(hits)


def test_xfs_zoned_extent_accounts_for_gaps_between_internal_realtime_groups() -> None:
    image, size, _ = _xfs_fixture()
    blocks = size // 4096
    struct.pack_into(">QQ", image, 16, 24, 24)
    struct.pack_into(">I", image, 80, 1)
    struct.pack_into(">I", image, 216, 0x700)
    struct.pack_into(">IIB7xQ", image, 272, 3, 8, 4, blocks)
    _seal_xfs_sector(image, 0, 512, 224)
    extent = size + 40 * 4096
    (_, info), = triage._xfs_filesystems(b"x" + image, 1 + extent, skip_root=False)
    assert info["size_bytes"] == extent and info["data_size_bytes"] == size
    assert not info["external_realtime"] and info["realtime_size_bytes"] == 24 * 4096
    assert not list(triage._xfs_filesystems(b"x" + image, extent, skip_root=False))


def _iso_fixture_both(data: bytearray, pos: int, value: int, width: int) -> None:
    data[pos : pos + 2 * width] = value.to_bytes(width, "little") + value.to_bytes(width, "big")


def _iso_fixture(
    block: int = 2048, *, boot: bool = False, joliet: bool = False, repeated: bool = False,
) -> tuple[bytearray, int, int, int]:
    sector = 2048
    image = bytearray(40 * sector)
    base = 16 * sector
    primary = base + boot * sector
    if boot:
        image[base : base + 7] = b"\x00CD001\x01"
        image[base + 7 : base + 39] = b"EL TORITO SPECIFICATION".ljust(32, b"\x00")
        struct.pack_into("<I", image, base + 71, 30)
        catalog = 30 * sector
        image[catalog : catalog + 2] = b"\x01\xef"
        image[catalog + 30 : catalog + 32] = b"\x55\xaa"
        word_sum = sum(struct.unpack_from("<16H", image, catalog))
        struct.pack_into("<H", image, catalog + 28, -word_sum & 0xFFFF)
        struct.pack_into("<BBHBBHI", image, catalog + 32, 0x88, 0, 0, 0, 0, 4, 31)
    attributes = int(block < sector)

    def descriptor(pos: int, *, alternate: bool, root_lba: int, little: int, big: int) -> None:
        root = root_lba * sector
        extent = root // block
        length = sector - attributes * block
        image[pos : pos + 8] = (b"\x02" if alternate else b"\x01") + b"CD001\x01\x00"
        image[pos + 40 : pos + 72] = b"FIRMWARE".ljust(32, b" ")
        if alternate:
            image[pos + 88 : pos + 91] = b"%/E"
        for off, value, width in (
            (80, len(image) // block, 4), (120, 3, 2), (124, 2, 2), (128, block, 2), (132, 10, 4),
        ):
            _iso_fixture_both(image, pos + off, value, width)
        struct.pack_into("<I", image, pos + 140, little * sector // block)
        struct.pack_into(">I", image, pos + 148, big * sector // block)
        image[pos + 881] = 1

        def directory_record(at: int, identifier: int, record_length: int = 34) -> None:
            image[at : at + 2] = bytes((record_length, attributes))
            _iso_fixture_both(image, at + 2, extent, 4)
            _iso_fixture_both(image, at + 10, length, 4)
            image[at + 25] = 2
            _iso_fixture_both(image, at + 28, 2, 2)
            image[at + 32 : at + 34] = bytes((1, identifier))

        directory_record(pos + 156, 0)
        directory = root + attributes * block
        directory_record(directory, 0, 36)  # A system-use field follows the identifier.
        directory_record(directory + 36, 1)
        struct.pack_into("<BBIHBB", image, little * sector, 1, attributes, extent, 1, 0, 0)
        struct.pack_into(">BBIHBB", image, big * sector, 1, attributes, extent, 1, 0, 0)

    descriptor(primary, alternate=False, root_lba=26, little=22, big=23)
    end = primary + sector
    if repeated:
        image[end : end + sector] = image[primary : primary + sector]
        end += sector
    if joliet:
        descriptor(end, alternate=True, root_lba=29, little=27, big=28)
        end += sector
    image[end : end + 7] = b"\xffCD001\x01"
    return image, primary, end, 26 * sector + attributes * block


@pytest.mark.parametrize("block", [512, 1024, 2048])
def test_iso9660_checks_each_metadata_boundary_using_the_declared_logical_block_size(block: int) -> None:
    image, primary, term, root = _iso_fixture(block)
    base = b"odd-prefix"
    assert not list(triage._iso_images(base + image[:primary + 2047], len(base) + len(image)))
    for visible, complete, paths, root_checked in (
        (primary + 2048, False, 0, False), (term + 2047, False, 0, False), (term + 2048, True, 0, False),
        (22 * 2048 + 10, True, 1, False), (23 * 2048 + 10, True, 2, False),
        (root + 36 + 33, True, 2, False), (root + 36 + 34, True, 2, True),
    ):
        (offset, info), = triage._iso_images(base + image[:visible], len(base) + len(image))
        assert offset == len(base) and info["size_bytes"] == len(image)
        assert info["volume_set_size"] == 3 and info["volume_sequence_number"] == 2
        assert info["logical_block_size"] == block and info["volume_id"] == "FIRMWARE"
        assert (info["descriptor_set_complete"], info["path_table_roots_checked"], info["root_directory_checked"]) == (
            complete, paths, root_checked,
        )
    assert not list(triage._iso_images(base + image[:-1], len(base) + len(image) - 1))


@pytest.mark.parametrize("field", ["volume", "block", "root_extent", "root_parent", "path", "terminator", "padding"])
def test_iso9660_rejects_contradictory_visible_metadata(field: str) -> None:
    image, primary, term, root = _iso_fixture()
    offset = {
        "volume": primary + 84, "block": primary + 130, "root_extent": primary + 162, "root_parent": root + 36 + 33,
        "path": 23 * 2048 + 4, "terminator": term + 2, "padding": term + 8,
    }[field]
    image[offset] ^= 1
    limit = max(primary + 2048, offset + 1)
    assert not list(triage._iso_images(bytes(image[:limit]), len(image)))


@pytest.mark.parametrize("block", [512, 1024])
def test_iso9660_volume_space_ends_on_a_cooked_sector_boundary(block: int) -> None:
    image, primary, _, _ = _iso_fixture(block)
    size = len(image)
    _iso_fixture_both(image, primary + 80, size // block - 1, 4)
    assert not list(triage._iso_images(bytes(image), size))


@pytest.mark.parametrize("field", ["path_root", "directory_parent"])
def test_iso9660_checks_visible_joliet_path_and_directory_records(field: str) -> None:
    image, _, term, _ = _iso_fixture(joliet=True)
    (_, info), = triage._iso_images(bytes(image[:term + 2048]), len(image))
    assert info["descriptor_set_complete"] and info["joliet"]
    assert not info["root_directory_checked"] and info["path_table_roots_checked"] == 0
    offset = 28 * 2048 + 9 if field == "path_root" else 29 * 2048 + 36 + 33
    image[offset] ^= 1
    (_, info), = triage._iso_images(bytes(image[:offset]), len(image))
    assert info["joliet"] and info["root_directory_checked"] and info["path_table_roots_checked"] == 2
    assert not list(triage._iso_images(bytes(image[:offset + 1]), len(image)))


def test_iso9660_backtracks_past_system_area_decoys_and_deduplicates_primary_copies(tmp_path: Path) -> None:
    image, _, _, _ = _iso_fixture(boot=True, joliet=True, repeated=True)
    image[15 * 2048 : 15 * 2048 + 7] = b"\x00CD001\x01"
    prefix = bytes(4099)
    path = tmp_path / "embedded.iso"
    path.write_bytes(prefix + image)
    report = triage.inspect_binary_headers(tmp_path, path.name, run_binwalk=False)
    (hit,) = [h for h in report["signatures"] if h["kind"] == "iso9660"]
    assert hit["offset"] == len(prefix)
    assert hit["details"]["descriptor_set_complete"] and hit["details"]["joliet"]
    assert hit["details"]["eltorito"] == {
        "catalog_offset": len(prefix) + 30 * 2048, "status": "verified", "default_entry_bootable": True,
    }


def test_iso9660_keeps_filesystem_detection_when_optional_boot_catalog_is_clipped_or_corrupt() -> None:
    image, _, _, _ = _iso_fixture(boot=True)
    catalog = 30 * 2048
    (_, info), = triage._iso_images(bytes(image[:catalog + 32]), len(image))
    assert info["root_directory_checked"] and info["eltorito"]["status"] == "clipped"
    image[catalog + 32] = 3
    (_, info), = triage._iso_images(bytes(image[:catalog + 33]), len(image))
    assert info["eltorito"]["status"] == "invalid"
    image[catalog + 32] = 0x88
    struct.pack_into("<I", image, catalog + 40, 15)
    (_, info), = triage._iso_images(bytes(image[:catalog + 44]), len(image))
    assert info["eltorito"]["status"] == "invalid"
    struct.pack_into("<I", image, catalog + 40, 31)
    image[catalog + 28] ^= 1
    (_, info), = triage._iso_images(bytes(image[:catalog + 32]), len(image))
    assert info["root_directory_checked"] and info["eltorito"]["status"] == "invalid"


def test_iso9660_rejects_a_conflicting_clipped_primary_copy_and_odd_directory_record() -> None:
    image, primary, _, root = _iso_fixture(repeated=True)
    cut = primary + 2048 + 48
    (_, info), = triage._iso_images(bytes(image[:cut]), len(image))
    assert not info["descriptor_set_complete"]
    image[cut - 1] ^= 1
    assert not list(triage._iso_images(bytes(image[:cut]), len(image)))
    image[cut - 1] ^= 1
    image[root] -= 1
    assert not list(triage._iso_images(bytes(image[:root + 1]), len(image)))


def test_iso9660_conflicting_full_primary_copy_does_not_shift_unverified_origin() -> None:
    image, primary, term, _ = _iso_fixture(repeated=True)
    image[primary + 2048 + 40] ^= 1
    # The shifted origin would fit the artifact, but its advertised roots have not been scanned.
    assert not list(triage._iso_images(bytes(image[:term + 2048]), len(image) + 2048))


def test_iso9660_can_skip_a_primary_lookalike_with_independent_metadata_evidence() -> None:
    image, primary, _, _ = _iso_fixture()
    decoy = bytearray(image[primary : primary + 2048])
    decoy[40] ^= 1
    image[primary - 2048 : primary] = decoy
    padding = bytes(2048)
    (offset, info), = triage._iso_images(padding + image, len(padding) + len(image))
    assert offset == len(padding) and info["root_directory_checked"] and info["volume_id"] == "FIRMWARE"


def test_iso9660_cancellation_stops_between_candidates() -> None:
    image, _, _, _ = _iso_fixture()
    cancel = Event()
    hits = triage._iso_images(bytes(image + image), 2 * len(image), cancel=cancel)
    assert next(hits)[0] == 0
    cancel.set()
    with pytest.raises(WorkCancelled):
        next(hits)


def _qcow2_fixture(cluster_bits: int = 9, *, extended: bool = False) -> tuple[bytearray, int, int]:
    cluster = 1 << cluster_bits
    virtual_size = 2 * cluster * (cluster // (16 if extended else 8))
    image = bytearray(8 * cluster)
    struct.pack_into(">4sIQIIQIIQQIIQQQQII", image, 0,
                     b"QFI\xfb", 3, 0, 0, cluster_bits, virtual_size, 0, 2, 3 * cluster,
                     cluster, 1, 0, 0, 16 if extended else 0, 0, 0, 4, 104)
    struct.pack_into(">Q", image, cluster, 2 * cluster)
    struct.pack_into(">5H", image, 2 * cluster, 1, 1, 1, 1, 1)
    struct.pack_into(">Q", image, 3 * cluster, (1 << 63) | (4 * cluster))
    return image, cluster, virtual_size


@pytest.mark.parametrize(("bits", "extended"), [(9, False), (14, True), (21, True)])
def test_qcow2_embedded_prefix_reports_only_visible_metadata(bits: int, extended: bool) -> None:
    image, cluster, virtual_size = _qcow2_fixture(bits, extended=extended)
    prefix = b"unaligned offset"
    assert not list(triage._qcow2_images(prefix + image[:103], len(prefix) + len(image)))
    for visible, extensions, ref_checked, l1_checked, minimum in (
        (104, False, 0, 0, 3 * cluster + 16),
        (112, True, 0, 0, 3 * cluster + 16),
        (cluster + 7, True, 0, 0, 3 * cluster + 16),
        (cluster + 8, True, 1, 0, 3 * cluster + 16),
        (3 * cluster + 8, True, 64, 1, 5 * cluster),
        (len(image), True, 64, 2, 5 * cluster),
    ):
        (offset, info), = triage._qcow2_images(prefix + image[:visible], len(prefix) + len(image))
        assert offset == len(prefix) and info["cluster_size"] == cluster
        assert info["virtual_size_bytes"] == virtual_size and info["minimum_container_bytes"] == minimum
        assert (info["header_extensions_complete"], info["refcount_entries_checked"], info["l1_entries_checked"]) == (
            extensions, ref_checked, l1_checked,
        )


@pytest.mark.parametrize(("pos", "fmt", "value"), [
    (4, ">I", 2), (20, ">I", 22), (32, ">I", 3), (36, ">I", 1), (40, ">Q", 1024), (48, ">Q", 0),
    (56, ">I", 0), (60, ">I", 65537), (72, ">Q", 16), (72, ">Q", 32), (88, ">Q", 2), (96, ">I", 7),
    (100, ">I", 106), (108, ">I", 1), (512, ">Q", 0), (512, ">Q", 517), (1536, ">Q", (1 << 60) | 2048),
    (1536, ">Q", 1024), (1536, ">Q", 8 * 512),
])
def test_qcow2_rejects_contradictory_geometry_or_sampled_table_entries(pos: int, fmt: str, value: int) -> None:
    image, _, _ = _qcow2_fixture()
    struct.pack_into(fmt, image, pos, value)
    assert not list(triage._qcow2_images(bytes(image), len(image)))


def test_qcow2_sparse_minimum_checks_referenced_l2_not_virtual_size(tmp_path: Path) -> None:
    image, cluster, virtual_size = _qcow2_fixture()
    size = 5 * cluster
    path = tmp_path / "disk.bin"
    prefix = b"QFI\xfb\0\0\0\x02junk"
    path.write_bytes(prefix + image[:size])
    report = triage.inspect_binary_headers(tmp_path, path.name, run_binwalk=False)
    (hit,) = [entry for entry in report["signatures"] if entry["kind"] == "qcow2"]
    assert hit["offset"] == len(prefix)
    assert hit["details"]["minimum_container_bytes"] == size < virtual_size == hit["details"]["virtual_size_bytes"]
    assert not list(triage._qcow2_images(bytes(image[:size - 1]), size - 1))


@pytest.mark.parametrize("order", range(7))
def test_qcow2_visible_l2_refcounts_decode_each_entry_width(order: int) -> None:
    image, cluster, _ = _qcow2_fixture()
    struct.pack_into(">I", image, 96, order)
    width = 1 << order
    size = max(1, width // 8)
    # Put the refcount block after the L1 table to test a clipped count with its pointer visible.
    struct.pack_into(">Q", image, cluster, 7 * cluster)
    at = 7 * cluster
    for allocated in (0, 1, 3, 7):
        bit = allocated * width
        image[at + bit // 8 + size - 1] |= 1 << (bit % 8)
    count_end = at + 4 * width // 8 + size
    (_, partial), = triage._qcow2_images(bytes(image[:count_end - 1]), len(image))
    assert partial["l1_entries_checked"] == 2 and partial["minimum_container_bytes"] == 8 * cluster
    assert not list(triage._qcow2_images(bytes(image[:count_end]), len(image)))
    image[count_end - 1] |= 1 << (4 * width % 8)
    (_, info), = triage._qcow2_images(bytes(image), len(image))
    assert info["refcount_bits"] == width and info["minimum_container_bytes"] == 8 * cluster


@pytest.mark.parametrize("host_cluster", [0, 1, 2, 3, 4])
def test_qcow2_clean_metadata_cannot_be_marked_free(host_cluster: int) -> None:
    image, cluster, _ = _qcow2_fixture()
    struct.pack_into(">H", image, 2 * cluster + 2 * host_cluster, 0)
    assert not list(triage._qcow2_images(bytes(image), len(image)))
    struct.pack_into(">Q", image, 72, 1)
    (_, dirty), = triage._qcow2_images(bytes(image), len(image))
    assert dirty["incompatible_features"] == 1


def test_qcow2_refcount_table_geometry_and_unallocated_block() -> None:
    image, cluster, _ = _qcow2_fixture()
    struct.pack_into(">I", image, 96, 6)  # 64 refcounts per block and 64 table entries.
    coverage = 64 * 64 * cluster
    struct.pack_into(">Q", image, 40, coverage - cluster)
    (_, info), = triage._qcow2_images(bytes(image[:104]), coverage)
    assert info["minimum_container_bytes"] == coverage - cluster + 16
    struct.pack_into(">Q", image, 40, coverage)
    assert not list(triage._qcow2_images(bytes(image[:104]), coverage + cluster))
    struct.pack_into(">Q", image, 40, 3 * cluster)
    image[2 * cluster:3 * cluster] = bytes(cluster)
    struct.pack_into(">4Q", image, 2 * cluster, 1, 1, 1, 1)
    struct.pack_into(">Q", image, 3 * cluster, (1 << 63) | (64 * cluster))
    assert not list(triage._qcow2_images(bytes(image), 66 * cluster))


def test_qcow2_does_not_infer_zero_refcounts_beyond_sampled_table_entries() -> None:
    image, cluster, _ = _qcow2_fixture()
    # Two table clusters cover 128 entries, but only the first 64 are sampled.
    struct.pack_into(">I", image, 56, 2)
    struct.pack_into(">I", image, 96, 6)
    struct.pack_into(">Q", image, cluster, 5 * cluster)
    struct.pack_into(">6Q", image, 5 * cluster, 1, 1, 1, 1, 0, 1)
    l2 = 64 * 64 * cluster
    struct.pack_into(">Q", image, 3 * cluster, (1 << 63) | l2)
    (_, info), = triage._qcow2_images(bytes(image), l2 + cluster)
    assert info["refcount_entries_checked"] == 64 and info["minimum_container_bytes"] == l2 + cluster


def test_qcow2_keeps_shared_l2_tables_but_checks_active_copy_flags_and_refcounts() -> None:
    image, cluster, _ = _qcow2_fixture()
    l2 = 4 * cluster
    l1 = 3 * cluster
    struct.pack_into(">QQ", image, l1, l2, l2)
    assert not list(triage._qcow2_images(bytes(image), len(image)))  # Two references cannot share a count of one.
    struct.pack_into(">Q", image, l1 + 8, 0)
    struct.pack_into(">Q", image, l1, l2)
    # Conservative OFLAG_COPIED=0 on a clean single-refcount L2 table is valid in QEMU.
    (_, conservative), = triage._qcow2_images(bytes(image), len(image))
    assert conservative["l1_entries_checked"] == 2 and conservative["minimum_container_bytes"] == 5 * cluster
    struct.pack_into(">H", image, 2 * cluster + 8, 2)
    struct.pack_into(">Q", image, l1, (1 << 63) | l2)
    assert not list(triage._qcow2_images(bytes(image), len(image)))  # Count is two; copied bit is set.
    struct.pack_into(">QQ", image, l1, l2, l2)
    (_, shared), = triage._qcow2_images(bytes(image), len(image))
    assert shared["l1_entries_checked"] == 2 and shared["minimum_container_bytes"] == 5 * cluster


def test_qcow2_refcount_table_cannot_alias_blocks() -> None:
    image, cluster, _ = _qcow2_fixture()
    struct.pack_into(">Q", image, cluster + 8, 2 * cluster)
    (_, partial), = triage._qcow2_images(bytes(image[:cluster + 15]), len(image))
    assert partial["refcount_entries_checked"] == 1
    assert not list(triage._qcow2_images(bytes(image[:cluster + 16]), len(image)))


def test_qcow2_external_data_reports_flags_without_opening_paths() -> None:
    image, _, _ = _qcow2_fixture()
    struct.pack_into(">QQQ", image, 72, 4 | 8, 1 << 35, 2 | (1 << 51))
    struct.pack_into(">I", image, 100, 112)
    image[104] = 1
    filename = b"missing-data.img"
    struct.pack_into(">II", image, 112, 0x44415441, len(filename))
    image[120:136] = filename
    (_, partial), = triage._qcow2_images(bytes(image[:104]), len(image))
    assert partial["compression"] is None and not partial["header_extensions_complete"]
    (_, info), = triage._qcow2_images(bytes(image), len(image))
    assert info["compression"] == "zstd" and info["external_data_file"] and not info["has_backing_file"]
    assert info["compatible_features"] == 1 << 35 and info["autoclear_features"] == 2 | (1 << 51)
    struct.pack_into(">QI", image, 8, 200, 10)
    assert not list(triage._qcow2_images(bytes(image), len(image)))


def test_qcow2_backing_path_marks_extension_boundary_and_is_not_opened() -> None:
    image, _, _ = _qcow2_fixture()
    backing = b"not-a-real-base.img"
    struct.pack_into(">QI", image, 8, 128, len(backing))
    struct.pack_into(">II4s", image, 104, 0xE2792ACA, 3, b"raw\0")
    image[128:128 + len(backing)] = backing
    (_, info), = triage._qcow2_images(bytes(image), len(image))
    assert info["has_backing_file"] and info["header_extensions_complete"]
    struct.pack_into(">I", image, 108, 17)
    assert not list(triage._qcow2_images(bytes(image[:112]), len(image)))


@pytest.mark.parametrize("locator", ["luks", "bitmap", "snapshot"])
def test_qcow2_metadata_locator_extent_must_fit_and_not_overlap(locator: str) -> None:
    image, cluster, virtual_size = _qcow2_fixture()
    if locator == "luks":
        struct.pack_into(">I", image, 32, 2)
        struct.pack_into(">IIQQ", image, 104, 0x0537BE77, 16, 5 * cluster, 592)
        offset, field, minimum = 112, ">Q", 5 * cluster + 592
    elif locator == "bitmap":
        struct.pack_into(">Q", image, 88, 1)
        struct.pack_into(">IIIIQQ", image, 104, 0x23852875, 24, 1, 0, 32, 5 * cluster)
        offset, field, minimum = 128, ">Q", 5 * cluster + 32
    else:
        struct.pack_into(">IQ", image, 60, 1, 5 * cluster)
        struct.pack_into(">QIHH20xIQQ", image, 5 * cluster, 6 * cluster, 2, 1, 3, 16, 0, virtual_size)
        image[5 * cluster + 56 : 5 * cluster + 60] = b"1ONE"
        offset, field, minimum = 5 * cluster, ">Q", 6 * cluster + 16
    struct.pack_into(">2H", image, 2 * cluster + 10, 1, int(locator != "bitmap"))
    (_, info), = triage._qcow2_images(bytes(image), len(image))
    assert info["minimum_container_bytes"] == minimum
    struct.pack_into(field, image, offset, 3 * cluster)
    assert not list(triage._qcow2_images(bytes(image), len(image)))
    struct.pack_into(field, image, offset, len(image))
    assert not list(triage._qcow2_images(bytes(image), len(image)))


_VHDX_MB = 1 << 20
_VHDX_KB64 = 1 << 16
_VHDX_BAT = 2 * _VHDX_MB
_VHDX_META = 3 * _VHDX_MB
_VHDX_ITEMS = _VHDX_META + _VHDX_KB64


def _vhdx_seal(image: bytearray, start: int, size: int) -> None:
    struct.pack_into("<I", image, start + 4, 0)
    crc = _fixture_crc32(image[start : start + size])
    struct.pack_into("<I", image, start + 4, crc ^ 0xFFFFFFFF)


def _vhdx_fixture(*, sector: int = 512, parameters: int = 0) -> bytearray:
    image = bytearray(6 * _VHDX_MB)
    image[:8] = b"vhdxfile"
    for index in (1, 2):
        start = index * _VHDX_KB64
        struct.pack_into("<4sIQ48xHHIQ", image, start, b"head", 0, index + 10, 0, 1, _VHDX_MB, _VHDX_MB)
        _vhdx_seal(image, start, 4096)
    for index in (3, 4):
        start = index * _VHDX_KB64
        struct.pack_into("<4sIII", image, start, b"regi", 0, 2, 0)
        for i, (guid, off) in enumerate((
            ("2dc27766-f623-4200-9d64-115e9bfd4a08", _VHDX_BAT),
            ("8b7ca206-4790-4b9a-b8fe-575f050f886e", _VHDX_META),
        )):
            struct.pack_into("<16sQII", image, start + 16 + i * 32, UUID(guid).bytes_le, off, _VHDX_MB, 1)
        _vhdx_seal(image, start, _VHDX_KB64)

    struct.pack_into("<8sHH", image, _VHDX_META, b"metadata", 0, 6 if parameters & 2 else 5)
    disk_id = UUID("b0ec5b4e-9743-49b6-b825-5abeb8f33969")
    items = [
        ("caa16737-fa36-4d43-b3b6-33f0aa44e76b", struct.pack("<II", _VHDX_MB, parameters), 4),
        ("2fa54224-cd1b-4876-b211-5dbed83bf4b8", struct.pack("<Q", _VHDX_MB + sector), 6),
        ("beca12ab-b2e6-4523-93ef-c309e000c746", disk_id.bytes_le, 6),
        ("8141bf1d-a96f-4709-ba47-f233a8faab5f", struct.pack("<I", sector), 6),
        ("cda348c7-445d-4471-9cc9-e9885251c556", struct.pack("<I", 4096), 6),
    ]
    if parameters & 2:
        pairs = (("relative_path", "missing.vhdx"), ("parent_linkage", "{" + str(disk_id) + "}"))
        locator = bytearray(struct.pack("<16sHH", UUID("b04aefb7-d19e-4a81-b789-25b8e9445913").bytes_le, 0, 2))
        locator.extend(bytes(24))
        for i, (key, value) in enumerate(pairs):
            key_bytes, value_bytes = key.encode("utf-16le"), value.encode("utf-16le")
            p = len(locator)
            struct.pack_into("<IIHH", locator, 20 + 12 * i, p, p + len(key_bytes), len(key_bytes), len(value_bytes))
            locator.extend(key_bytes)
            locator.extend(value_bytes)
        items.append(("a8d35f2d-b30b-454d-abf7-d3d84834ab0c", bytes(locator), 4))
    off = _VHDX_KB64
    for index, (guid, blob, flags) in enumerate(items):
        struct.pack_into("<16sIIII", image, _VHDX_META + 32 * (index + 1), UUID(guid).bytes_le,
                         off, len(blob), flags, 0)
        image[_VHDX_META + off : _VHDX_META + off + len(blob)] = blob
        off += len(blob)
    first, second = (4 * _VHDX_MB) | 6, 2
    if parameters & 2:
        first |= 1
        bitmap = ((1 << 23) * sector) // _VHDX_MB
        struct.pack_into("<Q", image, _VHDX_BAT + 8 * bitmap, (5 * _VHDX_MB) | 6)
    elif parameters & 1:
        second = (5 * _VHDX_MB) | 6
    struct.pack_into("<QQ", image, _VHDX_BAT, first, second)
    return image


def test_vhdx_embedded_scan_reports_header_region_and_metadata_boundaries(tmp_path: Path) -> None:
    image = _vhdx_fixture(sector=4096)
    prefix = b"an odd base"
    path = tmp_path / "envelope.vhdx"
    path.write_bytes(prefix + image)
    report = triage.inspect_binary_headers(tmp_path, path.name, run_binwalk=False)
    (hit,) = [entry for entry in report["signatures"] if entry["kind"] == "vhdx"]
    assert hit["offset"] == len(prefix)
    info = hit["details"]
    assert info["header_offset"] == len(prefix) + 2 * _VHDX_KB64 and info["header_sequence"] == 12
    assert info["region_table_offset"] == len(prefix) + 3 * _VHDX_KB64 and info["bat_entries_checked"] == 2
    assert info["virtual_size_bytes"] == _VHDX_MB + 4096 and info["minimum_container_bytes"] == 5 * _VHDX_MB
    assert info["disk_type"] == "dynamic" and info["logical_sector_size"] == info["physical_sector_size"] == 4096

    assert not list(triage._vhdx_images(prefix + image[:_VHDX_KB64 + 4095], len(prefix) + len(image)))
    for cut, both_headers, region, metadata in (
        (_VHDX_KB64 + 4096, False, False, False),
        (2 * _VHDX_KB64 + 4096, True, False, False),
        (4 * _VHDX_KB64 - 1, True, False, False),
        (4 * _VHDX_KB64, True, True, False),
        (_VHDX_META + 32, True, True, False),
        (_VHDX_ITEMS + 39, True, True, False),
        (_VHDX_ITEMS + 40, True, True, True),
    ):
        (base, partial), = triage._vhdx_images(prefix + image[:cut], len(prefix) + len(image))
        assert base == len(prefix)
        assert partial["header_selection_complete"] == both_headers
        assert ("region_table_offset" in partial) == region
        assert partial["metadata_complete"] == metadata
        assert ("virtual_size_bytes" in partial) == metadata and partial["bat_entries_checked"] == 2 * metadata


def test_vhdx_uses_valid_replicas_and_refuses_equal_sequences_or_invalid_latest_version() -> None:
    image = _vhdx_fixture()
    backup, primary_region = 2 * _VHDX_KB64, 3 * _VHDX_KB64
    image[backup + 192] ^= 1
    image[primary_region + 512] ^= 1
    (_, info), = triage._vhdx_images(bytes(image), len(image))
    assert info["header_offset"] == _VHDX_KB64 and info["region_table_offset"] == 4 * _VHDX_KB64

    struct.pack_into("<Q", image, backup + 8, 11)
    _vhdx_seal(image, backup, 4096)
    assert not list(triage._vhdx_images(bytes(image), len(image)))
    struct.pack_into("<Q", image, backup + 8, 12)
    struct.pack_into("<H", image, backup + 66, 2)
    _vhdx_seal(image, backup, 4096)
    assert not list(triage._vhdx_images(bytes(image), len(image)))


def test_vhdx_active_log_suppresses_stale_metadata_and_bat() -> None:
    image = _vhdx_fixture()
    backup = 2 * _VHDX_KB64
    image[backup + 48] = 1
    _vhdx_seal(image, backup, 4096)
    image[_VHDX_META] = 0
    (_, info), = triage._vhdx_images(bytes(image), len(image))
    assert info["log_replay_required"] and info["header_sequence"] == 12
    assert not info["metadata_complete"] and not info["bat_entries_checked"] and "virtual_size_bytes" not in info
    struct.pack_into("<H", image, backup + 64, 1)
    _vhdx_seal(image, backup, 4096)
    assert not list(triage._vhdx_images(bytes(image), len(image)))


@pytest.mark.parametrize(("offset", "fmt", "value"), [
    (_VHDX_META + 32 + 16, "<I", 4), (_VHDX_META + 64 + 16, "<I", _VHDX_KB64),
    (_VHDX_ITEMS, "<I", 3 * _VHDX_MB), (_VHDX_ITEMS + 4, "<I", 2), (_VHDX_ITEMS + 8, "<Q", _VHDX_MB + 1),
    (_VHDX_ITEMS + 32, "<I", 1024), (_VHDX_BAT, "<Q", 5), (_VHDX_BAT, "<Q", 7),
    (_VHDX_BAT, "<Q", _VHDX_META | 6), (_VHDX_BAT, "<Q", 6 * _VHDX_MB | 6),
    (_VHDX_BAT + 8, "<Q", 4 * _VHDX_MB | 6),
])
def test_vhdx_rejects_contradictory_visible_geometry_and_allocations(offset: int, fmt: str, value: int) -> None:
    image = _vhdx_fixture()
    struct.pack_into(fmt, image, offset, value)
    assert not list(triage._vhdx_images(bytes(image), len(image)))
    if offset >= _VHDX_META:
        cut = (offset + 32) & ~31 if offset < _VHDX_ITEMS else offset + struct.calcsize(fmt)
        assert not list(triage._vhdx_images(bytes(image[:cut]), len(image)))


def test_vhdx_rejects_overlapping_regions_even_with_valid_checksums() -> None:
    image = _vhdx_fixture()
    start = 3 * _VHDX_KB64
    struct.pack_into("<Q", image, start + 16 + 16, _VHDX_META)
    _vhdx_seal(image, start, _VHDX_KB64)
    assert not list(triage._vhdx_images(bytes(image), len(image)))


def test_vhdx_differencing_image_checks_sampled_payload_bitmap_and_parent_bounds() -> None:
    image = _vhdx_fixture(parameters=3)
    (_, info), = triage._vhdx_images(bytes(image), len(image))
    assert info["disk_type"] == "differencing" and info["bat_entries"] == 4097
    assert info["bat_entries_checked"] == 65 and info["minimum_container_bytes"] == len(image)
    struct.pack_into("<Q", image, _VHDX_BAT + 4096 * 8, 0)
    assert not list(triage._vhdx_images(bytes(image), len(image)))
    struct.pack_into("<Q", image, _VHDX_BAT + 4096 * 8, 5 * _VHDX_MB | 6)
    struct.pack_into("<I", image, _VHDX_ITEMS + 40 + 20, 0)
    assert not list(triage._vhdx_images(bytes(image), len(image)))


def test_vhdx_fixed_minimum_uses_bytes_addressable_in_the_last_payload_block() -> None:
    image = _vhdx_fixture(parameters=1)
    end = 5 * _VHDX_MB + 512
    (_, info), = triage._vhdx_images(bytes(image[:end]), end)
    assert info["disk_type"] == "fixed" and info["minimum_container_bytes"] == end
    assert not list(triage._vhdx_images(bytes(image[:end - 1]), end - 1))


@pytest.mark.parametrize("parameters", [0, 2])
def test_vhdx_checks_bitmap_slots_beyond_the_payload_sample_without_partial_blocks(parameters: int) -> None:
    image = _vhdx_fixture(parameters=parameters)
    struct.pack_into("<Q", image, _VHDX_BAT, 4 * _VHDX_MB | 6)
    bitmap = _VHDX_BAT + 4096 * 8
    if not parameters:
        # A non-differencing table includes a bitmap slot only between adjacent chunks.
        struct.pack_into("<Q", image, _VHDX_ITEMS + 8, 4097 * _VHDX_MB)
    struct.pack_into("<Q", image, bitmap, 0)
    (_, absent), = triage._vhdx_images(bytes(image), len(image))
    assert absent["bat_entries_checked"] == 65 and absent["minimum_container_bytes"] == 5 * _VHDX_MB
    struct.pack_into("<Q", image, bitmap, 5 * _VHDX_MB | 6)
    if parameters:
        (_, present), = triage._vhdx_images(bytes(image), len(image))
        assert present["bat_entries_checked"] == 65 and present["minimum_container_bytes"] == 6 * _VHDX_MB
    else:
        assert not list(triage._vhdx_images(bytes(image), len(image)))
    struct.pack_into("<Q", image, bitmap, 5 * _VHDX_MB)  # Not-present bitmaps cannot retain offsets.
    assert not list(triage._vhdx_images(bytes(image), len(image)))


def test_vhdx_partial_payload_defers_bitmap_validation_until_slot_is_visible() -> None:
    image = _vhdx_fixture(parameters=2)
    bat = 6 * _VHDX_MB
    image.extend(image[_VHDX_BAT:_VHDX_BAT + _VHDX_MB])
    for region in (3 * _VHDX_KB64, 4 * _VHDX_KB64):
        struct.pack_into("<Q", image, region + 32, bat)
        _vhdx_seal(image, region, _VHDX_KB64)
    bitmap_end = bat + 4097 * 8
    struct.pack_into("<Q", image, bitmap_end - 8, 0)
    (_, partial), = triage._vhdx_images(bytes(image[:bitmap_end - 1]), len(image))
    assert partial["metadata_complete"] and partial["bat_entries_checked"] == 64
    assert not list(triage._vhdx_images(bytes(image[:bitmap_end]), len(image)))
    struct.pack_into("<Q", image, bitmap_end - 8, 5 * _VHDX_MB | 6)
    (_, checked), = triage._vhdx_images(bytes(image[:bitmap_end]), len(image))
    assert checked["bat_entries_checked"] == 65 and checked["minimum_container_bytes"] == len(image)


@pytest.mark.parametrize("conflict", ["payload", "bitmap", "region"])
def test_vhdx_short_last_payload_cannot_overlap_other_allocations(conflict: str) -> None:
    differencing = conflict == "bitmap"
    image = _vhdx_fixture(parameters=2 if differencing else 0)
    block = 4 * _VHDX_MB
    struct.pack_into("<I", image, _VHDX_ITEMS, block)
    struct.pack_into("<Q", image, _VHDX_ITEMS + 8, block + 512)
    bat = _VHDX_BAT
    if conflict == "region":
        bat = 5 * _VHDX_MB
        for region in (3 * _VHDX_KB64, 4 * _VHDX_KB64):
            struct.pack_into("<Q", image, region + 32, bat)
            _vhdx_seal(image, region, _VHDX_KB64)
    if differencing:
        struct.pack_into("<Q", image, bat + 1024 * 8, 5 * _VHDX_MB | 6)
    struct.pack_into("<QQ", image, bat, 5 * _VHDX_MB | 6 if conflict == "payload" else 0,
                     4 * _VHDX_MB | (7 if differencing else 6))
    assert not list(triage._vhdx_images(bytes(image), 9 * _VHDX_MB))
    struct.pack_into("<Q", image, bat + 8, 9 * _VHDX_MB | (7 if differencing else 6))
    end = 9 * _VHDX_MB + 512
    (_, info), = triage._vhdx_images(bytes(image), end)
    assert info["minimum_container_bytes"] == end


def test_vhdx_requires_the_bitmap_of_the_partial_payloads_own_chunk() -> None:
    image = _vhdx_fixture(parameters=2)
    block = 256 * _VHDX_MB  # Sixteen payload slots per chunk with 512-byte logical sectors.
    struct.pack_into("<I", image, _VHDX_ITEMS, block)
    struct.pack_into("<Q", image, _VHDX_ITEMS + 8, 16 * block + 512)
    struct.pack_into("<Q", image, _VHDX_BAT, 0)
    struct.pack_into("<QQQ", image, _VHDX_BAT + 15 * 8, 4 * _VHDX_MB | 6, 260 * _VHDX_MB | 6, 262 * _VHDX_MB | 7)
    end = 262 * _VHDX_MB + 512
    assert not list(triage._vhdx_images(bytes(image), end))
    struct.pack_into("<Q", image, _VHDX_BAT + 33 * 8, 261 * _VHDX_MB | 6)
    (_, info), = triage._vhdx_images(bytes(image), end)
    assert info["bat_entries"] == info["bat_entries_checked"] == 34 and info["minimum_container_bytes"] == end


@pytest.mark.parametrize("state", [0, 1, 2, 3])
def test_vhdx_only_undefined_and_unmapped_payload_states_can_retain_offsets(state: int) -> None:
    image = _vhdx_fixture()
    struct.pack_into("<Q", image, _VHDX_BAT + 8, 5 * _VHDX_MB | state)
    if state in (1, 3):
        (_, info), = triage._vhdx_images(bytes(image), len(image))
        assert info["minimum_container_bytes"] == 5 * _VHDX_MB + 512
    else:
        assert not list(triage._vhdx_images(bytes(image), len(image)))


_LUKS2_TEST_SLOT_BYTES = 128 * 1024
_LUKS2_TEST_KEYSPACE = 2 * _LUKS2_TEST_SLOT_BYTES


def _luks2_fixture_metadata(size: int = 1 << 14) -> dict:
    slots = 2 * size
    payload = slots + _LUKS2_TEST_KEYSPACE
    return {
        "config": {"json_size": str(size - 4096), "keyslots_size": str(_LUKS2_TEST_KEYSPACE)},
        "keyslots": {
            str(index): {
                "type": "luks2", "key_size": 32,
                "af": {"type": "luks1", "stripes": 4000, "hash": "sha256"},
                "area": {
                    "type": "raw", "key_size": 32, "encryption": "aes-xts-plain64",
                    "offset": str(slots + index * _LUKS2_TEST_SLOT_BYTES), "size": str(_LUKS2_TEST_SLOT_BYTES),
                },
            }
            for index in range(2)
        },
        "segments": {
            "0": {"type": "crypt", "offset": str(payload), "size": "dynamic",
                  "encryption": "aes-xts-plain64", "sector_size": 4096, "iv_tweak": "0"},
        },
        "digests": {"0": {"type": "pbkdf2", "keyslots": ["0", "1"], "segments": ["0"]}},
        "tokens": {"0": {"type": "test-token", "keyslots": ["1"], "extra": {"ignored": "not emitted"}}},
    }


def _luks2_fixture_copy(
    size: int, relative: int, sequence: int, algorithm: str, document: dict | bytes,
) -> bytes:
    data = bytearray(size)
    magic = b"SKUL\xba\xbe" if relative else b"LUKS\xba\xbe"
    struct.pack_into(
        ">6sHQQ48s32s64s40s48sQ", data, 0, magic, 2, size, sequence, b"native fixture", algorithm.encode(),
        b"secondary salt" if relative else b"primary salt", b"ac816fbd-6b32-48ac-8a45-8fa48fabf669",
        b"firmware-lab", relative,
    )
    raw = json.dumps(document, separators=(",", ":")).encode() if isinstance(document, dict) else document
    data[4096 : 4096 + len(raw)] = raw
    checksum = hashlib.new(algorithm, data).digest()
    data[448 : 448 + len(checksum)] = checksum
    return bytes(data)


def _luks2_fixture(size: int = 1 << 14, *, secondary_sequence: int = 8) -> bytearray:
    document = _luks2_fixture_metadata(size)
    blob = bytearray(2 * size + _LUKS2_TEST_KEYSPACE + 4096)
    blob[:size] = _luks2_fixture_copy(size, 0, 8, "sha256", document)
    blob[size : 2 * size] = _luks2_fixture_copy(size, size, secondary_sequence, "sha512", document)
    return blob


@pytest.mark.parametrize("size", [1 << 14, 1 << 15])
def test_luks2_embedded_selects_newest_valid_copy_and_reports_geometry(tmp_path: Path, size: int) -> None:
    prefix = b"prefix at odd offset"
    image = _luks2_fixture(size, secondary_sequence=9)
    path = tmp_path / "envelope.img"
    path.write_bytes(prefix + image)
    report = triage.inspect_binary_headers(tmp_path, path.name, run_binwalk=False)
    (hit,) = [entry for entry in report["signatures"] if entry["kind"] == "luks2"]
    info = hit["details"]
    assert hit["offset"] == len(prefix)
    assert info["header_offset"] == len(prefix) + size and info["copy"] == "secondary" and info["sequence_id"] == 9
    assert info["checksum_algorithm"] == "sha512" and info["metadata_copies_verified"] == 2
    assert info["metadata_checksum_verified"] and info["metadata_copy_size_bytes"] == size
    assert info["label"] == "native fixture" and info["subsystem"] == "firmware-lab"
    assert info["uuid"] == "ac816fbd-6b32-48ac-8a45-8fa48fabf669"
    assert info["keyslot_count"] == 2 and info["token_count"] == 1 and info["active_segment_count"] == 1
    assert info["minimum_header_bytes"] == info["payload_offset_bytes"] == 2 * size + _LUKS2_TEST_KEYSPACE
    assert info["payload_start_in_artifact"] and "keyslots" not in info and "tokens" not in info


def test_luks2_prefix_clipping_does_not_promote_a_newer_unverified_copy() -> None:
    size = 1 << 14
    image = _luks2_fixture(size, secondary_sequence=9)
    assert not list(triage._luks2_images(bytes(image[:4095]), len(image)))
    for cut, verified, copy, checked in (
        (4096, False, "primary", 0), (size - 1, False, "primary", 0),
        (size, True, "primary", 1), (size + 4096, True, "primary", 1),
        (2 * size - 1, True, "primary", 1), (2 * size, True, "secondary", 2),
    ):
        (_, info), = triage._luks2_images(bytes(image[:cut]), len(image))
        assert (info["metadata_checksum_verified"], info["copy"], info["metadata_copies_verified"]) == (
            verified, copy, checked,
        )
        assert ("keyslot_count" in info) == verified
    assert not list(triage._luks2_images(bytes(image[:2 * size - 1]), 2 * size - 1))


@pytest.mark.parametrize("damage", ["lost_marker", "bad_checksum", "bad_checksum_pad", "wrong_geometry", "bad_padding"])
def test_luks2_recovers_from_primary_damage_at_the_original_embedded_offset(tmp_path: Path, damage: str) -> None:
    size = 1 << 14
    image = _luks2_fixture(size)
    if damage == "wrong_geometry":
        struct.pack_into(">Q", image, 8, 2 * size)
    else:
        image[{"lost_marker": 0, "bad_checksum": 448, "bad_checksum_pad": 480, "bad_padding": 2048}[damage]] ^= 1
    prefix = b"unaligned"
    (base, info), = triage._luks2_images(prefix + image, len(prefix) + len(image))
    assert base == len(prefix) and info["header_offset"] == len(prefix) + size
    assert info["metadata_copies_verified"] == 1 and info["copy"] == "secondary"
    if damage == "lost_marker":
        path = tmp_path / "secondary-only.img"
        path.write_bytes(prefix + image)
        report = triage.inspect_binary_headers(tmp_path, path.name, run_binwalk=False)
        (hit,) = [entry for entry in report["signatures"] if entry["kind"] == "luks2"]
        assert hit["offset"] == len(prefix) and hit["details"]["copy"] == "secondary"
        assert not list(triage._luks2_images(bytes(image[size:]), len(image) - size))


@pytest.mark.parametrize("fault", [
    "duplicate", "non_json_constant", "deep_json", "trailing_garbage", "json_size", "overflow", "unicode_number",
    "short_keyslots_area", "keyslot_overlap", "keyslot_metadata_overlap", "missing_keyslot", "missing_segment",
    "invalid_sector", "bad_iv_tweak", "invalid_payload_offset", "segment_overlap", "two_dynamic_segments",
])
def test_luks2_rejects_checksums_over_structurally_invalid_json(fault: str) -> None:
    size = 1 << 14
    document = _luks2_fixture_metadata()
    slots, segments, tokens, config = (document[key] for key in ("keyslots", "segments", "tokens", "config"))
    raw = None
    if fault == "duplicate":
        raw = b'{"config":{},' + json.dumps(document).encode()[1:]
    elif fault == "non_json_constant":
        raw = b'{"arbitrary":NaN,' + json.dumps(document).encode()[1:]
    elif fault == "deep_json":
        raw = b'{"nested":' + b"[" * 2048 + b"0" + b"]" * 2048 + b"," + json.dumps(document).encode()[1:]
    elif fault == "trailing_garbage":
        raw = json.dumps(document).encode() + b"\0not padding"
    elif fault == "json_size":
        config["json_size"] = "12287"
    elif fault == "overflow":
        segments["0"]["offset"] = "18446744073709551616"
    elif fault == "unicode_number":
        config["keyslots_size"] = "３２７６８"
    elif fault == "short_keyslots_area":
        config["keyslots_size"] = "4096"
    elif fault == "keyslot_overlap":
        slots["1"]["area"]["offset"] = slots["0"]["area"]["offset"]
    elif fault == "keyslot_metadata_overlap":
        slots["0"]["area"]["offset"] = str(size)
    elif fault == "missing_keyslot":
        tokens["0"]["keyslots"] = ["9"]
    elif fault == "missing_segment":
        document["digests"]["0"]["segments"] = ["7"]
    elif fault == "invalid_sector":
        segments["0"]["sector_size"] = True
    elif fault == "bad_iv_tweak":
        segments["0"]["iv_tweak"] = "-1"
    elif fault == "invalid_payload_offset":
        segments["0"]["offset"] = str(2 * size)
    elif fault in ("segment_overlap", "two_dynamic_segments"):
        segments["1"] = segments["0"].copy()
        document["digests"]["0"]["segments"].append("1")
        if fault == "segment_overlap":
            segments["0"]["size"] = "4096"
    image = bytearray(2 * size + _LUKS2_TEST_KEYSPACE + 4096)
    image[:size] = _luks2_fixture_copy(size, 0, 9, "sha256", document if raw is None else raw)
    assert not list(triage._luks2_images(bytes(image), len(image)))


@pytest.mark.parametrize(("arrays", "empty", "valid"), [
    (30, False, True), (31, False, False), (31, True, True), (32, True, False),
])
def test_luks2_json_depth_counts_structures_but_not_brackets_in_strings(arrays: int, empty: bool, valid: bool) -> None:
    size = 1 << 14
    document = _luks2_fixture_metadata()
    document["quoted"] = 'quote: " backslash: \\ fake nesting: ' + "[{" * 80
    leaf = b"" if empty else b"0"
    raw = b'{"extra":' + b"[" * arrays + leaf + b"]" * arrays + b"," + json.dumps(document).encode()[1:]
    image = _luks2_fixture_copy(size, 0, 8, "sha256", raw) + bytes(size + _LUKS2_TEST_KEYSPACE)
    assert bool(list(triage._luks2_images(image, len(image)))) == valid


@pytest.mark.parametrize("offset", [0, 2 << 20])
def test_luks2_header_only_artifacts_do_not_require_the_payload(offset: int) -> None:
    size = 1 << 14
    document = _luks2_fixture_metadata()
    document["segments"]["0"]["offset"] = str(offset)
    head = (
        _luks2_fixture_copy(size, 0, 8, "sha256", document)
        + _luks2_fixture_copy(size, size, 8, "sha256", document)
        + bytes(_LUKS2_TEST_KEYSPACE)
    )
    (_, info), = triage._luks2_images(head, len(head))
    assert info["copy"] == "primary" and info["metadata_copies_verified"] == 2
    assert info["minimum_header_bytes"] == len(head)
    assert info["payload_offset_bytes"] == offset and not info["payload_start_in_artifact"]
    assert not list(triage._luks2_images(head[:-1], len(head) - 1))


@pytest.mark.parametrize("flag", ["backup-final", "backup-other"])
def test_luks2_reencryption_backup_segments_do_not_overlap_active_geometry(flag: str) -> None:
    size = 1 << 14
    document = _luks2_fixture_metadata()
    segments = document["segments"]
    segments["1"] = {**segments["0"], "flags": [flag]}
    document["digests"]["0"]["segments"].append("1")
    blob = _luks2_fixture_copy(size, 0, 8, "sha256", document) + bytes(size + _LUKS2_TEST_KEYSPACE)
    (_, hit), = triage._luks2_images(blob, len(blob))
    assert hit["active_segment_count"] == 1
    segments["1"]["flags"] = []
    blob = _luks2_fixture_copy(size, 0, 8, "sha256", document) + bytes(size + _LUKS2_TEST_KEYSPACE)
    assert not list(triage._luks2_images(blob, len(blob)))


@pytest.mark.parametrize("fault", [
    "unassigned_slot", "ambiguous_slot", "unassigned_segment", "short_raw_area", "unaligned_raw_area",
    "wrong_area_type", "wrong_stripes", "zero_area_key", "missing_area_cipher",
])
def test_luks2_newer_copy_with_inconsistent_key_geometry_cannot_hide_valid_primary(fault: str) -> None:
    size = 1 << 14
    image = _luks2_fixture(size)
    document = _luks2_fixture_metadata(size)
    slot = document["keyslots"]["0"]
    digest = document["digests"]["0"]
    if fault == "unassigned_slot":
        digest["keyslots"].remove("0")
    elif fault == "ambiguous_slot":
        document["digests"]["1"] = {**digest, "keyslots": ["0"], "segments": []}
    elif fault == "unassigned_segment":
        digest["segments"] = []
    elif fault == "short_raw_area":
        slot["area"]["size"] = str(249 * 512)  # One sector short of 32 bytes × 4000 stripes.
    elif fault == "unaligned_raw_area":
        slot["area"].update(offset=str(2 * size + 1), size=str(_LUKS2_TEST_SLOT_BYTES - 512))
    elif fault == "wrong_area_type":
        slot["area"]["type"] = "journal"
    elif fault == "zero_area_key":
        slot["area"]["key_size"] = 0
    elif fault == "missing_area_cipher":
        del slot["area"]["encryption"]
    else:
        slot["af"]["stripes"] = 0
    image[size:2 * size] = _luks2_fixture_copy(size, size, 9, "sha512", document)
    (_, info), = triage._luks2_images(bytes(image), len(image))
    assert info["copy"] == "primary" and info["sequence_id"] == 8 and info["metadata_copies_verified"] == 1


def test_luks2_accepts_enterprise_opal_locking_ranges_and_custom_af_stripes() -> None:
    size = 1 << 14
    image = _luks2_fixture(size)
    document = _luks2_fixture_metadata(size)
    document["keyslots"]["0"]["af"]["stripes"] = 1000
    document["segments"]["0"] = {
        "type": "hw-opal",
        "offset": str(len(image)),
        "size": "4096",
        "opal_segment_size": "8192",
        "opal_segment_number": 16,
        "opal_key_size": 32,
    }
    document["digests"]["0"]["segments"] = ["0"]
    image[size:2 * size] = _luks2_fixture_copy(size, size, 9, "sha512", document)
    (_, info), = triage._luks2_images(bytes(image), len(image))
    assert info["copy"] == "secondary" and info["sequence_id"] == 9


def test_luks2_distinct_newer_copy_preserves_an_unbound_keyslot() -> None:
    size = 1 << 14
    image = _luks2_fixture(size)
    document = _luks2_fixture_metadata(size)
    digest = document["digests"]["0"]
    digest["keyslots"] = ["0"]
    document["digests"]["1"] = {**digest, "keyslots": ["1"], "segments": []}
    document["segments"]["0"]["offset"] = str(len(image))
    image[size:2 * size] = _luks2_fixture_copy(size, size, 9, "sha512", document)
    (_, newer), = triage._luks2_images(bytes(image), len(image))
    assert newer["metadata_copies_verified"] == 2 and newer["copy"] == "secondary"
    assert newer["keyslot_count"] == 2 and not newer["payload_start_in_artifact"]
    # Identical JSON does not permit reuse before both checksums have been verified.
    image[size:2 * size] = _luks2_fixture_copy(size, size, 9, "sha512", _luks2_fixture_metadata(size))
    image[size + 448] ^= 1
    (_, recovered), = triage._luks2_images(bytes(image), len(image))
    assert recovered["metadata_copies_verified"] == 1 and recovered["copy"] == "primary"


@pytest.mark.parametrize(("field", "invalid"), [
    ("opal_segment_number", 0), ("opal_segment_size", "3584"), ("opal_key_size", False), ("size", "dynamic"),
])
def test_luks2_opal_payload_must_fit_a_valid_locking_range(field: str, invalid: int | str | bool) -> None:
    size = 1 << 14
    document = _luks2_fixture_metadata(size)
    segment = document["segments"]["0"]
    segment.update(type="hw-opal-crypt", size="4096", opal_segment_number=1, opal_key_size=32, opal_segment_size="4096")
    suffix = bytes(size + _LUKS2_TEST_KEYSPACE)
    blob = _luks2_fixture_copy(size, 0, 8, "sha256", document) + suffix
    (_, info), = triage._luks2_images(blob, len(blob))
    assert info["active_segment_count"] == 1 and not info["payload_start_in_artifact"]
    segment[field] = invalid
    blob = _luks2_fixture_copy(size, 0, 8, "sha256", document) + suffix
    assert not list(triage._luks2_images(blob, len(blob)))


def _exfat_fixture_checksum(data: bytes | bytearray, *, boot: bool = False) -> int:
    state = 0
    for index, value in enumerate(data):
        if boot and index in (106, 107, 112):
            continue
        state = ((state >> 1) + ((state & 1) << 31) + value) % (1 << 32)
    return state


def _exfat_fixture_seal(image: bytearray, pos: int, sector: int) -> None:
    check_at = pos + 11 * sector
    pattern = struct.pack("<I", _exfat_fixture_checksum(image[pos:check_at], boot=True))
    image[check_at : check_at + sector] = pattern * (sector // 4)


def _exfat_fixture(
    sector: int = 512, *, fats: int = 1, fragmented: bool = False,
) -> tuple[bytearray, int, int, int]:
    image = bytearray(2 << 20)
    fat_sectors, heap_sectors = 32, 128
    fat, heap = fat_sectors * sector, heap_sectors * sector
    sectors = len(image) // sector
    clusters = sectors - heap_sectors
    fat_length = ((clusters + 2) * 4 + sector - 1) // sector
    root = 6
    image[:11] = b"\xeb\x76\x90EXFAT   "
    struct.pack_into(
        "<QQ6IHHBBBBB", image, 64, 63, sectors, fat_sectors, fat_length, heap_sectors, clusters, root, 0x1234ABCD,
        0x100, 0, sector.bit_length() - 1, 0, fats, 0x80, 255,
    )
    image[510:512] = b"\x55\xaa"
    for i in range(2, 10):
        image[i * sector - 2 : i * sector] = b"\x55\xaa"
    _exfat_fixture_seal(image, 0, sector)
    image[12 * sector : 24 * sector] = image[:12 * sector]
    if fats == 2:
        struct.pack_into("<H", image, 106, 1)
        fat += fat_length * sector
    values = [c - 32 if 97 <= c <= 122 else c for c in range(256 if fragmented else 128)]
    upcase = struct.pack("<" + "H" * (len(values) + 2), *values, 0xFFFF, 65536 - len(values))
    image[heap + sector : heap + sector + min(sector, len(upcase))] = upcase[:sector]
    if len(upcase) > sector:
        image[heap + 3 * sector : heap + 3 * sector + len(upcase) - sector] = upcase[sector:]
    end = 0xFFFFFFFF
    links = {0: 0xFFFFFFF8, 1: end, 2: end, 3: 5 if len(upcase) > sector else end, root: 8 if fragmented else end}
    if fats == 2:
        links[4] = end
    if fragmented:
        links[8] = end
    if len(upcase) > sector:
        links[5] = end
    for cluster, link in links.items():
        struct.pack_into("<I", image, fat + 4 * cluster, link)
    for cluster in links.keys() - {0, 1}:
        byte, bit = divmod(cluster - 2, 8)
        image[heap + byte] |= 1 << bit
        if fats == 2:
            image[heap + 2 * sector + byte] |= 1 << bit
    root_pos = heap + (root - 2) * sector
    if fragmented:
        image[root_pos : root_pos + sector : 32] = b"\x05" * (sector // 32)
        root_pos = heap + 6 * sector
    label = "FIRMWARE".encode("utf-16-le")
    image[root_pos : root_pos + 2 + len(label)] = b"\x83\x08" + label
    for i in range(fats):
        entry = root_pos + 32 * (i + 1)
        image[entry : entry + 2] = bytes((0x81, i))
        struct.pack_into("<IQ", image, entry + 20, 2 + 2 * i, (clusters + 7) // 8)
    entry = root_pos + 32 * (fats + 1)
    image[entry] = 0x82
    struct.pack_into("<I", image, entry + 4, _exfat_fixture_checksum(upcase))
    struct.pack_into("<IQ", image, entry + 20, 3, len(upcase))
    return image, fat, heap, root_pos


@pytest.mark.parametrize("sector", [512, 1024, 2048, 4096])
def test_exfat_embedded_geometry_and_visible_system_metadata(tmp_path: Path, sector: int) -> None:
    image, fat, heap, _ = _exfat_fixture(sector)
    prefix = b"odd start"
    path = tmp_path / "media.img"
    path.write_bytes(prefix + image)
    report = triage.inspect_binary_headers(tmp_path, path.name, run_binwalk=False)
    (hit,) = [entry for entry in report["signatures"] if entry["kind"] == "exfat"]
    info = hit["details"]
    assert hit["offset"] == len(prefix) and info["size_bytes"] == len(image)
    assert info["bytes_per_sector"] == info["cluster_size"] == sector
    assert info["cluster_count"] == (len(image) - heap) // sector and info["partition_offset_sectors"] == 63
    assert info["version"] == "1.00" and info["volume_serial"] == 0x1234ABCD and info["volume_label"] == "FIRMWARE"
    assert info["boot_region"] == "main" and info["boot_regions_verified"] == 2
    assert info["fat_prefix_verified"] and info["root_metadata_checked"] and info["root_directory_complete"]
    assert info["upcase_checksum_verified"] and info["bitmap_bits_checked"] == 3
    for cut, boots, fat_verified in (
        (512, 0, False), (12 * sector - 1, 0, False), (12 * sector, 1, False),
        (24 * sector, 2, False), (fat + 7, 2, False), (fat + 8, 2, True),
    ):
        (base, observed), = triage._exfat_filesystems(prefix + image[:cut], len(prefix) + len(image))
        assert base == len(prefix)
        assert observed["boot_regions_verified"] == boots and observed["fat_prefix_verified"] == fat_verified
        assert not observed["root_metadata_checked"]


def test_exfat_recovers_backup_at_embedded_origin_and_ignores_stale_texfat_flags() -> None:
    sector = 512
    image, _, _, _ = _exfat_fixture(sector, fats=2)
    (_, primary), = triage._exfat_filesystems(bytes(image), len(image))
    assert primary["active_fat_index"] == primary["fat_probe_index"] == 1
    image[0] ^= 1
    prefix, trailing = bytes(19 * sector + 13), bytes(32 * sector)
    (base, info), = triage._exfat_filesystems(prefix + image + trailing, len(prefix) + len(image) + len(trailing))
    assert base == len(prefix) and info["boot_region"] == "backup" and info["boot_regions_verified"] == 1
    assert info["active_fat_index"] is None and info["fat_probe_index"] == 1 and info["root_metadata_checked"]
    assert "volume_flags" not in info and "percent_in_use" not in info


def test_exfat_does_not_guess_origin_of_an_isolated_unaligned_boot_region() -> None:
    sector = 512
    image, _, _, _ = _exfat_fixture(sector)
    prefix = bytes(12 * sector + 11)
    assert not list(triage._exfat_filesystems(prefix + image[:12 * sector], len(prefix) + len(image)))
    (base, _), = triage._exfat_filesystems(prefix + image[:12 * sector + 512], len(prefix) + len(image))
    assert base == len(prefix)


def test_exfat_mutable_boot_fields_do_not_invalidate_either_checksum() -> None:
    image, _, _, _ = _exfat_fixture()
    struct.pack_into("<H", image, 106, 6)
    image[112] = 25
    (_, info), = triage._exfat_filesystems(bytes(image), len(image))
    assert info["boot_regions_verified"] == 2 and info["volume_flags"] == 6 and info["percent_in_use"] == 25
    image[112] = 101
    (_, info), = triage._exfat_filesystems(bytes(image), len(image))
    assert info["boot_regions_verified"] == 1 and info["boot_region"] == "backup"
    assert "volume_flags" not in info


def test_exfat_follows_fragmented_root_and_upcase_chains() -> None:
    image, fat, _, root = _exfat_fixture(fragmented=True)
    (_, partial), = triage._exfat_filesystems(bytes(image[:root + 95]), len(image))
    assert not partial["root_metadata_checked"]
    (_, info), = triage._exfat_filesystems(bytes(image), len(image))
    assert info["root_metadata_checked"] and info["root_directory_complete"] and info["upcase_checksum_verified"]
    assert info["bitmap_bits_checked"] == 5
    struct.pack_into("<I", image, fat + 8 * 4, 6)
    assert not list(triage._exfat_filesystems(bytes(image), len(image)))


def test_exfat_checks_visible_allocation_bits_before_the_upcase_entry_is_visible() -> None:
    image, _, heap, root = _exfat_fixture()
    cut = root + 64
    (_, info), = triage._exfat_filesystems(bytes(image[:cut]), len(image))
    assert not info["root_metadata_checked"] and info["bitmap_bits_checked"] == 2
    image[heap] ^= 1 << (6 - 2)
    assert not list(triage._exfat_filesystems(bytes(image[:cut]), len(image)))


def _exfat_multicluster_bitmap() -> tuple[bytearray, int, int, int]:
    image, fat, heap, root = _exfat_fixture()
    sector = 512
    image.extend(bytes(3 << 20))
    sectors = len(image) // sector
    clusters = sectors - heap // sector
    fat_length = ((clusters + 2) * 4 + sector - 1) // sector
    for boot in (0, 12 * sector):
        struct.pack_into("<Q", image, boot + 72, sectors)
        struct.pack_into("<I", image, boot + 84, fat_length)
        struct.pack_into("<I", image, boot + 92, clusters)
        _exfat_fixture_seal(image, boot, sector)
    struct.pack_into("<Q", image, root + 32 + 24, (clusters + 7) // 8)
    # The root has an allocated tail after its end-of-directory entry. Its allocation is in bitmap cluster 11.
    for cluster, following in ((2, 11), (11, 15), (15, 0xFFFFFFFF), (6, 4101), (4101, 0xFFFFFFFF)):
        struct.pack_into("<I", image, fat + cluster * 4, following)
    image[heap + 1] |= (1 << (11 - 10)) | (1 << (15 - 10))
    bitmap_byte = heap + (11 - 2) * sector
    image[bitmap_byte] = 1 << ((4101 - 2) % 8)
    return image, fat, bitmap_byte, 4101


def test_exfat_checks_allocation_bits_in_visible_later_bitmap_clusters() -> None:
    image, _, bitmap_byte, _ = _exfat_multicluster_bitmap()
    (_, partial), = triage._exfat_filesystems(bytes(image[:bitmap_byte]), len(image))
    assert partial["bitmap_chain_checked"] and partial["root_chain_checked"] and partial["bitmap_bits_checked"] == 5
    (_, complete), = triage._exfat_filesystems(bytes(image[:bitmap_byte + 1]), len(image))
    assert complete["bitmap_bits_checked"] == 6
    image[bitmap_byte] = 0
    assert not list(triage._exfat_filesystems(bytes(image[:bitmap_byte + 1]), len(image)))


@pytest.mark.parametrize(("where", "link"), [
    ("bitmap_middle", 2), ("bitmap_middle", 0xFFFFFFFF), ("bitmap_middle", 3),
    ("bitmap_last", 17), ("root_tail", 6),
])
def test_exfat_rejects_cycles_crosslinks_and_bad_lengths_in_system_chains(where: str, link: int) -> None:
    image, fat, _, root_tail = _exfat_multicluster_bitmap()
    cluster = {"bitmap_middle": 11, "bitmap_last": 15, "root_tail": root_tail}[where]
    struct.pack_into("<I", image, fat + cluster * 4, link)
    assert not list(triage._exfat_filesystems(bytes(image), len(image)))


def test_exfat_upcase_compression_marker_can_cross_a_cluster_boundary() -> None:
    image, _, heap, root = _exfat_fixture(fragmented=True)
    values = [c - 32 if 97 <= c <= 122 else c for c in range(255)]
    # The run marker is the last word in cluster 3; its count and the literal U+FFFF are in cluster 5.
    upcase = struct.pack("<258H", *values, 0xFFFF, 65535 - len(values), 0xFFFF)
    image[heap + 512:heap + 1024] = upcase[:512]
    image[heap + 1536:heap + 1540] = upcase[512:]
    struct.pack_into("<I", image, root + 64 + 4, _exfat_fixture_checksum(upcase))
    (_, info), = triage._exfat_filesystems(bytes(image), len(image))
    assert info["upcase_checksum_verified"]


@pytest.mark.parametrize("fault", ["ascii", "identity_over_ascii", "zero_run", "overrun", "short", "dangling", "extra"])
def test_exfat_correct_upcase_checksum_cannot_hide_invalid_mapping(fault: str) -> None:
    image, _, heap, root = _exfat_fixture()
    values = [c - 32 if 97 <= c <= 122 else c for c in range(128)]
    tail = [0xFFFF, 65536 - len(values)]
    if fault == "ascii":
        values[97] = 97
    elif fault == "identity_over_ascii":
        values = []
        tail = [0xFFFF, 0xFFFF, 0xFFFF]
    elif fault == "zero_run":
        tail[:0] = [0xFFFF, 0]
    elif fault == "overrun":
        tail[-1] += 1
    elif fault == "short":
        tail[-1] -= 1
    elif fault == "dangling":
        tail.pop()
    else:
        tail.append(0)
    upcase = struct.pack(f"<{len(values) + len(tail)}H", *values, *tail)
    image[heap + 512:heap + 512 + len(upcase)] = upcase
    struct.pack_into("<I", image, root + 64 + 4, _exfat_fixture_checksum(upcase))
    struct.pack_into("<Q", image, root + 64 + 24, len(upcase))
    assert not list(triage._exfat_filesystems(bytes(image), len(image)))


def test_exfat_accepts_a_full_uncompressed_upcase_table_at_the_chain_limit() -> None:
    image, fat, heap, root = _exfat_fixture()
    first = 16
    upcase = struct.pack("<65536H", *(c - 32 if 97 <= c <= 122 else c for c in range(65536)))
    at = heap + (first - 2) * 512
    image[at:at + len(upcase)] = upcase
    struct.pack_into("<I", image, root + 64 + 4, _exfat_fixture_checksum(upcase))
    struct.pack_into("<IQ", image, root + 64 + 20, first, len(upcase))
    for cluster in range(first, first + 256):
        struct.pack_into("<I", image, fat + cluster * 4, 0xFFFFFFFF if cluster == first + 255 else cluster + 1)
        octet, bit = divmod(cluster - 2, 8)
        image[heap + octet] |= 1 << bit
    (_, clipped), = triage._exfat_filesystems(bytes(image[:at + len(upcase) - 1]), len(image))
    assert not clipped["upcase_checksum_verified"]
    (_, complete), = triage._exfat_filesystems(bytes(image[:at + len(upcase)]), len(image))
    assert complete["upcase_checksum_verified"] and complete["bitmap_bits_checked"] == 258


@pytest.mark.parametrize("fault", [
    "geometry", "extent", "extended_signature", "clipped_checksum", "fat_prefix", "root_link", "bitmap_length",
    "bitmap_free_root", "bad_upcase_checksum", "aliased_metadata", "missing_upcase", "conflicting_boot_copies",
])
def test_exfat_rejects_visible_inconsistent_metadata(fault: str) -> None:
    image, fat, heap, root = _exfat_fixture()
    sector = 512
    file_size = len(image)
    visible = file_size
    if fault == "geometry":
        for pos in (0, 12 * sector):
            struct.pack_into("<I", image, pos + 92, 8)
            _exfat_fixture_seal(image, pos, sector)
    elif fault == "extent":
        visible = file_size = file_size - 1
    elif fault == "extended_signature":
        for pos in (0, 12 * sector):
            image[pos + 2 * sector - 1] ^= 1
            _exfat_fixture_seal(image, pos, sector)
    elif fault == "clipped_checksum":
        visible = 11 * sector + 1
        image[visible - 1] ^= 1
    elif fault == "fat_prefix":
        image[fat + 7] ^= 1
    elif fault == "root_link":
        struct.pack_into("<I", image, fat + 4 * 6, 6)
    elif fault == "bitmap_length":
        struct.pack_into("<Q", image, root + 32 + 24, 1)
    elif fault == "bitmap_free_root":
        image[heap] ^= 1 << (6 - 2)
    elif fault == "bad_upcase_checksum":
        image[heap + sector + 12] ^= 1
    elif fault == "aliased_metadata":
        struct.pack_into("<I", image, root + 64 + 20, 2)
    elif fault == "missing_upcase":
        image[root + 64] = 0
    else:
        image[12 * sector + 100] ^= 1
        _exfat_fixture_seal(image, 12 * sector, sector)
    assert not list(triage._exfat_filesystems(bytes(image[:visible]), file_size))


def _vmdk_fixture(
    *, compressed: bool = False, footer: bool = False, redundant: bool = False,
) -> tuple[bytearray, int, int, int]:
    sector = 512
    head_flags = (0x30001 | (2 if redundant else 0)) if compressed else 7
    footer_sector = 137 if footer else 0
    backup = 2 if not compressed or redundant else 0
    gd = 135 if footer else 8 if backup else 2
    table = 130 if footer else 9 if backup else 3
    data = bytearray((139 if footer else 129 if compressed else 256) * sector)

    def write_header(pos: int, directory: int) -> None:
        struct.pack_into(
            "<4sIIQQQQIQQQB4sH", data, pos, b"KDMV", 3 if compressed else 2, head_flags,
            300, 128, 1, 1, 512, backup, directory, 128, 0, b"\n \r\n", int(compressed),
        )

    write_header(0, (1 << 64) - 1 if footer else gd)
    kind = b"streamOptimized" if compressed else b"monolithicSparse"
    descriptor = (
        b'# Disk DescriptorFile\nversion=1\nCID=6a324769\nparentCID=ffffffff\ncreateType="'
        + kind + b'"\n\n# Extent description\nRW 299 SPARSE "unopened.vmdk"\n'
    )
    data[sector : sector + len(descriptor)] = descriptor
    struct.pack_into("<I", data, gd * sector, table)
    struct.pack_into("<III", data, table * sector, 128, 0 if compressed else 1, 0)
    if backup:
        struct.pack_into("<I", data, backup * sector, 3)
        struct.pack_into("<III", data, 3 * sector, 128, 0 if compressed else 1, 0)
    if compressed:
        payload = zlib.compress(bytes(128 * sector))
        struct.pack_into("<QI", data, 128 * sector, 0, len(payload))
        data[128 * sector + 12 : 128 * sector + 12 + len(payload)] = payload
        if not footer:
            del data[128 * sector + 12 + len(payload):]
    if footer:
        struct.pack_into("<QII", data, (table - 1) * sector, 4, 0, 1)
        struct.pack_into("<QII", data, (gd - 1) * sector, 1, 0, 2)
        struct.pack_into("<QII", data, (footer_sector - 1) * sector, 1, 0, 3)
        write_header(footer_sector * sector, gd)
    return data, gd * sector, table * sector, footer_sector * sector


def test_vmdk_embedded_sparse_geometry_and_redundant_sampling(tmp_path: Path) -> None:
    image, directory, table, _ = _vmdk_fixture()
    prefix = b"odd sparse offset"
    path = tmp_path / "embedded.img"
    path.write_bytes(prefix + image)
    report = triage.inspect_binary_headers(tmp_path, path.name, run_binwalk=False)
    (hit,) = [entry for entry in report["signatures"] if entry["kind"] == "vmdk"]
    info = hit["details"]
    assert hit["offset"] == len(prefix) and info["version"] == 2
    assert info["virtual_size_bytes"] == 299 * 512 and info["minimum_container_bytes"] == len(image)
    assert info["grain_size_bytes"] == 128 * 512 and info["grain_directory_source"] == "primary"
    assert info["descriptor_status"] == "checked" and not info["has_parent"]
    assert info["grain_directory_entries_checked"] == 1 and info["grain_entries_checked"] == 3
    assert not list(triage._vmdk_images(prefix + image[:511], len(prefix) + len(image)))
    for cut, descriptor, source, entries in (
        (512, "unverified", "primary", 0), (1024, "checked", "primary", 0),
        (3 * 512 + 4, "checked", "redundant", 1), (table + 12, "checked", "primary", 3),
    ):
        (base, clipped), = triage._vmdk_images(prefix + image[:cut], len(prefix) + len(image))
        assert base == len(prefix)
        assert (clipped["descriptor_status"], clipped["grain_directory_source"], clipped["grain_entries_checked"]) == (
            descriptor, source, entries,
        )
    struct.pack_into("<I", image, directory, 300)
    (_, recovered), = triage._vmdk_images(bytes(image), len(image))
    assert recovered["grain_directory_source"] == "redundant" and recovered["grain_entries_checked"] == 3


@pytest.mark.parametrize("fault", [
    "unrecognized_version", "invalid_flags", "bad_transfer", "overlapping_metadata", "capacity",
    "too_small", "descriptor_conflict", "descriptor_duplicate", "copy_disagreement", "absent_primary_table",
])
def test_vmdk_rejects_visible_invalid_headers_descriptors_and_grain_mappings(fault: str) -> None:
    image, directory, table, _ = _vmdk_fixture()
    size = len(image)
    if fault == "unrecognized_version":
        struct.pack_into("<I", image, 4, 4)
    elif fault == "invalid_flags":
        struct.pack_into("<I", image, 8, 7 | (1 << 31))
    elif fault == "bad_transfer":
        image[74] = 10
    elif fault == "overlapping_metadata":
        struct.pack_into("<Q", image, 56, 2)
    elif fault == "capacity":
        struct.pack_into("<Q", image, 12, (1 << 32) + 1)
    elif fault == "too_small":
        size -= 1
    elif fault == "descriptor_conflict":
        at = image.index(b"RW 299 SPARSE")
        image[at + 3 : at + 6] = b"900"
    elif fault == "descriptor_duplicate":
        at = image.index(b"\0", 512)
        image[at : at + 10] = b"version=1\n"
    elif fault == "copy_disagreement":
        struct.pack_into("<I", image, table, 0)
    else:
        struct.pack_into("<I", image, directory, 0)
    assert not list(triage._vmdk_images(bytes(image[:size]), size))


@pytest.mark.parametrize(("footer", "redundant"), [(False, False), (False, True), (True, False), (True, True)])
def test_vmdk_checks_stream_optimized_grain_metadata_without_inflating(footer: bool, redundant: bool) -> None:
    image, _, _, end_header = _vmdk_fixture(compressed=True, footer=footer, redundant=redundant)
    suffix = b"container trailer"
    prefix = b"firmware prefix"
    (base, info), = triage._vmdk_images(prefix + image + suffix, len(prefix) + len(image) + len(suffix))
    assert base == len(prefix) and info["compressed_grains"]
    assert info["descriptor_status"] == "checked" and info["compressed_grain_markers_checked"] == 1
    assert info["grain_entries_checked"] == 3 and info["minimum_container_bytes"] == len(image)
    if footer:
        assert info["stream_footer_offset"] == len(prefix) + end_header
        assert info["grain_directory_source"] == "footer" and info["grain_directory_marker_checked"]
    else:
        assert info["grain_directory_source"] == "primary" and "stream_footer_offset" not in info
        assert len(image) % 512 and not list(triage._vmdk_images(bytes(image[:-1]), len(image) - 1))
    struct.pack_into("<Q", image, 128 * 512, 128)
    assert not list(triage._vmdk_images(bytes(image), len(image)))


@pytest.mark.parametrize("fault", ["short_table_extent", "short_last_grain"])
def test_vmdk_hosted_metadata_uses_full_tables_and_bounded_grains(fault: str) -> None:
    image, directory, table, _ = _vmdk_fixture()
    struct.pack_into("<I", image, 8, 5)  # Test the primary alone; hosted copies can recover from each other.
    struct.pack_into("<Q", image, 48, 0)
    if fault == "short_table_extent":
        broken = 127 * 512
        image[broken:broken + 512] = image[table:table + 512]
        struct.pack_into("<I", image, directory, 127)
    else:
        struct.pack_into("<III", image, table, 0, 0, 128)
        (_, valid), = triage._vmdk_images(bytes(image), len(image))
        assert valid["minimum_container_bytes"] == len(image)
        del image[(128 + 44) * 512:]
    assert not list(triage._vmdk_images(bytes(image), len(image)))


def test_vmdk_hosted_accepts_sector_aligned_grains() -> None:
    image, _, table, _ = _vmdk_fixture()
    struct.pack_into("<I", image, 8, 5)
    struct.pack_into("<Q", image, 48, 0)
    struct.pack_into("<I", image, table, 129)
    image.extend(bytes(512))
    (_, info), = triage._vmdk_images(bytes(image), len(image))
    assert info["minimum_container_bytes"] == (129 + 128) * 512


@pytest.mark.parametrize("fault", ["short_table_marker", "zero_directory_marker", "zero_footer_marker", "late_grain"])
def test_vmdk_stream_requires_exact_marker_counts_and_grains_before_its_table(fault: str) -> None:
    image, directory, table, footer = _vmdk_fixture(compressed=True, footer=True, redundant=True)
    if fault == "short_table_marker":
        struct.pack_into("<Q", image, table - 512, 1)
    elif fault == "zero_directory_marker":
        struct.pack_into("<Q", image, directory - 512, 0)
    elif fault == "zero_footer_marker":
        struct.pack_into("<Q", image, footer - 512, 0)
    else:
        image[133 * 512:134 * 512] = image[128 * 512:129 * 512]
        image[128 * 512:133 * 512] = bytes(5 * 512)
        struct.pack_into("<QII", image, 128 * 512, 4, 0, 1)
        struct.pack_into("<I", image, 129 * 512, 133)
        struct.pack_into("<I", image, 3 * 512, 133)
        struct.pack_into("<I", image, directory, 129)
    assert not list(triage._vmdk_images(bytes(image), len(image)))


def test_vmdk_stream_ignores_unused_marker_padding() -> None:
    image, directory, table, footer = _vmdk_fixture(compressed=True, footer=True)
    for marker in (table - 512, directory - 512, footer - 512, footer + 512):
        image[marker + 16] = 0xA5
    (_, info), = triage._vmdk_images(bytes(image), len(image))
    assert info["stream_footer_offset"] == footer and info["grain_directory_marker_checked"]


@pytest.mark.parametrize("seam", ["overlap", "adjacent", "split_signature"])
def test_vmdk_joined_tail_checks_footer_and_does_not_downgrade_invalid_streams(seam: str) -> None:
    image, _, _, footer = _vmdk_fixture(compressed=True, footer=True)
    image.extend(bytes(512))  # The footer isn't at the end of the enclosing file.
    split = 16 * 512
    tail_at = {"overlap": split - 512, "adjacent": split, "split_signature": footer + 3}[seam]
    if seam == "split_signature":
        split = tail_at
    data = bytes(image)
    (base, info), = triage._vmdk_images(data[:split], len(data), data[tail_at:])
    assert base == 0 and info["stream_footer_offset"] == footer and info["minimum_container_bytes"] == len(data) - 512
    image[footer + 512] = 1
    data = bytes(image)
    assert not list(triage._vmdk_images(data[:split], len(data), data[tail_at:]))


def test_vmdk_stream_footer_tail_probe_is_bounded_and_does_not_duplicate_prefix_hits(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    image, _, _, footer = _vmdk_fixture(compressed=True, footer=True)
    path = tmp_path / "stream.vmdk"
    path.write_bytes(image)
    (_, clipped), = triage._vmdk_images(bytes(image[:1024]), len(image))
    assert clipped["grain_directory_source"] == "unverified" and not clipped["grain_entries_checked"]
    monkeypatch.setattr(triage, "MAX_INSPECT_SCAN_BYTES", footer + 512)
    report = triage.inspect_binary_headers(tmp_path, path.name, run_binwalk=False)
    (hit,) = [entry for entry in report["signatures"] if entry["kind"] == "vmdk"]
    assert report["scanned_bytes"] == footer + 512 and hit["offset"] == 0
    assert hit["details"]["stream_footer_offset"] == footer and hit["details"]["grain_directory_source"] == "footer"
    assert hit["details"]["grain_directory_marker_checked"] and hit["details"]["grain_entries_checked"] == 3
    image[footer + 512] = 1
    assert not list(triage._vmdk_images(bytes(image), len(image)))
    path.write_bytes(image)
    report = triage.inspect_binary_headers(tmp_path, path.name, run_binwalk=False)
    assert not any(entry["kind"] == "vmdk" for entry in report["signatures"])


def test_vmdk_split_extent_may_have_an_empty_reserved_descriptor() -> None:
    image, _, _, _ = _vmdk_fixture()
    image[512:1024] = bytes(512)
    (_, info), = triage._vmdk_images(bytes(image), len(image))
    assert info["descriptor_status"] == "empty" and info["virtual_size_bytes"] == 300 * 512
    assert "has_parent" not in info and info["grain_entries_checked"] == 3


def _ntfs_resident_fixture(kind: int, value: bytes) -> bytes:
    size = (24 + len(value) + 7) & ~7
    attr = bytearray(size)
    struct.pack_into("<IIBBHHHIHBB", attr, 0, kind, size, 0, 0, 0, 0, 0, len(value), 24, 0, 0)
    attr[24:24 + len(value)] = value
    return bytes(attr)


def _ntfs_file_fixture(number: int, record_size: int, attrs: list[bytes]) -> bytes:
    record = bytearray(record_size)
    count = record_size // 512 + 1
    at = (48 + 2 * count + 7) & ~7
    entries = b"".join(attrs) + b"\xff\xff\xff\xff\0\0\0\0"
    struct.pack_into(
        "<4sHHQHHHHIIQHHI", record, 0, b"FILE", 48, count, 0, number + 1, 1,
        at, 1, at + len(entries), record_size, 0, len(attrs), 0, number,
    )
    record[at:at + len(entries)] = entries
    marker = b"\x3b\x01"
    record[48:50] = marker
    for i, tail in enumerate(range(510, record_size, 512), 1):
        record[48 + 2 * i:50 + 2 * i] = record[tail:tail + 2]
        record[tail:tail + 2] = marker
    return bytes(record)


def _ntfs_fixture(
    *, sector: int = 512, fragmented: bool = False, backup_last_block: bool = False,
    split_at: int = 0, long_run: bool = False,
) -> tuple[bytearray, int, int, int, int]:
    image = bytearray(2 << 20)
    cluster = 512 if fragmented else 4096
    record_size = max(1024, sector)
    mft, mirror = (64, 256) if fragmented else (8, 64)
    mft_at, mirror_at = mft * cluster, mirror * cluster
    volume_at = mft_at + 3 * record_size
    image[:11] = b"\xeb\x52\x90NTFS    "
    struct.pack_into("<HB", image, 11, sector, cluster // sector)
    image[21] = 0xF8
    struct.pack_into("<I", image, 28, 63)
    struct.pack_into(
        "<QQQb3xb3xQ", image, 40, len(image) // sector - 1, mft, mirror, -(record_size.bit_length() - 1),
        -12, 0x1287ABCDEF234560,
    )
    image[510:512] = b"\x55\xaa"
    struct.pack_into("<I", image, 80, sum(struct.unpack_from("<20I", image)) & 0xFFFFFFFF)
    backup = len(image) - (512 if backup_last_block else sector)
    image[backup:backup + 512] = image[:512]

    def named(name: str) -> bytes:
        text = name.encode("utf-16-le")
        return _ntfs_resident_fixture(0x30, bytes(64) + bytes((len(name), 1)) + text)

    standard = _ntfs_resident_fixture(0x10, bytes(72))
    runs = [(mft, 7), (160, 1), (96, 8)] if fragmented else [
        (mft, (4 * record_size + cluster - 1) // cluster),
    ]
    if split_at:
        runs = [(mft, split_at), (mft + split_at, 8 - split_at), (96, 8)]
    elif long_run:
        runs.append((128, 128))
    runlist = bytearray()
    previous = 0
    for lcn, length in runs:
        sizes = 1 + (length >= 128)
        runlist.append(0x10 | sizes)
        runlist.extend(length.to_bytes(sizes, "little", signed=True))
        runlist.append((lcn - previous) & 255)
        previous = lcn
    runlist.append(0)
    attr_size = (64 + len(runlist) + 7) & ~7
    allocated = cluster * sum(length for _, length in runs)
    attr = bytearray(attr_size)
    struct.pack_into("<IIBBHHHQQH6xQQQ", attr, 0, 0x80, attr_size, 1, 0, 0, 0, 2,
                     0, allocated // cluster - 1, 64, allocated, 4 * record_size, 4 * record_size)
    attr[64:64 + len(runlist)] = runlist
    mft_record = _ntfs_file_fixture(0, record_size, [standard, named("$MFT"), bytes(attr)])
    # Position the label at byte 504 of a 1024-byte FILE record, across the first protected trailer.
    padding = _ntfs_resident_fixture(0x40, bytes(200))
    label = _ntfs_resident_fixture(0x60, "FIRMWARE🧪".encode("utf-16-le"))
    version = _ntfs_resident_fixture(0x70, bytes(8) + b"\x03\x01\x01\x00")
    volume_record = _ntfs_file_fixture(3, record_size, [standard, named("$Volume"), padding, label, version])
    image[mft_at:mft_at + record_size] = mft_record
    image[mirror_at:mirror_at + record_size] = mft_record
    if fragmented and not split_at:
        image[volume_at:volume_at + 512] = volume_record[:512]
        image[160 * cluster:161 * cluster] = volume_record[512:]
    else:
        image[volume_at:volume_at + record_size] = volume_record
    mirror_volume = mirror_at + 3 * record_size
    image[mirror_volume:mirror_volume + record_size] = volume_record
    return image, mft_at, mirror_at, volume_at, backup


@pytest.mark.parametrize(("sector", "tail"), [(512, False), (4096, False), (4096, True)])
def test_ntfs_embedded_geometry_and_primary_system_records(tmp_path: Path, sector: int, tail: bool) -> None:
    image, mft, _, _, backup = _ntfs_fixture(sector=sector, backup_last_block=tail)
    prefix = b"odd NTFS base"
    path = tmp_path / "drive.img"
    path.write_bytes(prefix + image)
    report = triage.inspect_binary_headers(tmp_path, path.name, run_binwalk=False)
    (hit,) = [entry for entry in report["signatures"] if entry["kind"] == "ntfs"]
    info = hit["details"]
    assert hit["offset"] == len(prefix) and info["size_bytes"] == len(image) - sector
    assert info["bytes_per_sector"] == sector and info["cluster_size"] == 4096
    assert info["mft_record_size"] == max(sector, 1024) and info["index_record_size"] == 4096
    assert info["hidden_sectors"] == 63 and info["volume_serial"] == "1287abcdef234560"
    assert info["boot_copy"] == "primary" and info["backup_boot_offset"] == len(prefix) + backup
    assert info["boot_checksum_verified"] and info["mft_records_verified"] == 2
    assert info["volume_record_checked"] and info["version"] == "3.1" and info["volume_label"] == "FIRMWARE🧪"
    assert not list(triage._ntfs_filesystems(prefix + image[:511], len(prefix) + len(image)))
    for cut, verified in ((512, 0), (mft + info["mft_record_size"] - 1, 0), (mft + info["mft_record_size"], 1)):
        (off, clipped), = triage._ntfs_filesystems(prefix + image[:cut], len(prefix) + len(image))
        assert off == len(prefix) and clipped["mft_records_verified"] == verified
        assert not clipped["volume_record_checked"] and "volume_label" not in clipped


def test_ntfs_maps_a_fragmented_volume_record_and_restores_fixup_words() -> None:
    image, _, mirror, at, _ = _ntfs_fixture(fragmented=True)
    (_, info), = triage._ntfs_filesystems(bytes(image), len(image))
    assert info["volume_label"] == "FIRMWARE🧪" and info["volume_record_copy"] == "primary"
    # The second protected sector is physically in another run.
    image[161 * 512 - 1] ^= 1
    (_, info), = triage._ntfs_filesystems(bytes(image), len(image))
    assert info["volume_label"] == "FIRMWARE🧪" and info["volume_record_copy"] == "mirror"
    image[mirror + 4 * 1024 - 1] ^= 1
    assert not list(triage._ntfs_filesystems(bytes(image), len(image)))
    assert at != 160 * 512

@pytest.mark.parametrize("split_at", [1, 7])
def test_ntfs_accepts_contiguous_mapping_pairs_split_inside_a_record(split_at: int) -> None:
    image, _, mirror, _, _ = _ntfs_fixture(fragmented=True, split_at=split_at)
    image[mirror + 510] ^= 1
    image[mirror + 4 * 1024 - 2] ^= 1
    (_, info), = triage._ntfs_filesystems(bytes(image), len(image))
    assert info["mft_record_copy"] == info["volume_record_copy"] == "primary"
    assert info["volume_label"] == "FIRMWARE🧪"


def test_ntfs_rejects_negative_mapping_pair_lengths() -> None:
    image, mft, mirror, _, _ = _ntfs_fixture(long_run=True)
    (_, info), = triage._ntfs_filesystems(bytes(image), len(image))
    assert info["mft_records_verified"] == 2 and info["volume_record_checked"]
    for copy in (mft, mirror):
        payload = image.index(b"\x12\x80\x00\x78\x00", copy, copy + 1024)
        # Encode -128 without changing the header's advertised VCN coverage of 128 clusters.
        image[payload:payload + 5] = b"\x11\x80\x78\x00\x00"
    assert not list(triage._ntfs_filesystems(bytes(image), len(image)))


@pytest.mark.parametrize("lcn", [510, 511])
def test_ntfs_boot_requires_the_first_mft_cluster_to_fit_even_in_a_clipped_probe(lcn: int) -> None:
    image, _, _, _, _ = _ntfs_fixture()
    struct.pack_into("<Q", image, 48, lcn)
    struct.pack_into("<I", image, 80, sum(struct.unpack_from("<20I", image)) & 0xFFFFFFFF)
    hits = list(triage._ntfs_filesystems(bytes(image[:512]), len(image)))
    if lcn == 510:
        (_, info), = hits
        assert info["mft_cluster"] == 510 and not info["mft_records_verified"]
    else:
        assert not hits


def test_ntfs_rejects_unmapped_mft_allocation_without_an_attribute_list() -> None:
    image, mft, mirror, _, _ = _ntfs_fixture()
    for copy in (mft, mirror):
        payload = image.index(b"\x11\x01\x08\x00", copy, copy + 1024)
        # Allocate a second cluster without mapping it or referencing a continuation record.
        struct.pack_into("<Q", image, payload - 24, 8192)
    assert not list(triage._ntfs_filesystems(bytes(image), len(image)))


def test_ntfs_rejects_overlapping_physical_runs_in_logical_order() -> None:
    image, mft, mirror, _, _ = _ntfs_fixture(fragmented=True)
    for copy in (mft, mirror):
        third = image.index(b"\x11\x08\xc0\x00", copy, copy + 1024)
        image[third + 2] = (65 - 160) & 255
    assert not list(triage._ntfs_filesystems(bytes(image), len(image)))



@pytest.mark.parametrize("sector", [512, 4096])
def test_ntfs_root_recovers_backup_boot_and_mft_mirror_outside_scan(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, sector: int,
) -> None:
    image, mft, _, _, backup = _ntfs_fixture(sector=sector, backup_last_block=sector > 512)
    image[3] ^= 1
    image[mft + 510] ^= 1
    path = tmp_path / "damaged.img"
    path.write_bytes(image)
    monkeypatch.setattr(triage, "MAX_INSPECT_SCAN_BYTES", 512)
    report = triage.inspect_binary_headers(tmp_path, path.name, run_binwalk=False)
    (hit,) = [entry for entry in report["signatures"] if entry["kind"] == "ntfs"]
    assert report["scanned_bytes"] == 512 and hit["offset"] == 0
    info = hit["details"]
    assert info["boot_copy"] == "backup" and info["backup_boot_offset"] == backup
    assert info["mft_record_copy"] == "mirror" and info["mft_records_verified"] == 1
    assert info["volume_label"] == "FIRMWARE🧪"


def test_ntfs_rejects_a_torn_trailer_when_only_its_first_byte_is_visible() -> None:
    image, mft, _, _, _ = _ntfs_fixture()
    cut = mft + 511
    (_, info), = triage._ntfs_filesystems(bytes(image[:cut]), len(image))
    assert not info["mft_records_verified"]
    image[cut - 1] ^= 1
    assert not list(triage._ntfs_filesystems(bytes(image[:cut]), len(image)))


@pytest.mark.parametrize("fault", [
    "boot_checksum", "record_tail", "record_number", "run_lcn", "version", "short_extent",
])
def test_ntfs_rejects_contradictory_visible_metadata(fault: str) -> None:
    image, mft, mirror, volume, backup = _ntfs_fixture()
    bound = len(image)
    if fault == "boot_checksum":
        image[80] ^= 1
        image[backup + 80] ^= 1
    elif fault == "record_tail":
        image[mft + 510] ^= 1
        image[mirror + 510] ^= 1
    elif fault == "record_number":
        struct.pack_into("<I", image, mft + 44, 1)
        struct.pack_into("<I", image, mirror + 44, 1)
    elif fault == "run_lcn":
        for copy in (mft, mirror):
            payload = image.index(b"\x11\x01\x08\x00", copy, copy + 1024)
            image[payload + 2] = 9
    elif fault == "version":
        for copy in (volume, mirror + 3 * 1024):
            value = image.index(b"\x03\x01\x01\x00", copy + 512, copy + 1024)
            image[value + 1] = 0
    else:
        bound = backup - 1
    assert not list(triage._ntfs_filesystems(bytes(image[:bound]), bound))


def test_ntfs_recovers_embedded_backup_and_reports_absent_end_signature_separately() -> None:
    image, _, _, _, backup = _ntfs_fixture()
    prefix = bytes(27 * 512 + 17)
    image[510:512] = b"\0\0"
    (_, info), = triage._ntfs_filesystems(bytes(image), len(image))
    assert not info["boot_signature_present"] and info["mft_records_verified"] == 2
    image[3] ^= 1
    (off, info), = triage._ntfs_filesystems(prefix + image + bytes(32 * 512), len(prefix) + len(image) + 32 * 512)
    assert off == len(prefix) and info["boot_copy"] == "backup"
    assert info["backup_boot_offset"] == len(prefix) + backup


def _pe_fixture(*, bits: int = 64, low_alignment: bool = False) -> tuple[bytearray, int, int]:
    alignment = 0x200 if low_alignment else 0x1000
    optional = 0x98
    directory = optional + (112 if bits == 64 else 96)
    sections = directory + 16 * 8
    image = bytearray(0x818)
    image[:2] = b"MZ"
    struct.pack_into("<I", image, 0x3C, 0x80)
    struct.pack_into(
        "<4sHHIIIHH", image, 0x80, b"PE\0\0", 0x8664 if bits == 64 else 0x14C, 3,
        0, 0, 0, sections - optional, 0x2022,
    )
    struct.pack_into("<H", image, optional, 0x20B if bits == 64 else 0x10B)
    struct.pack_into("<I", image, optional + 16, alignment + 0x20)
    if bits == 64:
        struct.pack_into("<Q", image, optional + 24, 0x140000000)
    else:
        struct.pack_into("<I", image, optional + 28, 0x400000)
    struct.pack_into("<II", image, optional + 32, alignment, 0x200)
    struct.pack_into("<IIIHH", image, optional + 56, alignment * 4, 0x200, 0x20202020, 10, 0x160)
    struct.pack_into("<I", image, directory - 4, 16)
    struct.pack_into("<II", image, directory + 8, alignment * 2 + 0x20, 24)
    struct.pack_into("<II", image, directory + 4 * 8, 0x800, 24)
    struct.pack_into("<II", image, directory + 8 * 8, alignment * 2, 0)
    for index, row in enumerate((
        (b".text", 0x180, alignment, 0x200, 0x200, 0x60000020),
        (b".rdata", 0x180, alignment * 2, 0x200, 0x400, 0x40000040),
        (b".bss", 0x80, alignment * 3, 0, 0, 0xC0000080),
    )):
        struct.pack_into("<8sIIII12xI", image, sections + index * 40, *row)
    struct.pack_into("<IHH4s4xIHH", image, 0x800, 12, 0x200, 2, b"demo", 8, 0x200, 2)
    return image, directory, sections


def _te_fixture() -> bytearray:
    # Original sections started at 0x188; the TE header replaces that entire prefix.
    image = bytearray(0x2A0)
    struct.pack_into("<2sHBBHIIQIIII", image, 0, b"VZ", 0xAA64, 2, 12, 0x188, 0x1020, 0x1000,
                     0x180000000, 0x2010, 12, 0x2020, 28)
    struct.pack_into("<8sIIII12xI", image, 40, b".text", 0x80, 0x1000, 0x100, 0x200, 0x60000020)
    struct.pack_into("<8sIIII12xI", image, 80, b".reloc", 0x60, 0x2000, 0x100, 0x300, 0x42000040)
    return image


@pytest.mark.parametrize(("bits", "low_alignment"), [(32, True), (64, False)])
def test_pe_embedded_executable_entry_point_and_certificate_file_offsets(
    tmp_path: Path, bits: int, low_alignment: bool,
) -> None:
    image, _, _ = _pe_fixture(bits=bits, low_alignment=low_alignment)
    prefix = b"unrelated MZ!PE\0\0"
    suffix = b"unrelated overlay"
    path = tmp_path / "executable.bin"
    path.write_bytes(prefix + image + suffix)
    report = triage.inspect_binary_headers(tmp_path, path.name, run_binwalk=False)
    (hit,) = [entry for entry in report["signatures"] if entry["kind"] == "pe"]
    info = hit["details"]
    assert hit["offset"] == len(prefix) and info["format"] == ("PE32+" if bits == 64 else "PE32")
    assert info["subsystem"] == "efi_application" and info["is_dll"]
    assert info["entry_point_rva"] == (0x220 if low_alignment else 0x1020)
    assert info["entry_point_offset"] == len(prefix) + 0x220 and info["minimum_file_size_bytes"] == len(image)
    assert info["certificate_table_offset"] == len(prefix) + 0x800 and info["certificates_checked"] == 2
    assert info["certificate_table_checked"]
    assert info["sections_checked"] == info["section_count"] == 3


def test_pe_distinguishes_scan_clipping_from_a_truncated_artifact() -> None:
    image, _, sections = _pe_fixture()
    for cut, checked, entry in ((sections, 0, None), (sections + 40, 1, 0x220), (0x80A, 3, 0x220), (0x810, 3, 0x220)):
        prefix = bytes(image[:cut])
        (_, info), = triage._pe_images(prefix, len(image))
        assert info["sections_checked"] == checked and info["entry_point_offset"] == entry
        assert info["certificates_checked"] == int(cut == 0x810)
        assert not info["certificate_table_checked"]
        assert not list(triage._pe_images(prefix, cut))


@pytest.mark.parametrize(("field", "value"), [
    ("pe_pointer", 0xFFFFFFFF), ("directory_count", 17), ("entry", 0x3100), ("entry_in_data", 0x2020),
    ("section_rva", 0x1000), ("section_file_offset", 0x200), ("certificate_overlap", 0x400),
    ("certificate_short", 7), ("certificate_misaligned_size", 23), ("directory_in_gap", 0x2800),
])
def test_pe_rejects_inconsistent_headers_sections_and_certificate_framing(field: str, value: int) -> None:
    image, directory, sections = _pe_fixture()
    offsets = {
        "pe_pointer": 0x3C, "directory_count": directory - 4, "entry": 0xA8, "entry_in_data": 0xA8,
        "section_rva": sections + 52, "section_file_offset": sections + 60, "certificate_overlap": directory + 32,
        "certificate_short": 0x800, "certificate_misaligned_size": directory + 36, "directory_in_gap": directory + 8,
    }
    struct.pack_into("<I", image, offsets[field], value)
    assert not list(triage._pe_images(bytes(image), len(image)))


def test_te_embedded_entry_and_clipped_section_table(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    image = _te_fixture()
    prefix = b"odd VZ decoy"
    path = tmp_path / "phase.bin"
    path.write_bytes(prefix + image)
    report = triage.inspect_binary_headers(tmp_path, path.name, run_binwalk=False)
    (hit,) = [entry for entry in report["signatures"] if entry["kind"] == "uefi_te"]
    info = hit["details"]
    assert hit["offset"] == len(prefix) and info["entry_point_offset"] == len(prefix) + 0xC0
    assert info["machine"] == "AArch64" and info["subsystem"] == "efi_runtime_driver"
    assert info["minimum_file_size_bytes"] == len(image) and info["sections_checked"] == 2
    monkeypatch.setattr(triage, "MAX_INSPECT_SCAN_BYTES", len(prefix) + 80)
    clipped = triage.inspect_binary_headers(tmp_path, path.name, run_binwalk=False)
    (hit,) = [entry for entry in clipped["signatures"] if entry["kind"] == "uefi_te"]
    assert hit["details"]["sections_checked"] == 1


@pytest.mark.parametrize(("at", "fmt", "value"), [
    (2, "<H", 0), (5, "<B", 3), (6, "<H", 0x208), (8, "<I", 0x2050), (28, "<I", 0x1000),
    (32, "<I", 0x3000), (92, "<I", 0x1040), (100, "<I", 0x200),
])
def test_te_rejects_bad_translation_or_unmapped_directories(at: int, fmt: str, value: int) -> None:
    image = _te_fixture()
    struct.pack_into(fmt, image, at, value)
    assert not list(triage._te_images(bytes(image), len(image)))


def _uefi_fv_seal(image: bytearray) -> None:
    size = struct.unpack_from("<H", image, 48)[0]
    struct.pack_into("<H", image, 50, 0)
    struct.pack_into("<H", image, 50, -sum(struct.unpack_from(f"<{size // 2}H", image)) & 0xFFFF)


def _uefi_fv_fixture(
    *, filesystem: str = "ffs2", erased: int = 0xFF, extension: bool = True, size: int = 4096,
) -> tuple[bytearray, int, int]:
    ids = {
        "ffs2": UUID("8c8ce578-8a3d-4f1c-9935-896185c32dd3"),
        "ffs3": UUID("5473c07a-3dcb-4dca-bd6f-1e9689e7349a"),
        "nv_data": UUID("fff12b8d-7696-4c8b-a985-2747075b4f50"),
    }
    image = bytearray(bytes((erased,)) * min(size, 4096))
    header = 80
    ext = header + 24 if extension else 0
    image[:header] = bytes(header)
    image[0:6] = b"reset!"
    image[16:32] = ids[filesystem].bytes_le
    struct.pack_into("<Q4sIHHHBB", image, 32, size, b"_FVH", 0x40E00 if erased else 0x40600, header, 0, ext, 0, 2)
    struct.pack_into("<IIIIII", image, 56, 2, 512, (size - 1024) // 512, 512, 0, 0)
    _uefi_fv_seal(image)
    if not ext:
        return image, header, ext
    name = UUID("48db5e17-707c-472d-91cd-1613e7ef51b0").bytes_le
    entries = struct.pack("<HHI16sHH16sHHI", 24, 1, 1 << 6, name, 20, 2, name, 8, 3, size)
    payload = struct.pack("<16sI", name, len(entries) + 20) + entries
    end = _uefi_ffs_fixture(image, header, payload, erased=erased, kind=0xF0)
    return image, end, ext


def _uefi_ffs_fixture(
    image: bytearray, at: int, payload: bytes, *, erased: int = 0xFF,
    kind: int = 1, state: int = 7, data_checksum: bool = False, large_size: int = 0,
) -> int:
    header = 32 if large_size else 24
    size = len(payload) + header
    flags = (1 if large_size else 0) | (0x40 if data_checksum else 0)
    image[at:at + 16] = UUID("452c218f-5b06-4c36-b8d6-357653833835").bytes_le
    data_sum = (-sum(payload) & 255) if data_checksum else 0xAA
    packed = (state ^ erased) << 24 | (0 if large_size else size)
    struct.pack_into("<BBBBI", image, at + 16, 0, data_sum, kind, flags, packed)
    if large_size:
        struct.pack_into("<Q", image, at + 24, large_size)
    image[at + 16] = (data_sum + (state ^ erased) - sum(image[at:at + header])) & 255
    image[at + header:at + size] = payload
    return (at + size + 7) & ~7


def _uefi_section(kind: int, payload: bytes) -> bytes:
    return struct.pack("<I", kind << 24 | (len(payload) + 4)) + payload


@pytest.mark.parametrize("erased", [0, 255])
def test_uefi_fv_reports_embedded_volume_files_and_te_at_artifact_offsets(tmp_path: Path, erased: int) -> None:
    image, first, ext = _uefi_fv_fixture(erased=erased)
    first_section = _uefi_section(0x15, b"N\0\0\0")
    file_end = _uefi_ffs_fixture(image, first, first_section + _uefi_section(0x12, _te_fixture()),
                                 erased=erased, kind=7, data_checksum=True)
    second = _uefi_ffs_fixture(image, file_end, b"retired bytes", erased=erased, state=0x1F)
    live_end = _uefi_ffs_fixture(image, second, b"123", erased=erased)
    struct.pack_into("<I", image, ext + 20 + 24 + 20 + 4, live_end)
    prefix = b"prefix at odd offset"
    path = tmp_path / "spi.bin"
    path.write_bytes(prefix + image)
    hits = triage.inspect_binary_headers(tmp_path, path.name, run_binwalk=False)["signatures"]
    (fv,) = [hit for hit in hits if hit["kind"] == "uefi_fv"]
    (te,) = [hit for hit in hits if hit["kind"] == "uefi_te"]
    assert fv["offset"] == len(prefix) and te["offset"] == len(prefix) + first + 24 + len(first_section) + 4
    info = fv["details"]
    assert info["filesystem"] == "ffs2" and info["block_count"] == 8 and info["block_map_runs"] == 2
    assert info["extension_offset"] == len(prefix) + ext and info["extension_status"] == "verified"
    assert info["used_size_bytes"] == live_end and info["erase_byte"] == erased and info["files_status"] == "verified"
    assert info["file_headers_checked"] == 3 and info["live_files_checked"] == 2
    assert info["file_data_checksums_verified"] == 1 and info["sections_checked"] == 2
    assert [entry["offset"] for entry in info["files"]] == [len(prefix) + first, len(prefix) + second]
    assert info["files"][0]["type"] == "driver" and info["files"][0]["sections_status"] == "verified"


def test_uefi_fv_distinguishes_clipped_header_extension_and_file_data() -> None:
    image, first, ext = _uefi_fv_fixture()
    _uefi_ffs_fixture(image, first, _uefi_section(0x19, bytes(200)), kind=2, data_checksum=True)
    assert not list(triage._uefi_fv_images(bytes(image[:79]), len(image)))
    assert not list(triage._uefi_fv_images(bytes(image[:-1]), len(image) - 1))
    (_, ext_clipped), = triage._uefi_fv_images(bytes(image[:ext + 19]), len(image))
    assert ext_clipped["extension_status"] == "not_visible" and "files" not in ext_clipped
    (_, files_clipped), = triage._uefi_fv_images(bytes(image[:first + 24]), len(image))
    assert files_clipped["files_status"] == "not_visible" and files_clipped["file_headers_checked"] == 1
    assert files_clipped["files"][0]["data_checksum"] == files_clipped["files"][0]["sections_status"] == "not_visible"


@pytest.mark.parametrize("case", ["checksum", "partition_map", "unterminated", "ext_in_map", "old_version", "guid"])
def test_uefi_fv_rejects_invalid_core_headers(case: str) -> None:
    image, _, _ = _uefi_fv_fixture()
    if case == "checksum":
        image[1] ^= 1
    elif case == "partition_map":
        struct.pack_into("<I", image, 60, 256)
    elif case == "unterminated":
        image[72] = 1
    elif case == "ext_in_map":
        struct.pack_into("<H", image, 52, 64)
    elif case == "old_version":
        image[55] = 1
    else:
        image[31] ^= 1
    if case != "checksum":
        _uefi_fv_seal(image)
    assert not list(triage._uefi_fv_images(bytes(image), len(image)))


@pytest.mark.parametrize("case", ["file_header", "file_checksum", "fixed_checksum", "section_length", "erased_tail"])
def test_uefi_fv_keeps_trusted_geometry_but_marks_malformed_ffs(case: str) -> None:
    image, first, _ = _uefi_fv_fixture(extension=False)
    payload = _uefi_section(0x19, bytes(28))
    if case == "section_length":
        payload = b"\xff\x20\x00\x19" + payload[4:]
    end = _uefi_ffs_fixture(image, first, payload, kind=7, data_checksum=case != "fixed_checksum")
    at = first
    if case == "file_header":
        image[first] ^= 1
    elif case == "file_checksum":
        image[first + 31] ^= 1
    elif case == "fixed_checksum":
        image[first + 17] ^= 1
    elif case == "section_length":
        at += 24
    else:
        at = end + 40
        image[at] = 0
    (_, info), = triage._uefi_fv_images(bytes(image), len(image))
    assert info["files_status"] == "invalid" and info["failure_offset"] == at


def test_uefi_fv_skips_interrupted_headers_without_trusting_their_sizes() -> None:
    image, first, _ = _uefi_fv_fixture(extension=False)
    second = _uefi_ffs_fixture(image, first, b"", kind=7, state=1)
    image[first + 20:first + 23] = b"\xfb\xff\xff"
    image[first + 19] = 0xFF
    _uefi_ffs_fixture(image, second, b"payload")
    (_, info), = triage._uefi_fv_images(bytes(image), len(image))
    assert info["files_status"] == "verified" and info["interrupted_files"] == 1
    assert [entry["offset"] for entry in info["files"]] == [second]


def test_uefi_fv_rejects_malformed_extension_entries_without_losing_the_volume() -> None:
    image, _, ext = _uefi_fv_fixture()
    struct.pack_into("<I", image, ext + 24, 3)  # Two OEM types but storage for one GUID.
    (_, info), = triage._uefi_fv_images(bytes(image), len(image))
    assert info["size_bytes"] == len(image) and info["extension_status"] == "invalid"
    assert "files" not in info


def test_uefi_fv_reports_uncompressed_nested_volume_and_checks_wrapper_framing() -> None:
    parent, file_at, _ = _uefi_fv_fixture(extension=False, size=8192)
    parent.extend(bytes((0xFF,)) * 4096)
    child, _, _ = _uefi_fv_fixture(filesystem="ffs3", extension=False)
    sections = _uefi_section(0x17, child)
    wrapped = _uefi_section(1, struct.pack("<IB", len(sections), 0) + sections)
    _uefi_ffs_fixture(parent, file_at, wrapped, kind=11)
    (outer, inner) = triage._uefi_fv_images(bytes(parent), len(parent))
    assert outer[0] == 0 and outer[1]["files"][0]["sections_status"] == "verified"
    assert inner[0] == file_at + 24 + 4 + 5 + 4 and inner[1]["filesystem"] == "ffs3"
    struct.pack_into("<I", parent, file_at + 24 + 4, len(sections) - 1)
    (outer, inner) = triage._uefi_fv_images(bytes(parent), len(parent))
    assert outer[1]["files_status"] == "invalid" and inner[1]["files_status"] == "verified"


def test_uefi_fv_marks_section_probing_as_bounded_without_losing_later_files() -> None:
    image, first, _ = _uefi_fv_fixture(extension=False)
    second = _uefi_ffs_fixture(image, first, _uefi_section(0x19, b"") * 129, kind=7)
    _uefi_ffs_fixture(image, second, b"second")
    (_, info), = triage._uefi_fv_images(bytes(image), len(image))
    driver, following = info["files"]
    assert driver["sections_status"] == "bounded" and driver["sections_checked"] == 128
    assert info["files_status"] == "verified" and following["offset"] == second


def test_uefi_fv_checks_extended_file_and_section_framing_only_in_ffs3() -> None:
    volume = 0x1100000
    large = 0x1001000
    for filesystem in ("ffs2", "ffs3"):
        image, first, _ = _uefi_fv_fixture(filesystem=filesystem, extension=False, size=volume)
        section = struct.pack("<II", 0x19FFFFFF, large - 32)
        _uefi_ffs_fixture(image, first, section, kind=7, large_size=large)
        (_, info), = triage._uefi_fv_images(bytes(image), volume)
        if filesystem == "ffs2":
            assert info["files_status"] == "invalid" and info["failure_offset"] == first
        else:
            (file,) = info["files"]
            assert file["size_bytes"] == large and file["sections_checked"] == 1
            assert file["sections_status"] == "verified" and info["files_status"] == "not_visible"


def test_uefi_fv_validates_variable_store_header_without_enumerating_records() -> None:
    image, first, _ = _uefi_fv_fixture(filesystem="nv_data", extension=False)
    guid = UUID("aaf32c78-947b-439a-a180-2e144ec37792").bytes_le
    struct.pack_into("<16sIBBHI", image, first, guid, 4096 - first, 0x5A, 0xFE, 0, 0)
    (_, info), = triage._uefi_fv_images(bytes(image), len(image))
    assert info["variable_store_status"] == "verified" and info["variable_store_format"] == "authenticated"
    assert info["variable_store_offset"] == first and info["variable_store_size_bytes"] == 4096 - first
    assert "files" not in info
    image[first + 21] ^= 1
    (_, info), = triage._uefi_fv_images(bytes(image), len(image))
    assert info["variable_store_status"] == "invalid"


def _fat32_fixture(
    *, sector: int = 512, backup: int = 6, flags: int = 0,
) -> tuple[bytearray, int, int, int, int]:
    clusters, reserved = 65530, 32
    fat_sectors = (4 * (clusters + 2) + sector - 1) // sector
    fat = reserved * sector
    mirror = fat + fat_sectors * sector
    root = mirror + fat_sectors * sector
    total = root // sector + clusters
    image = bytearray(root + 3 * sector)
    image[:11] = b"\xeb\x58\x90TESTOEM!"
    if sector == 2048:
        image[:3] = b"\xe9\x58\x00"
    struct.pack_into("<HBHB", image, 11, sector, 1, reserved, 2)
    image[21] = 0xF8
    struct.pack_into("<IIIHHIHH", image, 28, 2048, total, fat_sectors, flags, 0, 2, 1, backup)
    struct.pack_into("<BI11s8s", image, 66, 0x29, 0x10203040, b"BOOT LABEL ", b"NOT A FS")
    image[510:512] = b"\x55\xaa"
    if backup:
        image[backup * sector:backup * sector + 512] = image[:512]
    for pos in (sector, (backup + 1) * sector) if backup else (sector,):
        struct.pack_into("<I", image, pos, 0x41615252)
        struct.pack_into("<III", image, pos + 484, 0x61417272, clusters - 2, 5)
        struct.pack_into("<I", image, pos + 508, 0xAA550000)
    for pos in (fat, mirror):
        struct.pack_into("<5I", image, pos, 0xFFFFFFF8, 0xF7FFFFFF, 0xF0000004, 0, 0x0FFFFFFF)
    image[root:root + sector:32] = b"\xe5" * (sector // 32)
    label = root + 2 * sector
    image[label:label + 12] = b"FIRMWVOL   \x08"
    return image, total * sector, fat, mirror, root


@pytest.mark.parametrize("sector", [512, 1024, 2048, 4096])
def test_fat32_embedded_chain_bpb_and_fsinfo(sector: int) -> None:
    image, size, _, _, _ = _fat32_fixture(sector=sector)
    prefix = b"\x13partition\0"
    (off, info), = triage._fat32_filesystems(prefix + image, len(prefix) + size)
    assert off == len(prefix) and info["size_bytes"] == size
    assert info["bytes_per_sector"] == info["cluster_size"] == sector
    assert info["volume_id"] == "10203040" and info["hidden_sectors"] == 2048
    assert info["backup_boot_status"] == "verified" and info["backup_boot_offset"] == off + 6 * sector
    assert info["free_clusters_hint"] == 65528 and info["next_free_cluster_hint"] == 5
    assert info["fsinfo_offset"] == off + sector and info["fat_root_chains_agree"]
    assert info["root_chain_checked"] and info["root_clusters_checked"] == 2
    assert info["root_directory_checked"] and info["root_entries_checked"] == sector // 32 + 2
    assert info["volume_label"] == "FIRMWVOL" and info["volume_label_source"] == "root"
    assert not info["clean_shutdown"] and info["no_io_errors"]


def test_fat32_clipping_does_not_turn_a_truncated_volume_or_invalid_fat_into_a_hit() -> None:
    image, size, fat, _, root = _fat32_fixture(backup=0)
    for cut, fat_checked, root_chain, directory in ((512, False, False, False), (root, True, True, False)):
        prefix = bytes(image[:cut])
        (_, info), = triage._fat32_filesystems(prefix, size)
        assert info["fat_header_checked"] == fat_checked and info["root_chain_checked"] == root_chain
        assert info["root_directory_checked"] == directory and info["volume_label_source"] == "boot"
        assert not list(triage._fat32_filesystems(prefix, size - 1))
    image[fat] = 0
    assert not list(triage._fat32_filesystems(bytes(image[:fat + 4]), size))


def test_fat32_recovers_embedded_nonstandard_backup_and_backup_fsinfo() -> None:
    image, size, _, _, _ = _fat32_fixture(backup=8)
    image[0] ^= 0xFF
    image[512] ^= 1
    prefix = bytes(8195)
    (off, info), = triage._fat32_filesystems(prefix + image, len(prefix) + size + 16384)
    assert off == len(prefix) and info["boot_copy"] == "backup" and info["primary_boot_status"] == "invalid"
    assert info["backup_boot_offset"] == off + 8 * 512 and info["fsinfo_offset"] == off + 9 * 512
    assert info["free_clusters_hint"] == 65528 and info["volume_label"] == "FIRMWVOL"


@pytest.mark.parametrize("flags", [0, 0x81])
def test_fat32_uses_the_active_fat_or_recovers_from_the_valid_mirror(flags: int) -> None:
    image, size, fat, mirror, _ = _fat32_fixture(flags=flags)
    struct.pack_into("<I", image, fat + 16, 2)
    (_, info), = triage._fat32_filesystems(bytes(image), size)
    assert info["fat_copy"] == 1 and info["fat_mirrored"] == (flags == 0)
    assert info["root_chain_checked"] and info["volume_label"] == "FIRMWVOL"
    assert info.get("fat_root_chains_agree") is (None if flags else False)
    struct.pack_into("<I", image, mirror + 16, 0x0FFFFFF7)
    assert not list(triage._fat32_filesystems(bytes(image), size))


def test_fat32_checks_only_the_active_copy_and_treats_fsinfo_as_advisory() -> None:
    image, size, _, mirror, _ = _fat32_fixture(flags=0x80)
    struct.pack_into("<I", image, mirror + 8, 2)
    for pos in (512, 7 * 512):
        struct.pack_into("<I", image, pos + 492, 0xFFFFFFFF)
        struct.pack_into("<I", image, pos + 488, 0xFFFFFFFF)
    (_, info), = triage._fat32_filesystems(bytes(image), size)
    assert info["fat_copy"] == 0 and "fat_root_chains_agree" not in info
    assert info["fsinfo_status"] == "verified" and "free_clusters_hint" not in info
    assert "next_free_cluster_hint" not in info
    image[512] ^= 1
    image[7 * 512] ^= 1
    (_, info), = triage._fat32_filesystems(bytes(image), size)
    assert info["fsinfo_status"] == "invalid" and info["root_directory_checked"]


@pytest.mark.parametrize("case", ["fat16_count", "fat_capacity", "root_range", "other_version", "invalid_label"])
def test_fat32_rejects_incompatible_geometry_and_contradictory_root_entries(case: str) -> None:
    image, size, _, _, root = _fat32_fixture(backup=0)
    if case == "fat16_count":
        struct.pack_into("<I", image, 32, 65524 + root // 512)
        image[82:90] = b"FAT32   "
    elif case == "fat_capacity":
        struct.pack_into("<I", image, 36, 1)
    elif case == "root_range":
        struct.pack_into("<I", image, 44, 65532)
    elif case == "other_version":
        image[42] = 1
    else:
        struct.pack_into("<H", image, root + 2 * 512 + 26, 7)
    assert not list(triage._fat32_filesystems(bytes(image), size))


def test_fat32_reports_incomplete_long_root_chain_and_directory_separately() -> None:
    image, size, fat, mirror, root = _fat32_fixture()
    for pos in (fat, mirror):
        struct.pack_into("<65I", image, pos + 8, *range(3, 67), 0x0FFFFFFF)
    image[root:] = (b"\xe5" + bytes(31)) * (65 * 16)
    (_, info), = triage._fat32_filesystems(bytes(image), size)
    assert info["root_clusters_checked"] == 64 and not info["root_chain_checked"]
    assert info["root_entries_checked"] == 512 and not info["root_directory_checked"]


def test_fat32_prefers_the_mirror_with_a_visible_root_directory() -> None:
    image, size, fat, _, _ = _fat32_fixture()
    struct.pack_into("<I", image, fat + 2 * 4, 8)
    struct.pack_into("<I", image, fat + 8 * 4, 0x0FFFFFFF)
    (_, info), = triage._fat32_filesystems(bytes(image), size)
    assert info["fat_copy"] == 1 and info["fat_root_chains_agree"] is False
    assert info["root_directory_checked"] and info["volume_label"] == "FIRMWVOL"


@pytest.mark.parametrize("same", [True, False])
def test_fat32_compares_the_last_visible_link_in_capped_chains(same: bool) -> None:
    image, size, fat, mirror, _ = _fat32_fixture()
    for pos, following in ((fat, 66), (mirror, 66 if same else 67)):
        struct.pack_into("<64I", image, pos + 8, *range(3, 66), following)
    (_, info), = triage._fat32_filesystems(bytes(image), size)
    assert not info["root_chain_checked"] and info["root_clusters_checked"] == 64
    assert info.get("fat_root_chains_agree") is (None if same else False)


def test_fat32_alternate_tail_can_resolve_a_root_allocation_alias() -> None:
    image, size, fat, mirror, root = _fat32_fixture()
    for pos, following in ((fat, 66), (mirror, 67)):
        struct.pack_into("<64I", image, pos + 8, *range(3, 66), following)
    image[root:root + 12] = b"FILE    BIN\x20"
    struct.pack_into("<HI", image, root + 26, 66, 1)
    (_, info), = triage._fat32_filesystems(bytes(image), size)
    assert info["fat_copy"] == 1 and info["fat_root_chains_agree"] is False
    assert info["root_directory_checked"] and not info["root_chain_checked"]


def test_fat32_compares_observed_links_at_the_scan_boundary() -> None:
    image, size, _, mirror, root = _fat32_fixture()
    struct.pack_into("<I", image, mirror + 2 * 4, 128)
    struct.pack_into("<I", image, mirror + 128 * 4, 0x0FFFFFFF)
    (_, partial), = triage._fat32_filesystems(bytes(image[:mirror + 128 * 4 + 3]), size)
    assert partial["fat_root_chains_agree"] is False and partial["fat_copy"] == 0
    (_, full), = triage._fat32_filesystems(bytes(image[:root]), size)
    assert full["fat_root_chains_agree"] is False and full["root_chain_checked"]
    # An active copy must still walk across the FAT sector boundary itself.
    struct.pack_into("<H", image, 40, 0x81)
    (_, active), = triage._fat32_filesystems(bytes(image[:root]), size)
    assert active["fat_copy"] == 1 and active["root_chain_checked"] and active["root_clusters_checked"] == 2


@pytest.mark.parametrize("firsts", [(2, 5), (4, 5), (5, 5)])
def test_fat32_root_entries_cannot_alias_the_root_chain_or_each_other(firsts: tuple[int, int]) -> None:
    image, size, _, _, root = _fat32_fixture()
    for i, first in enumerate(firsts):
        at = root + 32 * i
        image[at:at + 12] = (b"ONE     BIN\x20", b"TWO     BIN\x20")[i]
        struct.pack_into("<HI", image, at + 26, first, 1)
    assert not list(triage._fat32_filesystems(bytes(image), size))
    struct.pack_into("<H", image, root + 26, 6)
    struct.pack_into("<H", image, root + 32 + 26, 5)
    (_, valid), = triage._fat32_filesystems(bytes(image), size)
    assert valid["root_directory_checked"] and valid["volume_label"] == "FIRMWVOL"


@pytest.mark.parametrize(("free", "next_free", "key", "value"), [
    (65530, 4, "next_free_cluster_hint", 4), (65527, 1, "free_clusters_hint", 65527),
])
def test_fat32_filters_fsinfo_hints_without_using_the_stale_backup(
    free: int, next_free: int, key: str, value: int,
) -> None:
    image, size, _, _, _ = _fat32_fixture()
    struct.pack_into("<II", image, 512 + 488, free, next_free)
    (_, info), = triage._fat32_filesystems(bytes(image), size)
    assert info["fsinfo_status"] == "verified" and info["fsinfo_offset"] == 512
    assert {k: v for k, v in info.items() if k.endswith("_hint")} == {key: value}


def test_fat32_descriptor_probe_recovers_boot_and_root_outside_prefix(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    image, size, _, _, _ = _fat32_fixture()
    image[:512] = bytes(512)
    path = tmp_path / "flash.img"
    with path.open("wb") as out:
        out.write(image)
        out.truncate(size)
    monkeypatch.setattr(triage, "MAX_INSPECT_SCAN_BYTES", 512)
    report = triage.inspect_binary_headers(tmp_path, path.name, run_binwalk=False)
    (hit,) = [hit for hit in report["signatures"] if hit["kind"] == "fat32"]
    assert hit["offset"] == 0 and report["scanned_bytes"] == 512
    assert hit["details"]["boot_copy"] == "backup" and hit["details"]["volume_label"] == "FIRMWVOL"
    assert hit["details"]["root_directory_checked"]


def _littlefs_fixture(
    *, block: int = 384, count: int = 12, version: int = 0x00020001, revision: int = 1,
    tail: tuple[int, int] | None = None, grow: int = 0, bad_append: bool = False,
    directory: bool = False, delete: bool = False, forward_size: int = 16,
) -> tuple[bytes, int, int]:
    metadata = bytearray(b"\xff" * block)
    struct.pack_into("<I", metadata, 0, revision)
    at, prev = 4, 0xFFFFFFFF

    def tag(kind: int, ident: int, payload: bytes) -> None:
        nonlocal at, prev
        value = kind << 20 | ident << 10 | len(payload)
        struct.pack_into(">I", metadata, at, prev ^ value)
        prev = value
        at += 4
        metadata[at:at + len(payload)] = payload
        at += len(payload)

    def config(blocks: int) -> None:
        tag(0x201, 0, struct.pack("<6I", version, block, blocks, 255, 0x7FFFFFFF, 1022))

    def seal(start: int, perturb: int) -> int:
        nonlocal at, prev
        padding = 13
        value = (0x500 + perturb) << 20 | 0x3FF << 10 | (4 + padding)
        struct.pack_into(">I", metadata, at, value ^ prev)
        at += 4
        crc_at = at
        struct.pack_into("<I", metadata, at, zlib.crc32(metadata[start:at]) ^ 0xFFFFFFFF)
        at += 4
        metadata[at:at + padding] = b".not covered!"
        at += padding
        prev = value ^ (perturb << 31)
        return crc_at

    if directory:
        tag(0x001, 0, b"file")
    else:
        tag(0x0FF, 0, b"littlefs")
        config(count)
    if tail is not None:
        tag(0x600, 0x3FF, struct.pack("<II", *tail))
    tag(0x5FF, 0x3FF, struct.pack("<II", forward_size, 0x12345678))
    crc_at = seal(0, int(bool(grow or delete)))
    if grow or delete:
        start = at
        if grow:
            config(grow)
        if delete:
            tag(0x4FF, 0, b"")
        final_crc = seal(start, 0)
        if bad_append:
            metadata[final_crc] ^= 1
    return bytes(metadata), crc_at, at


def test_littlefs_reports_one_embedded_hit_and_uses_wrapped_revision_and_committed_growth(tmp_path: Path) -> None:
    first, _, _ = _littlefs_fixture(revision=0xFFFFFFFF)
    second, _, _ = _littlefs_fixture(revision=0, grow=18)
    prefix = b"odd prefix with unrelated littlefs text\n"
    artifact = tmp_path / "flash.bin"
    artifact.write_bytes(prefix + first + second + bytes(16 * len(first)) + b"overlay")
    report = triage.inspect_binary_headers(tmp_path, artifact.name, run_binwalk=False)
    (hit,) = [hit for hit in report["signatures"] if hit["kind"] == "littlefs"]
    info = hit["details"]
    assert hit["offset"] == len(prefix)
    assert info["block_size"] == 384 and info["block_count"] == 18 and info["size_bytes"] == 18 * 384
    assert info["superblock_offset"] == len(prefix) + 384 and info["superblock_revision"] == 0
    assert info["superblock_copies_verified"] == 2 and info["superblock_commits_verified"] == 2
    assert info["name_max"] == 255 and info["attr_max"] == 1022 and info["version"] == "2.1"


def test_littlefs_rejects_clipped_crc_but_does_not_require_crc_padding_or_a_valid_append() -> None:
    image, crc, _ = _littlefs_fixture(grow=18, bad_append=True)
    assert not list(triage._littlefs_filesystems(image[:crc + 3], 384 * 12))
    (_, clipped), = triage._littlefs_filesystems(image[:crc + 4], 384 * 12)
    assert clipped["superblock_commits_verified"] == 1 and not clipped["superblock_log_complete"]
    (_, recovered), = triage._littlefs_filesystems(image, 384 * 12)
    assert recovered["block_count"] == 12 and recovered["superblock_commits_verified"] == 1
    assert not list(triage._littlefs_filesystems(image, 384 * 12 - 1))


def test_littlefs_recovers_a_lone_backup_only_at_an_unambiguous_origin() -> None:
    old, crc, _ = _littlefs_fixture(revision=100)
    new, _, _ = _littlefs_fixture(revision=101)
    damaged = old[:crc] + bytes(384 - crc)
    image = damaged + new + bytes(10 * 384)
    (off, standalone), = triage._littlefs_filesystems(image, len(image))
    assert off == 0 and standalone["superblock_offset"] == 384 and standalone["superblock_copies_verified"] == 1
    prefix = bytes(177)
    (off, embedded), = triage._littlefs_filesystems(prefix + image, len(prefix) + len(image))
    assert off == len(prefix) and embedded["superblock_offset"] == len(prefix) + 384
    overlay = bytes(384)
    (off, embedded), = triage._littlefs_filesystems(prefix + image + overlay, len(prefix) + len(image) + len(overlay))
    assert off == len(prefix) and embedded["superblock_copies_verified"] == 1
    unknown = prefix + bytes(384) + image[384:] + overlay
    assert not list(triage._littlefs_filesystems(unknown, len(unknown)))


def test_littlefs_follows_relocated_superblock_pairs_without_duplicate_hits() -> None:
    first, _, _ = _littlefs_fixture(revision=15, tail=(4, 5))
    old, _, _ = _littlefs_fixture(revision=1)
    newest, _, _ = _littlefs_fixture(revision=2, grow=14)
    image = first * 2 + bytes(2 * 384) + old + newest + bytes(8 * 384)
    (_, info), = triage._littlefs_filesystems(image, len(image))
    assert info["superblock_copy_offsets"] == [4 * 384, 5 * 384]
    assert info["superblock_pairs_checked"] == 2 and info["superblock_revision"] == 2
    assert info["block_count"] == 14 and info["superblock_chain_status"] == "end"
    (_, clipped), = triage._littlefs_filesystems(image[:3 * 384], len(image))
    assert clipped["superblock_pairs_checked"] == 1 and clipped["superblock_chain_status"] == "not_visible"


@pytest.mark.parametrize("directory", [False, True])
def test_littlefs_does_not_resurrect_an_old_superblock_when_the_newer_copy_has_none(directory: bool) -> None:
    older, _, _ = _littlefs_fixture(revision=7)
    newer, _, _ = _littlefs_fixture(revision=8, directory=directory, delete=not directory)
    # The first pair contains a committed replacement; an older signature is not authoritative.
    for pair in (older + newer, newer + older):
        image = pair + bytes(10 * len(older))
        assert not list(triage._littlefs_filesystems(image, len(image)))


def test_littlefs_interrupted_delete_keeps_the_last_committed_superblock() -> None:
    older, _, _ = _littlefs_fixture(revision=7)
    newer, _, _ = _littlefs_fixture(revision=8, delete=True, bad_append=True)
    image = older + newer + bytes(10 * len(older))
    (_, info), = triage._littlefs_filesystems(image, len(image))
    assert info["superblock_offset"] == len(older) and info["superblock_revision"] == 8
    assert info["superblock_commits_verified"] == 1


@pytest.mark.parametrize("forward_size", [0, 384])
def test_littlefs_forward_crc_coverage_does_not_invalidate_committed_data(forward_size: int) -> None:
    metadata, _, _ = _littlefs_fixture(revision=8, grow=14, forward_size=forward_size)
    image = metadata + bytes(13 * len(metadata))
    (_, info), = triage._littlefs_filesystems(image, len(image))
    assert info["block_count"] == 14 and info["superblock_commits_verified"] == 2


def test_littlefs_reports_clipped_tail_metadata_separately_from_invalid_metadata() -> None:
    root, _, _ = _littlefs_fixture(tail=(4, 5))
    directory, crc, _ = _littlefs_fixture(directory=True)
    image = root + bytes(3 * len(root)) + directory * 2 + bytes(6 * len(root))
    (_, clipped), = triage._littlefs_filesystems(image[:4 * len(root) + crc + 3], len(image))
    assert clipped["superblock_chain_status"] == "not_visible"
    damaged = image[:4 * len(root)] + bytes(8 * len(root))
    (_, invalid), = triage._littlefs_filesystems(damaged, len(damaged))
    assert invalid["superblock_chain_status"] == "no_verified_metadata"
    (_, checked), = triage._littlefs_filesystems(image, len(image))
    assert checked["superblock_chain_status"] == "end"
    assert checked["superblock_offset"] == 0 and checked["superblock_pairs_checked"] == 2


def test_littlefs_follows_a_committed_tail_through_non_superblock_pairs() -> None:
    older, _, _ = _littlefs_fixture(revision=7)
    newer, _, _ = _littlefs_fixture(revision=8, delete=True, tail=(4, 5))
    directory, _, _ = _littlefs_fixture(revision=2, directory=True, tail=(6, 7))
    relocated, _, _ = _littlefs_fixture(revision=3, grow=14, tail=(8, 9))
    final, _, _ = _littlefs_fixture(revision=4, directory=True)
    block = len(older)
    image = older + newer + bytes(2 * block) + directory * 2 + relocated * 2 + final * 2 + bytes(4 * block)
    (_, info), = triage._littlefs_filesystems(image, len(image))
    assert info["superblock_copy_offsets"] == [6 * block, 7 * block]
    assert info["block_count"] == 14 and info["superblock_pairs_checked"] == 4
    assert info["superblock_chain_status"] == "end"


@pytest.mark.parametrize("case", ["legacy", "crc", "aliased_tail", "half_null_tail", "tail_cycle", "bogus_magic"])
def test_littlefs_rejects_contradictory_or_unsupported_superblock_metadata(case: str) -> None:
    tail = {"aliased_tail": (4, 4), "half_null_tail": (4, 0xFFFFFFFF), "tail_cycle": (4, 5)}.get(case)
    block, crc, _ = _littlefs_fixture(tail=tail, version=0x00020000 if case == "legacy" else 0x00020001)
    if case == "crc":
        bad = bytearray(block)
        bad[crc] ^= 1
        block = bytes(bad)
    if case == "bogus_magic":
        block = block[:4] + b"\0\0\0\0" + block[8:]
    end = bytes(10 * 384)
    if case == "tail_cycle":
        target, _, _ = _littlefs_fixture(tail=(0, 1))
        end = bytes(2 * 384) + target * 2 + bytes(6 * 384)
    image = block * 2 + end
    assert not list(triage._littlefs_filesystems(image, len(image)))


def _udf_seal(image: bytearray, offset: int, kind: int, lba: int, length: int = 496) -> None:
    from binascii import crc_hqx

    crc = crc_hqx(memoryview(image)[offset + 16:offset + 16 + length], 0)
    struct.pack_into("<HHBBHHHI", image, offset, kind, 3, 0, 0, 1, crc, length, lba)
    image[offset + 4] = sum(image[offset:offset + 16]) & 255


def _udf_fixture(
    block: int = 2048, *, iso_bridge: bool = False, metadata_map: bool = False,
) -> tuple[bytearray, int, int, int]:
    sectors, main, reserve, first = 640, 96, 608, 272
    image = bytearray(sectors * block)
    at = 32768
    stride = max(2048, block)
    if iso_bridge:
        for rec in (b"\x01CD001\x01", b"\xffCD001\x01"):
            image[at:at + 7] = rec
            at += stride
    for rec in (b"\0BEA01\x01", b"\0NSR03\x01", b"\0TEA01\x01"):
        image[at:at + 7] = rec
        at += stride
    for anchor in (256, sectors - 1, sectors - 257):
        at = anchor * block
        struct.pack_into("<IIII", image, at + 16, 16 * block, main, 16 * block, reserve)
        _udf_seal(image, at, 2, anchor)
    domain = b"\0" + b"*OSTA UDF Compliant".ljust(23, b"\0") + struct.pack(
        "<H", 0x0260 if metadata_map else 0x0201,
    ) + bytes(6)
    charset = b"\0OSTA Compressed Unicode".ljust(64, b"\0")
    for seq in (main, reserve):
        at = seq * block
        image[at + 24:at + 29] = b"\x08DISC"
        image[at + 55] = 5
        struct.pack_into("<I", image, at + 16, 1)
        struct.pack_into("<HH", image, at + 56, 1, 1)
        _udf_seal(image, at, 1, seq)
        at += block
        struct.pack_into("<IHH", image, at + 16, 2, 1, 0)
        image[at + 25:at + 31] = b"+NSR03"
        struct.pack_into("<III", image, at + 184, 4, first, 320)
        _udf_seal(image, at, 5, seq + 1)
        at += block
        struct.pack_into("<I", image, at + 16, 3)
        image[at + 20:at + 84] = charset
        name = b"\x10" + "FIRMWARE🧪".encode("utf-16-be")
        image[at + 84:at + 84 + len(name)] = name
        image[at + 211] = len(name)
        struct.pack_into("<I32sIIH", image, at + 212, block, domain, block, 2, int(metadata_map))
        struct.pack_into("<II", image, at + 264, 70 if metadata_map else 6, 2 if metadata_map else 1)
        struct.pack_into("<II", image, at + 432, 2 * block, 128)
        struct.pack_into("<BBHH", image, at + 440, 1, 6, 1, 0)
        if metadata_map:
            struct.pack_into("<BB3x23s8xHH", image, at + 446, 2, 64, b"*UDF Metadata Partition", 1, 0)
        _udf_seal(image, at, 6, seq + 2, 494 if metadata_map else 430)
        _udf_seal(image, at + block, 8, seq + 3)
    for seq, state in ((128, 0), (129, 1)):
        at = seq * block
        struct.pack_into("<I", image, at + 28, state)
        struct.pack_into("<II", image, at + 72, 1, 46)
        minimum = 0x0250 if metadata_map else 0x0201
        struct.pack_into("<IIHHH", image, at + 120, seq - 128, 1, minimum, minimum, 0x0260)
        _udf_seal(image, at, 9, seq, 118)
    if not metadata_map:
        at = (first + 2) * block
        image[at + 48:at + 112] = charset
        image[at + 112:at + 240] = image[(main + 2) * block + 84:(main + 2) * block + 212]
        image[at + 416:at + 448] = domain
        struct.pack_into("<IIH", image, at + 400, block, 3, 0)
        _udf_seal(image, at, 256, 2)
        at += block
        image[at + 27] = 4
        _udf_seal(image, at, 261, 3, 160)
    return image, main, reserve, first


@pytest.mark.parametrize("block", [512, 1024, 2048, 4096])
def test_udf_embedded_volume_geometry_and_direct_root(tmp_path: Path, block: int) -> None:
    image, main, _, first = _udf_fixture(block, iso_bridge=block == 2048)
    prefix = b"unaligned artifact!"
    path = tmp_path / "firmware.img"
    path.write_bytes(prefix + image + b"overlay")
    binary = triage.inspect_binary_headers(tmp_path, path.name, run_binwalk=False)
    (hit,) = [hit for hit in binary["signatures"] if hit["kind"] == "udf"]
    info = hit["details"]
    assert hit["offset"] == len(prefix) and info["logical_block_size"] == block
    assert info["version"] == "2.01" and info["volume_label"] == "FIRMWARE🧪" and info["volume_id"] == "DISC"
    assert info["descriptor_sequence"] == "main" and info["descriptor_sequence_complete"]
    assert info["sequence_offset"] == len(prefix) + main * block and info["anchor_block"] == 256
    assert info["partition_maps"][0]["offset"] == len(prefix) + first * block
    assert info["fileset_status"] == info["root_directory_status"] == "verified"
    assert info["root_directory_offset"] == len(prefix) + (first + 3) * block


@pytest.mark.parametrize("trailer", [b"", b"overlay"])
def test_udf_recovers_from_bad_main_sequence_and_uses_backup_anchor(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, trailer: bytes,
) -> None:
    block = 1024
    image, main, reserve, first = _udf_fixture(block)
    image[main * block + 24] ^= 1
    (_, info), = triage._udf_images(bytes(image), len(image))
    assert info["descriptor_sequence"] == "reserve" and info["sequence_offset"] == reserve * block
    image[256 * block + 4] ^= 1
    path = tmp_path / "damaged.udf"
    path.write_bytes(image + trailer)
    monkeypatch.setattr(triage, "MAX_INSPECT_SCAN_BYTES", 64 * 1024)
    report = triage.inspect_binary_headers(tmp_path, path.name, run_binwalk=False)
    (hit,) = [hit for hit in report["signatures"] if hit["kind"] == "udf"]
    assert hit["offset"] == 0 and report["scanned_bytes"] == 64 * 1024
    assert hit["details"]["anchor_block"] == len(image) // block - 1
    assert hit["details"]["descriptor_sequence"] == "reserve"
    assert hit["details"]["fileset_offset"] == (first + 2) * block


def test_udf_unrecorded_descriptor_terminator_needs_a_full_zero_sector() -> None:
    block = 512
    image, main, _, _ = _udf_fixture(block)
    new_main = 264
    image[new_main * block:(new_main + 3) * block] = image[main * block:(main + 3) * block]
    for index, (kind, length) in enumerate(((1, 496), (5, 496), (6, 430))):
        lba = new_main + index
        _udf_seal(image, lba * block, kind, lba, length)
    struct.pack_into("<II", image, 256 * block + 16, 4 * block, new_main)
    _udf_seal(image, 256 * block, 2, 256)
    limit = (new_main + 4) * block
    for visible, complete in ((limit - 1, False), (limit, True)):
        (_, info), = triage._udf_images(bytes(image[:visible]), len(image))
        assert info["descriptor_sequence"] == "main" and info["descriptor_count"] == 3
        assert info["descriptor_sequence_complete"] == complete
    image[limit - 1] = 1
    (_, info), = triage._udf_images(bytes(image[:limit]), len(image))
    assert info["descriptor_sequence"] == "reserve" and info["descriptor_sequence_status"] == "unverified"


def test_udf_reports_clipped_file_set_records_without_claiming_verification() -> None:
    block = 512
    image, main, _, first = _udf_fixture(block)
    before_fsd = (first + 2) * block
    (_, info), = triage._udf_images(bytes(image[:before_fsd]), len(image))
    assert info["descriptor_sequence_complete"] and info["fileset_status"] == "not_visible"
    (_, info), = triage._udf_images(bytes(image[:before_fsd + block]), len(image))
    assert info["fileset_status"] == "verified" and info["root_directory_status"] == "not_visible"
    image[main * block + 4] ^= 1
    (_, info), = triage._udf_images(bytes(image[:before_fsd]), len(image))
    assert info["descriptor_sequence_status"] == "unverified" and "partition_maps" not in info


@pytest.mark.parametrize(
    ("field", "length"), [("fileset", 512), ("root_directory", 2049), ("root_directory", 0x40000800)],
)
def test_udf_requires_recorded_block_aligned_metadata_extents(field: str, length: int) -> None:
    block = 2048
    image, main, _, first = _udf_fixture(block)
    if field == "fileset":
        at = (main + 2) * block
        struct.pack_into("<I", image, at + 248, length)
        _udf_seal(image, at, 6, main + 2, 430)
    else:
        at = (first + 2) * block
        struct.pack_into("<I", image, at + 400, length)
        _udf_seal(image, at, 256, 2)
    (_, info), = triage._udf_images(bytes(image), len(image))
    assert info["descriptor_sequence_complete"] and info[f"{field}_status"] == "invalid"
    assert f"{field}_offset" not in info


@pytest.mark.parametrize("field_offset", [49, 113])
def test_udf_fileset_must_belong_to_the_selected_logical_volume(field_offset: int) -> None:
    image, _, _, first = _udf_fixture()
    at = (first + 2) * 2048
    image[at + field_offset] ^= 1
    _udf_seal(image, at, 256, 2)
    (_, info), = triage._udf_images(bytes(image), len(image))
    assert info["descriptor_sequence_complete"] and info["fileset_status"] == "invalid"
    assert info["fileset_offset"] == at and "root_directory_status" not in info


def test_udf_accepts_descriptor_sized_root_icb_and_equivalent_dstring_padding() -> None:
    block = 2048
    image, _, _, first = _udf_fixture(block)
    at = (first + 2) * block
    # Descriptor-sized RootDirectoryICB (e.g. 512 B on a 2048 B sector) and trailing unused dstring bytes.
    struct.pack_into("<I", image, at + 400, 512)
    image[at + 230] = 0x20  # Unused padding byte past the dstring length byte (at + 239).
    _udf_seal(image, at, 256, 2)
    (_, info), = triage._udf_images(bytes(image), len(image))
    assert info["fileset_status"] == "verified" and info["root_directory_status"] == "verified"


@pytest.mark.parametrize(("kind", "header"), [(261, 176), (266, 216)])
def test_udf_root_inline_data_requires_its_full_crc_span(kind: int, header: int) -> None:
    block = 2048
    image, _, _, first = _udf_fixture(block)
    root = (first + 3) * block
    image[root + 34] = 3  # The allocation field contains inline directory data.
    struct.pack_into("<Q", image, root + 56, 40)
    struct.pack_into("<II", image, root + header - 8, 0, 40)
    end = root + header + 40
    _udf_seal(image, root, kind, 3, end - root - 16)
    for limit, status in ((end - 1, "not_visible"), (end, "verified")):
        (_, info), = triage._udf_images(bytes(image[:limit]), len(image))
        assert info["fileset_status"] == "verified" and info["root_directory_status"] == status
        assert info["root_directory_offset"] == root
    _udf_seal(image, root, kind, 3, end - root - 17)
    (_, info), = triage._udf_images(bytes(image), len(image))
    assert info["root_directory_status"] == "invalid"


@pytest.mark.parametrize(
    ("encoding", "attributes", "allocation", "info_length"),
    [(0, 20, 0, 0), (0, 25, 0, 0), (0, 0, 7, 0), (1, 0, 8, 0), (2, 0, 16, 0), (3, 0, 40, 41), (7, 0, 0, 0)],
)
def test_udf_root_rejects_invalid_but_crc_protected_entry_layout(
    encoding: int, attributes: int, allocation: int, info_length: int,
) -> None:
    image, _, _, first = _udf_fixture()
    root = (first + 3) * 2048
    image[root + 34] = encoding
    struct.pack_into("<Q", image, root + 56, info_length)
    struct.pack_into("<II", image, root + 168, attributes, allocation)
    _udf_seal(image, root, 261, 3, 160 + attributes + allocation)
    (_, info), = triage._udf_images(bytes(image), len(image))
    assert info["fileset_status"] == "verified" and info["root_directory_status"] == "invalid"


def test_udf_metadata_partition_map_reports_untranslated_root() -> None:
    image, _, _, _ = _udf_fixture(metadata_map=True)
    (_, info), = triage._udf_images(bytes(image), len(image))
    assert [entry["type"] for entry in info["partition_maps"]] == ["physical", "metadata"]
    assert info["fileset_status"] == "untranslated" and "root_directory_offset" not in info
    assert info["version"] == "2.60" and info["minimum_read_version"] == "2.50"
    assert info["integrity_status"] == "verified" and info["integrity_state"] == "closed"


def test_udf_keeps_last_crc_verified_integrity_record_when_an_append_is_torn() -> None:
    block = 512
    image, _, _, _ = _udf_fixture(block)
    image[129 * block + 120] ^= 1
    (_, info), = triage._udf_images(bytes(image), len(image))
    assert info["integrity_status"] == "invalid" and info["integrity_state"] == "open"
    assert info["file_count_hint"] == 0 and info["integrity_offset"] == 128 * block


def test_udf_integrity_continuation_skips_stale_records_and_accepts_an_unrecorded_end() -> None:
    block = 512
    image, _, _, _ = _udf_fixture(block)
    image[130 * block:131 * block] = image[128 * block:129 * block]
    _udf_seal(image, 130 * block, 9, 130, 118)
    struct.pack_into("<II", image, 128 * block + 32, 2 * block, 130)
    _udf_seal(image, 128 * block, 9, 128, 118)
    # The old closed record in the first extent is not part of the continuation.
    (_, info), = triage._udf_images(bytes(image), len(image))
    assert info["integrity_status"] == "verified" and info["integrity_state"] == "open"
    assert info["integrity_offset"] == 130 * block and info["file_count_hint"] == 0
    image[132 * block - 1] ^= 1
    (_, info), = triage._udf_images(bytes(image), len(image))
    assert info["integrity_status"] == "invalid" and info["integrity_offset"] == 130 * block


def test_udf_follows_descriptor_continuations_and_rejects_a_cycle() -> None:
    block = 512
    image, main, reserve, _ = _udf_fixture(block)
    for start, following in ((main, 112), (reserve, 624)):
        image[following * block:(following + 4) * block] = image[start * block:(start + 4) * block]
        for i, (kind, length) in enumerate(((1, 496), (5, 496), (6, 430), (8, 496))):
            _udf_seal(image, (following + i) * block, kind, following + i, length)
        struct.pack_into("<II", image, start * block + 20, 4 * block, following)
        _udf_seal(image, start * block, 3, start)
    (_, info), = triage._udf_images(bytes(image), len(image))
    assert info["descriptor_sequence"] == "main" and info["descriptor_count"] == 5
    for start, following in ((main, 112), (reserve, 624)):
        struct.pack_into("<II", image, following * block + 20, 16 * block, start)
        _udf_seal(image, following * block, 3, following)
    assert not list(triage._udf_images(bytes(image), len(image)))


def test_udf_root_probe_stops_at_a_clipped_iso_bridge(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    image, _, _, _ = _udf_fixture(iso_bridge=True)
    path = tmp_path / "bridge.img"
    path.write_bytes(image)
    monkeypatch.setattr(triage, "MAX_INSPECT_SCAN_BYTES", 32768 + 7)
    report = triage.inspect_binary_headers(tmp_path, path.name, run_binwalk=False)
    assert all(hit["kind"] != "udf" for hit in report["signatures"])


def test_udf_cancellation_stops_positional_anchor_reads(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    image, main, _, _ = _udf_fixture()
    path = tmp_path / "volume.udf"
    path.write_bytes(image)
    monkeypatch.setattr(triage, "MAX_INSPECT_SCAN_BYTES", 64 * 1024)
    cancel = Event()
    reads = []
    pread = triage._pread_exact

    def cancel_after_anchor(fd, size, offset, path):
        raw = pread(fd, size, offset, path)
        if offset in (256 * 2048, main * 2048):
            reads.append(offset)
            cancel.set()
        return raw

    monkeypatch.setattr(triage, "_pread_exact", cancel_after_anchor)
    with pytest.raises(WorkCancelled):
        triage.inspect_binary_headers(tmp_path, path.name, run_binwalk=False, cancel=cancel)
    assert reads == [256 * 2048]


def test_udf_cancellation_stops_embedded_candidates() -> None:
    image, _, _, _ = _udf_fixture()
    cancel = Event()
    results = triage._udf_images(bytes(image + image), 2 * len(image), cancel=cancel)
    assert next(results)[0] == 0
    cancel.set()
    with pytest.raises(WorkCancelled):
        next(results)


def test_udf_dense_bea_decoys_do_not_hide_embedded_volume() -> None:
    image, _, _, _ = _udf_fixture()
    prefix = bytes(32768) + b"\0BEA01\x01not a filesystem" * 256
    data = prefix + image
    (off, info), = triage._udf_images(data, len(data))
    assert off == len(prefix) and info["root_directory_status"] == "verified"


@pytest.mark.parametrize("case", ["tag_location", "anchor_overlap", "bad_partition", "map_length", "revision", "vrs"])
def test_udf_rejects_contradictory_volume_metadata(case: str) -> None:
    block = 2048
    image, main, reserve, _ = _udf_fixture(block)
    if case in ("tag_location", "anchor_overlap"):
        for lba in (256, 639, 383):
            at = lba * block
            if case == "anchor_overlap":
                struct.pack_into("<I", image, at + 28, main + 1)
            _udf_seal(image, at, 2, lba + int(case == "tag_location"))
    elif case == "vrs":
        image[32768 + block + 3] = 0
    else:
        for seq in (main, reserve):
            if case == "bad_partition":
                at = (seq + 1) * block
                struct.pack_into("<I", image, at + 192, 640)
                _udf_seal(image, at, 5, seq + 1)
            else:
                at = (seq + 2) * block
                if case == "map_length":
                    image[at + 441] = 0
                else:
                    struct.pack_into("<H", image, at + 240, 0x0101)
                _udf_seal(image, at, 6, seq + 2, 430)
    assert not list(triage._udf_images(bytes(image), len(image)))


_GPT_LINUX_TYPE = UUID("0fc63daf-8483-4772-8e79-3d69d8477de4")
_GPT_DISK_ID = UUID("bebaf872-183b-4179-b3c4-3f5428a8eb31")


def _gpt_fixture(
    sector: int = 512, stride: int = 128, *,
    entries: tuple[tuple[int, int, int, int, str], ...] | None = None,
) -> bytearray:
    sectors, count = 192, 128
    image = bytearray(sectors * sector)
    arr = bytearray(count * stride)
    blocks = (len(arr) + sector - 1) // sector
    if entries is None:
        entries = ((1, 100, 105, 1, "kernel"), (4, 80, 80, 2, "根📦"))
    for slot, start, end, unique, name in entries:
        pos = (slot - 1) * stride
        struct.pack_into("<16s16sQQQ72s", arr, pos, _GPT_LINUX_TYPE.bytes_le,
                         UUID(int=unique).bytes_le, start, end, 0, name.encode("utf-16-le"))
    image[450] = 0xEE
    struct.pack_into("<II", image, 454, 1, sectors - 1)
    image[510:512] = b"\x55\xaa"
    for current, alternate, table in ((1, sectors - 1, 2), (sectors - 1, 1, sectors - 1 - blocks)):
        off = current * sector
        struct.pack_into("<8sIIIIQQQQ16sQIII", image, off, b"EFI PART", 0x10000, 92, 0, 0, current, alternate,
                         2 + blocks, sectors - 2 - blocks, _GPT_DISK_ID.bytes_le, table, count, stride, zlib.crc32(arr))
        struct.pack_into("<I", image, off + 16, zlib.crc32(image[off:off + 92]))
        image[table * sector:table * sector + len(arr)] = arr
    return image


@pytest.mark.parametrize(("sector", "stride"), [(512, 128), (4096, 256)])
def test_gpt_reports_embedded_partition_extents_and_never_duplicates_a_disk(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, sector: int, stride: int,
) -> None:
    image = _gpt_fixture(sector, stride)
    prefix = b"unaligned"
    path = tmp_path / "disk.img"
    path.write_bytes(prefix + image)
    for limit, verified in (
        (sector + 91, None), (sector + 92, False), (2 * sector + 128 * stride - 1, False),
        (2 * sector + 128 * stride, True), (len(image), True),
    ):
        monkeypatch.setattr(triage, "MAX_INSPECT_SCAN_BYTES", len(prefix) + limit)
        result = triage.inspect_binary_headers(tmp_path, path.name, run_binwalk=False)
        hits = [h for h in result["signatures"] if h["kind"] == "gpt"]
        if verified is None:
            assert not hits
            continue
        (hit,) = hits
        assert hit["offset"] == len(prefix)
        info = hit["details"]
        assert info == {
            "header_copy": "primary", "sector_size_bytes": sector, "size_bytes": len(image),
            "disk_guid": str(_GPT_DISK_ID), "partition_entry_count": 128,
            "partition_table_verified": verified, "partition_count": 2 if verified else None,
            "partitions": [
                {"number": slot, "offset": len(prefix) + start * sector, "size_bytes": blocks * sector,
                 "type_guid": str(_GPT_LINUX_TYPE), "unique_guid": str(UUID(int=unique)), "name": name}
                for slot, start, blocks, unique, name in ((4, 80, 1, 2, "根📦"), (1, 100, 6, 1, "kernel"))
            ] if verified else None,
        }


@pytest.mark.parametrize("corruption", ["header_crc", "reserved_padding", "array_crc", "array_extent"])
def test_gpt_uses_an_independently_validated_backup(tmp_path: Path, corruption: str) -> None:
    image = _gpt_fixture()
    path = tmp_path / "recovery.img"
    if corruption == "array_extent":
        struct.pack_into("<Q", image, 512 + 72, 50)
        struct.pack_into("<I", image, 512 + 16, 0)
        struct.pack_into("<I", image, 512 + 16, zlib.crc32(image[512:512 + 92]))
    else:
        image[{"header_crc": 512 + 16, "reserved_padding": 512 + 92, "array_crc": 1024}[corruption]] ^= 1
    path.write_bytes(image)
    result = triage.inspect_binary_headers(tmp_path, path.name, run_binwalk=False)
    (hit,) = [h for h in result["signatures"] if h["kind"] == "gpt"]
    assert hit["offset"] == 0
    assert hit["details"]["header_copy"] == "backup"
    assert hit["details"]["partition_table_verified"]
    assert [entry["name"] for entry in hit["details"]["partitions"]] == ["根📦", "kernel"]


def test_gpt_prefers_verified_backup_over_primary_above_probe_limit(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    image = _gpt_fixture()
    backup = len(image) - 512
    table = struct.unpack_from("<Q", image, backup + 72)[0] * 512
    count = 64
    probe_bytes = count * 128
    struct.pack_into("<I", image, backup + 80, count)
    struct.pack_into("<I", image, backup + 88, zlib.crc32(image[table:table + probe_bytes]))
    struct.pack_into("<I", image, backup + 16, 0)
    struct.pack_into("<I", image, backup + 16, zlib.crc32(image[backup:backup + 92]))
    monkeypatch.setattr(triage, "_GPT_MAX_TABLE_PROBE_BYTES", probe_bytes)
    path = tmp_path / "disk.img"
    prefix = b"embedded:"
    path.write_bytes(prefix + image)
    for limit, copy, verified in ((backup, "primary", False), (len(image), "backup", True)):
        monkeypatch.setattr(triage, "MAX_INSPECT_SCAN_BYTES", len(prefix) + limit)
        hits = triage.inspect_binary_headers(tmp_path, path.name, run_binwalk=False)["signatures"]
        (hit,) = (hit for hit in hits if hit["kind"] == "gpt")
        assert hit["offset"] == len(prefix)
        assert hit["details"]["header_copy"] == copy
        assert hit["details"]["partition_table_verified"] is verified
        assert hit["details"]["partition_count"] == (2 if verified else None)


@pytest.mark.parametrize("sector", [512, 4096])
@pytest.mark.parametrize("primary", ["verified", "clipped", "missing", "table_visible"])
def test_gpt_recovers_standalone_backup_beyond_scan_prefix(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, sector: int, primary: str,
) -> None:
    image = _gpt_fixture(sector)
    backup = len(image) - sector
    table_bytes = 128 * 128
    if primary in ("missing", "table_visible"):
        image[sector:sector + 8] = bytes(8)
    path = tmp_path / "disk.img"
    path.write_bytes(image)
    limit = backup if primary == "table_visible" else 2 * sector + (128 if primary == "clipped" else table_bytes)
    monkeypatch.setattr(triage, "MAX_INSPECT_SCAN_BYTES", limit)
    reads = []
    recover = triage._gpt_root_backup

    def observe_backup(prefix, size, probe, *, cancel):
        def observe(offset, length):
            reads.append((offset, length))
            return probe(offset, length)

        return recover(prefix, size, observe, cancel=cancel)

    monkeypatch.setattr(triage, "_gpt_root_backup", observe_backup)
    report = triage.inspect_binary_headers(tmp_path, path.name, run_binwalk=False)
    assert report["scanned_bytes"] == limit and report["sha256"] == hashlib.sha256(image).hexdigest()
    (hit,) = (hit for hit in report["signatures"] if hit["kind"] == "gpt")
    assert hit["offset"] == 0
    info = hit["details"]
    assert info["header_copy"] == ("primary" if primary == "verified" else "backup")
    assert info["sector_size_bytes"] == sector and info["partition_table_verified"]
    assert [(p["name"], p["offset"]) for p in info["partitions"]] == [
        ("根📦", 80 * sector), ("kernel", 100 * sector),
    ]
    expected_reads = [] if primary == "verified" else [(backup, sector)]
    if primary in ("missing", "clipped"):
        expected_reads.append((backup - table_bytes, table_bytes))
    assert reads == expected_reads


@pytest.mark.parametrize("failure", ["header_crc", "table_crc", "too_large", "not_standalone"])
def test_gpt_standalone_backup_requires_valid_bounded_metadata(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, failure: str,
) -> None:
    image = _gpt_fixture()
    image[512:520] = bytes(8)
    backup = len(image) - 512
    table = backup - 128 * 128
    if failure == "header_crc":
        image[backup + 16] ^= 1
    elif failure == "table_crc":
        image[table] ^= 1
    elif failure == "too_large":
        monkeypatch.setattr(triage, "_GPT_MAX_TABLE_PROBE_BYTES", 8192)
    else:
        image.extend(bytes(512))  # The protective MBR no longer describes the complete artifact.
    path = tmp_path / "disk.img"
    path.write_bytes(image)
    monkeypatch.setattr(triage, "MAX_INSPECT_SCAN_BYTES", 4096)
    reads = []
    pread = triage._pread_exact

    def observe(fd, size, offset, clean_rel):
        if offset in (table, backup, len(image) - 512):
            reads.append(offset)
        return pread(fd, size, offset, clean_rel)

    monkeypatch.setattr(triage, "_pread_exact", observe)
    hits = triage.inspect_binary_headers(tmp_path, path.name, run_binwalk=False)["signatures"]
    assert not any(hit["kind"] == "gpt" for hit in hits)
    assert reads == {
        "header_crc": [backup], "table_crc": [backup, table], "too_large": [backup], "not_standalone": [],
    }[failure]


@pytest.mark.parametrize("interruption", ["cancel", "mutate"])
def test_gpt_backup_read_obeys_request_and_file_revision(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, interruption: str,
) -> None:
    image = _gpt_fixture()
    path = tmp_path / "disk.img"
    path.write_bytes(image)
    backup = len(image) - 512
    cancel = Event()
    pread = triage._pread_exact

    def read_then_interrupt(fd, size, offset, clean_rel):
        data = pread(fd, size, offset, clean_rel)
        if offset == backup:
            if interruption == "cancel":
                cancel.set()
            else:
                with path.open("ab") as output:
                    output.write(b"x")
        if offset == backup - 128 * 128:
            pytest.fail("read the backup table after interruption")
        return data

    monkeypatch.setattr(triage, "MAX_INSPECT_SCAN_BYTES", 1024)
    monkeypatch.setattr(triage, "_pread_exact", read_then_interrupt)
    if interruption == "cancel":
        with pytest.raises(WorkCancelled):
            triage.inspect_binary_headers(tmp_path, path.name, run_binwalk=False, cancel=cancel)
    else:
        with pytest.raises(WorkspaceViolation, match="disk.img.*changed while being read"):
            triage.inspect_binary_headers(tmp_path, path.name, run_binwalk=False, cancel=cancel)


@pytest.mark.parametrize("defect", ["bounds", "overlap", "duplicate_guid"])
def test_gpt_rejects_contradictions_in_visible_portion_of_clipped_array(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, defect: str,
) -> None:
    entries = {
        "bounds": ((1, 160, 161, 1, "outside"),),
        "overlap": ((1, 63, 70, 1, "first"), (2, 70, 71, 2, "second")),
        "duplicate_guid": ((1, 63, 64, 1, "first"), (2, 70, 71, 1, "second")),
    }[defect]
    path = tmp_path / "disk.img"
    path.write_bytes(_gpt_fixture(entries=entries))
    geometry_end = 1024 + (len(entries) - 1) * 128 + 48
    for limit, expected in ((geometry_end - 1, [False]), (geometry_end, [])):
        monkeypatch.setattr(triage, "MAX_INSPECT_SCAN_BYTES", limit)
        hits = triage.inspect_binary_headers(tmp_path, path.name, run_binwalk=False)["signatures"]
        assert [hit["details"]["partition_table_verified"] for hit in hits if hit["kind"] == "gpt"] == expected


def test_gpt_stops_between_header_candidates(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    path = tmp_path / "disk.img"
    path.write_bytes(_gpt_fixture())
    cancel = Event()
    locate = triage._gpt_disk_location
    offsets = []

    def locate_then_cancel(data, off, *args):
        offsets.append(off)
        location = locate(data, off, *args)
        cancel.set()
        return location

    monkeypatch.setattr(triage, "_gpt_disk_location", locate_then_cancel)
    with pytest.raises(WorkCancelled):
        triage.inspect_binary_headers(tmp_path, path.name, run_binwalk=False, cancel=cancel)
    assert offsets == [512]


@pytest.mark.parametrize(("second_start", "second_guid"), [(65, 2), (71, 1), (71, 0), (160, 2)])
def test_gpt_rejects_outside_usable_range_overlaps_and_duplicate_guids(second_start: int, second_guid: int) -> None:
    image = bytes(_gpt_fixture(entries=((1, 63, 70, 1, ""), (2, second_start, second_start, second_guid, ""))))
    assert not list(triage._gpt_disks(image, len(image), cancel=None))


def test_gpt_rejects_truncated_disk_or_missing_protective_mbr() -> None:
    image = _gpt_fixture()
    assert not list(triage._gpt_disks(bytes(image[:-1]), len(image) - 1, cancel=None))
    image[450] = 0x83
    assert not list(triage._gpt_disks(bytes(image), len(image), cancel=None))


def test_gpt_caps_reported_partitions_but_validates_the_full_table() -> None:
    entries = tuple((i, i + 40, i + 40, i, "") for i in range(1, 41))
    image = bytes(_gpt_fixture(entries=entries))
    (_, info), = triage._gpt_disks(image, len(image), cancel=None)
    assert info["partition_count"] == 40
    assert [entry["number"] for entry in info["partitions"]] == list(range(1, 33))
    image = bytes(_gpt_fixture(entries=entries + ((41, 80, 80, 41, ""),)))
    assert not list(triage._gpt_disks(image, len(image), cancel=None))


@pytest.mark.parametrize(("stride", "verified"), [(4096, True), (8192, False)])
def test_gpt_marks_an_empty_table_above_the_probe_limit_unverified(stride: int, verified: bool) -> None:
    image = bytes(_gpt_fixture(16384, stride, entries=()))
    (_, info), = triage._gpt_disks(image, len(image), cancel=None)
    assert info["partition_table_verified"] is verified
    assert info["partition_count"] == (0 if verified else None)
    assert info["partitions"] == ([] if verified else None)


def test_header_probe_checks_squashfs_superblock_and_root_metadata(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def squashfs(
        *, major=4, block_log=12, root=0, root_type=1, id_table=144, size=152, metadata=0x8020, id_pointer=138
    ):
        no_table = (1 << 64) - 1
        header = struct.pack(
            "<5I6H8Q",
            0x73717368, 1, 0, 4096, 0, 6, block_log, 0, 1, major, 0,
            root, size, id_table, no_table, 96, 130, 0, no_table,
        )
        root_block = struct.pack("<HH30x", metadata, root_type)
        id_block = struct.pack("<HI", 0x8004, 0)
        return (header + root_block).ljust(138, b"\x00") + id_block + struct.pack("<Q", id_pointer)

    valid = squashfs()
    decoys = b"".join((
        b"sqsh shsq qshs",
        squashfs(major=3),
        squashfs(block_log=11),
        squashfs(root=32),
        squashfs(root_type=2),
        squashfs(root=1 << 16 | 8192),
        squashfs(id_table=145),
        squashfs(id_pointer=96),
        squashfs(id_pointer=139),
        squashfs(size=153),
        squashfs(size=1 << 20),
        squashfs(metadata=0x8021),
    ))
    path = tmp_path / "squashfs.bin"
    path.write_bytes(decoys + valid)
    for visible, offsets in ((95, []), (96, [len(decoys)]), (len(valid), [len(decoys)])):
        monkeypatch.setattr(triage, "MAX_INSPECT_SCAN_BYTES", len(decoys) + visible)
        hits = triage.inspect_binary_headers(tmp_path, path.name, run_binwalk=False)["signatures"]
        squashfs_hits = [hit for hit in hits if hit["kind"].startswith("squashfs")]
        assert [hit["offset"] for hit in squashfs_hits] == offsets
        if squashfs_hits:
            assert squashfs_hits[0]["details"] == {
                "version": "4.0", "size_bytes": 152, "block_size": 4096, "compression": "zstd", "inode_count": 1,
            }


def test_header_probe_checks_multiple_squashfs_id_blocks_with_a_split_root(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    no_table = (1 << 64) - 1
    root = struct.pack("<HBH31x", 0x8001, 1, 0x801F)
    first_id = 96 + len(root)
    ids = struct.pack("<H8192xH4x", 0xA000, 0x8004)
    table = first_id + len(ids)
    size = table + 16
    sb = struct.pack(
        "<5I6H8Q",
        0x73717368, 2049, 0, 4096, 0, 1, 12, 0, 2049, 4, 0,
        0, size, table, no_table, 96, first_id, 0, no_table,
    )
    path = tmp_path / "split-root.squashfs"
    for second_offset, visible, detected in (
        (first_id + 8194, size, True),
        (first_id + 8193, table + 8, True),
        (first_id + 8193, size, False),
    ):
        path.write_bytes(sb + root + ids + struct.pack("<QQ", first_id, second_offset))
        monkeypatch.setattr(triage, "MAX_INSPECT_SCAN_BYTES", visible)
        hits = triage.inspect_binary_headers(tmp_path, path.name, run_binwalk=False)["signatures"]
        assert [hit["offset"] for hit in hits if hit["kind"] == "squashfs_le"] == ([0] if detected else [])


@pytest.mark.parametrize(("endian", "kind"), [("<", "cramfs_le"), (">", "cramfs_be")])
@pytest.mark.parametrize(("padding", "shift"), [(0, 0), (512, 0), (512, 64)])
def test_header_probe_checks_cramfs_root_and_crc(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, endian: str, kind: str, padding: int, shift: int
) -> None:
    def cramfs(*, mode=0o40755, flags=3, byte_order=endian, root_size=16, name=b"app\x00"):
        root_offset = (padding + 76 + shift) // 4
        if byte_order == "<":
            root = struct.pack("<III", mode, root_size, root_offset << 6)
            child = struct.pack("<III", 0o100644, 0, 1)
        else:
            root = struct.pack(">III", mode << 16, root_size << 8, root_offset)
            child = struct.pack(">III", 0o100644 << 16, 0, 1 << 26)
        superblock = struct.pack(
            byte_order + "4I16s4I16s",
            0x28CD3D45, 4096, flags | (0x400 if shift else 0), 0, b"Compressed ROMFS", 0, 0, 0, 2, b"bench",
        )
        payload = (superblock + root + bytes(shift) + child + name).ljust(4096 - padding, b"\x00")
        crc = struct.pack(byte_order + "I", zlib.crc32(payload))
        return bytes(padding) + payload[:32] + crc + payload[36:]

    valid = cramfs()
    decoys = (
        b"flash!unpaired Compressed ROMFS" + valid[padding:padding + 4] * 6
        + cramfs(mode=0o100644) + cramfs(flags=2) + cramfs(root_size=12)
        + cramfs(name=b"a\x00bc") + cramfs(name=b"a/b\x00") + valid[:-1] + b"\x01"
    )
    path = tmp_path / "cramfs.bin"
    path.write_bytes(decoys + valid)
    offset = len(decoys) + padding
    for scan_limit, verified in ((offset + 75, None), (offset + 76, False), (path.stat().st_size, True)):
        monkeypatch.setattr(triage, "MAX_INSPECT_SCAN_BYTES", scan_limit)
        hits = triage.inspect_binary_headers(tmp_path, path.name, run_binwalk=False)["signatures"]
        assert [(hit["offset"], hit["details"]) for hit in hits if hit["kind"] == kind] == (
            [] if verified is None else [
                (offset, {"version": 2, "size_bytes": 4096, "inode_count": 2, "checksum_verified": verified}),
            ]
        )
    other = "cramfs_be" if kind == "cramfs_le" else "cramfs_le"
    other_image = cramfs(byte_order=">" if endian == "<" else "<")
    path.write_bytes(valid * 2 + other_image)
    monkeypatch.setattr(triage, "MAX_INSPECT_SCAN_BYTES", path.stat().st_size)
    monkeypatch.setattr(triage, "_SIGNATURES_PER_KIND", 1)
    hits = triage.inspect_binary_headers(tmp_path, path.name, run_binwalk=False)["signatures"]
    assert [(hit["kind"], hit["offset"]) for hit in hits if hit["kind"].startswith("cramfs_")] == [
        (kind, padding), (other, 2 * len(valid) + padding),
    ]


def test_header_probe_hashes_whole_image_but_scans_only_the_prefix(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(triage, "MAX_INSPECT_SCAN_BYTES", 4096)
    path = tmp_path / "image.bin"
    stream = lzma.compress(b"checked XZ payload")
    contents = stream.ljust(4096, b"\x00") + stream.ljust(512 * 1024, b"\x00")
    path.write_bytes(contents)

    report = triage.inspect_binary_headers(tmp_path, path.name, run_binwalk=False)
    assert report["sha256"] == hashlib.sha256(contents).hexdigest()
    assert report["size_bytes"] == len(contents)
    assert report["scanned_bytes"] == 4096
    assert [h["offset"] for h in report["signatures"] if h["kind"] == "xz"] == [0]


def test_header_probe_validates_xz_stream_and_block_headers(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    real = lzma.compress(b"an XZ member")
    empty = lzma.compress(b"", check=lzma.CHECK_NONE)
    bad_stream_crc = real[:11] + bytes([real[11] ^ 1]) + real[12:]
    block_crc_offset = 12 + (real[12] + 1) * 4 - 1
    bad_block_crc = real[:block_crc_offset] + bytes([real[block_crc_offset] ^ 1]) + real[block_crc_offset + 1:]
    bad_footer = empty[:-1] + b"!"
    oversized_block = b"\x02\x40\xff\x7f\x21\x01\x16\x00"  # A CRC-valid header claiming 16,383 compressed bytes.
    oversized = real[:12] + oversized_block + struct.pack("<I", zlib.crc32(oversized_block)) + real[24:]
    prefix = bad_stream_crc + bad_block_crc + bad_footer + oversized
    path = tmp_path / "xz.bin"
    path.write_bytes(prefix + real + empty)
    for limit, offsets in (
        (len(prefix) + 11, []),
        (len(prefix) + 12, [len(prefix)]),
        (path.stat().st_size, [len(prefix), len(prefix) + len(real)]),
    ):
        monkeypatch.setattr(triage, "MAX_INSPECT_SCAN_BYTES", limit)
        hits = triage.inspect_binary_headers(tmp_path, path.name, run_binwalk=False)["signatures"]
        assert [hit["offset"] for hit in hits if hit["kind"] == "xz"] == offsets
    path.write_bytes(real[:12])
    hits = triage.inspect_binary_headers(tmp_path, path.name, run_binwalk=False)["signatures"]
    assert not any(hit["kind"] == "xz" for hit in hits)


def test_header_probe_checks_xz_filter_fields_and_visible_padding(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    plain = b"short block"
    compressed = lzma.compress(plain, format=lzma.FORMAT_RAW, filters=[{"id": lzma.FILTER_LZMA2, "dict_size": 4096}])
    empty = lzma.compress(b"", check=lzma.CHECK_NONE)

    def header(fields: bytes) -> bytes:
        padding = bytes(-(1 + len(fields)) % 4)
        prefix = bytes([(1 + len(fields) + len(padding)) // 4]) + fields + padding
        return prefix + struct.pack("<I", zlib.crc32(prefix))

    block = header(bytes([0xC0, len(compressed), len(plain), 0x21, 1, 0]))
    pad_size = -len(compressed) % 4
    assert pad_size
    index = bytes([0, 1, len(block) + len(compressed), len(plain)])
    end = index + struct.pack("<I", zlib.crc32(index)) + empty[-12:]
    tail = compressed + bytes(pad_size) + end
    valid = empty[:12] + block + tail
    assert lzma.decompress(valid) == plain
    invalid = b"".join(empty[:12] + header(fields) + tail for fields in (
        b"\x00\x21\x7f",              # Filter properties extend past the header CRC.
        b"\x00\x21\x01\x29",          # Invalid LZMA2 dictionary property.
        b"\x00\x21\x01\x00\xff",      # Nonzero header padding.
        b"\x01\x21\x01\x00\x03\x01\x00",  # LZMA2 cannot be a non-last filter.
        b"\x80\x80\x00\x21\x01\x00",  # Noncanonical uncompressed-size VLI.
    ))
    payload_end = 12 + len(block) + len(compressed)
    path = tmp_path / "xz-fields.bin"
    for contents, cutoff, expected in (
        (invalid + valid, len(invalid + valid), [len(invalid)]),
        (valid[:payload_end] + b"\xff" + valid[payload_end + 1:], payload_end + 1, []),
        (empty[:13] + b"\x01" + empty[14:], 14, []),  # Visible empty Index already has the wrong record count.
        (empty, 14, [0]),
    ):
        path.write_bytes(contents)
        monkeypatch.setattr(triage, "MAX_INSPECT_SCAN_BYTES", cutoff)
        hits = triage.inspect_binary_headers(tmp_path, path.name, run_binwalk=False)["signatures"]
        assert [hit["offset"] for hit in hits if hit["kind"] == "xz"] == expected


@pytest.mark.parametrize(("validator", "member", "miss"), [
    ("_has_bzip2_stream", bz2.compress(b"firmware resource"), False),
    ("_lz4_frame_end", b"\x04\x22\x4d\x18\x60\x40\x82" + bytes(4), None),
    ("_has_lzma_prefix", lzma.compress(b"firmware resource", format=lzma.FORMAT_ALONE), False),
], ids=["bzip2", "lz4", "lzma"])
def test_header_probe_cancels_between_compressed_candidates(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, validator: str, member: bytes, miss: bool | None,
) -> None:
    path = tmp_path / "members.bin"
    path.write_bytes(member + member)
    cancel = Event()
    calls = 0

    def reject(*_args, **_kwargs):
        nonlocal calls
        calls += 1
        cancel.set()
        return miss

    monkeypatch.setattr(triage, validator, reject)
    with pytest.raises(WorkCancelled):
        triage.inspect_binary_headers(tmp_path, path.name, run_binwalk=False, cancel=cancel)
    assert calls == 1


def test_header_probe_cancels_between_lz4_blocks(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    header = b"\x04\x22\x4d\x18\x60\x40\x82"
    block = struct.pack("<I", 4) + b"\x30abc"  # A compressed block with three literals and no matches.
    path = tmp_path / "blocks.lz4"
    path.write_bytes(header + block * 2 + bytes(4))
    cancel = Event()
    output_size = triage._lz4_block_output_size
    calls = 0

    def check(*args):
        nonlocal calls
        calls += 1
        result = output_size(*args)
        cancel.set()
        return result

    monkeypatch.setattr(triage, "_lz4_block_output_size", check)
    with pytest.raises(WorkCancelled):
        triage.inspect_binary_headers(tmp_path, path.name, run_binwalk=False, cancel=cancel)
    assert calls == 1


@pytest.mark.parametrize("visible_crc_bytes", range(5))
def test_header_probe_keeps_empty_bzip2_stream_with_clipped_crc(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, visible_crc_bytes: int,
) -> None:
    member = bz2.compress(b"")
    prefix = b"firmware resource"
    cutoff = len(prefix) + len(member) - 4 + visible_crc_bytes
    monkeypatch.setattr(triage, "MAX_INSPECT_SCAN_BYTES", cutoff)
    path = tmp_path / "empty.bz2"
    cases = [(member, [len(prefix)]), (member[:-1], [])]
    if visible_crc_bytes:
        cases.append((member[:-4] + b"\x01" + member[-3:], []))
    for contents, expected in cases:
        path.write_bytes(prefix + contents)
        hits = triage.inspect_binary_headers(tmp_path, path.name, run_binwalk=False)["signatures"]
        assert [hit["offset"] for hit in hits if hit["kind"] == "bzip2"] == expected


def test_header_probe_rejects_bad_short_bzip2_streams(tmp_path: Path) -> None:
    real = bz2.compress(b"bzip2 member")
    empty = bz2.compress(b"")
    bad_crc = real[:10] + bytes([real[10] ^ 1]) + real[11:]
    bad_pointer = real[:14] + b"\x7f\xff\xff\x80" + real[18:]
    prefix = b"BZh9" + bytes(24) + bad_crc + bad_pointer + empty[:-1] + b"\x01"
    path = tmp_path / "bzip2.bin"
    path.write_bytes(prefix + real + empty)
    hits = triage.inspect_binary_headers(tmp_path, path.name, run_binwalk=False)["signatures"]
    assert [hit["offset"] for hit in hits if hit["kind"] == "bzip2"] == [len(prefix), len(prefix) + len(real)]
    path.write_bytes(real[:-3])
    hits = triage.inspect_binary_headers(tmp_path, path.name, run_binwalk=False)["signatures"]
    assert not any(hit["kind"] == "bzip2" for hit in hits)


def test_header_probe_keeps_bzip2_blocks_larger_than_scan_prefix(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "bzip2.bin"
    member = bz2.compress(Random(1).randbytes(96 * 1024))
    path.write_bytes(b"prefix" + member)
    for visible, offsets in ((17, []), (64, [6]), (len(member), [6])):
        monkeypatch.setattr(triage, "MAX_INSPECT_SCAN_BYTES", 6 + visible)
        hits = triage.inspect_binary_headers(tmp_path, path.name, run_binwalk=False)["signatures"]
        assert [hit["offset"] for hit in hits if hit["kind"] == "bzip2"] == offsets


def test_header_probe_checks_bzip2_bitmap_extent_when_the_scan_is_clipped(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    member = bz2.compress(bytes(range(256)) * 3)
    bad_map = bytearray(member)
    bad_map[17] &= 0x80
    bad_map[18] = 0
    bad_map[19] &= 0x7F
    path = tmp_path / "bitmap.bz2"
    for data, visible, expected in (
        (member, 18, [0]),
        (member, 20, [0]),
        (member[:31], 18, []),  # The known file cannot hold a complete block and trailer.
        (member[:54], 20, []),  # The visible bitmap requires sixteen symbol maps.
        (bad_map, 20, []),
    ):
        path.write_bytes(data)
        monkeypatch.setattr(triage, "MAX_INSPECT_SCAN_BYTES", visible)
        hits = triage.inspect_binary_headers(tmp_path, path.name, run_binwalk=False)["signatures"]
        assert [hit["offset"] for hit in hits if hit["kind"] == "bzip2"] == expected
    prefix = b"BZh9".ljust(triage._BZIP2_PROBE_INPUT_BYTES - 9, b"x")
    path.write_bytes(prefix + member)
    monkeypatch.setattr(triage, "MAX_INSPECT_SCAN_BYTES", path.stat().st_size)
    hits = triage.inspect_binary_headers(tmp_path, path.name, run_binwalk=False)["signatures"]
    assert [hit["offset"] for hit in hits if hit["kind"] == "bzip2"] == [len(prefix)]


def test_header_probe_checks_zstd_frame_sizes_and_later_blocks(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    magic = b"\x28\xb5\x2f\xfd"

    def block(kind: int, size: int, *, last: bool = True) -> bytes:
        return ((size << 3) | (kind << 1) | last).to_bytes(3, "little")

    # A two-byte content size is encoded with a 256-byte bias; this frame uses a one-byte dictionary ID.
    rle = magic + b"\x61\x05\x00\x00" + block(1, 256) + b"x"
    raw = magic + b"\x20\x04" + block(0, 2, last=False) + b"ab" + block(0, 2) + b"cd"
    no_size = magic + b"\x10\x00" + block(0, 0)  # Unknown size, unused descriptor bit is ignored.
    invalid = b"".join((
        magic + b"\x28\x00" + block(0, 0),
        magic + b"\x20\x03" + block(0, 2) + b"ab",  # Content size does not match.
        magic + b"\x20\x01" + block(0, 2) + b"ab",  # Block exceeds a single-segment window.
        magic + b"\x20\x02" + block(0, 1, last=False) + b"a" + block(3, 1),
        magic + b"\x00\x00" + block(0, 1025),  # A non-single-segment 1 KiB window.
        magic + b"\x20\x02" + block(2, 1) + b"a",
        # One compressed block cannot regenerate 2 KiB with a 1 KiB window.
        magic + b"\x80\x00" + struct.pack("<I", 2048) + block(2, 2) + b"\x00\x00",
    ))
    path = tmp_path / "zstd.bin"
    path.write_bytes(invalid + rle + raw + no_size)
    for visible, offsets in (
        (len(rle) - 2, []),
        (len(rle) - 1, [len(invalid)]),
        (len(rle + raw + no_size), [len(invalid), len(invalid + rle), len(invalid + rle + raw)]),
    ):
        monkeypatch.setattr(triage, "MAX_INSPECT_SCAN_BYTES", len(invalid) + visible)
        hits = triage.inspect_binary_headers(tmp_path, path.name, run_binwalk=False)["signatures"]
        assert [hit["offset"] for hit in hits if hit["kind"] == "zstd"] == offsets
    nonfinal = block(0, 1, last=False) + b"a"
    for data, visible in (
        (magic + b"\x24\x01" + block(0, 1) + b"a\x00\x00\x00", len(raw)),
        (magic + b"\x04\x00" + nonfinal + block(0, 0), 6 + len(nonfinal)),
        (magic + b"\x00\x00" + nonfinal + block(3, 0), 7 + len(nonfinal)),
    ):
        path.write_bytes(data)
        monkeypatch.setattr(triage, "MAX_INSPECT_SCAN_BYTES", visible)
        hits = triage.inspect_binary_headers(tmp_path, path.name, run_binwalk=False)["signatures"]
        assert not any(hit["kind"] == "zstd" for hit in hits)


def test_lz4_checks_descriptor_hash_block_geometry_and_compressed_tokens(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    header = b"\x04\x22\x4d\x18\x60\x40\x82"  # Independent 64 KiB blocks, xxHash32 header byte 0x82.
    end_mark = bytes(4)
    compressed = b"\x13x\x01\0\x50abcde"  # x, seven copies at distance one, five final literals.
    stored = struct.pack("<I", 0x80000003) + b"raw"

    def block(payload: bytes) -> bytes:
        return struct.pack("<I", len(payload)) + payload

    invalid = b"".join((
        header[:-1] + b"\x83" + end_mark,
        header[:4] + b"\x62\x40\x82" + end_mark,
        header + struct.pack("<I", 0x80010001) + end_mark,
        header + stored + block(compressed[:2] + b"\0\0" + compressed[4:]) + end_mark,
        header + block(b"\x10x\x01\0\x10a") + end_mark,  # Match followed by too few literals.
        header + block(b"\xf0\xff\xff") + end_mark,  # Unterminated literal length.
        header + block(b"\x1fx\x01\0" + b"\xff" * 258 + b"\0\x50abcde") + end_mark,
    ))
    valid = header + struct.pack("<I", 0x80000000) + stored + block(compressed) + end_mark
    empty = header + end_mark
    prefix = invalid + b"\xff"
    path = tmp_path / "frames.lz4"
    path.write_bytes(prefix + valid + empty)
    for cutoff, expected in (
        (6, []), (7, [(len(prefix), None, None)]), (len(valid) - 1, [(len(prefix), None, None)]),
        (len(valid), [(len(prefix), len(valid), 16)]),
        (len(valid + empty), [(len(prefix), len(valid), 16), (len(prefix + valid), len(empty), 0)]),
    ):
        monkeypatch.setattr(triage, "MAX_INSPECT_SCAN_BYTES", len(prefix) + cutoff)
        report = triage.inspect_binary_headers(tmp_path, path.name, run_binwalk=False)
        assert [
            (h["offset"], h["details"]["frame_size_bytes"], h["details"]["content_size_bytes"])
            for h in report["signatures"] if h["kind"] == "lz4"
        ] == expected


def test_lz4_accounts_for_checksums_and_rejects_impossible_clipped_block_lengths(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    header = b"\x04\x22\x4d\x18\x64\x40\xa7"
    empty = header + bytes(4) + b"\x05\x5d\xcc\x02"  # Content checksum occupies four bytes after the EndMark.
    path = tmp_path / "truncate.lz4"
    path.write_bytes(empty)
    monkeypatch.setattr(triage, "MAX_INSPECT_SCAN_BYTES", len(empty) - 4)
    report = triage.inspect_binary_headers(tmp_path, path.name, run_binwalk=False)
    assert [h["details"]["frame_size_bytes"] for h in report["signatures"] if h["kind"] == "lz4"] == [len(empty)]
    path.write_bytes(empty[:-1])
    report = triage.inspect_binary_headers(tmp_path, path.name, run_binwalk=False)
    assert not any(h["kind"] == "lz4" for h in report["signatures"])
    # The low three bytes of the first block length already exceed the maximum.
    path.write_bytes(header + b"\x01\x00\x01\x80" + bytes(65537 + 8))
    monkeypatch.setattr(triage, "MAX_INSPECT_SCAN_BYTES", len(header) + 3)
    report = triage.inspect_binary_headers(tmp_path, path.name, run_binwalk=False)
    assert not any(h["kind"] == "lz4" for h in report["signatures"])


def test_header_probe_detects_lzma_alone_properties_and_known_sizes(tmp_path: Path) -> None:
    payload = b"confirmed LZMA payload"
    filters = [{"id": lzma.FILTER_LZMA1, "dict_size": 4096, "lc": 2, "lp": 1, "pb": 0}]
    unknown = lzma.compress(payload, format=lzma.FORMAT_ALONE, filters=filters)
    known = unknown[:5] + struct.pack("<Q", len(payload)) + unknown[13:]
    bogus_marker = b"\x5d" + struct.pack("<IQ", 1 << 23, (1 << 64) - 1) + b"\x00" + b"\xff" * 8
    bad_property = b"\xff" + unknown[1:]
    noncanonical_dict = unknown[:1] + struct.pack("<I", (128 << 20) + 1) + unknown[5:]
    decoys = bogus_marker + bad_property + noncanonical_dict + bytes(8192)
    path = tmp_path / "members.bin"
    path.write_bytes(decoys + known + unknown)
    hits = triage.inspect_binary_headers(tmp_path, path.name, run_binwalk=False)["signatures"]
    assert [(hit["offset"], hit["details"]) for hit in hits if hit["kind"] == "lzma"] == [
        (len(decoys), {"dictionary_size": 4096, "uncompressed_size": len(payload)}),
        (len(decoys + known), {"dictionary_size": 4096, "uncompressed_size": None}),
    ]
    path.write_bytes(unknown[:17])
    hits = triage.inspect_binary_headers(tmp_path, path.name, run_binwalk=False)["signatures"]
    assert not any(hit["kind"] == "lzma" for hit in hits)


@pytest.mark.parametrize("dictionary", [128 << 20, 3 << 30, 0xFFFFFFFF])
def test_header_probe_detects_lzma_large_dictionary_streams_after_zero_padding(
    tmp_path: Path, dictionary: int
) -> None:
    seed = Random(420).randbytes(4096)
    payload = seed * 3
    standard = lzma.compress(
        payload, format=lzma.FORMAT_ALONE,
        filters=[{"id": lzma.FILTER_LZMA1, "dict_size": 4096, "lc": 0, "lp": 0, "pb": 0}],
    )
    # The encoded distances fit both the producer's dictionary and the larger advertised one.
    known = standard[:1] + struct.pack("<IQ", dictionary, len(payload)) + standard[13:]
    unknown = known[:5] + b"\xff" * 8 + known[13:]
    gap = bytes(16384)
    path = tmp_path / "lzma.bin"
    path.write_bytes(gap + known + gap + unknown)
    hits = triage.inspect_binary_headers(tmp_path, path.name, run_binwalk=False)["signatures"]
    assert [(hit["offset"], hit["details"]) for hit in hits if hit["kind"] == "lzma"] == [
        (len(gap), {"dictionary_size": dictionary, "uncompressed_size": len(payload)}),
        (2 * len(gap) + len(known), {"dictionary_size": dictionary, "uncompressed_size": None}),
    ]


@pytest.mark.parametrize("tail", range(5))
def test_lzma_preserves_known_size_suffixes_across_candidate_windows(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, tail: int,
) -> None:
    window = 64
    monkeypatch.setattr(triage, "_LZMA_SCAN_WINDOW_BYTES", window)
    # The dense search starts at the first impossible four-zero suffix, then reaches the valid suffix.
    prefix = b"\xfe" * 10 + bytes(4) + b"\xfe" * (window - tail - 14)
    payload = b"aligned range coder metadata"
    unknown = lzma.compress(payload, format=lzma.FORMAT_ALONE)
    known = unknown[:5] + struct.pack("<Q", len(payload)) + unknown[13:]
    path = tmp_path / "window.lzma"
    path.write_bytes(prefix + known)
    result = triage.inspect_binary_headers(tmp_path, path.name, run_binwalk=False)
    assert [h["offset"] for h in result["signatures"] if h["kind"] == "lzma"] == [len(prefix)]


@pytest.mark.parametrize(("streaming", "force_zip64"), [(False, False), (False, True), (True, False), (True, True)])
def test_header_probe_checks_zip_local_metadata_and_zip64(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, streaming: bool, force_zip64: bool
) -> None:
    class NonSeekable(io.BytesIO):
        def seek(self, *_args: int) -> int:
            raise OSError("cannot seek")

    output = NonSeekable() if streaming else io.BytesIO()
    with zipfile.ZipFile(output, "w", compression=zipfile.ZIP_DEFLATED) as archive, archive.open(
        "notes.txt", "w", force_zip64=force_zip64
    ) as member:
        member.write(b"ZIP local record")
    raw = output.getvalue()
    flags = struct.unpack_from("<H", raw, 6)[0]
    assert bool(flags & 8) == streaming
    name_size, extra_size = struct.unpack_from("<HH", raw, 26)
    header_size = 30 + name_size + extra_size
    oversized = struct.pack("<4s5H3I2H", b"PK\x03\x04", 20, 0, 8, 0, 0, 0, 65535, 1, 1, 0) + b"x"
    missing_zip64 = oversized[:18] + b"\xff" * 8 + oversized[26:]
    bad_extra = oversized[:18] + struct.pack("<IIHH", 0, 0, 1, 4) + b"x" + struct.pack("<HH", 1, 16)
    decoys = b"PK\x03\x04" + bytes(26) + oversized + missing_zip64 + bad_extra
    path = tmp_path / "zip.bin"
    path.write_bytes(decoys + raw)
    for visible, offsets in ((header_size - 1, []), (header_size, [len(decoys)]), (len(raw), [len(decoys)])):
        monkeypatch.setattr(triage, "MAX_INSPECT_SCAN_BYTES", len(decoys) + visible)
        hits = triage.inspect_binary_headers(tmp_path, path.name, run_binwalk=False)["signatures"]
        assert [hit["offset"] for hit in hits if hit["kind"] == "zip"] == offsets
        if offsets:
            assert next(hit["details"] for hit in hits if hit["kind"] == "zip") == {
                "record": "local_file", "compression_method": zipfile.ZIP_DEFLATED, "zip64": force_zip64,
            }


@pytest.mark.parametrize("stub", [b"", b"self-extracting stub"])
def test_header_probe_recognizes_empty_zip_with_complete_comment(tmp_path: Path, stub: bytes) -> None:
    output = io.BytesIO(stub)
    output.seek(0, io.SEEK_END)
    with zipfile.ZipFile(output, "w") as archive:
        archive.comment = b"embedded archive"
    path = tmp_path / "empty-zip.bin"
    prefix = b"prefix"
    raw = output.getvalue()
    for archive_data, offsets in ((raw[:-1], []), (raw, [len(prefix + stub)])):
        path.write_bytes(prefix + archive_data)
        hits = triage.inspect_binary_headers(tmp_path, path.name, run_binwalk=False)["signatures"]
        assert [hit["offset"] for hit in hits if hit["kind"] == "zip"] == offsets


@pytest.mark.parametrize("sentinels", [False, True])
@pytest.mark.parametrize("extension", [b"", struct.pack("<HI", 0x9988, 3) + b"abc"])
def test_header_probe_checks_empty_zip64_footer_chain(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, sentinels: bool, extension: bytes
) -> None:
    prefix = b"firmware!self-extracting stub"
    directory = len(b"self-extracting stub")
    comment = b"archive comment"
    end64 = struct.pack(
        "<4sQ2H2I4Q", b"PK\x06\x06", 44 + len(extension), 45, 45, 0, 0, 0, 0, 0, directory
    ) + extension
    locator = struct.pack("<4sIQI", b"PK\x06\x07", 0, directory, 1)
    end = struct.pack(
        "<4s4H2IH", b"PK\x05\x06", 0, 0, 0xFFFF if sentinels else 0, 0xFFFF if sentinels else 0,
        0xFFFFFFFF if sentinels else 0, 0xFFFFFFFF if sentinels else directory, len(comment),
    )
    path = tmp_path / "empty-zip64.bin"
    path.write_bytes(prefix + end64 + locator + end + comment)
    metadata_end = len(prefix + end64 + locator + end)
    for scan_limit in (metadata_end - 1, metadata_end, path.stat().st_size):
        monkeypatch.setattr(triage, "MAX_INSPECT_SCAN_BYTES", scan_limit)
        matches = triage.inspect_binary_headers(tmp_path, path.name, run_binwalk=False)["signatures"]
        assert [(hit["offset"], hit["details"]) for hit in matches if hit["kind"] == "zip"] == (
            [] if scan_limit < metadata_end else
            [(len(prefix), {"record": "empty_archive", "zip64": True})]
        )
    bad_locator = struct.pack("<4sIQI", b"PK\x06\x07", 0, directory + 1, 1)
    bad_size = end64[:4] + struct.pack("<Q", 43) + end64[12:]
    for tail in (
        end64 + bad_locator + end + comment,
        bad_size + locator + end + comment,
        end64 + locator + end + comment[:-1],
    ):
        path.write_bytes(prefix + tail)
        matches = triage.inspect_binary_headers(tmp_path, path.name, run_binwalk=False)["signatures"]
        assert not any(hit["kind"] == "zip" for hit in matches)


@pytest.mark.parametrize("zip64", [False, True])
def test_zip_checks_descriptors_at_known_payload_end(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, zip64: bool,
) -> None:
    payload = b"record data"
    size = len(payload)
    extra = struct.pack("<HHQQ", 1, 16, size, size) if zip64 else b""
    field = 0xFFFFFFFF if zip64 else size
    local = struct.pack("<4s5H3I2H", b"PK\x03\x04", 45 if zip64 else 20, 8, 0, 0, 0, 0, field, field, 1, len(extra))
    entry = local + b"x" + extra + payload
    descriptor = "<IQQ" if zip64 else "<III"
    marker = b"PK\x07\x08"
    unsigned = struct.pack(descriptor, int.from_bytes(marker, "little"), size, size)
    signed = marker + struct.pack(descriptor, zlib.crc32(payload), size, size)
    bad = entry + marker + struct.pack(descriptor, zlib.crc32(payload), size + 1, size)
    path = tmp_path / "descriptor.zip"
    path.write_bytes(bad + entry + unsigned + entry + signed)
    for limit in (len(bad) + len(entry + unsigned) + len(entry) + 1, path.stat().st_size):
        monkeypatch.setattr(triage, "MAX_INSPECT_SCAN_BYTES", limit)
        result = triage.inspect_binary_headers(tmp_path, path.name, run_binwalk=False)
        assert [hit["offset"] for hit in result["signatures"] if hit["kind"] == "zip"] == [
            len(bad), len(bad + entry + unsigned),
        ]
    path.write_bytes(entry + signed[:-1])
    result = triage.inspect_binary_headers(tmp_path, path.name, run_binwalk=False)
    assert not any(hit["kind"] == "zip" for hit in result["signatures"])


@pytest.mark.parametrize("zip64", [False, True])
@pytest.mark.parametrize("signed", [False, True])
def test_zip_checks_visible_descriptor_fields_even_when_the_rest_is_clipped(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, zip64: bool, signed: bool,
) -> None:
    payload = b"record with known CRC"
    size = len(payload)
    crc = zlib.crc32(payload)
    extra = struct.pack("<HHQQ", 1, 16, size, size) if zip64 else b""
    field = 0xFFFFFFFF if zip64 else size
    local = struct.pack(
        "<4s5H3I2H", b"PK\x03\x04", 45 if zip64 else 20, 8, 0, 0, 0, crc, field, field, 1, len(extra),
    )
    entry = local + b"x" + extra + payload
    signature = b"PK\x07\x08" if signed else b""
    descriptor = signature + struct.pack("<IQQ" if zip64 else "<III", crc, size, size)
    path = tmp_path / "clipped-descriptor.zip"
    path.write_bytes(entry + descriptor)
    for clip in (0, 1, 3, 4, len(descriptor) - 1, len(descriptor)):
        monkeypatch.setattr(triage, "MAX_INSPECT_SCAN_BYTES", len(entry) + clip)
        result = triage.inspect_binary_headers(tmp_path, path.name, run_binwalk=False)
        assert [h["offset"] for h in result["signatures"] if h["kind"] == "zip"] == [0]
    for offset in (len(signature), len(signature) + 4, len(descriptor) - 2):
        corrupt = descriptor[:offset] + bytes([descriptor[offset] ^ 0x80]) + descriptor[offset + 1:]
        path.write_bytes(entry + corrupt)
        monkeypatch.setattr(triage, "MAX_INSPECT_SCAN_BYTES", len(entry) + offset + 1)
        result = triage.inspect_binary_headers(tmp_path, path.name, run_binwalk=False)
        assert not any(h["kind"] == "zip" for h in result["signatures"])


@pytest.mark.parametrize("zip64", [False, True], ids=["classic", "zip64"])
@pytest.mark.parametrize("encryption", ["none", "traditional", "aes"])
def test_zip_stored_descriptor_uses_known_unpacked_size_when_packed_size_is_unset(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, zip64: bool, encryption: str,
) -> None:
    plain = b"known stored resource"
    aes = encryption == "aes"
    overhead = {"none": 0, "traditional": 12, "aes": 20}[encryption]
    extra = struct.pack("<HHQQ", 1, 16, len(plain), 0) if zip64 else b""
    if aes:
        extra += struct.pack("<3H2sBH", 0x9901, 7, 2, b"AE", 1, 0)
    crc = 0 if aes else zlib.crc32(plain)
    header = struct.pack(
        "<4s5H3I2H", b"PK\x03\x04", 51 if aes else 45 if zip64 else 20,
        8 | (encryption != "none"), 99 if aes else 0, 0, 0, crc,
        0xFFFFFFFF if zip64 else 0, 0xFFFFFFFF if zip64 else len(plain), 1, len(extra),
    )
    entry = header + b"x" + extra + bytes(overhead) + plain
    layout = "<IQQ" if zip64 else "<III"
    marker = b"PK\x07\x08"
    packed = len(plain) + overhead
    fields = struct.pack(layout, crc, packed, len(plain))
    bad_fields = struct.pack(layout, crc, packed + 1, len(plain))
    path = tmp_path / "stored.zip"
    for tail, clip, expected in (
        (fields, len(fields), [0]),
        (marker + fields, 1, [0]),
        (marker + fields, len(marker + fields), [0]),
        (marker + bad_fields, len(marker) + 5, []),
        (fields[:-1], len(fields) - 1, []),
    ):
        path.write_bytes(entry + tail)
        monkeypatch.setattr(triage, "MAX_INSPECT_SCAN_BYTES", len(entry) + clip)
        hits = triage.inspect_binary_headers(tmp_path, path.name, run_binwalk=False)["signatures"]
        assert [hit["offset"] for hit in hits if hit["kind"] == "zip"] == expected


def test_zip_checks_traditional_encryption_header_and_stored_size(tmp_path: Path) -> None:
    def entry(packed: int, unpacked: int) -> bytes:
        header = struct.pack("<4s5H3I2H", b"PK\x03\x04", 20, 1, 0, 0, 0, 0, packed, unpacked, 1, 0)
        return header + b"x" + bytes(packed)

    wrong = entry(0, 0) + entry(12, 4) + entry(15, 4)
    valid = entry(16, 4)
    path = tmp_path / "encrypted.zip"
    path.write_bytes(wrong + valid)
    hits = triage.inspect_binary_headers(tmp_path, path.name, run_binwalk=False)["signatures"]
    assert [hit["offset"] for hit in hits if hit["kind"] == "zip"] == [len(wrong)]


def test_zip_scan_stops_validating_candidates_on_cancellation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    output = io.BytesIO()
    with zipfile.ZipFile(output, "w") as archive:
        archive.writestr("one", b"one")
        archive.writestr("two", b"two")
    path = tmp_path / "cancelled.zip"
    path.write_bytes(output.getvalue())
    cancel = Event()
    validate = triage._zip_local_header
    offsets = []

    def stop_after_first(data, off, file_size, budgets):
        offsets.append(off)
        result = validate(data, off, file_size, budgets)
        cancel.set()
        return result

    monkeypatch.setattr(triage, "_zip_local_header", stop_after_first)
    with pytest.raises(WorkCancelled):
        triage.inspect_binary_headers(tmp_path, path.name, run_binwalk=False, cancel=cancel)
    assert offsets == [0]


def test_zip_reports_aes_entry_compression_and_requires_encryption_metadata(tmp_path: Path) -> None:
    def entry(extra: bytes, *, flags: int = 1, crc: int = 0, packed: int = 32) -> bytes:
        header = struct.pack("<4s5H3I2H", b"PK\x03\x04", 20, flags, 99, 0, 0, crc, packed, 4, 1, len(extra))
        return header + b"x" + extra + bytes(packed)

    aes = struct.pack("<3H2sBH", 0x9901, 7, 2, b"AE", 3, 0)
    invalid = b"".join((
        entry(b""),
        entry(aes, flags=0),
        entry(aes, crc=1),
        entry(aes, packed=20),
        entry(aes + aes),
        entry(struct.pack("<3H2sBH", 0x9901, 7, 2, b"AE", 3, 99)),
    ))
    valid = entry(aes)
    ae1 = entry(struct.pack("<3H2sBH", 0x9901, 7, 1, b"AE", 1, 8), crc=1)
    path = tmp_path / "encrypted.zip"
    path.write_bytes(invalid + valid + ae1)
    result = triage.inspect_binary_headers(tmp_path, path.name, run_binwalk=False)
    assert [(h["offset"], h["details"]) for h in result["signatures"] if h["kind"] == "zip"] == [
        (len(invalid), {"record": "local_file", "compression_method": 0, "zip64": False, "encryption": "aes"}),
        (len(invalid + valid), {"record": "local_file", "compression_method": 8, "zip64": False, "encryption": "aes"}),
    ]


def test_header_probe_recognizes_registered_zip_compression_and_ignores_reserved_method(tmp_path: Path) -> None:
    methods = [1, 2, 3, 4, 5, 6, 10, 17]
    entries = [struct.pack("<4s5H3I2H", b"PK\x03\x04", 25, 0, method, 0, 0, 0, 1, 1, 1, 0)
               + b"fx" for method in methods]
    path = tmp_path / "zip-methods.bin"
    path.write_bytes(b"".join(entries))
    result = triage.inspect_binary_headers(tmp_path, path.name, run_binwalk=False)
    assert [(hit["offset"], hit["details"]["compression_method"]) for hit in result["signatures"]
            if hit["kind"] == "zip"] == [(i * len(entries[0]), method) for i, method in enumerate(methods[:-1])]


def test_header_probe_requires_matching_pem_boundaries_and_base64(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    valid = b"-----BEGIN PUBLIC KEY-----\r\nYQ=\r\n=\r\n-----END PUBLIC KEY-----"
    another = b"-----BEGIN X9.42 DH PARAMETERS-----\rYWJj\r-----END X9.42 DH PARAMETERS-----\x00"
    empty_label = b"-----BEGIN -----\r\nYQ \v\f\r=\t=\n-----END -----"
    decoys = b"".join((
        b"-----BEGIN section-----\nnot base64!\n-----END section-----\n",
        valid.replace(b"END PUBLIC KEY", b"END PRIVATE KEY") + b"\n",
        valid.replace(b"YQ=", b"AA=B") + b"\n",
        valid.replace(b"YQ=", b"YR=") + b"\n",  # Nonzero unused bits with two padding digits.
        valid.replace(b"YQ=\r\n=", b"YWJ=") + b"\n",  # Nonzero unused bits with one.
        b"-" + valid + b"\n",
        valid.replace(b"YQ=\r\n=\r\n", b" \t\r\n") + b"\n",
        valid + b"! suffix\n",
        b"-----BEGIN CERTIFICATE-----\nAAAA\n",  # No closing boundary before the next resource.
    ))
    path = tmp_path / "pem.bin"
    path.write_bytes(decoys + valid + b"\n" + another + empty_label)
    for visible, offsets in (
        (len(valid), []),
        (len(valid) + 1, [len(decoys)]),
        (len(valid + another) + 1, [len(decoys), len(decoys + valid) + 1]),
        (len(valid + another + empty_label) + 1, [
            len(decoys), len(decoys + valid) + 1, len(decoys + valid + another) + 1,
        ]),
    ):
        monkeypatch.setattr(triage, "MAX_INSPECT_SCAN_BYTES", len(decoys) + visible)
        hits = triage.inspect_binary_headers(tmp_path, path.name, run_binwalk=False)["signatures"]
        assert [hit["offset"] for hit in hits if hit["kind"] == "pem"] == offsets
    assert [hit["details"]["label"] for hit in hits if hit["kind"] == "pem"] == [
        "PUBLIC KEY", "X9.42 DH PARAMETERS", "",
    ]


def test_unpack_uses_a_private_snapshot_of_the_hashed_artifact(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "image.bin"
    contents = b"original artifact contents"
    path.write_bytes(contents)

    def extract_snapshot(input_path: Path, dest: Path, **kwargs):
        path.write_bytes(b"replacement file")
        payload = input_path.read_bytes()
        output = dest / "unpacked.bin"
        output.write_bytes(payload)
        item = {
            "rel_path": output.name,
            "size_bytes": len(payload),
            "sha256": hashlib.sha256(payload).hexdigest(),
            "entropy": shannon_entropy(payload),
        }
        return [item], "", ""

    monkeypatch.setattr(triage, "run_binwalk_extract_sandboxed", extract_snapshot)
    report = triage.unpack_firmware_signatures(tmp_path, path.name)
    assert report["source_sha256"] == report["files"][0]["sha256"] == hashlib.sha256(contents).hexdigest()
    assert (tmp_path / report["files"][0]["rel_path"]).read_bytes() == contents


def test_unpack_rejects_replacement_between_snapshot_and_cache_creation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    from bench_analysis_mcp import workspace

    root, parked = tmp_path / "workspace", tmp_path / "parked"
    root.mkdir()
    (root / "image.bin").write_bytes(b"original")
    snapshot = workspace.snapshot_workspace_file

    def snapshot_then_replace(*args, **kwargs):
        result = snapshot(*args, **kwargs)
        root.rename(parked)
        root.mkdir()
        (root / "image.bin").write_bytes(b"replacement")
        return result

    def extract(snapshot_path, pending, **kwargs):
        payload = snapshot_path.read_bytes()
        (pending / "data.bin").write_bytes(payload)
        return [{
            "rel_path": "data.bin",
            "size_bytes": len(payload),
            "sha256": hashlib.sha256(payload).hexdigest(),
        }], "", ""

    monkeypatch.setattr(triage, "snapshot_workspace_file", snapshot_then_replace)
    monkeypatch.setattr(triage, "run_binwalk_extract_sandboxed", extract)

    with pytest.raises(WorkspaceViolation, match="workspace directory changed"):
        triage.unpack_firmware_signatures(root, "image.bin")

    assert (root / "image.bin").read_bytes() == b"replacement"
    assert not (root / "analysis_cache").exists()
    assert not (parked / "analysis_cache").exists()


@pytest.mark.parametrize("identical", [False, True])
def test_concurrent_unpack_preserves_generations_and_deduplicates_identical_output(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, identical: bool
) -> None:
    path = tmp_path / "image.bin"
    path.write_bytes(b"same source image")
    ready = Barrier(2)

    def extract(_snapshot: Path, dest: Path, *, max_extract_mb: int, cancel=None):
        payload = bytes([1 if identical else max_extract_mb])
        output = dest / "unpacked.bin"
        output.write_bytes(payload)
        ready.wait(timeout=3)
        item = {
            "rel_path": output.name,
            "size_bytes": len(payload),
            "sha256": hashlib.sha256(payload).hexdigest(),
            "entropy": shannon_entropy(payload),
        }
        return [item], "", ""

    monkeypatch.setattr(triage, "run_binwalk_extract_sandboxed", extract)
    with ThreadPoolExecutor(max_workers=2) as executor:
        futures = [
            executor.submit(triage.unpack_firmware_signatures, tmp_path, path.name, max_extract_mb=budget)
            for budget in (1, 2)
        ]
        first, second = (future.result() for future in futures)
    assert (first["extracted_dir"] == second["extracted_dir"]) is identical
    for report, payload in ((first, b"\x01"), (second, b"\x01" if identical else b"\x02")):
        item = report["files"][0]
        assert item["sha256"] == hashlib.sha256(payload).hexdigest()
        assert (tmp_path / item["rel_path"]).read_bytes() == payload


def test_unpack_does_not_replace_empty_directory_at_publication(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    from bench_analysis_mcp import workspace

    source = tmp_path / "image.bin"
    source.write_bytes(b"source")
    digest = hashlib.sha256(b"output")
    cache_root = tmp_path / "analysis_cache" / "extracted" / hashlib.sha256(b"source").hexdigest()
    generation = cache_root / hashlib.sha256(b"first.bin\0" + digest.digest()).hexdigest()
    prior_inode = None
    rename_noreplace = workspace._rename_noreplace

    def extract(_snapshot, pending, **kwargs):
        (pending / "first.bin").write_bytes(b"output")
        return [{"rel_path": "first.bin", "size_bytes": 6, "sha256": digest.hexdigest()}], "", ""

    def insert_then_rename(dir_fd, staged, final):
        nonlocal prior_inode
        os.mkdir(final, dir_fd=dir_fd)
        prior_inode = generation.stat()
        rename_noreplace(dir_fd, staged, final)

    monkeypatch.setattr(triage, "run_binwalk_extract_sandboxed", extract)
    monkeypatch.setattr(workspace, "_rename_noreplace", insert_then_rename)
    with pytest.raises(WorkspaceViolation, match="cached extraction file.*missing"):
        triage.unpack_firmware_signatures(tmp_path, source.name)

    assert prior_inode is not None and os.path.samestat(generation.stat(), prior_inode)
    assert not list(generation.iterdir())
    assert list(cache_root.iterdir()) == [generation]


@pytest.mark.parametrize("mutation", ["replace", "remove", "add"])
def test_unpack_rejects_a_changed_published_generation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, mutation: str
) -> None:
    source = tmp_path / "image.bin"
    source.write_bytes(b"same source image")
    payload = b"original"

    def extract(_snapshot: Path, dest: Path, **kwargs):
        (dest / "resource.bin").write_bytes(payload)
        return [{
            "rel_path": "resource.bin",
            "size_bytes": len(payload),
            "sha256": hashlib.sha256(payload).hexdigest(),
            "entropy": shannon_entropy(payload),
        }], "", ""

    monkeypatch.setattr(triage, "run_binwalk_extract_sandboxed", extract)
    report = triage.unpack_firmware_signatures(tmp_path, source.name)
    generation = tmp_path / report["extracted_dir"]
    changed = generation / "resource.bin"
    if mutation == "remove":
        changed.unlink()
    elif mutation == "replace":
        changed.write_bytes(b"changed!")
    else:
        (generation / "unexpected.bin").write_bytes(b"user data")
    with pytest.raises(WorkspaceViolation, match="cached extraction file"):
        triage.unpack_firmware_signatures(tmp_path, source.name)
    assert set(generation.parent.iterdir()) == {generation}
    if mutation == "remove":
        assert not changed.exists()
    elif mutation == "replace":
        assert changed.read_bytes() == b"changed!"
    else:
        assert (generation / "unexpected.bin").read_bytes() == b"user data"


@pytest.mark.parametrize("change", ["earlier_file", "new_entry", "generation"])
def test_unpack_rejects_generation_changed_during_cache_verification(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, change: str,
) -> None:
    source = tmp_path / "image.bin"
    source.write_bytes(b"source")
    outputs = {"a/first.bin": b"first", "b/second.bin": b"other"}

    def write_outputs(dest: Path) -> None:
        for name, payload in outputs.items():
            path = dest / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(payload)

    def extract(_snapshot: Path, dest: Path, **kwargs):
        write_outputs(dest)
        return [
            {"rel_path": name, "size_bytes": len(payload), "sha256": hashlib.sha256(payload).hexdigest()}
            for name, payload in outputs.items()
        ], "", ""

    monkeypatch.setattr(triage, "run_binwalk_extract_sandboxed", extract)
    report = triage.unpack_firmware_signatures(tmp_path, source.name)
    generation = tmp_path / report["extracted_dir"]
    parked = tmp_path / "previous-generation"
    checked = []
    hash_open_file = triage._hash_open_file

    def hash_and_change(fh, st, relative, **kwargs):
        digest = hash_open_file(fh, st, relative, **kwargs)
        checked.append(relative)
        if len(checked) == 2:
            if change == "earlier_file":
                (generation / checked[0]).write_bytes(b"stale")
            elif change == "new_entry":
                (generation / checked[0]).with_name("late.bin").write_bytes(b"user data")
            else:
                generation.rename(parked)
                write_outputs(generation)
        return digest

    monkeypatch.setattr(triage, "_hash_open_file", hash_and_change)
    with pytest.raises(WorkspaceViolation, match="cached extraction.*changed during verification"):
        triage.unpack_firmware_signatures(tmp_path, source.name)
    assert set(generation.parent.iterdir()) == {generation}
    if change == "earlier_file":
        assert (generation / checked[0]).read_bytes() == b"stale"
    elif change == "new_entry":
        assert (generation / checked[0]).with_name("late.bin").read_bytes() == b"user data"
    else:
        for name, payload in outputs.items():
            assert (parked / name).read_bytes() == (generation / name).read_bytes() == payload


@pytest.mark.parametrize("rebind", ["before_verification", "after_verification"])
def test_unpack_reuse_rejects_cache_rebinding_without_reading_other_generation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, rebind: str,
) -> None:
    source = tmp_path / "image.bin"
    source.write_bytes(b"source")
    payload = b"artifact"
    digest = hashlib.sha256(payload).hexdigest()

    def extract(_snapshot: Path, dest: Path, **kwargs):
        (dest / "resource.bin").write_bytes(payload)
        return [{"rel_path": "resource.bin", "size_bytes": len(payload), "sha256": digest}], "", ""

    monkeypatch.setattr(triage, "run_binwalk_extract_sandboxed", extract)
    report = triage.unpack_firmware_signatures(tmp_path, source.name)
    generation = tmp_path / report["extracted_dir"]
    cache = generation.parent
    retired = tmp_path / "retired"
    original = (generation / "resource.bin").stat()
    verify = triage._verify_reused_extraction
    hash_file = triage._hash_open_file
    hashed: list[os.stat_result] = []

    def observe_hash(fh, *args, **kwargs):
        hashed.append(os.fstat(fh.fileno()))
        return hash_file(fh, *args, **kwargs)

    def rebind_around_verification(*args, **kwargs):
        if rebind == "before_verification":
            cache.rename(retired)
            generation.mkdir(parents=True)
            (generation / "resource.bin").write_bytes(payload)
        verify(*args, **kwargs)
        if rebind == "after_verification":
            ancestor = cache.parent
            ancestor.rename(retired)
            ancestor.symlink_to(retired, target_is_directory=True)

    monkeypatch.setattr(triage, "_verify_reused_extraction", rebind_around_verification)
    monkeypatch.setattr(triage, "_hash_open_file", observe_hash)
    with pytest.raises(WorkspaceViolation, match="output cache directory changed"):
        triage.unpack_firmware_signatures(tmp_path, source.name)
    (observed,) = hashed
    assert os.path.samestat(observed, original)
    assert (generation / "resource.bin").read_bytes() == payload
    assert set(cache.iterdir()) == {generation}
    retired_cache = retired if rebind == "before_verification" else retired / cache.name
    assert list(retired_cache.iterdir()) == [retired_cache / generation.name]


@pytest.mark.parametrize("observed_size", [2, 6])
def test_unpack_refuses_to_snapshot_a_file_that_changed_size(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, observed_size: int
) -> None:
    from bench_analysis_mcp import workspace

    path = tmp_path / "image.bin"
    path.write_bytes(b"abcd")
    before = path.stat()
    path.write_bytes(b"A" * observed_size)
    with path.open("rb") as fh:
        monkeypatch.setattr(workspace, "open_workspace_ro", lambda *_: nullcontext((fh, before, path.name)))
        with pytest.raises(WorkspaceViolation, match="while being read"):
            triage.unpack_firmware_signatures(tmp_path, path.name)


def test_header_probe_counts_entropy_across_padded_and_mixed_blocks(tmp_path: Path) -> None:
    chunk = 64 * 1024
    path = tmp_path / "padded.bin"
    path.write_bytes(bytes(chunk) + b"\x00\xff" * chunk + b"\xff" * chunk)
    report = triage.inspect_binary_headers(tmp_path, path.name, run_binwalk=False)
    assert report["overall_entropy"] == 1.0


def test_header_probe_rejects_in_place_rewrite_with_restored_mtime(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "image.bin"
    path.write_bytes(b"old content")
    before = path.stat()

    def rewrite(*_args, **_kwargs) -> dict[str, str]:
        path.write_bytes(b"new content")
        os.utime(path, ns=(before.st_atime_ns, before.st_mtime_ns))
        return {"file": "replacement description"}

    monkeypatch.setattr(triage, "_header_tool_outputs", rewrite)
    with pytest.raises(WorkspaceViolation, match="image.bin.*changed while being read"):
        triage.inspect_binary_headers(tmp_path, path.name, run_binwalk=False)


@pytest.mark.skipif(not shutil.which("file"), reason="requires file(1)")
def test_header_probe_external_tool_reads_the_open_artifact(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    path = tmp_path / "image.bin"
    contents = gzip.compress(b"original image")
    path.write_bytes(contents)
    run_probes = triage._header_tool_outputs

    def rotate_then_probe(fd: int, *, is_elf: bool, run_binwalk: bool, cancel: Event | None) -> dict[str, str | None]:
        path.rename(path.with_suffix(".old"))
        path.write_text("replacement text\n")
        outputs = run_probes(fd, is_elf=is_elf, run_binwalk=run_binwalk, cancel=cancel)
        assert "gzip compressed data" in outputs["file"]
        return outputs

    monkeypatch.setattr(triage, "_header_tool_outputs", rotate_then_probe)
    with pytest.raises(WorkspaceViolation, match="image.bin.*changed while being read"):
        triage.inspect_binary_headers(tmp_path, path.name, run_binwalk=False)


@pytest.mark.parametrize("replace_root", [False, True], ids=["parent", "workspace-root"])
def test_header_inspection_rejects_replaced_path_ancestry(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, replace_root: bool,
) -> None:
    root = tmp_path / "workspace"
    path = root / "capture" / "image.bin"
    path.parent.mkdir(parents=True)
    path.write_bytes(b"original")

    def replace_directory(*_args, **_kwargs) -> dict[str, str]:
        directory = root if replace_root else path.parent
        directory.rename(tmp_path / "retired")
        path.parent.mkdir(parents=True)
        path.write_bytes(b"replacement")
        return {}

    monkeypatch.setattr(triage, "_header_tool_outputs", replace_directory)
    expected = "workspace directory changed" if replace_root else "changed while being read"
    with pytest.raises(WorkspaceViolation, match=expected):
        triage.inspect_binary_headers(root, "capture/image.bin", run_binwalk=False)


@pytest.mark.skipif(not shutil.which("file"), reason="requires file(1)")
def test_batch_file_magic_keeps_only_complete_classifications(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    plain = tmp_path / "plain"
    compressed = tmp_path / "compressed"
    plain.write_text("This is ordinary text.\n")
    compressed.write_bytes(gzip.compress(b"compressed payload"))
    file_bin = shutil.which("file")
    assert file_bin is not None

    text, gz = triage._batch_file_magic(file_bin, [plain, compressed])
    assert text and "ASCII text" in text
    assert gz and "gzip compressed data" in gz
    monkeypatch.setattr(triage, "_SUBPROC_OUTPUT_CAP", len(text.encode()) + 3)
    assert triage._batch_file_magic(file_bin, [plain, compressed]) == [text, None]


@pytest.mark.parametrize("stream", [1, 2])
def test_readonly_probe_caps_output_after_draining_both_pipes(stream: int) -> None:
    code = f"import os; os.write(2, b'e' * 262144); os.write({stream}, b'x' * 262144)"
    output = triage._run_readonly_tool([sys.executable, "-c", code], timeout_sec=2)
    assert output == ("x" if stream == 1 else "e") * 32768


def test_extract_strings_early_stop_pagination_across_encodings(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    ws.mkdir(mode=0o700)
    # Interleave 10 ASCII and 10 UTF-16LE strings inside one chunk
    chunks: list[bytes] = []
    for i in range(10):
        chunks.append(f"ASCII_ITEM_{i:02d}".encode("ascii") + b"\x00\x00")
        chunks.append(f"WIDE_ITEM_{i:02d}".encode("utf-16-le") + b"\x00\x00")
    (ws / "many.bin").write_bytes(b"".join(chunks))

    for enc, expected_total in (("ascii", 10), ("utf16le", 10), ("ascii_and_utf16le", 20)):
        full = triage.extract_binary_strings(ws, "many.bin", min_len=6, encoding=enc, limit=50)
        assert full["returned"] == expected_total
        assert full["has_more"] is False

        page1 = triage.extract_binary_strings(ws, "many.bin", min_len=6, encoding=enc, offset=0, limit=3)
        page2 = triage.extract_binary_strings(ws, "many.bin", min_len=6, encoding=enc, offset=3, limit=3)
        last = triage.extract_binary_strings(
            ws, "many.bin", min_len=6, encoding=enc, offset=expected_total - 2, limit=2
        )
        assert page1["has_more"] is True
        assert page2["has_more"] is True
        assert last["has_more"] is False
        assert page1["strings"] == full["strings"][0:3]
        assert page2["strings"] == full["strings"][3:6]
        assert last["strings"] == full["strings"][-2:]


def test_extract_strings_large_rodata_nul_terminated_strings_no_data_loss(tmp_path: Path) -> None:
    """Regression: >256 KiB NUL-terminated C-string tables must never trigger UTF-16LE carry overflow."""
    ws = tmp_path / "ws"
    ws.mkdir(mode=0o700)
    # 400 KiB of contiguous NUL-terminated ASCII C strings (like an ELF .rodata section)
    rodata = bytearray()
    rodata.extend(b"RODATA_HEAD_TOKEN_0001\x00")
    filler = b"GENERIC_C_STRING_ENTRY_123456\x00"
    while len(rodata) < 350 * 1024:
        rodata.extend(filler)
    tail_off = len(rodata)
    rodata.extend(b"RODATA_TAIL_SECRET_9999\x00")
    (ws / "rodata.bin").write_bytes(bytes(rodata))

    res = triage.extract_binary_strings(
        ws,
        "rodata.bin",
        min_len=8,
        encoding="ascii_and_utf16le",
        filter_substring="rodata_tail_secret",
    )
    assert res["returned"] == 1
    assert res["strings"][0]["text"] == "RODATA_TAIL_SECRET_9999"
    assert res["strings"][0]["offset"] == tail_off


@pytest.mark.parametrize("wide_shift", [0, 1])
def test_extract_strings_multichunk_runs_keep_their_full_length(tmp_path: Path, wide_shift: int) -> None:
    size = 256 * 1024
    ascii_run = b"A" * (size - 4) + b"CROSSING" + b"B" * size + b"ASCII_END"
    wide_run = "W" * (size // 2 - 2) + "CROSSING" + "X" * (size // 2) + "WIDE_END"
    wide_off = size * 3 + wide_shift
    data = ascii_run.ljust(wide_off, b"\xff") + wide_run.encode("utf-16-le")
    (tmp_path / "long.bin").write_bytes(data)

    cross = triage.extract_binary_strings(tmp_path, "long.bin", filter_substring="crossing")
    assert [(s["offset"], s["length"], s["text"]) for s in cross["strings"]] == [
        (0, len(ascii_run), "A" * 256),
        (wide_off, len(wide_run), "W" * 256),
    ]
    tail = triage.extract_binary_strings(tmp_path, "long.bin", filter_substring="wide_end")
    assert tail["strings"] == cross["strings"][1:]
    page = triage.extract_binary_strings(tmp_path, "long.bin", offset=1, limit=1)
    assert page["strings"] == cross["strings"][1:]
    assert page["has_more"] is False


@pytest.mark.parametrize("encoding,codec", [("ascii", "ascii"), ("utf16le", "utf-16-le")])
def test_extract_strings_only_counts_maximal_runs_above_threshold(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, encoding: str, codec: str
) -> None:
    monkeypatch.setattr(triage, "_STRINGS_CHUNK_BYTES", 257)
    short = ("A" * 127).encode(codec) + b"\xff"
    target = ("B" * 128).encode(codec)
    path = tmp_path / "threshold.bin"
    path.write_bytes(short * 31 + target + b"\xff" + short)
    page = triage.extract_binary_strings(tmp_path, path.name, min_len=128, encoding=encoding, limit=1)
    assert [(hit["offset"], hit["length"], hit["text"]) for hit in page["strings"]] == [
        (len(short) * 31, 128, "B" * 128)
    ]
    assert page["has_more"] is False


def test_extract_strings_accepts_maximum_filter_across_chunks(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(triage, "_STRINGS_CHUNK_BYTES", 137)
    path = tmp_path / "long-filter.bin"
    needle = "A" * 4095 + "B"
    path.write_bytes(b"\x00" + needle.encode("ascii") + b"\x00")
    result = triage.extract_binary_strings(tmp_path, path.name, filter_substring=needle.lower())
    assert [(hit["offset"], hit["length"]) for hit in result["strings"]] == [(1, len(needle))]
    with pytest.raises(ToolInputError, match="exceeds 4096 characters"):
        triage.extract_binary_strings(tmp_path, path.name, filter_substring=needle + "B")


def test_extract_strings_rejects_shortened_file(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    path = tmp_path / "image.bin"
    path.write_bytes(b"FIRST_TOKEN\x00SECOND_TOKEN")
    before = path.stat()
    path.write_bytes(b"FIRST_TOKEN")
    with path.open("rb") as fh:
        monkeypatch.setattr(triage, "open_workspace_ro", lambda *_: nullcontext((fh, before, path.name)))
        with pytest.raises(WorkspaceViolation, match="image.bin.*changed while being read"):
            triage.extract_binary_strings(tmp_path, path.name)


@pytest.mark.parametrize("chunk_size", range(1, 13))
def test_extract_strings_overlap_order_independent_of_chunking(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, chunk_size: int
) -> None:
    monkeypatch.setattr(triage, "_STRINGS_CHUNK_BYTES", chunk_size)
    wide = "MixedCaseMarker"
    data = b"HEAD!\x00" + wide.encode("utf-16-le") + b"TAIL\xffOTHER"
    (tmp_path / "overlap.bin").write_bytes(data)

    kwargs = {"min_len": 3}
    rows = triage.extract_binary_strings(tmp_path, "overlap.bin", **kwargs)["strings"]
    tail = len(data) - len(b"TAIL\xffOTHER")
    assert [(r["offset"], r["encoding"], r["text"]) for r in rows] == [
        (0, "ascii", "HEAD!"),
        (4, "utf16le", "!" + wide),
        (tail, "ascii", "TAIL"),
        (tail + 5, "ascii", "OTHER"),
    ]
    result = triage.extract_binary_strings(tmp_path, "overlap.bin", filter_substring=wide.lower(), **kwargs)
    assert result["strings"] == rows[1:2]
    result = triage.extract_binary_strings(tmp_path, "overlap.bin", filter_substring="tailother", **kwargs)
    assert result["strings"] == []


@pytest.mark.parametrize("chunk_size", [11, 256 * 1024])
def test_extract_strings_returns_each_maximal_filtered_run_once(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, chunk_size: int
) -> None:
    monkeypatch.setattr(triage, "_STRINGS_CHUNK_BYTES", chunk_size)
    short = b"hit\xff"
    start = b"aa HIT hit Hit zz"
    wide = "WIDE hit Hit HIThIT END"
    end = b"x-Hit-Hit!"
    gap = b"\x80" * 4300
    wide_off = len(short + start) + 1
    end_off = wide_off + len(wide) * 2 + len(gap)
    data = short + start + b"\x80" + wide.encode("utf-16-le") + gap + end
    path = tmp_path / "filtered.bin"
    path.write_bytes(data)

    kwargs = {"min_len": 8, "filter_substring": "HiT"}
    result = triage.extract_binary_strings(tmp_path, path.name, **kwargs)
    assert [(hit["offset"], hit["encoding"], hit["text"]) for hit in result["strings"]] == [
        (len(short), "ascii", start.decode()),
        (wide_off, "utf16le", wide),
        (end_off, "ascii", end.decode()),
    ]
    page = triage.extract_binary_strings(tmp_path, path.name, offset=1, limit=1, **kwargs)
    assert page["strings"] == result["strings"][1:2]
    assert page["has_more"] is True


@pytest.mark.parametrize(("encoding", "width"), [("ascii", 1), ("utf16le", 2)])
def test_extract_strings_pages_at_maximal_run_capacity(tmp_path: Path, encoding: str, width: int) -> None:
    record = b"abc" if width == 1 else "abc".encode("utf-16-le")
    path = tmp_path / "packed.bin"
    path.write_bytes(b"\xff".join((record,) * 3))
    args = {"encoding": encoding, "min_len": 3, "filter_substring": "BC"}
    last = triage.extract_binary_strings(tmp_path, path.name, offset=2, limit=1, **args)
    assert [hit["offset"] for hit in last["strings"]] == [2 * (len(record) + 1)]
    assert not last["has_more"]
    past_end = triage.extract_binary_strings(tmp_path, path.name, offset=3, limit=1, **args)
    assert past_end["strings"] == []
    assert not past_end["has_more"]


@pytest.mark.parametrize("bad_filter", [False, b"abc"])
def test_extract_strings_rejects_nontext_literal_filters(tmp_path: Path, bad_filter: bool | bytes) -> None:
    path = tmp_path / "strings.bin"
    path.write_bytes(b"candidate string")
    with pytest.raises(ToolInputError, match="filter_substring must be a string or null"):
        triage.extract_binary_strings(tmp_path, path.name, filter_substring=bad_filter)


def test_zip64_streamed_local_header_allows_zero_byte_extra_field() -> None:
    # Both sizes are deferred to the ZIP64 data descriptor.
    name = b"firmware.bin"
    extra = struct.pack("<HH", 0x0001, 0)
    header = (
        b"PK\x03\x04"
        + struct.pack("<HHHHHIIIHH", 45, 0x0008, 8, 0, 0, 0, 0, 0, len(name), len(extra))
        + name
        + extra
    )
    payload = header + b"\x03\x00" + b"PK\x07\x08" + struct.pack("<IQQ", 0, 2, 0)
    hits = list(triage._zip_records(payload, len(payload), cancel=None))
    assert len(hits) == 1
    assert hits[0][0] == 0
    assert hits[0][1]["zip64"] is True


def test_fat32_directory_ignores_reserved_high_bits_in_lfn_attribute() -> None:
    # LFN entry with reserved bit 6 set (0x4F) must still be skipped per ATTR_LONG_NAME_MASK=0x3F.
    geo = triage._Fat32Geometry(
        sector=512, cluster=512, reserved=32, copies=2, fat_sectors=512, active=None,
        media=0xF8, hidden=0, size=66000 * 512, clusters=65536, root=2, info=1, backup=6,
    )
    lfn_entry = bytearray(32)
    lfn_entry[0] = 0x41
    lfn_entry[11] = 0x4F  # 0x0F | 0x40 (reserved bit)
    lfn_entry[26:32] = b"\xff\xff\xff\xff\xff\xff"  # would fail short-entry validation if not skipped
    end_entry = bytes(32)
    cluster_data = bytes(lfn_entry) + end_entry + bytes(512 - 64)
    chain = triage._Fat32Chain(status=0x0FFFFFFF, clusters=[2], tail=triage._FAT32_EOC)
    res = triage._fat32_directory(lambda _at, n: cluster_data[:n], 0, geo, chain, [64, 512])
    assert res == (True, 2, None)


def test_ntfs_root_accepts_non_512_aligned_trailing_bytes(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # A >32 MiB file starting with a valid NTFS primary boot sector followed by trailing
    # unaligned bytes must still be recognized via _ntfs_root (only backup-at-EOF needs 512-alignment).
    seen_calls: list[int] = []

    def fake_boot(data: bytes, offset: int):
        seen_calls.append(offset)
        return None

    monkeypatch.setattr(triage, "_ntfs_boot", fake_boot)
    f = tmp_path / "img.bin"
    f.write_bytes(b"\x00" * 16385)  # 16385 % 512 != 0
    with f.open("rb") as fh:
        assert triage._ntfs_root(fh.fileno(), b"\x00" * 4096, 16385, "img.bin") is None
    # Primary boot at offset 0 was checked, while backup-at-EOF was skipped due to misalignment.
    assert seen_calls == [0]


def test_workspace_snapshot_sanitizes_dot_prefixed_filename_and_utf8_paging(tmp_path: Path) -> None:
    from bench_analysis_mcp import workspace

    dot_file = tmp_path / ".hidden.bin"
    dot_file.write_bytes(b"hello")
    stage_dir = tmp_path / "stage"
    stage_dir.mkdir()
    snap_path, fp = workspace.snapshot_workspace_file(tmp_path, ".hidden.bin", stage_dir)
    assert not snap_path.name.startswith(".")
    assert fp.rel_path == ".hidden.bin"

    # Multibyte UTF-8 text paging must not split a 3-byte char into U+FFFD.
    utf8_file = tmp_path / "log.txt"
    utf8_file.write_bytes("ab€cd".encode())  # a(1) b(1) €(3) c(1) d(1) = 7 bytes
    page1 = workspace.read_workspace_text(tmp_path, "log.txt", offset=0, max_bytes=4)
    assert page1["text"] == "ab"
    assert page1["length"] == 2
    assert page1["next_offset"] == 2
    assert "\ufffd" not in page1["text"]
    page2 = workspace.read_workspace_text(
        tmp_path, "log.txt", offset=page1["next_offset"], max_bytes=4, revision=page1["revision"],
    )
    assert page2["text"] == "€c"
    assert "\ufffd" not in page2["text"]


@pytest.mark.parametrize("max_bytes", [1, 2, 3, 4, 5, 7, 12])
@pytest.mark.parametrize("offset", [0, 2])
def test_workspace_text_page_join_matches_single_decode(tmp_path: Path, max_bytes: int, offset: int) -> None:
    from bench_analysis_mcp import workspace

    content = (
        "A¢€😀Z".encode() + b"\xf0\x9f\x98!\xe2\x82?\xc2!|\xc0\x80\xf4\x90\x80\x80\xed\xa0\x80"
        + "€😀".encode() + b"\xf0\x9f\x98"
    )
    (tmp_path / "log.txt").write_bytes(content)
    expected = content[offset:].decode("utf-8", errors="replace")
    pages = []
    revision = None
    while offset < len(content):
        page = workspace.read_workspace_text(tmp_path, "log.txt", offset=offset, max_bytes=max_bytes, revision=revision)
        revision = page["revision"]
        assert 1 <= page["length"] <= max(max_bytes, 4)
        assert page["offset"] == offset and page["total_size"] == len(content)
        offset += page["length"]
        assert page["next_offset"] == offset
        assert page["has_more"] == (offset < len(content))
        pages.append(page["text"])
    assert offset == len(content)
    assert "".join(pages) == expected


def test_workspace_text_page_stays_under_hard_limit_at_four_byte_boundary(tmp_path: Path) -> None:
    from bench_analysis_mcp import workspace

    budget = workspace.MAX_TEXT_SLICE_BYTES
    text = "A" * (budget - 3) + "😀!"
    (tmp_path / "log.txt").write_text(text, encoding="utf-8")
    first = workspace.read_workspace_text(tmp_path, "log.txt", max_bytes=budget)
    assert first["text"] == text[:-2]
    assert first["next_offset"] == budget - 3
    final = workspace.read_workspace_text(
        tmp_path, "log.txt", offset=first["next_offset"], max_bytes=budget, revision=first["revision"],
    )
    assert final["text"] == "😀!" and final["length"] == 5 and not final["has_more"]
    empty = workspace.read_workspace_text(tmp_path, "log.txt", offset=10**20, revision=first["revision"])
    assert empty["text"] == "" and empty["length"] == 0 and empty["next_offset"] == 10**20 and not empty["has_more"]


@pytest.mark.parametrize("change", ["append", "rewrite", "replace-parent"])
def test_workspace_text_revision_rejects_changed_file_between_pages(tmp_path: Path, change: str) -> None:
    from bench_analysis_mcp import workspace

    logs = tmp_path / "logs"
    logs.mkdir()
    path = logs / "uart.txt"
    path.write_bytes(b"abcdef")
    os.utime(path, ns=(1_000_000_000, 1_000_000_000))
    first = workspace.read_workspace_text(tmp_path, "logs/uart.txt", max_bytes=3)
    if change == "append":
        with path.open("ab") as handle:
            handle.write(b"ghi")
    elif change == "rewrite":
        path.write_bytes(b"abcNEW")
        os.utime(path, ns=(2_000_000_000, 2_000_000_000))
    else:
        logs.rename(tmp_path / "previous")
        logs.mkdir()
        path.write_bytes(b"abcNEW")
        os.utime(path, ns=(1_000_000_000, 1_000_000_000))

    with pytest.raises(WorkspaceViolation, match="changed between text pages"):
        workspace.read_workspace_text(
            tmp_path, "logs/uart.txt", offset=first["next_offset"], revision=first["revision"],
        )
    restarted = workspace.read_workspace_text(tmp_path, "logs/uart.txt", offset=first["next_offset"])
    assert restarted["text"] == ("defghi" if change == "append" else "NEW")
    assert restarted["revision"] != first["revision"]


def test_workspace_text_rejects_mutation_during_character_completion(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    from bench_analysis_mcp import workspace

    path = tmp_path / "log.txt"
    path.write_text("😀!", encoding="utf-8")
    read = workspace._pread_exact

    def change_on_completion(fd, count, offset, label):
        if count == 4:
            path.write_bytes(b"NEW!")
        return read(fd, count, offset, label)

    monkeypatch.setattr(workspace, "_pread_exact", change_on_completion)
    with pytest.raises(WorkspaceViolation, match="changed while being read"):
        workspace.read_workspace_text(tmp_path, path.name, max_bytes=1)


def test_triage_adversarial_work_budgets_stay_fast() -> None:
    import time

    # Adversarial repeated fake signatures for deflate, bzip2, lzma, ubifs, cpio, qcow2, vmdk.
    payload = (
        (b"\x78\x9c\x03\x00" * 20_000)
        + (b"BZh91AY&SY" + b"\x00" * 20) * 2_000
        + (b"\x5d\x00\x00\x80\x00" + b"\xff" * 8 + b"\x00\x01\x02\x03\x04\x05") * 2_000
        + (b"QFI\xfb\x00\x00\x00\x03" + b"\x00" * 104) * 2_000
        + (b"KDMV\x01\x00\x00\x00" + b"\x00" * 504) * 500
    )
    t0 = time.monotonic()
    counts = triage.byte_histogram(payload)
    triage._binary_signatures(payload, None, len(payload), counts, None, None, None, b"", None, None, None)
    elapsed = time.monotonic() - t0
    assert elapsed < 3.0, f"adversarial signature scan took too long: {elapsed:.2f}s"
