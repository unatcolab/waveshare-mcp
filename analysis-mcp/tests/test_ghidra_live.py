from __future__ import annotations

import asyncio
import hashlib
import os
import shutil
import subprocess
import sys
from pathlib import Path
from threading import Event

import pytest

from bench_analysis_mcp import ghidra_client
from bench_analysis_mcp.errors import GhidraError, GhidraUnavailableError, ToolInputError
from bench_analysis_mcp.ghidra_client import GhidraWorkerClient, discover_ghidra_dir
from bench_analysis_mcp.ghidra_protocol import MAX_RESPONSE_BYTES

SAMPLE_C = r"""
#include <stdint.h>
#include <stdio.h>

#define PREFIX "BENCH_SECRET_TAG_9001"
#define PAD "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"
static const char TAG[] = PREFIX "\0BENCH_ADJACENT_TAG";
static const char LONG_TAG[] = PAD PAD PAD PAD PAD PAD PAD PAD PAD PAD "TAIL_BEYOND_PREVIEW";
static const char EXACT_CAP_TAG[] = "BENCH_EXACT_CAP_TAG";
static const char CROSS_CAP_TAG[] = "BENCH_CROSS_CAP_TAG";

__attribute__((noinline))
uint32_t xor_checksum(const uint8_t *buf, size_t len, uint8_t key) {
    uint32_t acc = 0;
    for (size_t i = 0; i < len; i++) {
        acc += (uint32_t)(buf[i] ^ key);
    }
    return acc;
}

int main(int argc, char **argv) {
    uint8_t key = (argc > 1) ? (uint8_t)argv[1][0] : 0x5Au;
    uint32_t val = xor_checksum((const uint8_t *)TAG, sizeof(PREFIX) - 1, key);
    printf("TAG=%s SFX=%s NEXT=%s LONG=%s CHK=%u\n", TAG, TAG + 6, TAG + sizeof(PREFIX), LONG_TAG, val);
    printf("EXACT=%s CROSS=%s SUFFIX=%s\n", EXACT_CAP_TAG, CROSS_CAP_TAG, CROSS_CAP_TAG + 6);
    return (int)(val & 0xFFu);
}
"""


@pytest.mark.asyncio
async def test_live_pyghidra_full_re_workflow_and_persistence(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    try:
        ghidra_dir = discover_ghidra_dir()
    except Exception:
        pytest.skip("Ghidra not installed at /opt/ghidra or GHIDRA_INSTALL_DIR")

    gcc = shutil.which("gcc")
    if not gcc:
        pytest.skip("gcc not installed for compiling test ELF")

    ws = tmp_path / "ws"
    ws.mkdir(mode=0o700)
    src = tmp_path / "sample.c"
    users = [
        *(f"const char *suffix_{i}(void) {{ return LONG_TAG + 320; }}" for i in range(21)),
        *(f"const char *exact_{i}(void) {{ return EXACT_CAP_TAG; }}" for i in range(19)),
        *(f"const char *cross_{i}(void) {{ return CROSS_CAP_TAG; }}" for i in range(19)),
    ]
    src.write_text("\n".join([SAMPLE_C, *users, ""]), encoding="utf-8")
    elf_path = ws / "sample_elf"
    subprocess.run([gcc, "-O1", "-o", str(elf_path), str(src)], check=True)
    elf_bytes = elf_path.read_bytes()
    stage = ghidra_client.snapshot_workspace_file
    snapshots: list[Path] = []

    def stage_then_replace(*args, **kwargs):
        snapshot, source = stage(*args, **kwargs)
        snapshots.append(snapshot)
        elf_path.write_bytes(b"replacement at the original path")
        return snapshot, source

    monkeypatch.setattr(ghidra_client, "snapshot_workspace_file", stage_then_replace)
    monkeypatch.setenv("BENCH_GHIDRA_MAX_PROGRAMS", "1")

    client = GhidraWorkerClient(workspace=ws, ghidra_dir=ghidra_dir, idle_timeout_sec=120.0)
    try:
        # 1. Search SLEIGH languages
        langs = await client.list_languages("cortex", limit=10)
        assert langs["total_matched"] > 0
        assert any("ARM" in item["language_id"] for item in langs["languages"])

        # 2. Open and auto-analyze compiled ELF
        opened = await client.open_binary("sample_elf")
        program_id = opened["program_id"]
        assert opened["cached"] is False
        assert opened["function_count"] > 0
        assert len(opened["memory_blocks"]) > 0
        assert "x86" in opened["language_id"]
        elf_path.write_bytes(elf_bytes)
        await client.annotate_function(program_id, "xor_checksum", comment="discard on successful rebuild")

        # Disk staging must not block the warm worker, and its temporary
        # directory must stay alive until the copy thread leaves it.
        loop = asyncio.get_running_loop()
        started = asyncio.Event()
        release = Event()
        cancelled_dirs: list[Path] = []

        def paused_stage(workspace, path, directory):
            cancelled_dirs.append(directory)
            loop.call_soon_threadsafe(started.set)
            assert release.wait(6)
            return stage(workspace, path, directory)

        with monkeypatch.context() as paused:
            paused.setattr(ghidra_client, "snapshot_workspace_file", paused_stage)
            request = asyncio.create_task(client.open_binary("sample_elf", force_reanalyze=True))
            try:
                async with asyncio.timeout(5):
                    await started.wait()
                    assert (await client.list_functions(program_id, limit=1))["functions"]
                    request.cancel()
                    with pytest.raises(asyncio.CancelledError):
                        await request
                    directory, = cancelled_dirs
                    assert directory.is_dir()
                    release.set()
                    while directory.exists():
                        await asyncio.sleep(0.01)
            finally:
                release.set()
                if not request.done():
                    request.cancel()
                await asyncio.gather(request, return_exceptions=True)

        forced = await client.open_binary("sample_elf", force_reanalyze=True)
        assert forced["program_id"] == program_id
        assert forced["cached"] is False
        assert len(snapshots) == 2 and all(not snapshot.exists() for snapshot in snapshots)
        elf_path.write_bytes(elf_bytes)

        # 3. List functions and locate main + xor_checksum
        funcs = await client.list_functions(program_id, name_filter="xor_checksum", sort_by="size")
        assert any(f["name"] == "xor_checksum" for f in funcs["functions"])
        all_functions = (await client.list_functions(program_id, limit=500))["functions"]
        assert len(all_functions) == forced["function_count"]
        for name_filter in (None, "suffix_", "xor_checksum"):
            matches = [row for row in all_functions if name_filter is None or name_filter in row["name"]]
            for sort, field in (("address", None), ("size", "size"), ("xrefs", "incoming_xref_count")):
                expected = matches if field is None else sorted(matches, key=lambda row: -row[field])
                offsets = (1, len(expected) // 2, max(0, len(expected) - 3), len(expected) - 1, len(expected))
                for offset in sorted(set(offsets)):
                    page = await client.list_functions(
                        program_id, name_filter=name_filter, offset=offset, limit=2, sort_by=sort
                    )
                    assert page["functions"] == expected[offset:offset + 2]
                    assert page["total_matched"] == len(expected)
        past_end = await client.list_functions(program_id, name_filter="xor_checksum", offset=10**30, sort_by="xrefs")
        assert past_end["total_matched"] == 1
        assert past_end["functions"] == []
        with pytest.raises(ToolInputError, match="invalid function sort"):
            await client.list_functions(program_id, sort_by="unsupported")

        # 4. Check xrefs to xor_checksum (called by main)
        xrefs = await client.get_xrefs(program_id, "xor_checksum", direction="to")
        assert any(r["from_function"] == "main" for r in xrefs["refs_to"])
        assert not xrefs["refs_to_truncated"]
        xor_checksum = next(row for row in funcs["functions"] if row["name"] == "xor_checksum")
        assert xor_checksum["incoming_xref_count"] == len(xrefs["refs_to"])
        with pytest.raises(ToolInputError, match="invalid reference direction"):
            await client.get_xrefs(program_id, "xor_checksum", direction="unsupported")

        # 5. Check string xrefs for BENCH_SECRET_TAG_9001
        str_xrefs = await client.get_strings_xrefs(program_id, filter_substring="bench_secret_tag_9001")
        tag, = str_xrefs["strings"]
        assert tag["text"] == "BENCH_SECRET_TAG_9001"
        assert tag["length_bytes"] == len(tag["text"]) + 1
        assert not tag["text_truncated"]
        start = int(tag["address"], 16)
        assert not tag["xrefs_truncated"]

        adjacent = await client.get_strings_xrefs(program_id, filter_substring="BENCH_ADJACENT_TAG")
        following, = adjacent["strings"]
        assert int(following["address"], 16) == start + tag["length_bytes"]
        assert following["xrefs"] and not following["xrefs_truncated"]
        assert all(ref["offset_bytes"] == 0 for ref in following["xrefs"])

        long_result = await client.get_strings_xrefs(program_id, filter_substring="tail_beyond_preview")
        long_tag, = long_result["strings"]
        assert long_tag["text"] == "x" * 256 and long_tag["text_truncated"]
        assert long_tag["length_bytes"] == 320 + len("TAIL_BEYOND_PREVIEW") + 1
        assert long_tag["xrefs_truncated"]
        for row, offcut in ((tag, 6), (long_tag, 320)):
            expected = []
            for offset in (0, offcut):
                address = hex(int(row["address"], 16) + offset)
                at_offset = await client.get_xrefs(program_id, address, direction="to")
                assert at_offset["refs_to"] and not at_offset["refs_to_truncated"]
                expected.extend(
                    (ref["from_address"], ref["to_address"], offset) for ref in at_offset["refs_to"]
                )
            actual = [(ref["from_address"], ref["to_address"], ref["offset_bytes"]) for ref in row["xrefs"]]
            assert actual == expected[:20]
        for marker, truncated in (("BENCH_EXACT_CAP_TAG", False), ("BENCH_CROSS_CAP_TAG", True)):
            row, = (await client.get_strings_xrefs(program_id, filter_substring=marker))["strings"]
            at_start = (await client.get_xrefs(program_id, row["address"], direction="to"))["refs_to"]
            assert len(at_start) == 20
            assert row["xrefs_truncated"] is truncated
            assert [(ref["from_address"], ref["function"], ref["offset_bytes"]) for ref in row["xrefs"]] == [
                (ref["from_address"], ref["from_function"], 0) for ref in at_start
            ]
            if truncated:
                offcut = await client.get_xrefs(program_id, hex(int(row["address"], 16) + 6), direction="to")
                assert [ref["from_function"] for ref in offcut["refs_to"]] == ["main"]
        for invalid_filter in (False, 7):
            with pytest.raises(ToolInputError, match="filter_substring must be a string or null"):
                await client.get_strings_xrefs(program_id, filter_substring=invalid_filter)
        for invalid_limit in (False, "2", 0, 501):
            with pytest.raises(ToolInputError, match="limit must be an integer in 1..500"):
                await client.get_strings_xrefs(program_id, limit=invalid_limit)
        source = next(ref["from_address"] for ref in tag["xrefs"] if ref["function"] == "main")
        spaced = await client.get_strings_xrefs(program_id, filter_substring=" BENCH_SECRET_TAG_9001 ")
        assert spaced["strings"] == []
        whole = await client.get_xrefs(program_id, "main", direction="from")
        assert any(ref["from_address"] != source for ref in whole["refs_from"])
        first_ref = await client.get_xrefs(program_id, "main", direction="from", limit=1)
        assert first_ref["refs_from"] == whole["refs_from"][:1]
        assert first_ref["refs_from_truncated"]
        for target in (source, source.removeprefix("0x"), f"ram:{source.removeprefix('0x')}"):
            exact = await client.get_xrefs(program_id, target, direction="from")
            assert exact["resolved_address"] == source
            assert exact["resolved_function"] == "main"
            assert exact["refs_from"]
            assert all(ref["from_address"] == source for ref in exact["refs_from"])

        with pytest.raises(ToolInputError, match="invalid address"):
            await client.get_xrefs(program_id, "0xNOT_HEX")
        external = await client.get_xrefs(program_id, "EXTERNAL:00000001", direction="to")
        roundtrip = await client.get_xrefs(program_id, external["resolved_address"], direction="to")
        assert external["resolved_address"].startswith("EXTERNAL:")
        assert roundtrip["resolved_address"] == external["resolved_address"]
        main = next(row for row in all_functions if row["name"] == "main")
        high = await client.get_xrefs(program_id, "ram:0xffffffffffffffff", direction="to")
        assert high["resolved_address"] == "0xffffffffffffffff"
        global_main = await client.get_xrefs(program_id, "Global::main", direction="to")
        assert global_main["resolved_address"] == main["address"]
        with pytest.raises(ToolInputError, match="require an instruction address"):
            await client.get_xrefs(program_id, "register:0")

        # 6. Decompile xor_checksum and main
        dec_xor = await client.decompile_function(program_id, "xor_checksum")
        assert "^" in dec_xor["c_code"]
        assert dec_xor["name"] == "xor_checksum"
        assert dec_xor["comment"] is None

        dec_main = await client.decompile_function(program_id, "main")
        assert "xor_checksum" in dec_main["c_code"]
        assert {"name": "xor_checksum", "address": dec_xor["address"]} in dec_main["called_functions"]
        assert not dec_main["called_functions_truncated"]

        # 7. Disassemble xor_checksum
        dis = await client.disassemble_function(program_id, "xor_checksum", max_instructions=50)
        assert dis["instruction_count"] > 0
        assert any("XOR" in insn["text"].upper() for insn in dis["instructions"])

        # 8. Annotate (rename + comment) and persist to disk cache
        ann = await client.annotate_function(
            program_id,
            "xor_checksum",
            new_name="decode_firmware_xor",
            comment="Recovered XOR checksum helper",
        )
        assert ann["saved"] is True
        assert ann["name"] == "decode_firmware_xor"

        reopened = await client.open_binary("sample_elf")
        assert reopened["program_id"] == program_id
        assert reopened["cached"] is True
        assert len(snapshots) == 2

        # Another worker must not replace the selected slot while it is open.
        monkeypatch.setattr(ghidra_client, "snapshot_workspace_file", stage)
        contender = GhidraWorkerClient(workspace=ws, ghidra_dir=ghidra_dir)
        try:
            with pytest.raises(GhidraError, match="open in another worker"):
                await contender.open_binary("sample_elf", force_reanalyze=True)
        finally:
            await contender.shutdown()

        def stage_then_remove(*args, **kwargs):
            snapshot, source = stage(*args, **kwargs)
            snapshot.unlink()
            return snapshot, source

        monkeypatch.setattr(ghidra_client, "snapshot_workspace_file", stage_then_remove)
        with pytest.raises(GhidraError):
            await client.open_binary("sample_elf", force_reanalyze=True)
        retained = await client.decompile_function(program_id, "decode_firmware_xor")
        assert retained["comment"] == "Recovered XOR checksum helper"

        # A failed rebase evicts the open program at this capacity. Retrying the
        # same bad open must report the rebase error, not a leaked project lock.
        monkeypatch.setattr(ghidra_client, "snapshot_workspace_file", stage)
        failures = []
        for _ in range(2):
            with pytest.raises(GhidraError) as failure:
                await client.open_binary("sample_elf", base_address="0xfffffffffffffff0")
            failures.append(failure.value.message)
        assert "AddressOverflowException" in failures[0]
        assert failures[0] == failures[1]

        recovered = await client.decompile_function(program_id, "main")
        assert "decode_firmware_xor" in recovered["c_code"]

        # Leave a partial inactive slot and kill the process without closing
        # the live Java project; the next worker must recover the saved image.
        source_hash, options_hash = program_id.split("_", 1)
        interrupted = ws / "analysis_cache" / "ghidra" / source_hash / options_hash / "alternate"
        interrupted.mkdir()
        (interrupted / "proj.gpr").touch()
        async with client._lock:
            await client._kill_locked()
    finally:
        await client.shutdown()

    assert client.running is False

    # Program-ID recovery does not require the original firmware.
    elf_path.rename(tmp_path / "relocated_elf")
    client2 = GhidraWorkerClient(workspace=ws, ghidra_dir=ghidra_dir, idle_timeout_sec=2.0)
    try:
        dec_main2 = await client2.decompile_function(program_id, "main")
        assert "decode_firmware_xor" in dec_main2["c_code"]

        dec_renamed = await client2.decompile_function(program_id, "decode_firmware_xor")
        assert dec_renamed["comment"] == "Recovered XOR checksum helper"
        assert not interrupted.exists()

        # 10. Verify idle auto-exit shuts down JVM cleanly to 0 MB RAM
        await asyncio.sleep(3.5)
        assert client2.running is False
    finally:
        await client2.shutdown()


@pytest.mark.asyncio
async def test_live_ghidra_resolves_qualified_names_and_segmented_addresses(tmp_path: Path) -> None:
    try:
        ghidra_dir = discover_ghidra_dir()
    except GhidraUnavailableError:
        pytest.skip("Ghidra not installed at /opt/ghidra or GHIDRA_INSTALL_DIR")
    gpp = shutil.which("g++")
    if gpp is None:
        pytest.skip("g++ not installed for compiling namespaced ELF")

    source = tmp_path / "names.cc"
    source.write_text(
        """
namespace first {
__attribute__((noinline)) int checksum(int x) { return x + 3; }
__attribute__((noinline)) int face(int x) { return x + 4; }
}
namespace outer::second { __attribute__((noinline)) int checksum(int x) { return x - 2; } }
__attribute__((noinline)) int checksum(int x) { return x + 1; }
int main(int count, char **) {
    return checksum(count) + first::checksum(count) + outer::second::checksum(count) + first::face(count);
}
""",
        encoding="utf-8",
    )
    subprocess.run([gpp, "-O1", "-o", str(tmp_path / "names"), str(source)], check=True)
    (tmp_path / "realmode.bin").write_bytes(b"\xb8\x34\x12\xc3")

    client = GhidraWorkerClient(workspace=tmp_path, ghidra_dir=ghidra_dir)
    # Create a real overlay after analysis so its hex offset can collide with the namespaced function.
    script = """
from bench_analysis_mcp.ghidra_worker import _WorkerState, main
original = _WorkerState._import_program
def import_with_overlay(project, binary_path, rel_path, language_id, base_address):
    program = original(project, binary_path, rel_path, language_id, base_address)
    if rel_path == "names":
        from ghidra.util.task import TaskMonitor
        from jpype.types import JByte
        space = program.getAddressFactory().getDefaultAddressSpace()
        tx = program.startTransaction("fixture overlay")
        ok = False
        try:
            program.getMemory().createInitializedBlock("first", space.getAddress(0xface), 16,
                                                       JByte(0), TaskMonitor.DUMMY, True)
            ok = True
        finally:
            program.endTransaction(tx, ok)
        project.save(program)
    return program
_WorkerState._import_program = staticmethod(import_with_overlay)
main()
"""
    proc = await asyncio.create_subprocess_exec(
        sys.executable,
        "-c",
        script,
        stdin=asyncio.subprocess.PIPE,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
        limit=MAX_RESPONSE_BYTES,
        env={**os.environ, "GHIDRA_INSTALL_DIR": str(ghidra_dir)},
    )
    client._proc = proc
    client._start_stderr_drain(proc)
    try:
        imported = await client.open_binary("names")
        program_id = imported["program_id"]
        face, = (await client.list_functions(program_id, name_filter="face"))["functions"]
        assert face["qualified_name"] == "first::face"
        overlay_start, = (block["start"] for block in imported["memory_blocks"] if block["name"] == "first")
        assert overlay_start.startswith("first:") and "::" not in overlay_start
        for target in ("first:face", overlay_start):
            refs = await client.get_xrefs(program_id, target, direction="to")
            assert refs["resolved_address"] == overlay_start
        unmapped = await client.get_xrefs(program_id, "first:bead", direction="to")
        assert unmapped["resolved_address"].startswith("first:")
        assert (await client.disassemble_function(program_id, "first::face"))["address"] == face["address"]
        assert (await client.get_xrefs(program_id, "::first::face"))["resolved_address"] == face["address"]
        with pytest.raises(ToolInputError, match="cannot resolve address or symbol"):
            await client.get_xrefs(program_id, "first::face::")
        functions = (await client.list_functions(program_id, name_filter="checksum"))["functions"]
        addresses = {row["qualified_name"]: row["address"] for row in functions}
        first, second = "first::checksum", "outer::second::checksum"
        assert addresses.keys() == {first, second, "checksum"}
        for target in ("::checksum", "Global::checksum"):
            assert (await client.get_xrefs(program_id, target))["resolved_address"] == addresses["checksum"]
        assert addresses[first] != addresses[second]
        first_before = (await client.decompile_function(program_id, first))["comment"]
        second_before = (await client.decompile_function(program_id, second))["comment"]

        with pytest.raises(ToolInputError, match="ambiguous symbol.*checksum"):
            await client.annotate_function(program_id, "checksum", comment="must not select either function")
        assert (await client.decompile_function(program_id, second))["comment"] == second_before
        with pytest.raises(ToolInputError, match="ambiguous symbol.*checksum"):
            await client.get_xrefs(program_id, "checksum")
        with pytest.raises(ToolInputError, match="cannot resolve address or symbol"):
            await client.decompile_function(program_id, "FIRST::checksum")
        with pytest.raises(ToolInputError, match="cannot resolve address or symbol"):
            await client.get_xrefs(program_id, "second::checksum")

        assert (await client.disassemble_function(program_id, first))["address"] == addresses[first]
        result = await client.get_xrefs(program_id, f"::{second}", direction="to")
        assert result["resolved_address"] == addresses[second]
        ann = await client.annotate_function(program_id, second, comment="qualified match only")
        assert ann["address"] == addresses[second]
        assert (await client.decompile_function(program_id, first))["comment"] == first_before
        assert (await client.decompile_function(program_id, addresses[second]))["comment"] == "qualified match only"

        realmode = "x86:LE:16:Real Mode"
        opened = await client.open_binary("realmode.bin", language_id=realmode)
        image_base = opened["image_base"]
        space, _, segmented = image_base.partition(":")
        assert ":" in segmented
        segment, offset = segmented.split(":")
        for target in (image_base, segmented, f"0x{segment}:0X{offset}"):
            assert (await client.get_xrefs(opened["program_id"], target))["resolved_address"] == image_base
        for invalid in ("0x100000000", f"{space}:0000:100000000"):
            with pytest.raises(ToolInputError, match="invalid address"):
                await client.get_xrefs(opened["program_id"], invalid)
        with pytest.raises(ToolInputError, match="invalid base address"):
            await client.open_binary("realmode.bin", language_id=realmode, base_address="0x100000000")
    finally:
        await client.shutdown()


@pytest.mark.asyncio
async def test_ghidra_heap_defaults_and_analyze_false_upgrade(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("BENCH_GHIDRA_MAX_HEAP", raising=False)
    monkeypatch.setattr(ghidra_client, "_host_total_ram_mb", lambda: 8192)
    assert ghidra_client.default_ghidra_max_heap() == "4096m"
    monkeypatch.setattr(ghidra_client, "_host_total_ram_mb", lambda: 32768)
    assert ghidra_client.default_ghidra_max_heap() == "8192m"
    monkeypatch.setenv("BENCH_GHIDRA_MAX_HEAP", "6g")
    assert ghidra_client.default_ghidra_max_heap() == "6g"
    monkeypatch.delenv("BENCH_GHIDRA_MAX_HEAP", raising=False)

    try:
        ghidra_dir = discover_ghidra_dir()
    except GhidraUnavailableError:
        pytest.skip("Ghidra not installed at /opt/ghidra or GHIDRA_INSTALL_DIR")

    raw = tmp_path / "mini.bin"
    raw.write_bytes(b"\xb8\x34\x12\xc3")
    client = GhidraWorkerClient(workspace=tmp_path, ghidra_dir=ghidra_dir)
    try:
        with pytest.raises(ToolInputError, match="analysis_timeout_sec"):
            await client.open_binary("mini.bin", analysis_timeout_sec=1)

        imported = await client.open_binary(
            "mini.bin",
            language_id="x86:LE:16:Real Mode",
            analyze=False,
        )
        assert imported["analyzed"] is False
        assert imported["analysis_timed_out"] is False

        upgraded = await client.open_binary(
            "mini.bin",
            language_id="x86:LE:16:Real Mode",
            analyze=True,
            analysis_timeout_sec=30,
        )
        assert upgraded["program_id"] == imported["program_id"]
        assert upgraded["cached"] is True
        assert upgraded["analyzed"] is True
        assert upgraded["analysis_timed_out"] is False
    finally:
        await client.shutdown()


@pytest.mark.asyncio
async def test_live_ghidra_cache_recovers_after_failed_metadata_write_or_lost_reply(tmp_path: Path) -> None:
    try:
        ghidra_dir = discover_ghidra_dir()
    except GhidraUnavailableError:
        pytest.skip("Ghidra not installed at /opt/ghidra or GHIDRA_INSTALL_DIR")

    raw = b"\xb8\x34\x12\x00\x00\xc3"
    (tmp_path / "original.bin").write_bytes(raw)
    (tmp_path / "blocked.bin").write_bytes(raw)
    lost = tmp_path / "lost.bin"
    lost.write_bytes(raw + b"\x90")
    language, base = "x86:LE:64:default", "0x100000"
    lost_id = f"{hashlib.sha256(lost.read_bytes()).hexdigest()}_{ghidra_client._options_hash(language, base)}"

    script = """
import errno
import os
from unittest.mock import patch

from bench_analysis_mcp import ghidra_worker

open_binary = ghidra_worker._WorkerState.op_open_binary

def open_then_interrupt(self, params):
    name = params["rel_path"]
    if name == "blocked.bin":
        with patch("bench_analysis_mcp.ghidra_cache.os.replace", side_effect=OSError(errno.ENOSPC, "disk full")):
            return open_binary(self, params)
    result = open_binary(self, params)
    if name == "lost.bin":
        os._exit(42)
    return result

ghidra_worker._WorkerState.op_open_binary = open_then_interrupt
ghidra_worker.main()
"""
    client = GhidraWorkerClient(workspace=tmp_path, ghidra_dir=ghidra_dir)
    proc = await asyncio.create_subprocess_exec(
        sys.executable, "-c", script, stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE, start_new_session=True, limit=MAX_RESPONSE_BYTES,
        env={**os.environ, "GHIDRA_INSTALL_DIR": str(ghidra_dir)},
    )
    client._proc = proc
    client._start_stderr_drain(proc)
    try:
        image = await client.open_binary("original.bin", language_id=language, base_address=base, analyze=False)
        pid = image["program_id"]
        await client.define_function(pid, image["image_base"], name="saved_function")
        with pytest.raises(GhidraError, match="Cannot save Ghidra project metadata.*disk full"):
            await client.open_binary(
                "blocked.bin", language_id=language, base_address=base, analyze=False, force_reanalyze=True,
            )
        assert (await client.decompile_function(pid, "saved_function"))["name"] == "saved_function"

        with pytest.raises(GhidraError, match="exited unexpectedly"):
            await client.open_binary(lost.name, language_id=language, base_address=base, analyze=False)
        assert proc.returncode == 42
        lost.unlink()
        recovered = await client.read_memory(lost_id, base, length=7)
        assert recovered["raw_hex"] == (raw + b"\x90").hex()
    finally:
        await client.shutdown()


@pytest.mark.asyncio
async def test_live_ghidra_mutations_do_not_expose_or_acknowledge_aborted_edits(tmp_path: Path) -> None:
    try:
        ghidra_dir = discover_ghidra_dir()
    except GhidraUnavailableError:
        pytest.skip("Ghidra not installed at /opt/ghidra or GHIDRA_INSTALL_DIR")

    raw = tmp_path / "mini.bin"
    raw.write_bytes(b"\xb8\x34\x12\xc3")  # mov ax, 0x1234; ret
    script = """
from bench_analysis_mcp.ghidra_worker import _WorkerState, main

annotate_function = _WorkerState.op_annotate_function

def annotate(self, params):
    if params["comment"] != "rollback fixture":
        return annotate_function(self, params)
    loaded = self._get(params["program_id"])

    def apply():
        func = self._resolve_function(loaded, params["address_or_name"])
        tx = loaded.program.startTransaction("nested transaction")
        func.setComment(params["comment"])
        loaded.program.endTransaction(tx, False)

    self._mutate_and_save(loaded, "fixture annotation", apply)
    return {"saved": True}

_WorkerState.op_annotate_function = annotate
main()
"""
    client = GhidraWorkerClient(workspace=tmp_path, ghidra_dir=ghidra_dir)
    proc = await asyncio.create_subprocess_exec(
        sys.executable, "-c", script, stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE, start_new_session=True, limit=MAX_RESPONSE_BYTES,
        env={**os.environ, "GHIDRA_INSTALL_DIR": str(ghidra_dir)},
    )
    client._proc = proc
    client._start_stderr_drain(proc)
    try:
        image = await client.open_binary(
            raw.name, language_id="x86:LE:16:Real Mode", base_address="0x10000", analyze=False,
        )
        pid, addr = image["program_id"], image["image_base"]
        with pytest.raises(ToolInputError, match="invalid function name"):
            await client.define_function(pid, addr, name="invalid name")
        assert (await client.list_functions(pid, name_filter="FUN_"))["functions"] == []
        assert (await client.define_function(pid, addr, name="read_id"))["created"] is True
        assert (await client.annotate_function(pid, "read_id", comment="last saved"))["saved"] is True
        assert (await client.decompile_function(pid, "read_id"))["comment"] == "last saved"

        with pytest.raises(GhidraError, match="transaction was not committed"):
            await client.annotate_function(pid, "read_id", comment="rollback fixture")
        assert (await client.decompile_function(pid, "read_id"))["comment"] == "last saved"
        assert (await client.annotate_function(pid, "read_id", comment="next saved"))["saved"] is True
        assert (await client.decompile_function(pid, "read_id"))["comment"] == "next saved"
    finally:
        await client.shutdown()


@pytest.mark.asyncio
async def test_live_ghidra_on_demand_raw_firmware_tools(tmp_path: Path) -> None:
    """Exercise re_read_memory, re_search_bytes, re_define_function, re_analyze_range, and cache flush."""
    from bench_analysis_mcp.ghidra_worker import _parse_hex_pattern

    pat, mask, canon = _parse_hex_pattern("55 48 ?? e5 ?3")
    assert pat == bytes([0x55, 0x48, 0x00, 0xE5, 0x03])
    assert mask == bytes([0xFF, 0xFF, 0x00, 0xFF, 0x0F])
    assert canon == "55 48 ?? e5 ?3"
    with pytest.raises(ValueError, match="non-wildcard"):
        _parse_hex_pattern("?? ??")

    try:
        ghidra_dir = discover_ghidra_dir()
    except GhidraUnavailableError:
        pytest.skip("Ghidra not installed at /opt/ghidra or GHIDRA_INSTALL_DIR")

    # Small raw x86-64 firmware blob with two simple functions + signature bytes at 0x100000:
    # +0x00: 16 bytes header magic + padding
    # +0x10: func_a: mov eax, 0x12345678; ret  -> b8 78 56 34 12 c3
    # +0x20: func_b: lea eax, [rdi + rsi]; ret -> 8d 04 37 c3
    blob = bytearray(256)
    blob[0:8] = b"\xde\xad\xbe\xef\xca\xfe\xba\xbe"
    blob[0x10:0x16] = b"\xb8\x78\x56\x34\x12\xc3"
    blob[0x20:0x24] = b"\x8d\x04\x37\xc3"
    raw_path = tmp_path / "raw_fw.bin"
    raw_path.write_bytes(blob)

    client = GhidraWorkerClient(workspace=tmp_path, ghidra_dir=ghidra_dir, idle_timeout_sec=120.0)
    try:
        opened = await client.open_binary(
            "raw_fw.bin",
            language_id="x86:LE:64:default",
            base_address="0x00100000",
            analyze=False,
        )
        pid = opened["program_id"]
        assert opened["analyzed"] is False
        assert opened["function_count"] == 0

        # 1. re_read_memory
        mem = await client.read_memory(pid, "0x00100000", length=32)
        assert mem["length"] == 32
        assert mem["truncated_at_block_end"] is False
        assert mem["raw_hex"].startswith("deadbeefcafebabe")
        assert len(mem["hex_dump"]) == 2
        tail_mem = await client.read_memory(pid, "0x001000f0", length=64)
        assert tail_mem["length"] == 16
        assert tail_mem["truncated_at_block_end"] is True

        # 2. re_search_bytes (with wildcard)
        found = await client.search_bytes(pid, "b8 ?? 56 34 12 c3", alignment=4)
        assert found["returned"] == 1
        assert found["truncated"] is False
        assert found["timed_out"] is False
        assert found["matches"][0]["address"].lower() == "0x00100010"

        # 3. re_define_function + immediate decompile + rename cache flush
        defined = await client.define_function(pid, "0x00100010", name="get_magic")
        assert defined["created"] is True
        assert defined["name"] == "get_magic"
        assert defined["instruction_count"] >= 2
        assert defined["saved"] is True

        dec1 = await client.decompile_function(pid, "get_magic")
        assert "0x12345678" in dec1["c_code"]
        assert dec1["c_code_truncated"] is False

        await client.annotate_function(pid, "get_magic", new_name="read_board_id")
        dec2 = await client.decompile_function(pid, "read_board_id")
        assert "read_board_id" in dec2["c_code"]

        # 4. re_analyze_range (bounded range without flipping whole-program analyzed flag)
        ranged = await client.analyze_range(pid, "0x00100020", length=16, disassemble=True, timeout_sec=30)
        assert ranged["saved"] is True
        assert ranged["timed_out"] is False
        assert ranged["range_bytes"] == 16
        redefined = await client.define_function(pid, "0x00100020", name="add_regs")
        assert redefined["name"] == "add_regs"
        dec_add = await client.decompile_function(pid, "add_regs")
        assert "+" in dec_add["c_code"]

        # 5. Rich annotations: re_define_struct (sparse MMIO offsets), re_label_address, re_retype_function
        st_res = await client.define_struct(
            pid,
            "UART_Regs",
            [
                {"name": "cr", "type": "uint32_t", "offset": 0, "comment": "control register"},
                {"name": "dr", "type": "uint32_t", "offset": 0x14, "comment": "data register"},
            ],
        )
        assert st_res["saved"] is True
        assert st_res["struct_name"] == "UART_Regs"
        assert st_res["size_bytes"] >= 0x18
        assert any(f["name"] == "dr" and f["offset"] == 0x14 for f in st_res["fields"])

        lbl_res = await client.label_address(
            pid,
            "0x00100000",
            label="BOARD_MAGIC_HDR",
            comment="4-byte board signature",
            data_type="uint32_t",
        )
        assert lbl_res["saved"] is True
        assert lbl_res["label"] == "BOARD_MAGIC_HDR"
        assert lbl_res["comment"] == "4-byte board signature"
        assert lbl_res["data_type"] is not None

        # Also label an unmapped MMIO peripheral address (label + comment without data_type)
        mmio_res = await client.label_address(
            pid,
            "0x4000c000",
            label="UART0_BASE",
            comment="Primary UART peripheral MMIO",
            comment_type="plate",
        )
        assert mmio_res["saved"] is True
        assert mmio_res["label"] == "UART0_BASE"

        retyped = await client.retype_function(
            pid,
            "add_regs",
            return_type="uint32_t",
            parameters=[
                {"name": "regs", "type": "volatile const UART_Regs * const"},
                {"name": "delta", "type": "uint32_t"},
            ],
        )
        assert retyped["saved"] is True
        assert len(retyped["parameters"]) == 2
        assert retyped["parameters"][0]["name"] == "regs"
        assert "UART_Regs" in retyped["parameters"][0]["type"]
        dec_retyped = await client.decompile_function(pid, "add_regs")
        assert "UART_Regs" in dec_retyped["c_code"]
        assert "regs" in dec_retyped["c_code"]

        # Unsized data types and duplicate local_renames targets must fail cleanly before DB transaction
        with pytest.raises(ToolInputError, match="unsized"):
            await client.label_address(pid, "0x00100000", data_type="void")
        with pytest.raises(ToolInputError, match="non-positive length"):
            await client.retype_function(pid, "add_regs", parameters=[{"name": "bad", "type": "void"}])
        with pytest.raises(ToolInputError, match="duplicate target name"):
            await client.retype_function(pid, "add_regs", local_renames={"a": "same_name", "b": "same_name"})
    finally:
        await client.shutdown()
