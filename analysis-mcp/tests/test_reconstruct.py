"""Tests for bootloader text-dump, Intel HEX, and Motorola S-Record reconstruction."""

from __future__ import annotations

import asyncio
import hashlib
import os
from contextlib import contextmanager
from pathlib import Path
from threading import Event
from types import SimpleNamespace

import pytest

from bench_analysis_mcp import reconstruct, workspace
from bench_analysis_mcp.errors import ToolInputError, WorkspaceViolation
from bench_analysis_mcp.server import build_server


def _ihex_line(addr: int, rec_type: int, data: bytes) -> str:
    raw = bytes([len(data), (addr >> 8) & 0xFF, addr & 0xFF, rec_type]) + data
    ck = (-sum(raw)) & 0xFF
    return ":" + (raw + bytes([ck])).hex().upper()


def _srec_line(rec_type: str, addr: int, addr_len: int, data: bytes) -> str:
    addr_bytes = addr.to_bytes(addr_len, "big")
    byte_count = addr_len + len(data) + 1
    body = bytes([byte_count]) + addr_bytes + data
    ck = (~sum(body)) & 0xFF
    return f"S{rec_type}" + (body + bytes([ck])).hex().upper()


def test_reconstruct_ihex_with_extended_linear_and_gap(tmp_path: Path) -> None:
    lines = [
        _ihex_line(0, 0x04, b"\x08\x00"),  # Base 0x08000000
        _ihex_line(0x0000, 0x00, b"\x01\x02\x03\x04"),
        _ihex_line(0x0008, 0x00, b"\xaa\xbb\xcc\xdd"),  # 4-byte gap at 0x08000004..0x08000008
        _ihex_line(0x0000, 0x01, b""),
    ]
    (tmp_path / "fw.hex").write_text("\n".join(lines) + "\n", encoding="utf-8")

    res = reconstruct.reconstruct_binary_dump(tmp_path, "fw.hex", fill_byte=0xFF)
    assert res["detected_format"] == "ihex"
    assert res["checksum_verified"] is True
    assert res["checksum_errors"] == 0
    assert res["min_address"] == "0x08000000"
    assert res["span_bytes"] == 12
    assert res["covered_bytes"] == 8
    assert res["gap_count"] == 1
    assert res["address_gaps"][0]["start_hex"] == "0x08000004"
    assert res["address_gaps"][0]["length"] == 4

    out_bytes = (tmp_path / res["output_path"]).read_bytes()
    assert out_bytes == b"\x01\x02\x03\x04\xff\xff\xff\xff\xaa\xbb\xcc\xdd"


def test_reconstruct_ihex_detects_checksum_error(tmp_path: Path) -> None:
    bad = _ihex_line(0x0000, 0x00, b"\xde\xad")
    # Flip last hex nibble
    bad = bad[:-1] + ("0" if bad[-1] != "0" else "1")
    lines = [
        _ihex_line(0x0000, 0x00, b"\x11\x22"),
        bad,
        _ihex_line(0x0000, 0x01, b""),
    ]
    (tmp_path / "corrupt.hex").write_text("\n".join(lines) + "\n", encoding="utf-8")
    res = reconstruct.reconstruct_binary_dump(tmp_path, "corrupt.hex")
    assert res["checksum_verified"] is False
    assert res["checksum_errors"] == 1


@pytest.mark.parametrize(
    "invalid_record",
    [
        _ihex_line(0, 1, b"\x01"),
        _ihex_line(1, 1, b""),
        _ihex_line(0, 2, b"\x20"),
        _ihex_line(1, 4, b"\x12\x00"),
        _ihex_line(0, 5, b"\x08\x00"),
        _ihex_line(0, 6, b""),
        ":0200100001ED",  # valid sum, but the declared second byte is absent
        ":01001000é0EE",
        ":" + "00" * 261,
    ],
    ids=["eof-payload", "eof-offset", "segment-length", "linear-offset", "entry-length",
         "unknown-type", "declared-length", "non-ascii", "oversized"],
)
def test_ihex_rejects_malformed_records_without_changing_address_or_ending_capture(
    tmp_path: Path, invalid_record: str,
) -> None:
    lines = [
        _ihex_line(0, 4, b"\x08\x00"),
        _ihex_line(0x10, 0, b"\x01"),
        invalid_record,
        _ihex_line(0x11, 0, b"\x02"),
        _ihex_line(0, 1, b""),
    ]
    (tmp_path / "capture.hex").write_text("\n".join(lines), encoding="utf-8")
    report = reconstruct.reconstruct_binary_dump(tmp_path, "capture.hex")
    assert report["checksum_verified"] is False
    assert report["checksum_errors"] == 0 and report["eof_seen"] is True
    assert report["start_address_hint"] is None
    assert report["parsed_lines"] == 4 and report["skipped_lines"] == 1
    assert report["min_address"] == "0x08000010"
    assert (tmp_path / report["output_path"]).read_bytes() == b"\x01\x02"


@pytest.mark.parametrize(
    ("mode", "base", "wrapped", "top"),
    [(2, 0, 0, 0xFFFF), (2, 0x1000, 0x10000, 0x1FFFF), (4, 0xFFFF, 0, 0xFFFFFFFF)],
    ids=["zero-segment", "nonzero-segment", "linear"],
)
def test_ihex_wraps_records_in_the_selected_address_mode(
    tmp_path: Path, mode: int, base: int, wrapped: int, top: int,
) -> None:
    (tmp_path / "wrap.hex").write_text("\n".join([
        _ihex_line(0, mode, base.to_bytes(2, "big")),
        _ihex_line(0xFFFF, 0, b"\xaa\xbb\xcc"),
        _ihex_line(0, 1, b""),
    ]), encoding="utf-8")
    for start, payload in ((wrapped, b"\xbb\xcc"), (top, b"\xaa")):
        report = reconstruct.reconstruct_binary_dump(
            tmp_path, "wrap.hex", start_address=hex(start), end_address=hex(start + len(payload) - 1),
        )
        assert report["checksum_verified"] is True
        assert report["min_address"] == f"0x{start:08x}"
        assert (tmp_path / report["output_path"]).read_bytes() == payload


def test_ihex_linear_records_cross_64k_and_keep_full_length(tmp_path: Path) -> None:
    payload = bytes(range(255))
    (tmp_path / "linear.hex").write_text("\n".join([
        _ihex_line(0, 2, b"\xff\x00"),
        _ihex_line(0, 4, b"\x00\x10"),
        _ihex_line(0xFFFF, 0, payload),
        _ihex_line(0, 3, b"\x12\x00\x00\x34"),
        _ihex_line(0, 1, b""),
    ]), encoding="utf-8")
    report = reconstruct.reconstruct_binary_dump(tmp_path, "linear.hex")
    assert report["checksum_verified"] is True
    assert report["min_address"] == "0x0010ffff"
    assert report["max_address"] == "0x001100fd"
    assert report["start_address_hint"] == "0x00012034"
    assert (tmp_path / report["output_path"]).read_bytes() == payload


def test_reconstruct_srec(tmp_path: Path) -> None:
    lines = [
        _srec_line("0", 0, 2, b"HDR"),
        _srec_line("3", 0x10000000, 4, b"\xde\xad\xbe\xef"),
        _srec_line("7", 0x10000000, 4, b""),
    ]
    (tmp_path / "app.srec").write_text("\n".join(lines) + "\n", encoding="utf-8")
    res = reconstruct.reconstruct_binary_dump(tmp_path, "app.srec")
    assert res["detected_format"] == "srec"
    assert res["checksum_verified"] is True
    assert res["start_address_hint"] == "0x10000000"
    assert (tmp_path / res["output_path"]).read_bytes() == b"\xde\xad\xbe\xef"


@pytest.mark.parametrize(("rec_type", "end_type", "width"), [("1", "9", 2), ("2", "8", 3), ("3", "7", 4)])
@pytest.mark.parametrize(("count_type", "count_width"), [("5", 2), ("6", 3)])
def test_srec_verifies_matching_record_count_and_termination(
    tmp_path: Path, rec_type: str, end_type: str, width: int, count_type: str, count_width: int,
) -> None:
    payload = b"\xa1"
    top = (1 << (8 * width)) - 1
    lines = [
        "serial log follows",
        _srec_line("0", 0, 2, b"header"),
        _srec_line(rec_type, top - 1, width, b""),  # Count records, including empty ones, not output ranges.
        _srec_line(rec_type, top, width, payload),
        _srec_line(count_type, 2, count_width, b""),
        _srec_line(end_type, top, width, b""),
        "transfer complete",
    ]
    (tmp_path / "valid.srec").write_text("\n".join(lines), encoding="utf-8")
    report = reconstruct.reconstruct_binary_dump(tmp_path, "valid.srec")
    assert report["checksum_verified"] is True and report["eof_seen"] is True
    assert report["parsed_lines"] == 5 and report["skipped_lines"] == 2
    assert report["start_address_hint"] == f"0x{top:08x}"
    assert (tmp_path / report["output_path"]).read_bytes() == payload


@pytest.mark.parametrize(
    "invalid_record",
    [
        _srec_line("4", 0, 2, b""),
        _srec_line("5", 2, 2, b""),
        _srec_line("6", 1, 3, b"\x01"),
        _srec_line("7", 0x1234, 4, b""),
        _srec_line("9", 0x1234, 2, b"\x02"),
        _srec_line("1", 0xFFFF, 2, b"\x01\x02"),
        _srec_line("0", 0, 2, b"late header"),
        "S106fffd01",
    ],
    ids=["unknown-type", "wrong-count", "count-payload", "wrong-terminator-width", "terminator-payload",
         "address-overflow", "late-header", "truncated"],
)
def test_srec_rejects_malformed_records_without_ignoring_later_valid_records(
    tmp_path: Path, invalid_record: str,
) -> None:
    (tmp_path / "invalid.srec").write_text("\n".join([
        _srec_line("1", 0xFFFE, 2, b"\xa1"),
        invalid_record,
        _srec_line("1", 0xFFFF, 2, b"\xa2"),
        _srec_line("9", 0xFFFE, 2, b""),
    ]), encoding="utf-8")
    report = reconstruct.reconstruct_binary_dump(tmp_path, "invalid.srec")
    assert report["checksum_verified"] is False and report["eof_seen"] is True
    assert report["checksum_errors"] == 0
    assert report["parsed_lines"] == 3 and report["skipped_lines"] == 1
    assert report["start_address_hint"] == "0x0000fffe"
    assert (tmp_path / report["output_path"]).read_bytes() == b"\xa1\xa2"


@pytest.mark.parametrize("after_count", ["data", "second-count"])
def test_srec_does_not_verify_a_stale_or_duplicate_data_count(tmp_path: Path, after_count: str) -> None:
    extra = _srec_line("1", 1, 2, b"\x02") if after_count == "data" else _srec_line("6", 1, 3, b"")
    (tmp_path / "count.srec").write_text("\n".join([
        _srec_line("1", 0, 2, b"\x01"),
        _srec_line("5", 1, 2, b""),
        extra,
        _srec_line("9", 0, 2, b""),
    ]), encoding="utf-8")
    report = reconstruct.reconstruct_binary_dump(tmp_path, "count.srec")
    assert report["checksum_verified"] is False and report["eof_seen"] is True
    assert report["skipped_lines"] == 1 and report["parsed_lines"] == 3
    expected = b"\x01\x02" if after_count == "data" else b"\x01"
    assert (tmp_path / report["output_path"]).read_bytes() == expected


@pytest.mark.parametrize("fmt", ["ihex", "srec"])
@pytest.mark.parametrize("trailer", ["data", "duplicate", "no-eof"])
def test_records_require_exactly_one_valid_final_terminator(tmp_path: Path, fmt: str, trailer: str) -> None:
    if fmt == "ihex":
        first, next_line = (_ihex_line(addr, 0, data) for addr, data in ((0, b"\x01"), (1, b"\x02")))
        eof = _ihex_line(0, 1, b"")
    else:
        first, next_line = (_srec_line("1", addr, 2, data) for addr, data in ((0, b"\x01"), (1, b"\x02")))
        eof = _srec_line("9", 0, 2, b"")
    tail = [eof, next_line if trailer == "data" else eof] if trailer != "no-eof" else []
    (tmp_path / "trailer.txt").write_text("\n".join([first, *tail]), encoding="utf-8")
    report = reconstruct.reconstruct_binary_dump(tmp_path, "trailer.txt")
    assert report["eof_seen"] is (trailer != "no-eof")
    assert report["checksum_verified"] is False
    assert report["skipped_lines"] == int(trailer != "no-eof")
    assert (tmp_path / report["output_path"]).read_bytes() == b"\x01"


def test_reconstruct_uboot_md_endianness_and_ansi_stripping(tmp_path: Path) -> None:
    dump = (
        "\x1b[32m=> md.l 80000000 2\x1b[0m\n"
        "80000000: 12345678 9abcdef0    .4Vx....\n"
        "=> \n"
    )
    (tmp_path / "serial_uboot.bin").write_text(dump, encoding="utf-8")

    be = reconstruct.reconstruct_binary_dump(tmp_path, "serial_uboot.bin", word_endianness="big")
    assert be["detected_format"] == "uboot_md"
    assert be["checksum_verified"] is False
    assert be["word_size_detected"] == 4
    assert (tmp_path / be["output_path"]).read_bytes() == bytes.fromhex("123456789abcdef0")

    le = reconstruct.reconstruct_binary_dump(tmp_path, "serial_uboot.bin", word_endianness="little")
    assert (tmp_path / le["output_path"]).read_bytes() == bytes.fromhex("78563412f0debc9a")


def test_reconstruct_hexdump_c_and_span_limit(tmp_path: Path) -> None:
    dump = (
        "00000000  7f 45 4c 46 02 01 01 00  | .ELF....|\n"
        "00000008  00 00 00 00 00 00 00 00  |........|\n"
    )
    (tmp_path / "hd.txt").write_text(dump, encoding="utf-8")
    res = reconstruct.reconstruct_binary_dump(tmp_path, "hd.txt")
    assert res["detected_format"] == "hexdump"
    assert (tmp_path / res["output_path"]).read_bytes().startswith(b"\x7fELF")

    # Huge sparse address span must fail cleanly instead of OOMing
    huge = "00000000: 11223344\n40000000: 55667788\n"
    (tmp_path / "huge.txt").write_text(huge, encoding="utf-8")
    with pytest.raises(ToolInputError, match="exceeds"):
        reconstruct.reconstruct_binary_dump(tmp_path, "huge.txt")


def test_reconstruct_detects_dump_after_long_boot_log_and_single_byte_hexdump_and_gap_count(tmp_path: Path) -> None:
    # 1. Auto-detect works when >250 lines of UART boot noise precede U-Boot md.l
    boot_noise = "\n".join(f"[    0.{i:06d}] kernel boot line {i}" for i in range(300))
    dump = f"{boot_noise}\n=> md.l 80000000 1\n80000000: deadbeef    ....\n"
    (tmp_path / "late_uboot.txt").write_text(dump, encoding="utf-8")
    res = reconstruct.reconstruct_binary_dump(tmp_path, "late_uboot.txt")
    assert res["detected_format"] == "uboot_md"
    assert (tmp_path / res["output_path"]).read_bytes() == bytes.fromhex("deadbeef")

    # 2. 1-byte final line of `hexdump -C` is preserved (not dropped)
    hd_odd = (
        "00000000  de ad be ef  |....|\n"
        "00000004  aa           |.|\n"
    )
    (tmp_path / "hd_odd.txt").write_text(hd_odd, encoding="utf-8")
    res_hd = reconstruct.reconstruct_binary_dump(tmp_path, "hd_odd.txt")
    assert res_hd["detected_format"] == "hexdump"
    assert (tmp_path / res_hd["output_path"]).read_bytes() == bytes.fromhex("deadbeefaa")

    # 3. gap_count reports actual total gaps even when address_gaps list is truncated at 128
    many_gaps = "\n".join(f"{i * 4:08x}: aa" for i in range(150)) + "\n"
    (tmp_path / "many_gaps.txt").write_text(many_gaps, encoding="utf-8")
    res_gaps = reconstruct.reconstruct_binary_dump(tmp_path, "many_gaps.txt", format="uboot_md")
    assert res_gaps["gaps_truncated"] is True
    assert len(res_gaps["address_gaps"]) == 128
    assert res_gaps["gap_count"] == 149

    # 4. Odd-length xxd dump preserves trailing single-byte token
    xxd_odd = "00000000: 7f45 4c46 01                             .ELF.\n"
    (tmp_path / "odd.xxd").write_text(xxd_odd, encoding="utf-8")
    res_xxd = reconstruct.reconstruct_binary_dump(tmp_path, "odd.xxd", format="hexdump")
    assert (tmp_path / res_xxd["output_path"]).read_bytes() == b"\x7fELF\x01"


def test_hexdump_repeats_before_data_and_at_final_offset(tmp_path: Path) -> None:
    dump = (
        "00000000  30 31 32 33 34 35 36 37  38 39 41 42 43 44 45 46  |0123456789ABCDEF|\n"
        "*\n"
        "00000030  00 00 00 00 00 00 00 00  00 00 00 00 00 00 00 00  |................|\n"
        "*\n"
        "00020040\n"
    )
    (tmp_path / "repeat.txt").write_text(dump, encoding="utf-8")
    report = reconstruct.reconstruct_binary_dump(tmp_path, "repeat.txt", fill_byte=0xAA)
    expected = b"0123456789ABCDEF" * 3 + bytes(0x20040 - 0x30)
    assert report["detected_format"] == "hexdump"
    assert report["covered_bytes"] == report["span_bytes"] == len(expected)
    assert report["gap_count"] == 0 and report["parsed_lines"] == 2
    assert (tmp_path / report["output_path"]).read_bytes() == expected


def test_hexdump_clips_a_repeat_within_a_row_before_applying_span_cap(tmp_path: Path) -> None:
    dump = (
        "00000000  30 31 32 33 34 35 36 37  38 39 41 42 43 44 45 46  |0123456789ABCDEF|\n"
        "*\nfffffffffffffff0\n"
    )
    (tmp_path / "huge-repeat.txt").write_text(dump, encoding="utf-8")
    with pytest.raises(ToolInputError, match="address span.*exceeds"):
        reconstruct.reconstruct_binary_dump(tmp_path, "huge-repeat.txt")
    assert not (tmp_path / "analysis_cache").exists()

    report = reconstruct.reconstruct_binary_dump(
        tmp_path, "huge-repeat.txt", start_address="0x23", end_address="0x36",
    )
    expected = (b"0123456789ABCDEF" * 4)[0x23:0x37]
    assert report["covered_bytes"] == len(expected) and report["gap_count"] == 0
    assert (tmp_path / report["output_path"]).read_bytes() == expected


@pytest.mark.parametrize(
    ("head", "tail", "error"),
    [
        ("", "00000020", "ambiguous"),
        ("00000000  aa  |.|", "00000020", "ambiguous"),
        ("full", "", "missing its final offset"),
        ("full", "00000010", "increasing offset"),
        ("full", "00000021", "aligned"),
        ("full", "00000020: 0102", "following data row"),
        ("00000000: 0000 0000 0000 0000 0000 0000 0000 0000  ................", "00000020: 0102", "ambiguous"),
    ],
    ids=["no-anchor", "partial-anchor", "no-end", "empty-repeat", "unaligned", "noncanonical-end", "xxd-autoskip"],
)
def test_unresolved_hexdump_repeat_is_not_replaced_with_fill(
    tmp_path: Path, head: str, tail: str, error: str,
) -> None:
    if head == "full":
        head = "00000000  " + "00 " * 16 + "|................|"
    (tmp_path / "incomplete.txt").write_text(f"{head}\n*\n{tail}", encoding="utf-8")
    with pytest.raises(ToolInputError, match=error):
        reconstruct.reconstruct_binary_dump(tmp_path, "incomplete.txt", format="hexdump")
    assert not (tmp_path / "analysis_cache").exists()


@pytest.mark.parametrize("fmt", ["auto", "hexdump"])
@pytest.mark.parametrize("groups", ["30313233 343536", "30313233343536", "303132333435 36"])
def test_xxd_short_and_wide_groups_preserve_bytes(
    tmp_path: Path, fmt: str, groups: str,
) -> None:
    dump = f"00000000: {groups}    0123456|text\n"
    (tmp_path / "sample.xxd").write_text(dump, encoding="utf-8")
    report = reconstruct.reconstruct_binary_dump(
        tmp_path, "sample.xxd", format=fmt, word_endianness="little" if fmt == "hexdump" else "big",
    )
    assert report["word_size_detected"] == 1
    assert (tmp_path / report["output_path"]).read_bytes() == b"0123456"


@pytest.mark.parametrize("fmt", ["uboot_md", "cisco"])
def test_console_word_rows_honour_pipe_boundaries_and_skip_broken_words(tmp_path: Path, fmt: str) -> None:
    dump = (
        "40000000: 0102 0304  0506 0708 |........|\n"
        "40000008: 1112 13zz 1516\n"
        "4000000c: 1122 3344     ..|.\n"
    )
    (tmp_path / "console.txt").write_text(dump, encoding="utf-8")
    report = reconstruct.reconstruct_binary_dump(
        tmp_path, "console.txt", format=fmt, word_endianness="little",
    )
    assert report["word_size_detected"] == 2 and report["skipped_lines"] == 1
    assert report["covered_bytes"] == 12 and report["gap_count"] == 1
    assert (tmp_path / report["output_path"]).read_bytes() == bytes.fromhex("0201 0403 0605 0807 ffffffff 2211 4433")


def test_auto_detection_ignores_colon_prefixed_log_messages(tmp_path: Path) -> None:
    dump = "00000000: transfer started\n" * 40 + "00000000  01 02 03  |...|\n"
    (tmp_path / "console.log").write_text(dump, encoding="utf-8")
    report = reconstruct.reconstruct_binary_dump(tmp_path, "console.log")
    assert report["detected_format"] == "hexdump"
    assert (tmp_path / report["output_path"]).read_bytes() == b"\x01\x02\x03"


def test_reconstruct_keeps_overlay_order_and_exact_coverage_after_clipping(tmp_path: Path) -> None:
    lines = [
        _ihex_line(0x1008, 0, b"\x08\x09\x0a\x0b\x0c"),
        _ihex_line(0x1002, 0, b"\x02\x03\x04"),
        _ihex_line(0x1001, 0, b"\xa1\xa2\xa3"),
        _ihex_line(0x1008, 0, b"\xb8"),
        _ihex_line(0x1005, 0, b""),
        _ihex_line(0x2000, 0, b"\xaa"),
        _ihex_line(0, 1, b""),
    ]
    dump = tmp_path / "overlap.hex"
    dump.write_text("\n".join(lines), encoding="utf-8")
    report = reconstruct.reconstruct_binary_dump(tmp_path, dump.name, start_address="0x1002", end_address="0x100a")
    expected = bytes.fromhex("a2 a3 04 ff ff ff b8 09 0a")
    assert (tmp_path / report["output_path"]).read_bytes() == expected
    assert report["sha256"] == hashlib.sha256(expected).hexdigest()
    assert report["min_address"] == "0x00001002"
    assert report["max_address"] == "0x0000100a"
    assert report["covered_bytes"] == 6 and report["span_bytes"] == 9
    assert report["parsed_lines"] == len(lines)
    assert report["address_gaps"] == [{
        "start": 0x1005, "start_hex": "0x00001005", "end": 0x1008, "end_hex": "0x00001008", "length": 3,
    }]
    with pytest.raises(ToolInputError, match="no valid data records"):
        reconstruct.reconstruct_binary_dump(tmp_path, dump.name, start_address="0x1005", end_address="0x1007")


def test_reconstruct_rejects_workspace_replaced_after_read(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    root, retired = tmp_path / "workspace", tmp_path / "retired"
    root.mkdir()
    dump = root / "capture.txt"
    dump.write_text("00000000: 01 02 03 04\n", encoding="utf-8")
    read = reconstruct._read_workspace_bytes

    def read_then_replace(*args, **kwargs):
        result = read(*args, **kwargs)
        root.rename(retired)
        root.mkdir()
        dump.write_text("replacement workspace\n", encoding="utf-8")
        return result

    monkeypatch.setattr(reconstruct, "_read_workspace_bytes", read_then_replace)
    with pytest.raises(WorkspaceViolation, match="workspace directory changed"):
        reconstruct.reconstruct_binary_dump(root, dump.name)
    assert dump.read_text(encoding="utf-8") == "replacement workspace\n"
    assert not (root / "analysis_cache").exists()
    assert not (retired / "analysis_cache").exists()


@pytest.mark.parametrize("phase", ["parse", "before_rename", "after_rename"])
async def test_mcp_reconstruct_joins_worker_and_preserves_only_committed_outputs(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, phase: str,
) -> None:
    dump = tmp_path / "capture.txt"
    rows = 1024
    dump.write_text("".join(f"{i:08x}: 01\n" for i in range(rows)), encoding="utf-8")
    mcp = build_server(tmp_path)
    loop = asyncio.get_running_loop()
    reached = asyncio.Event()
    release = Event()
    parsed_rows = 0
    strip_ansi = reconstruct._ANSI_ESC_RE.sub
    matches = workspace._named_directory_matches
    rename = workspace._rename_noreplace

    def pause() -> None:
        loop.call_soon_threadsafe(reached.set)
        assert release.wait(3)

    def pause_during_parse(*args):
        nonlocal parsed_rows
        parsed_rows += 1
        if parsed_rows == 1:
            pause()
        return strip_ansi(*args)

    def pause_before_rename(fd, name, info):
        same = matches(fd, name, info)
        if same and fd is not None and name.startswith(".pending-") and not release.is_set():
            pause()
        return same

    def pause_after_rename(*args):
        rename(*args)
        pause()

    if phase == "parse":
        monkeypatch.setattr(reconstruct, "_ANSI_ESC_RE", SimpleNamespace(sub=pause_during_parse))
    elif phase == "before_rename":
        monkeypatch.setattr(workspace, "_named_directory_matches", pause_before_rename)
    else:
        monkeypatch.setattr(workspace, "_rename_noreplace", pause_after_rename)

    request = asyncio.create_task(mcp.call_tool("reconstruct_binary_dump", {"path": dump.name, "format": "uboot_md"}))
    try:
        await asyncio.wait_for(reached.wait(), 2)
        request.cancel()
        await asyncio.sleep(0)
        await asyncio.sleep(0)
        assert not request.done()
    finally:
        release.set()
        if not request.cancelling():
            request.cancel()
        with pytest.raises(asyncio.CancelledError):
            await asyncio.wait_for(request, 3)

    cache = tmp_path / "analysis_cache" / "scripts"
    if phase == "parse":
        assert 0 < parsed_rows < rows
        assert not cache.exists()
    elif phase == "before_rename":
        assert list(cache.iterdir()) == []
    else:
        generation, = cache.iterdir()
        assert not generation.name.startswith(".")
        assert (generation / "capture_reconstructed.bin").read_bytes() == b"\x01" * rows


@pytest.mark.parametrize("grow", [False, True])
def test_reconstruct_rejects_changed_input_before_publishing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, grow: bool
) -> None:
    dump = tmp_path / "capture.txt"
    original = b"00000000: 01 02 03 04\n"
    dump.write_bytes(original)
    real_open = workspace.open_workspace_ro

    @contextmanager
    def open_then_resize(root: Path, path: str, *, max_bytes: int):
        with real_open(root, path, max_bytes=max_bytes) as opened:
            dump.write_bytes(original + b"\n" if grow else original[:-4])
            yield opened

    monkeypatch.setattr(workspace, "open_workspace_ro", open_then_resize)
    with pytest.raises(WorkspaceViolation, match=r"'capture\.txt' changed while being read"):
        reconstruct.reconstruct_binary_dump(tmp_path, dump.name, format="hexdump")
    assert not (tmp_path / "analysis_cache").exists()


def test_reconstruct_preserves_existing_empty_generation(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    dump = tmp_path / "capture.txt"
    dump.write_text("00000000: 01 02 03 04\n")
    time_tag, random_tag = "20260801T000000Z", "2" * 32
    existing = tmp_path / "analysis_cache" / "scripts" / f"reconstruct_{time_tag}_{random_tag[:12]}"
    existing.mkdir(parents=True)
    before = existing.stat()
    monkeypatch.setattr(reconstruct, "time", SimpleNamespace(strftime=lambda *_: time_tag, gmtime=lambda: None))
    monkeypatch.setattr(reconstruct.uuid, "uuid4", lambda: SimpleNamespace(hex=random_tag))

    with pytest.raises(WorkspaceViolation, match="cannot publish reconstructed dump") as error:
        reconstruct.reconstruct_binary_dump(tmp_path, dump.name, format="hexdump")
    assert isinstance(error.value.__cause__, FileExistsError)

    assert os.path.samestat(existing.stat(), before)
    assert not list(existing.iterdir())
    assert list(existing.parent.iterdir()) == [existing]
