"""Tests for bootloader text-dump, Intel HEX, and Motorola S-Record reconstruction."""

from __future__ import annotations

from pathlib import Path

import pytest

from bench_analysis_mcp import reconstruct
from bench_analysis_mcp.errors import ToolInputError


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
