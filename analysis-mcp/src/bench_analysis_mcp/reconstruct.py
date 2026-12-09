"""Bootloader text-dump, Intel HEX, and Motorola S-Record reconstructor for analysis-mcp."""

from __future__ import annotations

import hashlib
import os
import re
import time
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

from .errors import ToolInputError
from .workspace import (
    _assert_unchanged_file,
    _pending_output_dir,
    canonical_workspace,
    ensure_cache_dir,
    open_workspace_ro,
)

MAX_RECONSTRUCT_INPUT_BYTES = 64 * 1024 * 1024
MAX_RECONSTRUCT_OUTPUT_BYTES = 32 * 1024 * 1024
_MAX_GAPS_REPORTED = 128
_ANSI_ESC_RE = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]")
_SAFE_OUT_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
_HEX_ADDR_RE = re.compile(r"^(?:0[xX])?([0-9a-fA-F]{1,16})$")

# U-Boot md.b/md.w/md.l, Cisco ROMMON/IOS, xxd, hexdump -C line patterns
_COLON_DUMP_RE = re.compile(r"^\s*(?:0[xX])?([0-9a-fA-F]{1,16}):\s+(.+?)\s*$")
_HEXDUMP_C_RE = re.compile(r"^\s*([0-9a-fA-F]{4,16})\s{2,}([0-9a-fA-F]{2}(?:\s+[0-9a-fA-F]{2})*)(?:\s+\|.*\|\s*)?$")
_HEX_TOKEN_RE = re.compile(r"^[0-9a-fA-F]+$")


@dataclass
class _ParseStats:
    detected_format: str
    segments: list[tuple[int, bytes]]
    parsed_lines: int = 0
    skipped_lines: int = 0
    checksum_verified: bool = False
    checksum_errors: int = 0
    eof_seen: bool = False
    word_size_detected: int | None = None
    start_address_hint: int | None = None


def _parse_optional_addr(raw: str | None, field: str) -> int | None:
    if raw is None or not str(raw).strip():
        return None
    m = _HEX_ADDR_RE.fullmatch(str(raw).strip())
    if m is None:
        raise ToolInputError(f"invalid {field} {raw!r}: expected hex address like '0x08000000'")
    return int(m.group(1), 16)


def _detect_format(sample_lines: list[str]) -> str:
    ihex_hits = 0
    srec_hits = 0
    hexdump_hits = 0
    colon_hits = 0
    scanned = 0
    for raw in sample_lines:
        line = _ANSI_ESC_RE.sub("", raw).strip()
        if not line:
            continue
        scanned += 1
        if line.startswith(":") and len(line) >= 11 and _HEX_TOKEN_RE.fullmatch(line[1:]):
            ihex_hits += 1
        elif len(line) >= 10 and line[0] == "S" and line[1] in "012356789" and _HEX_TOKEN_RE.fullmatch(line[2:]):
            srec_hits += 1
        elif _HEXDUMP_C_RE.match(line):
            hexdump_hits += 1
        elif _COLON_DUMP_RE.match(line):
            colon_hits += 1
        if max(ihex_hits, srec_hits, hexdump_hits, colon_hits) >= 32 or scanned >= 20_000:
            break

    best = max(
        (("ihex", ihex_hits), ("srec", srec_hits), ("hexdump", hexdump_hits), ("uboot_md", colon_hits)),
        key=lambda kv: kv[1],
    )
    if best[1] == 0:
        raise ToolInputError(
            "could not auto-detect dump format (no Intel HEX, Motorola S-Record, hexdump -C, or addr: hex lines found)"
        )
    return best[0]


def _parse_ihex(lines: list[str]) -> _ParseStats:
    stats = _ParseStats(detected_format="ihex", segments=[])
    upper_linear = 0
    upper_segment = 0
    for raw in lines:
        line = _ANSI_ESC_RE.sub("", raw).strip()
        if not line:
            continue
        if not line.startswith(":"):
            stats.skipped_lines += 1
            continue
        body = line[1:]
        if len(body) < 10 or len(body) % 2 != 0 or not _HEX_TOKEN_RE.fullmatch(body):
            stats.skipped_lines += 1
            continue
        raw_bytes = bytes.fromhex(body)
        byte_count = raw_bytes[0]
        if len(raw_bytes) != byte_count + 5:
            stats.skipped_lines += 1
            continue
        if (sum(raw_bytes) & 0xFF) != 0:
            stats.checksum_errors += 1
            stats.skipped_lines += 1
            continue
        addr16 = (raw_bytes[1] << 8) | raw_bytes[2]
        rec_type = raw_bytes[3]
        payload = raw_bytes[4 : 4 + byte_count]
        stats.parsed_lines += 1
        if rec_type == 0x00:
            full_addr = upper_linear + upper_segment + addr16
            stats.segments.append((full_addr, payload))
        elif rec_type == 0x01:
            stats.eof_seen = True
            break
        elif rec_type == 0x02 and byte_count == 2:
            upper_segment = ((payload[0] << 8) | payload[1]) << 4
            upper_linear = 0
        elif rec_type == 0x04 and byte_count == 2:
            upper_linear = ((payload[0] << 8) | payload[1]) << 16
            upper_segment = 0
        elif rec_type == 0x03 and byte_count == 4:
            cs = (payload[0] << 8) | payload[1]
            ip = (payload[2] << 8) | payload[3]
            stats.start_address_hint = (cs << 4) + ip
        elif rec_type == 0x05 and byte_count == 4:
            stats.start_address_hint = int.from_bytes(payload, "big")
    stats.checksum_verified = stats.parsed_lines > 0 and stats.checksum_errors == 0 and stats.eof_seen
    return stats


def _parse_srec(lines: list[str]) -> _ParseStats:
    stats = _ParseStats(detected_format="srec", segments=[])
    addr_lens = {"0": 2, "1": 2, "2": 3, "3": 4, "5": 2, "6": 3, "7": 4, "8": 3, "9": 2}
    for raw in lines:
        line = _ANSI_ESC_RE.sub("", raw).strip()
        if not line:
            continue
        if len(line) < 10 or line[0] != "S" or line[1] not in addr_lens:
            stats.skipped_lines += 1
            continue
        rec_type = line[1]
        hex_part = line[2:]
        if len(hex_part) % 2 != 0 or not _HEX_TOKEN_RE.fullmatch(hex_part):
            stats.skipped_lines += 1
            continue
        raw_bytes = bytes.fromhex(hex_part)
        byte_count = raw_bytes[0]
        if len(raw_bytes) != byte_count + 1 or byte_count < addr_lens[rec_type] + 1:
            stats.skipped_lines += 1
            continue
        if (sum(raw_bytes) & 0xFF) != 0xFF:
            stats.checksum_errors += 1
            stats.skipped_lines += 1
            continue
        alen = addr_lens[rec_type]
        addr = int.from_bytes(raw_bytes[1 : 1 + alen], "big")
        payload = raw_bytes[1 + alen : -1]
        stats.parsed_lines += 1
        if rec_type in ("1", "2", "3"):
            stats.segments.append((addr, payload))
        elif rec_type in ("7", "8", "9"):
            stats.start_address_hint = addr
            stats.eof_seen = True
            break
    stats.checksum_verified = stats.parsed_lines > 0 and stats.checksum_errors == 0 and stats.eof_seen
    return stats


def _parse_text_hex_dump(
    lines: list[str],
    *,
    fmt: str,
    word_endianness: Literal["big", "little"],
) -> _ParseStats:
    stats = _ParseStats(detected_format=fmt, segments=[], checksum_verified=False)
    for raw in lines:
        line = _ANSI_ESC_RE.sub("", raw).rstrip("\r\n")
        if not line.strip():
            continue

        if fmt == "hexdump":
            m = _HEXDUMP_C_RE.match(line)
            if m is None:
                # Fallback to xxd style `00000000: 7f45 4c46 ...`
                cm = _COLON_DUMP_RE.match(line)
                if cm is None:
                    stats.skipped_lines += 1
                    continue
                addr = int(cm.group(1), 16)
                rest = cm.group(2)
            else:
                addr = int(m.group(1), 16)
                hex_part = m.group(2)
                data = bytes.fromhex("".join(hex_part.split()))
                stats.segments.append((addr, data))
                stats.parsed_lines += 1
                stats.word_size_detected = 1
                continue
        else:
            cm = _COLON_DUMP_RE.match(line)
            if cm is None:
                stats.skipped_lines += 1
                continue
            addr = int(cm.group(1), 16)
            rest = cm.group(2)

        # Strip trailing ASCII sidebar separated by 2+ spaces or `|` (common in U-Boot md / xxd / Cisco)
        body = rest.split("  ", 1)[0]
        if "|" in body:
            body = body.split("|", 1)[0]
        tokens = body.strip().split()
        if not tokens:
            stats.skipped_lines += 1
            continue

        # Collect leading contiguous pure-hex tokens of consistent even length (2, 4, 8, or 16 hex chars).
        # In xxd 16-bit grouping (`hexdump` fallback), an odd-length final line ends with a single 2-hex-char byte.
        hex_tokens: list[str] = []
        expected_len: int | None = None
        for idx, tok in enumerate(tokens):
            if not _HEX_TOKEN_RE.fullmatch(tok) or len(tok) not in (2, 4, 8, 16):
                break
            if expected_len is None:
                expected_len = len(tok)
            elif len(tok) != expected_len:
                if fmt == "hexdump" and expected_len == 4 and len(tok) == 2 and idx == len(tokens) - 1:
                    hex_tokens.append(tok)
                break
            hex_tokens.append(tok)

        if not hex_tokens or expected_len is None:
            stats.skipped_lines += 1
            continue

        word_bytes = expected_len // 2
        if stats.word_size_detected is None:
            stats.word_size_detected = word_bytes

        row_bytes = bytearray()
        for tok in hex_tokens:
            raw_tok = bytes.fromhex(tok)
            if word_bytes > 1 and word_endianness == "little" and fmt in ("uboot_md", "cisco"):
                raw_tok = raw_tok[::-1]
            row_bytes.extend(raw_tok)

        stats.segments.append((addr, bytes(row_bytes)))
        stats.parsed_lines += 1

    return stats


def reconstruct_binary_dump(
    workspace: Path,
    path: str,
    *,
    format: Literal["auto", "ihex", "srec", "uboot_md", "cisco", "hexdump"] = "auto",
    word_endianness: Literal["big", "little"] = "big",
    fill_byte: int = 0xFF,
    start_address: str | None = None,
    end_address: str | None = None,
    output_name: str | None = None,
) -> dict[str, Any]:
    """Reconstruct a binary artifact from IHEX, Motorola SREC, U-Boot md, Cisco, or hexdump text."""
    if format not in ("auto", "ihex", "srec", "uboot_md", "cisco", "hexdump"):
        raise ToolInputError(f"unsupported format {format!r}")
    if word_endianness not in ("big", "little"):
        raise ToolInputError("word_endianness must be 'big' or 'little'")
    if type(fill_byte) is not int or not 0 <= fill_byte <= 255:
        raise ToolInputError("fill_byte must be an integer in 0..255")

    filter_start = _parse_optional_addr(start_address, "start_address")
    filter_end = _parse_optional_addr(end_address, "end_address")
    if filter_start is not None and filter_end is not None and filter_end < filter_start:
        raise ToolInputError("end_address must be >= start_address")

    clean_out_name: str | None = None
    if output_name is not None and output_name.strip():
        clean_out_name = output_name.strip()
        if not _SAFE_OUT_NAME_RE.fullmatch(clean_out_name):
            raise ToolInputError("output_name must be a bare ASCII filename (letters, digits, '.', '_', '-')")
        if not clean_out_name.lower().endswith(".bin"):
            clean_out_name += ".bin"

    ws = canonical_workspace(workspace)
    with open_workspace_ro(ws, path, max_bytes=MAX_RECONSTRUCT_INPUT_BYTES) as (fh, st, clean_rel):
        raw_bytes = fh.read(st.st_size + 1)
        if len(raw_bytes) != st.st_size:
            raise ToolInputError(f"file {clean_rel!r} changed size while reading")
        _assert_unchanged_file(fh.fileno(), st, clean_rel)

    text = raw_bytes.decode("utf-8", errors="replace")
    lines = text.splitlines()
    chosen_fmt = _detect_format(lines) if format == "auto" else format

    if chosen_fmt == "ihex":
        parsed = _parse_ihex(lines)
    elif chosen_fmt == "srec":
        parsed = _parse_srec(lines)
    else:
        parsed = _parse_text_hex_dump(lines, fmt=chosen_fmt, word_endianness=word_endianness)

    # Apply optional [filter_start, filter_end] clipping
    filtered: list[tuple[int, bytes]] = []
    for seg_addr, seg_data in parsed.segments:
        if not seg_data:
            continue
        seg_end = seg_addr + len(seg_data) - 1
        lo = seg_addr if filter_start is None else max(seg_addr, filter_start)
        hi = seg_end if filter_end is None else min(seg_end, filter_end)
        if lo > hi:
            continue
        filtered.append((lo, seg_data[lo - seg_addr : hi - seg_addr + 1]))

    if not filtered:
        raise ToolInputError(
            f"no valid data records reconstructed from {clean_rel!r} (format={chosen_fmt}, "
            f"parsed_lines={parsed.parsed_lines}, skipped_lines={parsed.skipped_lines}, "
            f"checksum_errors={parsed.checksum_errors})"
        )

    min_addr = min(addr for addr, _ in filtered)
    max_addr_excl = max(addr + len(data) for addr, data in filtered)
    span_bytes = max_addr_excl - min_addr
    if span_bytes > MAX_RECONSTRUCT_OUTPUT_BYTES:
        raise ToolInputError(
            f"reconstructed address span 0x{min_addr:x}..0x{max_addr_excl:x} ({span_bytes} bytes) exceeds "
            f"{MAX_RECONSTRUCT_OUTPUT_BYTES} byte limit; specify start_address/end_address to extract one region"
        )

    out_buf = bytearray([fill_byte]) * span_bytes
    # Merge covered intervals to compute exact coverage and gaps
    intervals: list[tuple[int, int]] = []
    for addr, data in filtered:
        off = addr - min_addr
        out_buf[off : off + len(data)] = data
        intervals.append((addr, addr + len(data)))

    intervals.sort()
    merged: list[list[int]] = []
    for lo, hi in intervals:
        if merged and lo <= merged[-1][1]:
            if hi > merged[-1][1]:
                merged[-1][1] = hi
        else:
            merged.append([lo, hi])

    covered_bytes = sum(hi - lo for lo, hi in merged)
    gaps: list[dict[str, Any]] = []
    total_gaps = 0
    gaps_truncated = False
    for idx in range(len(merged) - 1):
        gap_lo = merged[idx][1]
        gap_hi = merged[idx + 1][0]
        if gap_hi > gap_lo:
            total_gaps += 1
            if len(gaps) < _MAX_GAPS_REPORTED:
                gaps.append(
                    {
                        "start": gap_lo,
                        "start_hex": f"0x{gap_lo:08x}",
                        "end": gap_hi,
                        "end_hex": f"0x{gap_hi:08x}",
                        "length": gap_hi - gap_lo,
                    }
                )
            else:
                gaps_truncated = True

    out_sha256 = hashlib.sha256(out_buf).hexdigest()
    base_stem = re.sub(r"[^A-Za-z0-9._-]+", "_", Path(clean_rel).stem).strip(".") or "dump"
    final_name = clean_out_name or f"{base_stem[:64]}_reconstructed.bin"

    cache_root = ensure_cache_dir(ws, "scripts")
    with _pending_output_dir(cache_root) as pending:
        out_file = pending / final_name
        fd = os.open(out_file, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC, 0o600)
        try:
            with os.fdopen(fd, "wb", closefd=False) as fout:
                fout.write(out_buf)
                fout.flush()
                os.fsync(fd)
        finally:
            os.close(fd)
        tag = f"reconstruct_{time.strftime('%Y%m%dT%H%M%SZ', time.gmtime())}_{uuid.uuid4().hex[:12]}"
        dest_dir = cache_root / tag
        pending.rename(dest_dir)
        out_rel = (dest_dir / final_name).relative_to(ws).as_posix()

    return {
        "source_path": clean_rel,
        "detected_format": chosen_fmt,
        "word_endianness": word_endianness,
        "word_size_detected": parsed.word_size_detected,
        "checksum_verified": parsed.checksum_verified,
        "checksum_errors": parsed.checksum_errors,
        "eof_seen": parsed.eof_seen,
        "parsed_lines": parsed.parsed_lines,
        "skipped_lines": parsed.skipped_lines,
        "min_address": f"0x{min_addr:08x}",
        "max_address": f"0x{max_addr_excl - 1:08x}",
        "start_address_hint": f"0x{parsed.start_address_hint:08x}" if parsed.start_address_hint is not None else None,
        "fill_byte": fill_byte,
        "span_bytes": span_bytes,
        "covered_bytes": covered_bytes,
        "coverage_ratio": round(covered_bytes / span_bytes, 6) if span_bytes else 0.0,
        "gap_count": total_gaps,
        "gaps_truncated": gaps_truncated,
        "address_gaps": gaps,
        "output_path": out_rel,
        "saved_outputs": [{"rel_path": out_rel, "size_bytes": span_bytes, "sha256": out_sha256}],
        "sha256": out_sha256,
    }
