"""Bootloader text-dump, Intel HEX, and Motorola S-Record reconstructor for analysis-mcp."""

from __future__ import annotations

import hashlib
import os
import re
import time
import uuid
from binascii import unhexlify
from collections.abc import Iterable
from dataclasses import dataclass
from functools import partial
from operator import itemgetter
from pathlib import Path
from threading import Event
from typing import Any, Literal, TypeVar

from .errors import ToolInputError, WorkspaceViolation
from .lifecycle import _check_cancelled
from .workspace import _pending_output_dir, _pin_workspace_root, _read_workspace_bytes, _WorkspaceRoot

MAX_RECONSTRUCT_INPUT_BYTES = 64 * 1024 * 1024
MAX_RECONSTRUCT_OUTPUT_BYTES = 32 * 1024 * 1024
_MAX_GAPS_REPORTED = 128
_ANSI_ESC_RE = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]")
_SAFE_OUT_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
_HEX_ADDR_RE = re.compile(r"^(?:0[xX])?([0-9a-fA-F]{1,16})$")
_T = TypeVar("_T")

# U-Boot md.b/md.w/md.l, Cisco ROMMON/IOS, xxd, hexdump -C line patterns
_COLON_DUMP_RE = re.compile(r"(?:0[xX])?([0-9a-fA-F]{1,16}):\s+")
_HEXDUMP_C_RE = re.compile(r"([0-9a-fA-F]{4,16})\s{2,}([0-9a-fA-F]{2}(?:\s+[0-9a-fA-F]{2}){0,15})(?:\s+\|.*\|)?$")
_HEXDUMP_END_RE = re.compile(r"[0-9a-fA-F]{4,16}")
_HEX_TOKEN_RE = re.compile(r"^[0-9a-fA-F]+$")
_IHEX_CONTROL_LENGTHS = (0, 2, 4, 2, 4)  # Record types 01 through 05.
_SREC_ADDRESS_BYTES = {"0": 2, "1": 2, "2": 3, "3": 4, "5": 2, "6": 3, "7": 4, "8": 3, "9": 2}


@dataclass(frozen=True, slots=True)
class _RepeatedRow:
    row: bytes
    length: int
    phase: int = 0

    def clip(self, lo: int, hi: int) -> _RepeatedRow:
        return _RepeatedRow(self.row, hi - lo, (self.phase + lo) % len(self.row))

    def write(self, output: bytearray, offset: int, cancel: Event | None) -> None:
        pattern = self.row[self.phase:] + self.row[:self.phase] if self.phase else self.row
        block = pattern * min((self.length + len(pattern) - 1) // len(pattern), 4096)
        for pos in range(0, self.length, len(block)):
            _check_cancelled(cancel)
            count = min(len(block), self.length - pos)
            start = offset + pos
            output[start : start + count] = block if count == len(block) else block[:count]


_Segment = tuple[int, bytes | _RepeatedRow]


@dataclass
class _ParseStats:
    detected_format: str
    segments: list[_Segment]
    parsed_lines: int = 0
    skipped_lines: int = 0
    checksum_verified: bool = False
    checksum_errors: int = 0
    eof_seen: bool = False
    word_size_detected: int | None = None
    start_address_hint: int | None = None
    malformed_record: bool = False

    def reject_record(self) -> None:
        self.skipped_lines += 1
        self.malformed_record = True

    def verify_records(self) -> None:
        self.checksum_verified = self.eof_seen and not self.malformed_record and self.checksum_errors == 0


def _checked_items(items: Iterable[_T], cancel: Event | None) -> Iterable[_T]:
    if cancel is None:
        return items

    def iter_checked() -> Iterable[_T]:
        for index, item in enumerate(items):
            if index % 256 == 0:
                _check_cancelled(cancel)
            yield item

    return iter_checked()


def _parse_optional_addr(raw: str | None, field: str) -> int | None:
    if raw is None or not str(raw).strip():
        return None
    m = _HEX_ADDR_RE.fullmatch(str(raw).strip())
    if m is None:
        raise ToolInputError(f"invalid {field} {raw!r}: expected hex address like '0x08000000'")
    return int(m.group(1), 16)


def _detect_format(sample_lines: Iterable[str]) -> str:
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
        if 11 <= len(line) <= 521 and line.startswith(":") and _HEX_TOKEN_RE.fullmatch(line[1:]):
            ihex_hits += 1
        elif 10 <= len(line) <= 514 and line[0] == "S" and line[1] in _SREC_ADDRESS_BYTES and (
            _HEX_TOKEN_RE.fullmatch(line[2:])
        ):
            srec_hits += 1
        elif _HEXDUMP_C_RE.match(line):
            hexdump_hits += 1
        elif (match := _COLON_DUMP_RE.match(line)) and _colon_payload(line[match.end():], bytes_only=True) is not None:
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


def _decode_record(
    line: str, prefix: int, overhead: int, checksum: int, stats: _ParseStats,
) -> bytes | None:
    # Both formats have a one-byte length field. Bound the slice and decode before allocating a record.
    length = len(line) - prefix
    if not 2 * overhead <= length <= 2 * (overhead + 255):
        stats.reject_record()
        return None
    try:
        record = unhexlify(line[prefix:])
    except ValueError:
        stats.reject_record()
        return None
    if len(record) != record[0] + overhead:
        stats.reject_record()
        return None
    if sum(record) & 0xFF != checksum:
        stats.checksum_errors += 1
        stats.skipped_lines += 1
        return None
    return record


def _parse_ihex(lines: Iterable[str]) -> _ParseStats:
    stats = _ParseStats(detected_format="ihex", segments=[])
    base = wrap_to = 0
    limit = 1 << 32
    for raw in lines:
        line = _ANSI_ESC_RE.sub("", raw).strip()
        if not line:
            continue
        if not line.startswith(":"):
            stats.skipped_lines += 1
            continue
        if stats.eof_seen:
            stats.reject_record()
            continue
        record = _decode_record(line, 1, 5, 0, stats)
        if record is None:
            continue
        byte_count = record[0]
        offset = (record[1] << 8) | record[2]
        rec_type = record[3]
        if rec_type == 0:
            if byte_count:
                addr = base + offset
                payload = record[4:-1]
                until_wrap = limit - addr
                if byte_count > until_wrap:
                    stats.segments.append((addr, payload[:until_wrap]))
                    stats.segments.append((wrap_to, payload[until_wrap:]))
                else:
                    stats.segments.append((addr, payload))
        elif (
            offset or rec_type > len(_IHEX_CONTROL_LENGTHS) or byte_count != _IHEX_CONTROL_LENGTHS[rec_type - 1]
        ):
            stats.reject_record()
            continue
        elif rec_type == 1:
            stats.eof_seen = True
        elif rec_type == 2:
            # Segment mode wraps within the selected 64 KiB segment.
            base = wrap_to = int.from_bytes(record[4:-1], "big") << 4
            limit = base + (1 << 16)
        elif rec_type == 4:
            # Linear mode wraps only at 4 GiB, regardless of the base.
            base = int.from_bytes(record[4:-1], "big") << 16
            wrap_to = 0
            limit = 1 << 32
        elif rec_type == 3:
            cs = (record[4] << 8) | record[5]
            ip = (record[6] << 8) | record[7]
            stats.start_address_hint = (cs << 4) + ip
        else:
            stats.start_address_hint = int.from_bytes(record[4:-1], "big")
        stats.parsed_lines += 1
    stats.verify_records()
    return stats


def _parse_srec(lines: Iterable[str]) -> _ParseStats:
    stats = _ParseStats(detected_format="srec", segments=[])
    data_records = widest_address = 0
    declared_count: int | None = None
    header_seen = False
    for raw in lines:
        line = _ANSI_ESC_RE.sub("", raw).strip()
        if not line:
            continue
        if len(line) < 2 or line[0] != "S" or line[1] not in "0123456789":
            stats.skipped_lines += 1
            continue
        rec_type = line[1]
        alen = _SREC_ADDRESS_BYTES.get(rec_type)
        if alen is None or stats.eof_seen:
            stats.reject_record()
            continue
        record = _decode_record(line, 2, 1, 0xFF, stats)
        if record is None:
            continue
        payload_len = record[0] - alen - 1
        if payload_len < 0:
            stats.reject_record()
            continue
        addr = int.from_bytes(record[1 : 1 + alen], "big")
        if rec_type in "123":
            if addr + payload_len > 1 << (alen * 8):
                stats.reject_record()
                continue
            data_records += 1
            widest_address = max(alen, widest_address)
            if payload_len:
                stats.segments.append((addr, record[1 + alen : -1]))
        elif rec_type == "0":
            if header_seen or data_records or declared_count is not None:
                stats.reject_record()
                continue
            header_seen = True
        elif rec_type in "56":
            if payload_len or declared_count is not None or addr != data_records:
                stats.reject_record()
                continue
            declared_count = addr
        else:
            if payload_len or (widest_address and alen != widest_address):
                stats.reject_record()
                continue
            stats.start_address_hint = addr
            stats.eof_seen = True
        stats.parsed_lines += 1
    if declared_count is not None and declared_count != data_records:
        # The previously accepted count did not include all data records.
        stats.parsed_lines -= 1
        stats.reject_record()
    stats.verify_records()
    return stats


def _colon_payload(
    rest: str, *, bytes_only: bool = False, swap_words: bool = False, allow_grouped_bytes: bool = False,
) -> tuple[bytes, int] | None:
    body, pipe, _ = rest.partition("|")
    # Word dumps can group their hex columns with spaces when a pipe explicitly delimits the sidebar.
    # xxd has a two-space delimiter; a pipe can also be a literal byte in its sidebar.
    if bytes_only or not pipe or not rest.endswith("|"):
        body = body.partition("  ")[0]
    if not body:
        return None
    if bytes_only:
        try:
            return bytes.fromhex(body), 1
        except ValueError:
            return None

    tokens = body.split()
    if not tokens:
        return None
    width = len(tokens[0])
    if width not in (2, 4, 8, 16) or any(len(token) != width for token in tokens):
        if not allow_grouped_bytes:
            return None
        width = 2
    try:
        data = (
            b"".join(unhexlify(token)[::-1] for token in tokens)
            if swap_words and width > 2 else bytes.fromhex(body)
        )
    except ValueError:
        return None
    return data, width // 2


def _parse_text_hex_dump(
    lines: Iterable[str],
    *,
    fmt: str,
    word_endianness: Literal["big", "little"],
    auto: bool,
) -> _ParseStats:
    stats = _ParseStats(detected_format=fmt, segments=[])
    canonical = fmt == "hexdump"
    swap_words = not canonical and word_endianness == "little"
    allow_grouped_bytes = auto and not swap_words
    previous: tuple[int, bytes] | None = None
    repeat_pending = False

    for raw in lines:
        line = _ANSI_ESC_RE.sub("", raw).strip()
        if not line:
            continue

        if line == "*" and (canonical or (auto and stats.parsed_lines)):
            if previous is None or len(previous[1]) != 16 or repeat_pending:
                raise ToolInputError("ambiguous '*' repeat marker; provide a complete hexdump -C or an unsqueezed dump")
            repeat_pending = True
            continue

        row = _HEXDUMP_C_RE.match(line) if canonical else None
        end = row is None and canonical and _HEXDUMP_END_RE.fullmatch(line)
        if repeat_pending:
            if not (row or end) or previous is None:
                raise ToolInputError("hexdump '*' repeat needs a following data row or final offset")
            first = previous[0] + len(previous[1])
            count = int(row[1] if row else line, 16) - first
            if count <= 0 or count % len(previous[1]):
                raise ToolInputError("hexdump '*' repeat needs an increasing offset aligned to the previous row")
            stats.segments.append((first, _RepeatedRow(previous[1], count)))
            repeat_pending = False

        if row:
            addr = int(row[1], 16)
            data = bytes.fromhex(" ".join(row[2].split()))
            previous = addr, data
            word_bytes = 1
        else:
            previous = None
            if end:
                continue
            match = _COLON_DUMP_RE.match(line)
            if not match:
                stats.skipped_lines += 1
                continue
            payload = _colon_payload(
                line[match.end():], bytes_only=canonical, swap_words=swap_words,
                allow_grouped_bytes=allow_grouped_bytes,
            )
            if payload is None:
                stats.skipped_lines += 1
                continue
            addr = int(match[1], 16)
            data, word_bytes = payload

        if stats.word_size_detected is None:
            stats.word_size_detected = word_bytes
        stats.segments.append((addr, data))
        stats.parsed_lines += 1

    if repeat_pending:
        raise ToolInputError("hexdump '*' repeat is missing its final offset")
    return stats


def _parse_dump(
    root: _WorkspaceRoot, path: str, format: str, word_endianness: Literal["big", "little"], cancel: Event | None,
) -> tuple[_ParseStats, str]:
    raw, clean_rel = _read_workspace_bytes(root, path, max_bytes=MAX_RECONSTRUCT_INPUT_BYTES)
    _check_cancelled(cancel)
    lines = raw.decode("utf-8", errors="replace").splitlines()
    del raw
    chosen_fmt = _detect_format(_checked_items(lines, cancel)) if format == "auto" else format
    source = _checked_items(lines, cancel)
    if chosen_fmt == "ihex":
        parsed = _parse_ihex(source)
    elif chosen_fmt == "srec":
        parsed = _parse_srec(source)
    else:
        parsed = _parse_text_hex_dump(source, fmt=chosen_fmt, word_endianness=word_endianness, auto=format == "auto")
    return parsed, clean_rel


def _clip_segments(
    segments: list[_Segment], start: int | None, end: int | None, cancel: Event | None,
) -> None:
    if start is None and end is None:
        return
    end_exclusive = None if end is None else end + 1
    kept = 0
    for segment in _checked_items(segments, cancel):
        addr, data = segment
        stop = addr + (data.length if isinstance(data, _RepeatedRow) else len(data))
        lo = max(start, addr) if start is not None else addr
        hi = min(end_exclusive, stop) if end_exclusive is not None else stop
        if lo < hi:
            if lo == addr and hi == stop:
                segments[kept] = segment
            else:
                left, right = lo - addr, hi - addr
                segments[kept] = (lo, data.clip(left, right) if isinstance(data, _RepeatedRow) else data[left:right])
            kept += 1
    del segments[kept:]


def _assemble_dump(
    parsed: _ParseStats, clean_rel: str, fill_byte: int, cancel: Event | None,
) -> tuple[bytearray, int, int, int, list[dict[str, Any]]]:
    segments = parsed.segments
    if not segments:
        raise ToolInputError(
            f"no valid data records reconstructed from {clean_rel!r} (format={parsed.detected_format}, "
            f"parsed_lines={parsed.parsed_lines}, skipped_lines={parsed.skipped_lines}, "
            f"checksum_errors={parsed.checksum_errors})"
        )
    min_addr = min(addr for addr, _ in _checked_items(segments, cancel))
    max_addr_excl = max(
        addr + (data.length if isinstance(data, _RepeatedRow) else len(data))
        for addr, data in _checked_items(segments, cancel)
    )
    span_bytes = max_addr_excl - min_addr
    if span_bytes > MAX_RECONSTRUCT_OUTPUT_BYTES:
        raise ToolInputError(
            f"reconstructed address span 0x{min_addr:x}..0x{max_addr_excl:x} ({span_bytes} bytes) exceeds "
            f"{MAX_RECONSTRUCT_OUTPUT_BYTES} byte limit; specify start_address/end_address to extract one region"
        )

    out_buf = bytearray([fill_byte]) * span_bytes
    # Overlay in input order: a later record wins where it overlaps an earlier one.
    for addr, data in _checked_items(segments, cancel):
        off = addr - min_addr
        if isinstance(data, _RepeatedRow):
            data.write(out_buf, off, cancel)
        else:
            out_buf[off : off + len(data)] = data

    segments.sort(key=itemgetter(0))
    gaps: list[dict[str, Any]] = []
    gap_count = missing_bytes = 0
    covered_until = min_addr
    for addr, data in _checked_items(segments, cancel):
        if addr > covered_until:
            length = addr - covered_until
            gap_count += 1
            missing_bytes += length
            if len(gaps) < _MAX_GAPS_REPORTED:
                gaps.append({
                    "start": covered_until,
                    "start_hex": f"0x{covered_until:08x}",
                    "end": addr,
                    "end_hex": f"0x{addr:08x}",
                    "length": length,
                })
        covered_until = max(covered_until, addr + (data.length if isinstance(data, _RepeatedRow) else len(data)))
    return out_buf, min_addr, span_bytes - missing_bytes, gap_count, gaps


def _publish_dump(root: _WorkspaceRoot, final_name: str, out_buf: bytearray, cancel: Event | None) -> str:
    _check_cancelled(cancel)
    checkpoint = partial(_check_cancelled, cancel) if cancel is not None else None
    with _pending_output_dir(root, "scripts") as pending:
        out_file = pending.path / final_name
        fd = os.open(out_file, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC, 0o600)
        try:
            with os.fdopen(fd, "wb", closefd=False) as fout:
                fout.write(out_buf)
                fout.flush()
                os.fsync(fd)
        finally:
            os.close(fd)
        tag = f"reconstruct_{time.strftime('%Y%m%dT%H%M%SZ', time.gmtime())}_{uuid.uuid4().hex[:12]}"
        try:
            dest_dir = pending.publish(tag, before_rename=checkpoint)
        except OSError as exc:
            raise WorkspaceViolation(f"cannot publish reconstructed dump: {exc}") from exc
        return (dest_dir / final_name).relative_to(root.path).as_posix()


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
    cancel: Event | None = None,
) -> dict[str, Any]:
    """Reconstruct a binary artifact from IHEX, Motorola SREC, U-Boot md, Cisco, or hexdump text."""
    _check_cancelled(cancel)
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

    with _pin_workspace_root(workspace) as root:
        parsed, clean_rel = _parse_dump(root, path, format, word_endianness, cancel)
        _clip_segments(parsed.segments, filter_start, filter_end, cancel)
        out_buf, min_addr, covered_bytes, total_gaps, gaps = _assemble_dump(parsed, clean_rel, fill_byte, cancel)
        out_sha256 = hashlib.sha256(out_buf).hexdigest()
        base_stem = re.sub(r"[^A-Za-z0-9._-]+", "_", Path(clean_rel).stem).strip(".") or "dump"
        final_name = clean_out_name or f"{base_stem[:64]}_reconstructed.bin"
        out_rel = _publish_dump(root, final_name, out_buf, cancel)
    span_bytes = len(out_buf)

    return {
        "source_path": clean_rel,
        "detected_format": parsed.detected_format,
        "word_endianness": word_endianness,
        "word_size_detected": parsed.word_size_detected,
        "checksum_verified": parsed.checksum_verified,
        "checksum_errors": parsed.checksum_errors,
        "eof_seen": parsed.eof_seen,
        "parsed_lines": parsed.parsed_lines,
        "skipped_lines": parsed.skipped_lines,
        "min_address": f"0x{min_addr:08x}",
        "max_address": f"0x{min_addr + span_bytes - 1:08x}",
        "start_address_hint": f"0x{parsed.start_address_hint:08x}" if parsed.start_address_hint is not None else None,
        "fill_byte": fill_byte,
        "span_bytes": span_bytes,
        "covered_bytes": covered_bytes,
        "coverage_ratio": round(covered_bytes / span_bytes, 6),
        "gap_count": total_gaps,
        "gaps_truncated": total_gaps > len(gaps),
        "address_gaps": gaps,
        "output_path": out_rel,
        "saved_outputs": [{"rel_path": out_rel, "size_bytes": span_bytes, "sha256": out_sha256}],
        "sha256": out_sha256,
    }
