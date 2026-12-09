"""Streaming binary diff/patch verification and CAN log A/B differential analysis."""

from __future__ import annotations

import hashlib
import json
import math
import re
import sys
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, BinaryIO

from .byte_stats import byte_histogram, entropy_from_counts
from .errors import ToolInputError
from .workspace import _assert_unchanged_file, canonical_workspace, open_workspace_ro

_DIFF_CHUNK_BYTES = 256 * 1024
_DIFF_SUBBLOCK_BYTES = 4096
_NONZERO_BYTES_RE = re.compile(rb"[^\x00]+")
MAX_DIFF_REGIONS = 1000
_REGION_PREVIEW_BYTES = 64

MAX_CAN_DIFF_IDS = 2048
_MAX_CAN_LINE_BYTES = 256 * 1024
_MAX_CAN_FRAMES_PER_LOG = 500_000
_CAN_STD_ID_RE = re.compile(r"^0[xX][0-7][0-9A-Fa-f]{2}$")
_CAN_EXT_ID_RE = re.compile(r"^0[xX][01][0-9A-Fa-f]{7}$")
_CAN_DATA_HEX_RE = re.compile(r"^(?:[0-9A-Fa-f]{2}){0,8}$")


@dataclass
class _OpenRegion:
    offset: int
    length: int
    kind: str
    a_preview: bytearray = field(default_factory=bytearray)
    b_preview: bytearray = field(default_factory=bytearray)

    def to_dict(self) -> dict[str, Any]:
        return {
            "offset": self.offset,
            "offset_hex": f"0x{self.offset:08x}",
            "end_offset": self.offset + self.length,
            "end_hex": f"0x{self.offset + self.length:08x}",
            "length": self.length,
            "kind": self.kind,
            "a_preview_hex": self.a_preview.hex(" "),
            "b_preview_hex": self.b_preview.hex(" "),
        }


def _read_chunk(fh: BinaryIO, max_len: int) -> bytes:
    if max_len <= 0:
        return b""
    buf = fh.read(max_len)
    return buf


def diff_workspace_binaries(
    workspace: Path,
    path_a: str,
    path_b: str,
    *,
    max_regions: int = 256,
    pad_byte: int | None = None,
) -> dict[str, Any]:
    """Stream-compare two workspace binaries with SHA-256, entropy delta, and bounded diff regions.

    When ``pad_byte`` is provided (0..255, e.g. ``0xFF`` for SPI NOR flashrom tail padding),
    positions past the shorter file's end are compared against ``pad_byte`` instead of being
    unconditionally treated as differing.
    """
    if type(max_regions) is not int or not 1 <= max_regions <= MAX_DIFF_REGIONS:
        raise ToolInputError(f"max_regions must be an integer in 1..{MAX_DIFF_REGIONS}")
    if pad_byte is not None and (type(pad_byte) is not int or not 0 <= pad_byte <= 255):
        raise ToolInputError("pad_byte must be None or an integer in 0..255")

    ws = canonical_workspace(workspace)
    with open_workspace_ro(ws, path_a) as (fh_a, st_a, rel_a), open_workspace_ro(ws, path_b) as (fh_b, st_b, rel_b):
        size_a = st_a.st_size
        size_b = st_b.st_size
        total_span = max(size_a, size_b)

        sha_a = hashlib.sha256()
        sha_b = hashlib.sha256()
        hist_a: Counter[int] = Counter()
        hist_b: Counter[int] = Counter()

        regions: list[dict[str, Any]] = []
        total_regions = 0
        regions_truncated = False
        total_diff_bytes = 0
        current: _OpenRegion | None = None

        def flush_current() -> None:
            nonlocal current, total_regions, regions_truncated
            if current is None:
                return
            total_regions += 1
            if len(regions) < max_regions:
                regions.append(current.to_dict())
            else:
                regions_truncated = True
            current = None

        def record_diff_span(
            start_off: int,
            kind: str,
            slice_a: bytes,
            slice_b: bytes,
            length: int,
        ) -> None:
            nonlocal current, total_diff_bytes
            if length <= 0:
                return
            total_diff_bytes += length
            if current is not None and current.kind == kind and current.offset + current.length == start_off:
                need_a = _REGION_PREVIEW_BYTES - len(current.a_preview)
                if need_a > 0 and slice_a:
                    current.a_preview.extend(slice_a[:need_a])
                need_b = _REGION_PREVIEW_BYTES - len(current.b_preview)
                if need_b > 0 and slice_b:
                    current.b_preview.extend(slice_b[:need_b])
                current.length += length
            else:
                flush_current()
                current = _OpenRegion(
                    offset=start_off,
                    length=length,
                    kind=kind,
                    a_preview=bytearray(slice_a[:_REGION_PREVIEW_BYTES]),
                    b_preview=bytearray(slice_b[:_REGION_PREVIEW_BYTES]),
                )

        def compare_equal_slices(base_off: int, buf_a: bytes, buf_b: bytes, kind: str) -> None:
            n = len(buf_a)
            if buf_a == buf_b:
                flush_current()
                return
            # Sub-block coarse skip + C-speed big-int XOR and regex scan avoids per-byte Python loops.
            for sub in range(0, n, _DIFF_SUBBLOCK_BYTES):
                sub_end = min(sub + _DIFF_SUBBLOCK_BYTES, n)
                sa = buf_a[sub:sub_end]
                sb = buf_b[sub:sub_end]
                if sa == sb:
                    flush_current()
                    continue
                sub_len = sub_end - sub
                xor_bytes = (int.from_bytes(sa, "little") ^ int.from_bytes(sb, "little")).to_bytes(sub_len, "little")
                if b"\x00" not in xor_bytes:
                    record_diff_span(base_off + sub, kind, sa, sb, sub_len)
                    continue
                for match in _NONZERO_BYTES_RE.finditer(xor_bytes):
                    r0, r1 = match.start(), match.end()
                    record_diff_span(base_off + sub + r0, kind, sa[r0:r1], sb[r0:r1], r1 - r0)

        offset = 0
        pad_block = bytes([pad_byte]) * _DIFF_CHUNK_BYTES if pad_byte is not None else b""
        while offset < total_span:
            rem_a = max(0, size_a - offset)
            rem_b = max(0, size_b - offset)
            want_a = min(_DIFF_CHUNK_BYTES, rem_a)
            want_b = min(_DIFF_CHUNK_BYTES, rem_b)
            chunk_a = _read_chunk(fh_a, want_a)
            chunk_b = _read_chunk(fh_b, want_b)
            if len(chunk_a) != want_a or len(chunk_b) != want_b:
                raise ToolInputError("workspace file shortened while computing diff")

            if chunk_a and chunk_a == chunk_b:
                sha_a.update(chunk_a)
                sha_b.update(chunk_a)
                h_common = byte_histogram(chunk_a)
                hist_a.update(h_common)
                hist_b.update(h_common)
                flush_current()
                offset += len(chunk_a)
                continue

            if chunk_a:
                sha_a.update(chunk_a)
                hist_a.update(byte_histogram(chunk_a))
            if chunk_b:
                sha_b.update(chunk_b)
                hist_b.update(byte_histogram(chunk_b))

            common = min(len(chunk_a), len(chunk_b))
            if common:
                compare_equal_slices(offset, chunk_a[:common], chunk_b[:common], "modified")

            if len(chunk_a) > common:
                tail_a = chunk_a[common:]
                tail_off = offset + common
                if pad_byte is not None:
                    compare_equal_slices(tail_off, tail_a, pad_block[: len(tail_a)], "padded_diff")
                else:
                    record_diff_span(tail_off, "only_in_a", tail_a, b"", len(tail_a))
            elif len(chunk_b) > common:
                tail_b = chunk_b[common:]
                tail_off = offset + common
                if pad_byte is not None:
                    compare_equal_slices(tail_off, pad_block[: len(tail_b)], tail_b, "padded_diff")
                else:
                    record_diff_span(tail_off, "only_in_b", b"", tail_b, len(tail_b))

            step = max(len(chunk_a), len(chunk_b))
            if step == 0:
                break
            offset += step

        flush_current()
        _assert_unchanged_file(fh_a.fileno(), st_a, rel_a)
        _assert_unchanged_file(fh_b.fileno(), st_b, rel_b)

    ent_a = entropy_from_counts(hist_a, size_a)
    ent_b = entropy_from_counts(hist_b, size_b)
    identical = (total_diff_bytes == 0) and (pad_byte is not None or size_a == size_b)
    return {
        "path_a": rel_a,
        "path_b": rel_b,
        "size_a": size_a,
        "size_b": size_b,
        "size_delta": size_b - size_a,
        "sha256_a": sha_a.hexdigest(),
        "sha256_b": sha_b.hexdigest(),
        "entropy_a": ent_a,
        "entropy_b": ent_b,
        "entropy_delta": round(ent_b - ent_a, 4),
        "pad_byte": pad_byte,
        "identical": identical,
        "exact_same_bytes": (size_a == size_b and total_diff_bytes == 0),
        "total_differing_bytes": total_diff_bytes,
        "differing_ratio": round(total_diff_bytes / total_span, 6) if total_span else 0.0,
        "total_regions": total_regions,
        "returned_regions": len(regions),
        "regions_truncated": regions_truncated,
        "regions": regions,
    }


@dataclass(slots=True)
class _CanIdProfile:
    arb_id: str
    extended: bool
    count: int = 0
    first_ts: float | None = None
    last_ts: float | None = None
    dlc_mask: int = 0
    max_len: int = 0
    sample_data: bytes = b""
    last_data: bytes | None = None
    # Per-byte bit masks (up to 8 bytes for classic CAN): bits ever seen as 1 / ever seen as 0
    seen_one: list[int] = field(default_factory=lambda: [0] * 8)
    seen_zero: list[int] = field(default_factory=lambda: [0] * 8)
    # Per-byte consecutive +1 (byte, low nibble, high nibble) counters
    byte_inc: list[int] = field(default_factory=lambda: [0] * 8)
    lo_nib_inc: list[int] = field(default_factory=lambda: [0] * 8)
    hi_nib_inc: list[int] = field(default_factory=lambda: [0] * 8)
    transitions: list[int] = field(default_factory=lambda: [0] * 8)
    # Bounded set of distinct byte values seen per position (cap 64)
    distinct_vals: list[set[int]] = field(default_factory=lambda: [set() for _ in range(8)])

    def observe(self, ts: float | None, dlc: int, payload: bytes, rtr: bool) -> None:
        self.count += 1
        self.dlc_mask |= 1 << dlc
        if ts is not None:
            if self.first_ts is None or ts < self.first_ts:
                self.first_ts = ts
            if self.last_ts is None or ts > self.last_ts:
                self.last_ts = ts
        if rtr:
            return
        plen = len(payload)
        if not self.sample_data and plen:
            self.sample_data = payload
        if plen > self.max_len:
            self.max_len = plen
        prev = self.last_data
        for idx, b in enumerate(payload):
            self.seen_one[idx] |= b
            self.seen_zero[idx] |= (~b) & 0xFF
            dset = self.distinct_vals[idx]
            if len(dset) < 64:
                dset.add(b)
            if prev is not None and idx < len(prev):
                pb = prev[idx]
                self.transitions[idx] += 1
                if ((pb + 1) & 0xFF) == b:
                    self.byte_inc[idx] += 1
                if (((pb & 0x0F) + 1) & 0x0F) == (b & 0x0F):
                    self.lo_nib_inc[idx] += 1
                if (((pb >> 4) + 1) & 0x0F) == (b >> 4):
                    self.hi_nib_inc[idx] += 1
        self.last_data = payload

    def frequency_hz(self) -> float | None:
        if self.count < 2 or self.first_ts is None or self.last_ts is None:
            return None
        span = self.last_ts - self.first_ts
        if span <= 0:
            return None
        return round((self.count - 1) / span, 3)

    def changing_mask(self) -> list[int]:
        return [self.seen_one[i] & self.seen_zero[i] for i in range(self.max_len)]

    def counter_positions(self) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        for idx in range(self.max_len):
            tr = self.transitions[idx]
            if tr < 4:
                continue
            if self.byte_inc[idx] / tr >= 0.75:
                out.append({"byte": idx, "kind": "byte_counter", "confidence": round(self.byte_inc[idx] / tr, 2)})
            elif self.lo_nib_inc[idx] / tr >= 0.75 and (self.seen_one[idx] & self.seen_zero[idx] & 0x0F):
                out.append(
                    {"byte": idx, "kind": "low_nibble_counter", "confidence": round(self.lo_nib_inc[idx] / tr, 2)}
                )
            elif self.hi_nib_inc[idx] / tr >= 0.75 and (self.seen_one[idx] & self.seen_zero[idx] & 0xF0):
                out.append(
                    {"byte": idx, "kind": "high_nibble_counter", "confidence": round(self.hi_nib_inc[idx] / tr, 2)}
                )
        return out


def _profile_can_log(
    fh: BinaryIO, *, max_ids: int
) -> tuple[dict[tuple[bool, str], _CanIdProfile], int, int, bool, bool]:
    profiles: dict[tuple[bool, str], _CanIdProfile] = {}
    total_frames = 0
    malformed_lines = 0
    ids_truncated = False
    frames_truncated = False
    max_ts = sys.float_info.max

    while True:
        raw_line = fh.readline(_MAX_CAN_LINE_BYTES + 1)
        if not raw_line:
            break
        if len(raw_line) > _MAX_CAN_LINE_BYTES:
            malformed_lines += 1
            while raw_line and not raw_line.endswith(b"\n"):
                raw_line = fh.readline(_MAX_CAN_LINE_BYTES)
            continue
        if not raw_line.strip():
            continue
        try:
            rec = json.loads(raw_line.decode("utf-8"))
        except (ValueError, RecursionError):
            malformed_lines += 1
            continue
        if not isinstance(rec, dict):
            malformed_lines += 1
            continue
        aid = rec.get("id")
        extended = rec.get("extended")
        rtr = rec.get("rtr", False)
        data = rec.get("data")
        if not isinstance(aid, str) or type(extended) is not bool or type(rtr) is not bool:
            malformed_lines += 1
            continue
        if not (_CAN_EXT_ID_RE if extended else _CAN_STD_ID_RE).fullmatch(aid):
            malformed_lines += 1
            continue
        if not isinstance(data, str) or not _CAN_DATA_HEX_RE.fullmatch(data) or (rtr and data):
            malformed_lines += 1
            continue
        ts_raw = rec.get("ts")
        ts: float | None = None
        if "ts" in rec:
            if type(ts_raw) not in (int, float) or not math.isfinite(ts_raw) or not -max_ts <= ts_raw <= max_ts:
                malformed_lines += 1
                continue
            ts = float(ts_raw)
        dlc = rec.get("dlc", len(data) // 2)
        if type(dlc) is not int or not 0 <= dlc <= 8:
            malformed_lines += 1
            continue

        if total_frames >= _MAX_CAN_FRAMES_PER_LOG:
            frames_truncated = True
            break
        total_frames += 1

        norm_id = f"0x{int(aid, 16):08X}" if extended else f"0x{int(aid, 16):03X}"
        key = (extended, norm_id)
        prof = profiles.get(key)
        if prof is None:
            if len(profiles) >= max_ids:
                ids_truncated = True
                continue
            prof = _CanIdProfile(arb_id=norm_id, extended=extended)
            profiles[key] = prof
        prof.observe(ts, dlc, bytes.fromhex(data) if data else b"", rtr)

    return profiles, total_frames, malformed_lines, ids_truncated, frames_truncated


def _fmt_mask(mask: list[int]) -> str:
    return " ".join(f"{b:02X}" for b in mask)


def diff_can_logs(
    workspace: Path,
    baseline_path: str,
    action_path: str,
    *,
    max_ids: int = 512,
) -> dict[str, Any]:
    """Compare a baseline CAN .jsonl capture against an action capture to isolate candidate signals."""
    if type(max_ids) is not int or not 1 <= max_ids <= MAX_CAN_DIFF_IDS:
        raise ToolInputError(f"max_ids must be an integer in 1..{MAX_CAN_DIFF_IDS}")

    ws = canonical_workspace(workspace)
    with (
        open_workspace_ro(ws, baseline_path) as (fh_a, st_a, rel_a),
        open_workspace_ro(ws, action_path) as (fh_b, st_b, rel_b),
    ):
        prof_a, frames_a, malformed_a, trunc_ids_a, trunc_frames_a = _profile_can_log(fh_a, max_ids=max_ids)
        prof_b, frames_b, malformed_b, trunc_ids_b, trunc_frames_b = _profile_can_log(fh_b, max_ids=max_ids)
        _assert_unchanged_file(fh_a.fileno(), st_a, rel_a)
        _assert_unchanged_file(fh_b.fileno(), st_b, rel_b)

    all_keys = sorted(set(prof_a.keys()) | set(prof_b.keys()), key=lambda k: (k[0], int(k[1], 16)))

    only_in_action: list[dict[str, Any]] = []
    only_in_baseline: list[dict[str, Any]] = []
    changed_candidates: list[dict[str, Any]] = []
    unchanged_ids: list[str] = []

    for key in all_keys:
        pa = prof_a.get(key)
        pb = prof_b.get(key)
        if pa is None and pb is not None:
            only_in_action.append(
                {
                    "arbitration_id": pb.arb_id,
                    "extended": pb.extended,
                    "status": "only_in_action",
                    "action_count": pb.count,
                    "action_hz": pb.frequency_hz(),
                    "action_sample_hex": pb.sample_data.hex(" ").upper(),
                    "action_changing_mask": _fmt_mask(pb.changing_mask()),
                    "counters": pb.counter_positions(),
                }
            )
            continue
        if pb is None and pa is not None:
            only_in_baseline.append(
                {
                    "arbitration_id": pa.arb_id,
                    "extended": pa.extended,
                    "status": "only_in_baseline",
                    "baseline_count": pa.count,
                    "baseline_hz": pa.frequency_hz(),
                    "baseline_sample_hex": pa.sample_data.hex(" ").upper(),
                    "baseline_changing_mask": _fmt_mask(pa.changing_mask()),
                }
            )
            continue
        assert pa is not None and pb is not None

        max_len = max(pa.max_len, pb.max_len)
        counters = pb.counter_positions() or pa.counter_positions()
        counter_bytes = {c["byte"] for c in counters if c["kind"] == "byte_counter"}

        novel_bit_mask: list[int] = []
        novel_byte_positions: list[int] = []
        constant_byte_positions: list[int] = []
        non_counter_novel_bits = 0

        for idx in range(max_len):
            a_has = idx < pa.max_len
            b_has = idx < pb.max_len
            if not a_has or not b_has:
                nb = 0xFF
            else:
                # Bits that took a 0 or 1 in action that NEVER occurred in baseline
                nb = ((pb.seen_one[idx] & ~pa.seen_one[idx]) | (pb.seen_zero[idx] & ~pa.seen_zero[idx])) & 0xFF
            novel_bit_mask.append(nb)

            extra_vals = (
                bool(pb.distinct_vals[idx] - pa.distinct_vals[idx])
                if (a_has and b_has and len(pa.distinct_vals[idx]) < 64)
                else False
            )
            if nb != 0 or extra_vals:
                novel_byte_positions.append(idx)
                if idx not in counter_bytes:
                    non_counter_novel_bits += nb.bit_count() if nb else 1
            elif (
                a_has
                and b_has
                and (pa.seen_one[idx] & pa.seen_zero[idx]) == 0
                and (pb.seen_one[idx] & pb.seen_zero[idx]) == 0
            ):
                constant_byte_positions.append(idx)

        hz_a = pa.frequency_hz()
        hz_b = pb.frequency_hz()
        hz_delta = round(hz_b - hz_a, 3) if (hz_a is not None and hz_b is not None) else None
        dlc_changed = pa.dlc_mask != pb.dlc_mask
        freq_shift = (
            hz_a is not None
            and hz_b is not None
            and hz_a > 0
            and abs(hz_b - hz_a) / hz_a >= 0.35
            and abs(hz_b - hz_a) >= 1.0
        )

        if novel_byte_positions or dlc_changed or freq_shift:
            # Rank non-counter bit flips highest, then counter-only changes, then pure frequency shifts
            score = (
                non_counter_novel_bits * 10
                + len(novel_byte_positions) * 2
                + (5 if dlc_changed else 0)
                + (3 if freq_shift else 0)
            )
            changed_candidates.append(
                {
                    "arbitration_id": pb.arb_id,
                    "extended": pb.extended,
                    "status": "changed",
                    "score": score,
                    "baseline_count": pa.count,
                    "action_count": pb.count,
                    "baseline_hz": hz_a,
                    "action_hz": hz_b,
                    "hz_delta": hz_delta,
                    "dlc_changed": dlc_changed,
                    "baseline_sample_hex": pa.sample_data.hex(" ").upper(),
                    "action_sample_hex": pb.sample_data.hex(" ").upper(),
                    "baseline_changing_mask": _fmt_mask(pa.changing_mask()),
                    "action_changing_mask": _fmt_mask(pb.changing_mask()),
                    "novel_bit_mask": _fmt_mask(novel_bit_mask),
                    "novel_byte_positions": novel_byte_positions,
                    "constant_byte_positions": constant_byte_positions,
                    "counters": counters,
                }
            )
        else:
            unchanged_ids.append(pb.arb_id)

    changed_candidates.sort(key=lambda item: (-item["score"], item["arbitration_id"]))
    return {
        "baseline_path": rel_a,
        "action_path": rel_b,
        "baseline_frames": frames_a,
        "action_frames": frames_b,
        "baseline_unique_ids": len(prof_a),
        "action_unique_ids": len(prof_b),
        "malformed_lines_baseline": malformed_a,
        "malformed_lines_action": malformed_b,
        "truncated": trunc_ids_a or trunc_ids_b or trunc_frames_a or trunc_frames_b,
        "only_in_action": only_in_action,
        "only_in_baseline": only_in_baseline,
        "changed_candidates": changed_candidates,
        "unchanged_count": len(unchanged_ids),
        "unchanged_ids": unchanged_ids[:64],
    }
