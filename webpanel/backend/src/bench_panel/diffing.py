"""Offline binary diff, side-by-side hex diff, and CAN A/B differential analysis for webpanel."""

from __future__ import annotations

import hashlib
import math
import os
import re
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .workspace import (
    MAX_HEX_SLICE_BYTES,
    WorkspaceAccessError,
    _file_version,
    _iter_can_log_rows,
    open_workspace_file_ro,
)

_DIFF_CHUNK_BYTES = 256 * 1024
_DIFF_SUBBLOCK_BYTES = 4096
_NONZERO_BYTES_RE = re.compile(rb"[^\x00]+")
_MAX_DIFF_FILE_BYTES = 128 * 1024 * 1024
_MAX_DIFF_REGIONS = 1000
_REGION_PREVIEW_BYTES = 64
_MAX_CAN_DIFF_IDS = 1024
_MAX_CAN_DIFF_FRAMES = 500_000


def _update_histogram(hist: Counter[int], chunk: bytes) -> None:
    n = len(chunk)
    if not n:
        return
    first = chunk[0]
    if chunk.count(first) == n:
        hist[first] += n
    else:
        hist.update(chunk)


def _entropy_from_counts(counts: Counter[int], total: int) -> float:
    if total <= 0 or len(counts) <= 1:
        return 0.0
    inv = 1.0 / total
    ent = 0.0
    for c in counts.values():
        if c:
            p = c * inv
            ent -= p * math.log2(p)
    return round(ent, 4)


def _pread_exact(fd: int, count: int, offset: int, label: str) -> bytes:
    if count <= 0:
        return b""
    data = os.pread(fd, count, offset)
    if len(data) == count:
        return data
    chunks = [data]
    read = len(data)
    while read < count:
        if not data:
            raise WorkspaceAccessError(f"{label} shortened while reading", status_code=409)
        data = os.pread(fd, count - read, offset + read)
        chunks.append(data)
        read += len(data)
    return b"".join(chunks)


def _check_stable(fd: int, initial_st: os.stat_result, label: str) -> None:
    if _file_version(os.fstat(fd)) != _file_version(initial_st):
        raise WorkspaceAccessError(f"{label} changed while being read", status_code=409)


def diff_workspace_binaries_panel(
    workspace: Path,
    path_a: str,
    path_b: str,
    *,
    max_regions: int = 256,
    pad_byte: int | None = None,
) -> dict[str, Any]:
    """Stream-compare two workspace binaries for ArtifactsView diffing (works in Observer Mode)."""
    max_regions = max(1, min(int(max_regions), _MAX_DIFF_REGIONS))
    if pad_byte is not None and not (0 <= pad_byte <= 255):
        raise WorkspaceAccessError("pad_byte must be in 0..255")

    fd_a, st_a, rel_a = open_workspace_file_ro(workspace, path_a)
    try:
        fd_b, st_b, rel_b = open_workspace_file_ro(workspace, path_b)
    except BaseException:
        os.close(fd_a)
        raise

    try:
        if st_a.st_size > _MAX_DIFF_FILE_BYTES or st_b.st_size > _MAX_DIFF_FILE_BYTES:
            raise WorkspaceAccessError("Binary exceeds 128 MiB diff limit", status_code=413)
        size_a, size_b = st_a.st_size, st_b.st_size
        total_span = max(size_a, size_b)
        sha_a, sha_b = hashlib.sha256(), hashlib.sha256()
        hist_a: Counter[int] = Counter()
        hist_b: Counter[int] = Counter()

        regions: list[dict[str, Any]] = []
        total_regions = 0
        regions_truncated = False
        total_diff_bytes = 0
        cur_off = -1
        cur_len = 0
        cur_kind = ""
        cur_a = bytearray()
        cur_b = bytearray()

        def flush() -> None:
            nonlocal cur_off, cur_len, cur_kind, cur_a, cur_b, total_regions, regions_truncated
            if cur_off < 0:
                return
            total_regions += 1
            if len(regions) < max_regions:
                regions.append(
                    {
                        "offset": cur_off,
                        "offset_hex": f"0x{cur_off:08x}",
                        "end_offset": cur_off + cur_len,
                        "end_hex": f"0x{cur_off + cur_len:08x}",
                        "length": cur_len,
                        "kind": cur_kind,
                        "a_preview_hex": cur_a.hex(" "),
                        "b_preview_hex": cur_b.hex(" "),
                    }
                )
            else:
                regions_truncated = True
            cur_off = -1
            cur_len = 0
            cur_kind = ""
            cur_a = bytearray()
            cur_b = bytearray()

        def record(start: int, kind: str, sa: bytes, sb: bytes, length: int) -> None:
            nonlocal cur_off, cur_len, cur_kind, cur_a, cur_b, total_diff_bytes
            if length <= 0:
                return
            total_diff_bytes += length
            if cur_off >= 0 and cur_kind == kind and cur_off + cur_len == start:
                if len(cur_a) < _REGION_PREVIEW_BYTES and sa:
                    cur_a.extend(sa[: _REGION_PREVIEW_BYTES - len(cur_a)])
                if len(cur_b) < _REGION_PREVIEW_BYTES and sb:
                    cur_b.extend(sb[: _REGION_PREVIEW_BYTES - len(cur_b)])
                cur_len += length
            else:
                flush()
                cur_off = start
                cur_len = length
                cur_kind = kind
                cur_a = bytearray(sa[:_REGION_PREVIEW_BYTES])
                cur_b = bytearray(sb[:_REGION_PREVIEW_BYTES])

        def cmp_slices(base: int, ba: bytes, bb: bytes, kind: str) -> None:
            if ba == bb:
                flush()
                return
            n = len(ba)
            for sub in range(0, n, _DIFF_SUBBLOCK_BYTES):
                sub_end = min(sub + _DIFF_SUBBLOCK_BYTES, n)
                sa = ba[sub:sub_end]
                sb = bb[sub:sub_end]
                if sa == sb:
                    flush()
                    continue
                slen = sub_end - sub
                xor_bytes = (int.from_bytes(sa, "little") ^ int.from_bytes(sb, "little")).to_bytes(slen, "little")
                if b"\x00" not in xor_bytes:
                    record(base + sub, kind, sa, sb, slen)
                    continue
                for match in _NONZERO_BYTES_RE.finditer(xor_bytes):
                    r0, r1 = match.start(), match.end()
                    record(base + sub + r0, kind, sa[r0:r1], sb[r0:r1], r1 - r0)

        offset = 0
        pad_buf = bytes([pad_byte]) * _DIFF_CHUNK_BYTES if pad_byte is not None else b""
        while offset < total_span:
            wa = min(_DIFF_CHUNK_BYTES, max(0, size_a - offset))
            wb = min(_DIFF_CHUNK_BYTES, max(0, size_b - offset))
            ca = _pread_exact(fd_a, wa, offset, rel_a) if wa else b""
            cb = _pread_exact(fd_b, wb, offset, rel_b) if wb else b""
            if ca and ca == cb:
                sha_a.update(ca)
                sha_b.update(ca)
                chunk_hist: Counter[int] = Counter()
                _update_histogram(chunk_hist, ca)
                hist_a.update(chunk_hist)
                hist_b.update(chunk_hist)
                flush()
                offset += len(ca)
                continue
            if ca:
                sha_a.update(ca)
                _update_histogram(hist_a, ca)
            if cb:
                sha_b.update(cb)
                _update_histogram(hist_b, cb)
            common = min(len(ca), len(cb))
            if common:
                cmp_slices(offset, ca[:common], cb[:common], "modified")
            if len(ca) > common:
                ta = ca[common:]
                if pad_byte is not None:
                    cmp_slices(offset + common, ta, pad_buf[: len(ta)], "padded_diff")
                else:
                    record(offset + common, "only_in_a", ta, b"", len(ta))
            elif len(cb) > common:
                tb = cb[common:]
                if pad_byte is not None:
                    cmp_slices(offset + common, pad_buf[: len(tb)], tb, "padded_diff")
                else:
                    record(offset + common, "only_in_b", b"", tb, len(tb))
            step = max(len(ca), len(cb))
            if step == 0:
                break
            offset += step

        flush()
        _check_stable(fd_a, st_a, rel_a)
        _check_stable(fd_b, st_b, rel_b)
    finally:
        os.close(fd_b)
        os.close(fd_a)

    ent_a = _entropy_from_counts(hist_a, size_a)
    ent_b = _entropy_from_counts(hist_b, size_b)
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
        "identical": (total_diff_bytes == 0) and (pad_byte is not None or size_a == size_b),
        "exact_same_bytes": (size_a == size_b and total_diff_bytes == 0),
        "total_differing_bytes": total_diff_bytes,
        "differing_ratio": round(total_diff_bytes / total_span, 6) if total_span else 0.0,
        "total_regions": total_regions,
        "returned_regions": len(regions),
        "regions_truncated": regions_truncated,
        "regions": regions,
    }


def read_hex_diff_slice(
    workspace: Path,
    path_a: str,
    path_b: str,
    *,
    offset: int = 0,
    length: int = 2048,
    pad_byte: int | None = None,
) -> dict[str, Any]:
    """Read synchronized hex slices from two binaries for side-by-side hex diff viewing."""
    if offset < 0:
        raise WorkspaceAccessError("offset must be >= 0")
    clamped = max(1, min(int(length), MAX_HEX_SLICE_BYTES))
    if pad_byte is not None and not (0 <= pad_byte <= 255):
        raise WorkspaceAccessError("pad_byte must be in 0..255")

    fd_a, st_a, rel_a = open_workspace_file_ro(workspace, path_a)
    try:
        fd_b, st_b, rel_b = open_workspace_file_ro(workspace, path_b)
    except BaseException:
        os.close(fd_a)
        raise

    try:
        ca = min(clamped, max(0, st_a.st_size - offset))
        cb = min(clamped, max(0, st_b.st_size - offset))
        data_a = _pread_exact(fd_a, ca, offset, rel_a) if ca else b""
        data_b = _pread_exact(fd_b, cb, offset, rel_b) if cb else b""
        _check_stable(fd_a, st_a, rel_a)
        _check_stable(fd_b, st_b, rel_b)
    finally:
        os.close(fd_b)
        os.close(fd_a)

    span = max(len(data_a), len(data_b))
    diff_offsets: list[int] = []
    for i in range(span):
        va = data_a[i] if i < len(data_a) else pad_byte
        vb = data_b[i] if i < len(data_b) else pad_byte
        if va != vb:
            diff_offsets.append(i)

    return {
        "path_a": rel_a,
        "path_b": rel_b,
        "size_a": st_a.st_size,
        "size_b": st_b.st_size,
        "offset": offset,
        "length": span,
        "pad_byte": pad_byte,
        "bytes_a": list(data_a),
        "bytes_b": list(data_b),
        "diff_indices": diff_offsets,
        "diff_count": len(diff_offsets),
    }


@dataclass(slots=True)
class _PanelCanProfile:
    arb_id: str
    extended: bool
    count: int = 0
    first_ts: float | None = None
    last_ts: float | None = None
    dlc_mask: int = 0
    max_len: int = 0
    sample_data: bytes = b""
    last_data: bytes | None = None
    seen_one: list[int] = field(default_factory=lambda: [0] * 8)
    seen_zero: list[int] = field(default_factory=lambda: [0] * 8)
    byte_inc: list[int] = field(default_factory=lambda: [0] * 8)
    lo_nib_inc: list[int] = field(default_factory=lambda: [0] * 8)
    hi_nib_inc: list[int] = field(default_factory=lambda: [0] * 8)
    transitions: list[int] = field(default_factory=lambda: [0] * 8)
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
        if not self.sample_data and payload:
            self.sample_data = payload
        if len(payload) > self.max_len:
            self.max_len = len(payload)
        prev = self.last_data
        for idx, b in enumerate(payload):
            self.seen_one[idx] |= b
            self.seen_zero[idx] |= (~b) & 0xFF
            if len(self.distinct_vals[idx]) < 64:
                self.distinct_vals[idx].add(b)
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
        return round((self.count - 1) / span, 3) if span > 0 else None

    def changing_mask(self) -> list[int]:
        return [self.seen_one[i] & self.seen_zero[i] for i in range(self.max_len)]

    def counters(self) -> list[dict[str, Any]]:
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


def _scan_can_profiles(fd: int, size: int) -> tuple[dict[tuple[bool, str], _PanelCanProfile], int, bool]:
    profiles: dict[tuple[bool, str], _PanelCanProfile] = {}
    total = 0
    truncated = False
    with os.fdopen(fd, "rb", closefd=False) as fh:
        for _start, aid, extended, rtr, dlc, data, ts in _iter_can_log_rows(fh, 0, size):
            if total >= _MAX_CAN_DIFF_FRAMES:
                truncated = True
                break
            total += 1
            norm_id = f"0x{int(aid, 16):08X}" if extended else f"0x{int(aid, 16):03X}"
            key = (extended, norm_id)
            prof = profiles.get(key)
            if prof is None:
                if len(profiles) >= _MAX_CAN_DIFF_IDS:
                    truncated = True
                    continue
                prof = _PanelCanProfile(arb_id=norm_id, extended=extended)
                profiles[key] = prof
            prof.observe(float(ts) if ts is not None else None, dlc, bytes.fromhex(data) if data else b"", rtr)
    return profiles, total, truncated


def diff_can_logs_panel(workspace: Path, baseline_path: str, action_path: str) -> dict[str, Any]:
    """Compare baseline and action CAN .jsonl captures offline for CanView A/B diffing."""
    fd_a, st_a, rel_a = open_workspace_file_ro(workspace, baseline_path)
    try:
        fd_b, st_b, rel_b = open_workspace_file_ro(workspace, action_path)
    except BaseException:
        os.close(fd_a)
        raise

    try:
        prof_a, frames_a, trunc_a = _scan_can_profiles(fd_a, st_a.st_size)
        prof_b, frames_b, trunc_b = _scan_can_profiles(fd_b, st_b.st_size)
        _check_stable(fd_a, st_a, rel_a)
        _check_stable(fd_b, st_b, rel_b)
    finally:
        os.close(fd_b)
        os.close(fd_a)

    def fmt(m: list[int]) -> str:
        return " ".join(f"{b:02X}" for b in m)

    all_keys = sorted(set(prof_a) | set(prof_b), key=lambda k: (k[0], int(k[1], 16)))
    only_in_action: list[dict[str, Any]] = []
    only_in_baseline: list[dict[str, Any]] = []
    changed_candidates: list[dict[str, Any]] = []
    unchanged_ids: list[str] = []

    for key in all_keys:
        pa, pb = prof_a.get(key), prof_b.get(key)
        if pa is None and pb is not None:
            only_in_action.append(
                {
                    "arbitration_id": pb.arb_id,
                    "extended": pb.extended,
                    "status": "only_in_action",
                    "action_count": pb.count,
                    "action_hz": pb.frequency_hz(),
                    "action_sample_hex": pb.sample_data.hex(" ").upper(),
                    "action_changing_mask": fmt(pb.changing_mask()),
                    "counters": pb.counters(),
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
                    "baseline_changing_mask": fmt(pa.changing_mask()),
                }
            )
            continue
        assert pa is not None and pb is not None

        max_len = max(pa.max_len, pb.max_len)
        ctrs = pb.counters() or pa.counters()
        ctr_bytes = {c["byte"] for c in ctrs if c["kind"] == "byte_counter"}
        novel_mask: list[int] = []
        novel_bytes: list[int] = []
        const_bytes: list[int] = []
        non_ctr_bits = 0
        for idx in range(max_len):
            a_has, b_has = idx < pa.max_len, idx < pb.max_len
            if not a_has or not b_has:
                nb = 0xFF
            else:
                nb = ((pb.seen_one[idx] & ~pa.seen_one[idx]) | (pb.seen_zero[idx] & ~pa.seen_zero[idx])) & 0xFF
            novel_mask.append(nb)
            extra = (
                bool(pb.distinct_vals[idx] - pa.distinct_vals[idx])
                if (a_has and b_has and len(pa.distinct_vals[idx]) < 64)
                else False
            )
            if nb != 0 or extra:
                novel_bytes.append(idx)
                if idx not in ctr_bytes:
                    non_ctr_bits += nb.bit_count() if nb else 1
            elif (
                a_has
                and b_has
                and (pa.seen_one[idx] & pa.seen_zero[idx]) == 0
                and (pb.seen_one[idx] & pb.seen_zero[idx]) == 0
            ):
                const_bytes.append(idx)

        hz_a, hz_b = pa.frequency_hz(), pb.frequency_hz()
        hz_delta = round(hz_b - hz_a, 3) if (hz_a is not None and hz_b is not None) else None
        dlc_changed = pa.dlc_mask != pb.dlc_mask
        freq_shift = (
            hz_a is not None
            and hz_b is not None
            and hz_a > 0
            and abs(hz_b - hz_a) / hz_a >= 0.35
            and abs(hz_b - hz_a) >= 1.0
        )
        if novel_bytes or dlc_changed or freq_shift:
            score = non_ctr_bits * 10 + len(novel_bytes) * 2 + (5 if dlc_changed else 0) + (3 if freq_shift else 0)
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
                    "baseline_changing_mask": fmt(pa.changing_mask()),
                    "action_changing_mask": fmt(pb.changing_mask()),
                    "novel_bit_mask": fmt(novel_mask),
                    "novel_byte_positions": novel_bytes,
                    "constant_byte_positions": const_bytes,
                    "counters": ctrs,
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
        "truncated": trunc_a or trunc_b,
        "only_in_action": only_in_action,
        "only_in_baseline": only_in_baseline,
        "changed_candidates": changed_candidates,
        "unchanged_count": len(unchanged_ids),
        "unchanged_ids": unchanged_ids[:64],
    }
