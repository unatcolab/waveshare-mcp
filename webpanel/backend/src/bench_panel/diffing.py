"""Offline binary diff, side-by-side hex diff, and CAN A/B differential analysis for webpanel."""

from __future__ import annotations

import hashlib
import math
import os
import re
import sys
from collections import Counter
from collections.abc import Iterator
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from threading import Event
from typing import Any

from .workspace import (
    MAX_HEX_SLICE_BYTES,
    WorkspaceAccessError,
    _check_file_read_cancelled,
    _file_version,
    _iter_can_log_rows,
    _passive_can_capture_required,
    _pread_exact,
    _require_current_workspace_file,
    _WorkspaceFileUnavailable,
    open_workspace_file_ro,
    pin_workspace_root,
)

_DIFF_CHUNK_BYTES = 256 * 1024
_DIFF_SUBBLOCK_BYTES = 4096
_NONZERO_BYTES_RE = re.compile(rb"[^\x00]+")
_DIFF_BYTE_FLAGS = b"\0" + b"\1" * 255
_MAX_DIFF_FILE_BYTES = 128 * 1024 * 1024
_MAX_DIFF_REGIONS = 1000
_REGION_PREVIEW_BYTES = 64
_MAX_CAN_DIFF_IDS = 1024
_MAX_CAN_DIFF_FRAMES = 500_000
_MAX_CAN_DIFF_RECORD_READS = 1_000_000
_CAN_BYTE_BITS = tuple(1 << value for value in range(256))


def _update_histogram(hist: Counter[int], chunk: bytes) -> None:
    first = chunk[0]  # Callers only pass nonempty chunks.
    if chunk.count(first) == len(chunk):
        hist[first] += len(chunk)
    else:
        hist.update(chunk)


def _entropy_from_counts(counts: Counter[int], total: int) -> float:
    if total == 0 or len(counts) <= 1:
        return 0.0
    inv = 1.0 / total
    ent = 0.0
    for c in counts.values():
        if c:
            p = c * inv
            ent -= p * math.log2(p)
    return round(ent, 4)


@dataclass(slots=True)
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


def _binary_diff_revision(st_a: os.stat_result, st_b: os.stat_result, pad_byte: int | None) -> str:
    key = (_file_version(st_a), _file_version(st_b), pad_byte)
    return hashlib.sha256(repr(key).encode("ascii")).hexdigest()


_OpenedInput = tuple[int, os.stat_result, str]


@contextmanager
def _open_comparison_pair(
    workspace: Path, path_a: str, path_b: str, stop: Event | None, *, revision_pinned: bool = False,
) -> Iterator[tuple[_OpenedInput, _OpenedInput, bool]]:
    _check_file_read_cancelled(stop)
    try:
        with pin_workspace_root(workspace) as root, ExitStack() as files:
            a = open_workspace_file_ro(workspace, path_a, root=root)
            files.callback(os.close, a[0])
            b = open_workspace_file_ro(workspace, path_b, root=root)
            files.callback(os.close, b[0])
            root.require_current()
            _, st_a, rel_a = a
            _, st_b, rel_b = b
            same_file = os.path.samestat(st_a, st_b)
            if (same_file or rel_a == rel_b) and _file_version(st_a) != _file_version(st_b):
                raise WorkspaceAccessError(f"{rel_a!r} changed while opening the comparison pair", status_code=409)
            _check_file_read_cancelled(stop)
            yield a, b, same_file
            _check_file_read_cancelled(stop)
            _require_current_workspace_file(root, rel_a, st_a)
            if rel_b != rel_a:
                _require_current_workspace_file(root, rel_b, st_b)
            root.require_current()
    except _WorkspaceFileUnavailable as exc:
        if revision_pinned:
            raise exc.revision_conflict("Binary diff input") from exc
        raise


def diff_workspace_binaries_panel(
    workspace: Path,
    path_a: str,
    path_b: str,
    *,
    max_regions: int = 256,
    pad_byte: int | None = None,
    stop: Event | None = None,
) -> dict[str, Any]:
    """Stream-compare two workspace binaries for ArtifactsView diffing (works in Observer Mode)."""
    max_regions = max(1, min(int(max_regions), _MAX_DIFF_REGIONS))
    if pad_byte is not None and not (0 <= pad_byte <= 255):
        raise WorkspaceAccessError("pad_byte must be in 0..255")

    with _open_comparison_pair(workspace, path_a, path_b, stop) as (a, b, same_file):
        fd_a, st_a, rel_a = a
        fd_b, st_b, rel_b = b
        if st_a.st_size > _MAX_DIFF_FILE_BYTES or st_b.st_size > _MAX_DIFF_FILE_BYTES:
            raise WorkspaceAccessError("Binary exceeds 128 MiB diff limit", status_code=413)
        size_a, size_b = st_a.st_size, st_b.st_size
        total_span = max(size_a, size_b)
        sha_a = sha_b = hashlib.sha256()
        hist_a = hist_b = Counter[int]()

        regions: list[dict[str, Any]] = []
        total_regions = 0
        total_diff_bytes = 0
        diff_end = -1
        diff_kind = ""
        current: _OpenRegion | None = None

        def record_diff_span(
            base_off: int, kind: str, buf_a: bytes, buf_b: bytes, lo: int, hi: int
        ) -> None:
            nonlocal current, total_regions, total_diff_bytes, diff_end, diff_kind
            start = base_off + lo
            length = hi - lo
            if start != diff_end or kind != diff_kind:
                if current is not None:
                    regions.append(current.to_dict())
                total_regions += 1
                current = _OpenRegion(start, 0, kind) if total_regions <= max_regions else None
                diff_kind = kind
            diff_end = start + length
            total_diff_bytes += length
            if current is not None:
                current.length += length
                if (need := _REGION_PREVIEW_BYTES - len(current.a_preview)) > 0:
                    current.a_preview.extend(buf_a[lo : min(hi, lo + need)])
                if (need := _REGION_PREVIEW_BYTES - len(current.b_preview)) > 0:
                    current.b_preview.extend(buf_b[lo : min(hi, lo + need)])

        def cmp_slices(base_off: int, buf_a: bytes, buf_b: bytes, kind: str) -> None:
            nonlocal total_regions, total_diff_bytes, diff_end, diff_kind
            if buf_a == buf_b:
                return
            for sub in range(0, len(buf_a), _DIFF_SUBBLOCK_BYTES):
                sub_end = min(sub + _DIFF_SUBBLOCK_BYTES, len(buf_a))
                sa = buf_a[sub:sub_end]
                sb = buf_b[sub:sub_end]
                if sa == sb:
                    continue
                sub_len = sub_end - sub
                xor_bytes = (int.from_bytes(sa, "little") ^ int.from_bytes(sb, "little")).to_bytes(sub_len, "little")
                base = base_off + sub
                zeros = xor_bytes.count(0)
                if not zeros:
                    record_diff_span(base, kind, sa, sb, 0, sub_len)
                elif total_regions > max_regions:
                    # Past the last preview, count run starts in C. The first byte can
                    # continue a run from the previous sub-block, but only of the same kind.
                    flags = xor_bytes.translate(_DIFF_BYTE_FLAGS)
                    total_regions += flags.count(b"\0\1")
                    if flags[0] and (base != diff_end or kind != diff_kind):
                        total_regions += 1
                    total_diff_bytes += sub_len - zeros
                    diff_end = base + sub_len if flags[-1] else -1
                    diff_kind = kind
                else:
                    for match in _NONZERO_BYTES_RE.finditer(xor_bytes):
                        lo, hi = match.span()
                        record_diff_span(base, kind, sa, sb, lo, hi)

        pad_len = min(abs(size_a - size_b), _DIFF_CHUNK_BYTES)
        pad_buf = bytes([pad_byte]) * pad_len if pad_byte is not None and pad_len else b""
        for offset in range(0, total_span, _DIFF_CHUNK_BYTES):
            _check_file_read_cancelled(stop)
            wa = min(_DIFF_CHUNK_BYTES, max(0, size_a - offset))
            wb = min(_DIFF_CHUNK_BYTES, max(0, size_b - offset))
            ca = _pread_exact(fd_a, wa, offset, rel_a) if wa else b""
            _check_file_read_cancelled(stop)
            cb = ca if same_file else (_pread_exact(fd_b, wb, offset, rel_b) if wb else b"")
            if ca == cb:
                sha_a.update(ca)
                if sha_b is sha_a:
                    _update_histogram(hist_a, ca)
                else:
                    sha_b.update(ca)
                    chunk_hist: Counter[int] = Counter()
                    _update_histogram(chunk_hist, ca)
                    hist_a.update(chunk_hist)
                    hist_b.update(chunk_hist)
                continue
            # Both digests and histograms describe the same prefix until the first unequal chunk.
            if sha_b is sha_a:
                sha_b = sha_a.copy()
                hist_b = hist_a.copy()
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
                if pad_buf:
                    ta = ca[common:]
                    cmp_slices(offset + common, ta, pad_buf[: len(ta)], "padded_diff")
                else:
                    record_diff_span(offset, "only_in_a", ca, b"", common, len(ca))
            elif len(cb) > common:
                if pad_buf:
                    tb = cb[common:]
                    cmp_slices(offset + common, pad_buf[: len(tb)], tb, "padded_diff")
                else:
                    record_diff_span(offset, "only_in_b", b"", cb, common, len(cb))

        if current is not None:
            regions.append(current.to_dict())

    ent_a = _entropy_from_counts(hist_a, size_a)
    ent_b = ent_a if hist_b is hist_a else _entropy_from_counts(hist_b, size_b)
    digest_a = sha_a.hexdigest()
    return {
        "path_a": rel_a,
        "path_b": rel_b,
        "revision": _binary_diff_revision(st_a, st_b, pad_byte),
        "size_a": size_a,
        "size_b": size_b,
        "size_delta": size_b - size_a,
        "sha256_a": digest_a,
        "sha256_b": digest_a if sha_b is sha_a else sha_b.hexdigest(),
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
        "regions_truncated": total_regions > len(regions),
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
    revision: str | None = None,
    stop: Event | None = None,
) -> dict[str, Any]:
    """Read synchronized hex slices from two binaries for side-by-side hex diff viewing."""
    if offset < 0:
        raise WorkspaceAccessError("offset must be >= 0")
    clamped = max(1, min(int(length), MAX_HEX_SLICE_BYTES))
    if pad_byte is not None and not (0 <= pad_byte <= 255):
        raise WorkspaceAccessError("pad_byte must be in 0..255")

    with _open_comparison_pair(
        workspace, path_a, path_b, stop, revision_pinned=revision is not None,
    ) as (a, b, same_file):
        fd_a, st_a, rel_a = a
        fd_b, st_b, rel_b = b
        current_revision = _binary_diff_revision(st_a, st_b, pad_byte)
        if revision is not None and revision != current_revision:
            raise WorkspaceAccessError("Binary diff inputs changed between requests", status_code=409)
        ca = min(clamped, max(0, st_a.st_size - offset))
        cb = min(clamped, max(0, st_b.st_size - offset))
        data_a = _pread_exact(fd_a, ca, offset, rel_a) if ca else b""
        _check_file_read_cancelled(stop)
        data_b = data_a if same_file else (_pread_exact(fd_b, cb, offset, rel_b) if cb else b"")

    common = min(len(data_a), len(data_b))
    span = max(len(data_a), len(data_b))
    diff_offsets: list[int] = []
    if data_a != data_b:
        diff_offsets = [i for i, (va, vb) in enumerate(zip(data_a, data_b, strict=False)) if va != vb]
        if pad_byte is None:
            diff_offsets.extend(range(common, span))
        elif common < span:
            tail = data_a if len(data_a) == span else data_b
            diff_offsets.extend(i for i in range(common, span) if tail[i] != pad_byte)

    return {
        "path_a": rel_a,
        "path_b": rel_b,
        "revision": current_revision,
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
    has_untimed_frames: bool = False
    first_ts: int | float | None = None
    last_ts: int | float | None = None
    data_dlc_mask: int = 0
    rtr_dlc_mask: int = 0
    max_len: int = 0
    sample_data: bytes = b""
    last_data: bytes = b""
    seen_one: list[int] = field(default_factory=lambda: [0] * 8)
    seen_zero: list[int] = field(default_factory=lambda: [0] * 8)
    byte_inc: list[int] = field(default_factory=lambda: [0] * 8)
    lo_nib_inc: list[int] = field(default_factory=lambda: [0] * 8)
    hi_nib_inc: list[int] = field(default_factory=lambda: [0] * 8)
    transitions: list[int] = field(default_factory=lambda: [0] * 8)
    value_masks: list[int] = field(default_factory=lambda: [0] * 8)

    def observe(self, ts: int | float | None, dlc: int, payload: bytes, rtr: bool) -> None:
        self.count += 1
        if rtr:
            self.rtr_dlc_mask |= 1 << dlc
        else:
            self.data_dlc_mask |= 1 << dlc
        if ts is None:
            self.has_untimed_frames = True
        else:
            if self.first_ts is None:
                self.first_ts = ts
            self.last_ts = ts
        if rtr:
            return
        if not self.sample_data and payload:
            self.sample_data = payload
        if len(payload) > self.max_len:
            self.max_len = len(payload)
        prev = self.last_data
        prev_len = len(prev)
        for idx, b in enumerate(payload):
            bit = _CAN_BYTE_BITS[b]
            if not self.value_masks[idx] & bit:
                self.value_masks[idx] |= bit
                self.seen_one[idx] |= b
                self.seen_zero[idx] |= b ^ 0xFF
            if idx < prev_len:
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
        if self.has_untimed_frames or self.first_ts is None or self.last_ts is None:
            return None
        span = self.last_ts - self.first_ts
        if not 0 < span <= sys.float_info.max:
            return None
        hz = (self.count - 1) / span
        return round(hz, 3) if math.isfinite(hz) else None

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


@dataclass(frozen=True, slots=True)
class _CanScan:
    profiles: dict[tuple[bool, int], _PanelCanProfile]
    frames: int
    ids_omitted: bool
    scan_incomplete: bool
    clock_ordered: bool

    @property
    def truncated(self) -> bool:
        return self.scan_incomplete or self.ids_omitted

    @property
    def rates_available(self) -> bool:
        return self.clock_ordered and not self.scan_incomplete


def _scan_can_profiles(
    fd: int, size: int, path: str, stop: Event | None,
) -> _CanScan:
    profiles: dict[tuple[bool, int], _PanelCanProfile] = {}
    total = 0
    ids_omitted = False
    previous_ts: int | float = -math.inf
    clock_ordered = True
    reads_left = _MAX_CAN_DIFF_RECORD_READS
    read_cap = False

    def allow_read() -> bool:
        nonlocal reads_left, read_cap
        if stop is not None:
            _check_file_read_cancelled(stop)
        if reads_left == 0:
            read_cap = True
            return False
        reads_left -= 1
        return True

    with os.fdopen(fd, "rb", closefd=False) as fh:
        rows = _iter_can_log_rows(fh, 0, size, capture_path=path, allow_read=allow_read)
        for _start, aid, extended, rtr, dlc, data, ts in rows:
            if total >= _MAX_CAN_DIFF_FRAMES:
                return _CanScan(profiles, total, ids_omitted, True, clock_ordered)
            total += 1
            if ts is not None:
                clock_ordered = clock_ordered and ts >= previous_ts
                previous_ts = ts
            key = (extended, int(aid, 16))
            prof = profiles.get(key)
            if prof is None:
                if len(profiles) >= _MAX_CAN_DIFF_IDS:
                    ids_omitted = True
                    continue
                arb_id = key[1]
                norm_id = f"0x{arb_id:08X}" if extended else f"0x{arb_id:03X}"
                prof = _PanelCanProfile(arb_id=norm_id, extended=extended)
                profiles[key] = prof
            prof.observe(ts, dlc, bytes.fromhex(data) if data else b"", rtr)
    return _CanScan(profiles, total, ids_omitted, read_cap, clock_ordered)


def diff_can_logs_panel(
    workspace: Path, baseline_path: str, action_path: str, *, stop: Event | None = None,
) -> dict[str, Any]:
    """Compare baseline and action CAN .jsonl captures offline for CanView A/B diffing."""
    with _open_comparison_pair(workspace, baseline_path, action_path, stop) as (a, b, same_file):
        fd_a, st_a, rel_a = a
        fd_b, st_b, rel_b = b
        if max(st_a.st_size, st_b.st_size) > _MAX_DIFF_FILE_BYTES:
            raise WorkspaceAccessError("CAN capture exceeds 128 MiB diff limit", status_code=413)
        for path in (rel_a, rel_b):
            if path.rsplit("/", 1)[-1].lower().startswith(("can_tx_", "uds_")):
                raise _passive_can_capture_required(path)
        scan_a = _scan_can_profiles(fd_a, st_a.st_size, rel_a, stop)
        _check_file_read_cancelled(stop)
        scan_b = scan_a if same_file else _scan_can_profiles(fd_b, st_b.st_size, rel_b, stop)

    prof_a, prof_b = scan_a.profiles, scan_b.profiles
    trunc_a, trunc_b = scan_a.truncated, scan_b.truncated
    incomplete_a, incomplete_b = scan_a.scan_incomplete, scan_b.scan_incomplete
    rate_ok_a, rate_ok_b = scan_a.rates_available, scan_b.rates_available

    def fmt(m: list[int]) -> str:
        return " ".join(f"{b:02X}" for b in m)

    all_keys = sorted(prof_a.keys() | prof_b.keys())
    only_in_action: list[dict[str, Any]] = []
    only_in_baseline: list[dict[str, Any]] = []
    changed_candidates: list[dict[str, Any]] = []
    unchanged_ids: list[str] = []

    for key in all_keys:
        _check_file_read_cancelled(stop)
        pa, pb = prof_a.get(key), prof_b.get(key)
        if pa is None and pb is not None:
            if trunc_a:
                continue  # Absence is not evidence when the other profile is incomplete.
            only_in_action.append(
                {
                    "arbitration_id": pb.arb_id,
                    "extended": pb.extended,
                    "status": "only_in_action",
                    "action_count": pb.count,
                    "action_hz": pb.frequency_hz() if rate_ok_b else None,
                    "action_sample_hex": pb.sample_data.hex(" ").upper(),
                    "action_changing_mask": fmt(pb.changing_mask()),
                    "counters": pb.counters(),
                }
            )
            continue
        if pb is None and pa is not None:
            if trunc_b:
                continue
            only_in_baseline.append(
                {
                    "arbitration_id": pa.arb_id,
                    "extended": pa.extended,
                    "status": "only_in_baseline",
                    "baseline_count": pa.count,
                    "baseline_hz": pa.frequency_hz() if rate_ok_a else None,
                    "baseline_sample_hex": pa.sample_data.hex(" ").upper(),
                    "baseline_changing_mask": fmt(pa.changing_mask()),
                }
            )
            continue
        assert pa is not None and pb is not None
        if pa is pb:
            if not incomplete_a:
                unchanged_ids.append(pb.arb_id)
            continue

        max_len = max(pa.max_len, pb.max_len)
        ctrs = pb.counters() or pa.counters()
        ctr_bytes = {c["byte"] for c in ctrs if c["kind"] == "byte_counter"}
        novel_mask: list[int] = []
        novel_bytes: list[int] = []
        const_bytes: list[int] = []
        non_ctr_bits = 0
        for idx in range(max_len):
            if incomplete_a or idx >= pb.max_len:
                # A missing action byte is not novel, and an incomplete
                # baseline cannot establish that an observed value is new.
                novel_mask.append(0)
                continue
            if idx >= pa.max_len:
                nb = 0xFF
            else:
                nb = ((pb.seen_one[idx] & ~pa.seen_one[idx]) | (pb.seen_zero[idx] & ~pa.seen_zero[idx])) & 0xFF
            novel_mask.append(nb)
            if nb or pb.value_masks[idx] & ~pa.value_masks[idx]:
                novel_bytes.append(idx)
                if idx not in ctr_bytes:
                    non_ctr_bits += nb.bit_count() if nb else 1
            elif (
                not incomplete_b
                and (pa.seen_one[idx] & pa.seen_zero[idx]) == 0
                and (pb.seen_one[idx] & pb.seen_zero[idx]) == 0
            ):
                const_bytes.append(idx)

        hz_a = pa.frequency_hz() if rate_ok_a else None
        hz_b = pb.frequency_hz() if rate_ok_b else None
        hz_delta = round(hz_b - hz_a, 3) if (hz_a is not None and hz_b is not None) else None
        all_dlc_a = pa.data_dlc_mask | pa.rtr_dlc_mask
        all_dlc_b = pb.data_dlc_mask | pb.rtr_dlc_mask
        dlc_changed = (
            (not incomplete_a and (all_dlc_b & ~all_dlc_a) != 0)
            or (not incomplete_b and (all_dlc_a & ~all_dlc_b) != 0)
            or (
                pa.data_dlc_mask != 0
                and pb.data_dlc_mask != 0
                and (
                    (not incomplete_a and (pb.data_dlc_mask & ~pa.data_dlc_mask) != 0)
                    or (not incomplete_b and (pa.data_dlc_mask & ~pb.data_dlc_mask) != 0)
                )
            )
            or (
                pa.rtr_dlc_mask != 0
                and pb.rtr_dlc_mask != 0
                and (
                    (not incomplete_a and (pb.rtr_dlc_mask & ~pa.rtr_dlc_mask) != 0)
                    or (not incomplete_b and (pa.rtr_dlc_mask & ~pb.rtr_dlc_mask) != 0)
                )
            )
        )
        kind_a = bool(pa.data_dlc_mask) | (bool(pa.rtr_dlc_mask) << 1)
        kind_b = bool(pb.data_dlc_mask) | (bool(pb.rtr_dlc_mask) << 1)
        rtr_changed = (
            (not incomplete_a and (kind_b & ~kind_a) != 0)
            or (not incomplete_b and (kind_a & ~kind_b) != 0)
        )
        freq_shift = (
            hz_a is not None
            and hz_b is not None
            and hz_a > 0
            and abs(hz_b - hz_a) / hz_a >= 0.35
            and abs(hz_b - hz_a) >= 1.0
        )
        if novel_bytes or dlc_changed or rtr_changed or freq_shift:
            score = (
                non_ctr_bits * 10 + len(novel_bytes) * 2
                + (5 if dlc_changed else 0) + (5 if rtr_changed else 0) + (3 if freq_shift else 0)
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
                    "rtr_changed": rtr_changed,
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
        elif not (incomplete_a or incomplete_b):
            unchanged_ids.append(pb.arb_id)

    changed_candidates.sort(key=lambda item: (-item["score"], item["arbitration_id"]))
    return {
        "baseline_path": rel_a,
        "action_path": rel_b,
        "baseline_frames": scan_a.frames,
        "action_frames": scan_b.frames,
        "baseline_unique_ids": len(prof_a),
        "action_unique_ids": len(prof_b),
        "truncated": trunc_a or trunc_b,
        "only_in_action": only_in_action,
        "only_in_baseline": only_in_baseline,
        "changed_candidates": changed_candidates,
        "unchanged_count": len(unchanged_ids),
        "unchanged_ids": unchanged_ids[:64],
    }
