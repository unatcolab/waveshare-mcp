"""Streaming binary diff/patch verification and CAN log A/B differential analysis."""

from __future__ import annotations

import hashlib
import json
import math
import os
import re
import sys
from collections import Counter
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from threading import Event
from typing import Any, BinaryIO

from .byte_stats import byte_histogram, entropy_from_counts
from .errors import ToolInputError, WorkspaceViolation
from .lifecycle import _check_cancelled
from .workspace import (
    _file_version,
    _pin_workspace_root,
    _read_exact,
    _require_current_workspace_file,
    _short_read,
    open_workspace_ro,
)

_DIFF_CHUNK_BYTES = 256 * 1024
_DIFF_SUBBLOCK_BYTES = 4096
_NONZERO_BYTES_RE = re.compile(rb"[^\x00]+")
_DIFF_BYTE_FLAGS = b"\0" + b"\1" * 255
MAX_DIFF_REGIONS = 1000
_REGION_PREVIEW_BYTES = 64

MAX_CAN_DIFF_IDS = 2048
_MAX_CAN_LINE_BYTES = 256 * 1024
_MAX_CAN_FRAMES_PER_LOG = 500_000
_MAX_CAN_RECORD_READS_PER_LOG = 1_000_000  # Includes blank, malformed, and oversized record fragments.
_CAN_STD_ID_RE = re.compile(r"^0[xX][0-7][0-9A-Fa-f]{2}$")
_CAN_EXT_ID_RE = re.compile(r"^0[xX][01][0-9A-Fa-f]{7}$")
_CAN_DATA_HEX_RE = re.compile(r"^(?:[0-9A-Fa-f]{2}){0,8}$")
_CAN_BYTE_BITS = tuple(1 << value for value in range(256))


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


_OpenedInput = tuple[BinaryIO, os.stat_result, str]


@contextmanager
def _open_comparison_pair(
    workspace: Path, path_a: str, path_b: str, cancel: Event | None,
) -> Iterator[tuple[_OpenedInput, _OpenedInput, bool]]:
    _check_cancelled(cancel)
    with (
        _pin_workspace_root(workspace) as root,
        open_workspace_ro(root, path_a) as a,
        open_workspace_ro(root, path_b) as b,
    ):
        root.require_current()
        _, st_a, rel_a = a
        _, st_b, rel_b = b
        same_file = os.path.samestat(st_a, st_b)
        if (same_file or rel_a == rel_b) and _file_version(st_a) != _file_version(st_b):
            raise WorkspaceViolation(f"file {rel_a!r} changed while opening the comparison pair")
        _check_cancelled(cancel)
        yield a, b, same_file
        _check_cancelled(cancel)
        _require_current_workspace_file(root, rel_a, st_a)
        if rel_b != rel_a:
            _require_current_workspace_file(root, rel_b, st_b)
        root.require_current()


def diff_workspace_binaries(
    workspace: Path,
    path_a: str,
    path_b: str,
    *,
    max_regions: int = 256,
    pad_byte: int | None = None,
    cancel: Event | None = None,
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
    with _open_comparison_pair(workspace, path_a, path_b, cancel) as (a, b, same_file):
        fh_a, st_a, rel_a = a
        fh_b, st_b, rel_b = b
        size_a = st_a.st_size
        size_b = st_b.st_size
        total_span = max(size_a, size_b)

        sha_a = hashlib.sha256()
        sha_b = sha_a
        hist_a: Counter[int] = Counter()
        hist_b = hist_a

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

        def compare_equal_slices(base_off: int, buf_a: bytes, buf_b: bytes, kind: str) -> None:
            nonlocal total_regions, total_diff_bytes, diff_end, diff_kind
            if buf_a == buf_b:
                return
            # Sub-block coarse skip + C-speed big-int XOR and regex scan avoids per-byte Python loops.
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
        pad_block = bytes([pad_byte]) * pad_len if pad_byte is not None and pad_len else b""
        for offset in range(0, total_span, _DIFF_CHUNK_BYTES):
            _check_cancelled(cancel)
            want_a = min(_DIFF_CHUNK_BYTES, max(0, size_a - offset))
            want_b = min(_DIFF_CHUNK_BYTES, max(0, size_b - offset))
            chunk_a = _read_exact(fh_a, want_a, rel_a) if want_a else b""
            _check_cancelled(cancel)
            chunk_b = chunk_a if same_file else (_read_exact(fh_b, want_b, rel_b) if want_b else b"")

            if chunk_a == chunk_b:
                sha_a.update(chunk_a)
                if sha_b is not sha_a:
                    sha_b.update(chunk_a)
                h_common = byte_histogram(chunk_a)
                hist_a.update(h_common)
                if hist_b is not hist_a:
                    hist_b.update(h_common)
                continue

            # The original bytes matched up to this point. Fork their digest and histogram once.
            if sha_b is sha_a:
                sha_b = sha_a.copy()
                hist_b = hist_a.copy()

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
                if pad_block:
                    tail_a = chunk_a[common:]
                    compare_equal_slices(offset + common, tail_a, pad_block[: len(tail_a)], "padded_diff")
                else:
                    record_diff_span(offset, "only_in_a", chunk_a, b"", common, len(chunk_a))
            elif len(chunk_b) > common:
                if pad_block:
                    tail_b = chunk_b[common:]
                    compare_equal_slices(offset + common, pad_block[: len(tail_b)], tail_b, "padded_diff")
                else:
                    record_diff_span(offset, "only_in_b", b"", chunk_b, common, len(chunk_b))

        if current is not None:
            regions.append(current.to_dict())

    ent_a = entropy_from_counts(hist_a, size_a)
    ent_b = ent_a if hist_b is hist_a else entropy_from_counts(hist_b, size_b)
    identical = (total_diff_bytes == 0) and (pad_byte is not None or size_a == size_b)
    digest_a = sha_a.hexdigest()
    return {
        "path_a": rel_a,
        "path_b": rel_b,
        "size_a": size_a,
        "size_b": size_b,
        "size_delta": size_b - size_a,
        "sha256_a": digest_a,
        "sha256_b": digest_a if sha_b is sha_a else sha_b.hexdigest(),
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
        "regions_truncated": total_regions > len(regions),
        "regions": regions,
    }


@dataclass(slots=True)
class _CanIdProfile:
    arb_id: str
    extended: bool
    count: int = 0
    has_untimed_frames: bool = False
    first_ts: int | float | None = None
    last_ts: int | float | None = None
    dlc_mask: int = 0
    max_len: int = 0
    sample_data: bytes = b""
    last_data: bytes = b""
    # Per-byte bit masks (up to 8 bytes for classic CAN): bits ever seen as 1 / ever seen as 0
    seen_one: list[int] = field(default_factory=lambda: [0] * 8)
    seen_zero: list[int] = field(default_factory=lambda: [0] * 8)
    # Per-byte consecutive +1 (byte, low nibble, high nibble) counters
    byte_inc: list[int] = field(default_factory=lambda: [0] * 8)
    lo_nib_inc: list[int] = field(default_factory=lambda: [0] * 8)
    hi_nib_inc: list[int] = field(default_factory=lambda: [0] * 8)
    transitions: list[int] = field(default_factory=lambda: [0] * 8)
    # One 256-bit membership mask per payload position, covering every possible byte value.
    value_masks: list[int] = field(default_factory=lambda: [0] * 8)

    def observe(self, ts: int | float | None, dlc: int, payload: bytes, rtr: bool) -> None:
        self.count += 1
        self.dlc_mask |= 1 << dlc
        if ts is None:
            self.has_untimed_frames = True
        else:
            if self.first_ts is None:
                self.first_ts = ts
            self.last_ts = ts
        if rtr:
            return
        plen = len(payload)
        if not self.sample_data and plen:
            self.sample_data = payload
        if plen > self.max_len:
            self.max_len = plen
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


def _passive_can_capture_required(path: str) -> ToolInputError:
    return ToolInputError(f"CAN diffs require passive captures; {path!r} is a transmit log or UDS transcript")


@dataclass(frozen=True, slots=True)
class _CanLogProfile:
    ids: dict[tuple[bool, int], _CanIdProfile]
    frames: int
    malformed_lines: int
    id_limited: bool
    scan_incomplete: bool
    clock_ordered: bool

    @property
    def truncated(self) -> bool:
        return self.id_limited or self.scan_incomplete

    @property
    def rates_available(self) -> bool:
        # Omitted IDs do not affect rates of the IDs retained from a complete scan.
        return self.clock_ordered and not self.scan_incomplete


def _profile_can_log(
    fh: BinaryIO, size: int, clean_rel: str, *, max_ids: int, cancel: Event | None,
) -> _CanLogProfile:
    profiles: dict[tuple[bool, int], _CanIdProfile] = {}
    total_frames = 0
    malformed_lines = 0
    id_limited = False
    max_ts = sys.float_info.max
    previous_ts: int | float = -math.inf
    clock_ordered = True

    remaining = size
    max_line = _MAX_CAN_LINE_BYTES
    discarding = False
    for _ in range(_MAX_CAN_RECORD_READS_PER_LOG):
        if not remaining:
            break
        if cancel is not None:
            _check_cancelled(cancel)
        raw_line = fh.readline(min(remaining, max_line + 1))
        if not raw_line:
            raise _short_read(clean_rel)
        line_size = len(raw_line)
        remaining -= line_size
        if discarding:
            discarding = not raw_line.endswith(b"\n")
            continue
        if line_size > max_line:
            malformed_lines += 1
            discarding = not raw_line.endswith(b"\n")
            continue
        if not raw_line.startswith(b"{") and not raw_line.lstrip(b" \t\r\n").startswith(b"{"):
            if not raw_line.isspace():
                malformed_lines += 1
            continue
        try:
            rec = json.loads(raw_line.decode("utf-8"))
        except (ValueError, RecursionError):
            malformed_lines += 1
            continue
        # Host submissions are not bus observations. UDS RX rows are also
        # selected responses, not a capture that can establish ID absence.
        if "submitted" in rec or "submission_indeterminate" in rec or "dir" in rec:
            raise _passive_can_capture_required(clean_rel)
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
        payload_size = len(data) // 2
        dlc = rec.get("dlc", payload_size)
        if type(dlc) is not int or not 0 <= dlc <= 8 or (not rtr and dlc != payload_size):
            malformed_lines += 1
            continue
        ts_raw = rec.get("ts")
        ts: int | float | None = None
        if "ts" in rec:
            if type(ts_raw) not in (int, float) or not -max_ts <= ts_raw <= max_ts:
                malformed_lines += 1
                continue
            ts = ts_raw

        if total_frames >= _MAX_CAN_FRAMES_PER_LOG:
            return _CanLogProfile(profiles, total_frames, malformed_lines, id_limited, True, clock_ordered)
        total_frames += 1
        if ts is not None:
            clock_ordered = clock_ordered and ts >= previous_ts
            previous_ts = ts

        key = (extended, int(aid, 16))
        prof = profiles.get(key)
        if prof is None:
            if len(profiles) >= max_ids:
                id_limited = True
                continue
            arb_id = key[1]
            norm_id = f"0x{arb_id:08X}" if extended else f"0x{arb_id:03X}"
            prof = _CanIdProfile(arb_id=norm_id, extended=extended)
            profiles[key] = prof
        prof.observe(ts, dlc, bytes.fromhex(data) if data else b"", rtr)

    return _CanLogProfile(profiles, total_frames, malformed_lines, id_limited, remaining != 0, clock_ordered)


def _fmt_mask(mask: list[int]) -> str:
    return " ".join(f"{b:02X}" for b in mask)


def diff_can_logs(
    workspace: Path,
    baseline_path: str,
    action_path: str,
    *,
    max_ids: int = 512,
    cancel: Event | None = None,
) -> dict[str, Any]:
    """Compare a baseline CAN .jsonl capture against an action capture to isolate candidate signals."""
    if type(max_ids) is not int or not 1 <= max_ids <= MAX_CAN_DIFF_IDS:
        raise ToolInputError(f"max_ids must be an integer in 1..{MAX_CAN_DIFF_IDS}")

    with _open_comparison_pair(workspace, baseline_path, action_path, cancel) as (a, b, same_file):
        fh_a, st_a, rel_a = a
        fh_b, st_b, rel_b = b
        for path in (rel_a, rel_b):
            if path.rsplit("/", 1)[-1].lower().startswith(("can_tx_", "uds_")):
                raise _passive_can_capture_required(path)
        scan_a = _profile_can_log(fh_a, st_a.st_size, rel_a, max_ids=max_ids, cancel=cancel)
        scan_b = scan_a if same_file else _profile_can_log(
            fh_b, st_b.st_size, rel_b, max_ids=max_ids, cancel=cancel,
        )

    prof_a, prof_b = scan_a.ids, scan_b.ids
    incomplete_a, incomplete_b = scan_a.scan_incomplete, scan_b.scan_incomplete
    trunc_a, trunc_b = scan_a.truncated, scan_b.truncated
    rate_ok_a, rate_ok_b = scan_a.rates_available, scan_b.rates_available

    all_keys = sorted(prof_a.keys() | prof_b.keys())

    only_in_action: list[dict[str, Any]] = []
    only_in_baseline: list[dict[str, Any]] = []
    changed_candidates: list[dict[str, Any]] = []
    unchanged_ids: list[str] = []

    for key in all_keys:
        _check_cancelled(cancel)
        pa = prof_a.get(key)
        pb = prof_b.get(key)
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
                    "action_changing_mask": _fmt_mask(pb.changing_mask()),
                    "counters": pb.counter_positions(),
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
                    "baseline_changing_mask": _fmt_mask(pa.changing_mask()),
                }
            )
            continue
        assert pa is not None and pb is not None
        if pa is pb:
            if not incomplete_a:
                unchanged_ids.append(pb.arb_id)
            continue

        max_len = max(pa.max_len, pb.max_len)
        counters = pb.counter_positions() or pa.counter_positions()
        counter_bytes = {c["byte"] for c in counters if c["kind"] == "byte_counter"}

        novel_bit_mask: list[int] = []
        novel_byte_positions: list[int] = []
        constant_byte_positions: list[int] = []
        non_counter_novel_bits = 0

        for idx in range(max_len):
            if incomplete_a or idx >= pb.max_len:
                # A missing action byte is not novel, and an incomplete
                # baseline cannot establish that an observed value is new.
                novel_bit_mask.append(0)
                continue
            if idx >= pa.max_len:
                nb = 0xFF
            else:
                # Bits that took a 0 or 1 in action that NEVER occurred in baseline
                nb = ((pb.seen_one[idx] & ~pa.seen_one[idx]) | (pb.seen_zero[idx] & ~pa.seen_zero[idx])) & 0xFF
            novel_bit_mask.append(nb)

            if nb or pb.value_masks[idx] & ~pa.value_masks[idx]:
                novel_byte_positions.append(idx)
                if idx not in counter_bytes:
                    non_counter_novel_bits += nb.bit_count() if nb else 1
            elif (
                not incomplete_b
                and (pa.seen_one[idx] & pa.seen_zero[idx]) == 0
                and (pb.seen_one[idx] & pb.seen_zero[idx]) == 0
            ):
                constant_byte_positions.append(idx)

        hz_a = pa.frequency_hz() if rate_ok_a else None
        hz_b = pb.frequency_hz() if rate_ok_b else None
        hz_delta = round(hz_b - hz_a, 3) if (hz_a is not None and hz_b is not None) else None
        dlc_changed = (
            (not incomplete_a and (pb.dlc_mask & ~pa.dlc_mask) != 0)
            or (not incomplete_b and (pa.dlc_mask & ~pb.dlc_mask) != 0)
        )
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
        "malformed_lines_baseline": scan_a.malformed_lines,
        "malformed_lines_action": scan_b.malformed_lines,
        "truncated": trunc_a or trunc_b,
        "only_in_action": only_in_action,
        "only_in_baseline": only_in_baseline,
        "changed_candidates": changed_candidates,
        "unchanged_count": len(unchanged_ids),
        "unchanged_ids": unchanged_ids[:64],
    }
