"""Byte histograms and Shannon entropy for analysis inputs and outputs."""

from __future__ import annotations

import math
from collections import Counter
from collections.abc import Mapping

_HISTOGRAM_BLOCK_BYTES = 64 * 1024


def byte_histogram(
    data: bytes | bytearray,
    start: int = 0,
    end: int | None = None,
) -> Mapping[int, int]:
    size_total = len(data)
    lo = max(0, start)
    hi = size_total if end is None else min(size_total, end)
    size = hi - lo
    if size <= 0:
        return {}
    block = min(size, _HISTOGRAM_BLOCK_BYTES)
    first = data[lo]
    if data.count(first, lo, lo + block) == block:
        if block == size or data.count(first, lo, hi) == size:
            return {first: size}
    elif block == size or data.count(data[hi - 1], hi - block, hi) != block:
        return Counter(data if (lo == 0 and hi == size_total) else data[lo:hi])

    # Mixed images with padding can count uniform 64 KiB blocks in C without visiting each byte in Python.
    # Slice bytes/bytearray directly rather than memoryview so Counter uses its fast C bytes iterator.
    counts: Counter[int] = Counter()
    for pos in range(lo, hi, block):
        stop = min(pos + block, hi)
        value = data[pos]
        if data.count(value, pos, stop) == stop - pos:
            counts[value] += stop - pos
        else:
            counts.update(data[pos:stop])
    return counts


def entropy_from_counts(counts: Mapping[int, int], total: int) -> float:
    if total <= 0 or len(counts) <= 1:
        return 0.0
    ent = 0.0
    inv_n = 1.0 / total
    for count in counts.values():
        if count:
            probability = count * inv_n
            ent -= probability * math.log2(probability)
    return round(ent, 4)


def shannon_entropy(data: bytes | bytearray) -> float:
    return entropy_from_counts(byte_histogram(data), len(data))
