"""Strict UTF-8 JSON decoding for the panel's wire and ledger records."""

from __future__ import annotations

import json
import math
import re
from typing import Any

SURROGATE_RE = re.compile(r"[\ud800-\udfff]")
_MAX_JSON_DEPTH = 64
_MIN_EXCESS_DEPTH_BYTES = 2 * (_MAX_JSON_DEPTH + 1)
_MAX_JSON_INTEGER_DIGITS = 640


def _finite_float(token: str) -> float:
    value = float(token)
    if not math.isfinite(value):
        raise ValueError("non-finite JSON number")
    return value


def _bounded_int(token: str) -> int:
    if len(token) - token.startswith("-") > _MAX_JSON_INTEGER_DIGITS:
        raise ValueError("oversized JSON integer")
    return int(token)


def _unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    value = dict(pairs)
    if len(value) != len(pairs):
        raise ValueError("duplicate JSON key")
    return value


_JSON_DECODER = json.JSONDecoder(
    parse_constant=_finite_float,
    parse_float=_finite_float,
    parse_int=_bounded_int,
    object_pairs_hook=_unique_object,
)


def _validate_tree(value: Any, depth: int = 1) -> None:
    if isinstance(value, str):
        if SURROGATE_RE.search(value):
            raise ValueError("unpaired JSON surrogate")
    elif isinstance(value, (list, dict)):
        if depth > _MAX_JSON_DEPTH:
            raise ValueError("oversized JSON nesting")
        if isinstance(value, dict):
            for key, child in value.items():
                _validate_tree(key, depth + 1)
                _validate_tree(child, depth + 1)
        else:
            for child in value:
                _validate_tree(child, depth + 1)


def decode_wire_json(raw: bytes | bytearray) -> Any:
    value = _JSON_DECODER.decode(raw.decode("utf-8"))
    # Even the shortest over-depth JSON array needs two bytes per container.
    if (
        (len(raw) >= _MIN_EXCESS_DEPTH_BYTES and raw.count(b"{") + raw.count(b"[") > _MAX_JSON_DEPTH)
        or b"\\ud" in raw
        or b"\\uD" in raw
    ):
        _validate_tree(value)
    return value
