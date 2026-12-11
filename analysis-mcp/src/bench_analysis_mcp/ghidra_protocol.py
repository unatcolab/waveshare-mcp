"""Internal UTF-8 JSON-lines framing for the Ghidra worker."""

from __future__ import annotations

import json
import math
import re
from typing import Any

from .errors import GhidraError, GhidraProgramNotLoaded, ToolInputError

MAX_REQUEST_BYTES = 1024 * 1024  # Excludes the framing newline.
MAX_RESPONSE_BYTES = 16 * 1024 * 1024  # Excludes the framing newline.
MAX_STRUCT_FIELDS = 256
MAX_STRUCT_OFFSET = 0x100000
MAX_SIGNATURE_ITEMS = 32

_MAX_DEPTH = 64
_STRING_CHUNK = 32 * 1024
_PLAIN_STRING = re.compile(r"[\x20\x21\x23-\x5b\x5d-\x7e]*")
_JSON_ENCODER = json.JSONEncoder(ensure_ascii=False, allow_nan=False, separators=(",", ":"))
_ERROR_CODES = frozenset({GhidraError.code, GhidraProgramNotLoaded.code, ToolInputError.code})


class _FrameTooLarge(ValueError):
    pass


def _finite_number(token: str) -> float:
    value = float(token)
    if not math.isfinite(value):
        raise ValueError("non-finite JSON number")
    return value


def _unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    value = dict(pairs)
    if len(value) != len(pairs):
        raise ValueError("duplicate JSON key")
    return value


_JSON_DECODER = json.JSONDecoder(
    parse_constant=_finite_number, parse_float=_finite_number, object_pairs_hook=_unique_object
)


def _check_depth(value: Any, depth: int) -> None:
    if isinstance(value, (dict, list)):
        if depth >= _MAX_DEPTH:
            raise ValueError("JSON nesting exceeds worker limit")
        for item in value.values() if isinstance(value, dict) else value:
            _check_depth(item, depth + 1)


def decode_document(raw: bytes) -> Any:
    value = _JSON_DECODER.decode(raw.decode("utf-8"))
    # This cheap upper bound lets ordinary flat messages avoid a separate tree walk.
    if raw.count(b"{") + raw.count(b"[") > _MAX_DEPTH:
        _check_depth(value, 0)
    return value


def _take(remaining: int, cost: int) -> int:
    if cost > remaining:
        raise _FrameTooLarge
    return remaining - cost


def _charge_string(value: str, remaining: int, exact: bool) -> int:
    if not exact:
        # A UTF-8 scalar takes at most 4 bytes; controls and lone surrogates can escape to 6.
        return _take(remaining, 2 + 6 * len(value))
    if len(value) + 2 > remaining:
        raise _FrameTooLarge
    if value.isascii() and _PLAIN_STRING.fullmatch(value):
        return remaining - len(value) - 2
    remaining -= 2
    for start in range(0, len(value), _STRING_CHUNK):
        escaped = json.encoder.encode_basestring(value[start : start + _STRING_CHUNK])
        remaining = _take(remaining, len(escaped.encode("utf-8", "backslashreplace")) - 2)
    return remaining


def _charge(value: Any, remaining: int, exact: bool, depth: int = 0) -> int:
    if isinstance(value, str):
        return _charge_string(value, remaining, exact)
    if value is None or value is True:
        return _take(remaining, 4)
    if value is False:
        return _take(remaining, 5)
    if isinstance(value, int):
        return _take(remaining, len(str(value)))
    if isinstance(value, float):
        return _take(remaining, len(repr(value)) if exact else 32)
    if depth >= _MAX_DEPTH:
        raise ValueError("JSON nesting exceeds worker limit")
    if isinstance(value, dict):
        remaining = _take(remaining, 2 + len(value) + max(0, len(value) - 1))
        for key, item in value.items():
            if not isinstance(key, str):
                raise ValueError("worker JSON object keys must be strings")
            remaining = _charge_string(key, remaining, exact)
            remaining = _charge(item, remaining, exact, depth + 1)
        return remaining
    if isinstance(value, (list, tuple)):
        remaining = _take(remaining, 2 + max(0, len(value) - 1))
        for item in value:
            remaining = _charge(item, remaining, exact, depth + 1)
        return remaining
    raise ValueError(f"invalid worker JSON value: {type(value).__name__}")


def _encode_frame(message: dict[str, Any], limit: int) -> bytes:
    try:
        _charge(message, limit, exact=False)
    except _FrameTooLarge:
        # Recheck with exact lengths, but never build an escaped string larger than a fragment.
        _charge(message, limit, exact=True)
    return _JSON_ENCODER.encode(message).encode("utf-8", "backslashreplace")


def encode_request(req_id: int, op: str, params: dict[str, Any]) -> bytes:
    try:
        return _encode_frame({"id": req_id, "op": op, "params": params}, MAX_REQUEST_BYTES)
    except _FrameTooLarge:
        raise ToolInputError(f"Ghidra request exceeds {MAX_REQUEST_BYTES} bytes") from None
    except ValueError as exc:
        raise ToolInputError(f"Invalid Ghidra request: {exc}") from exc


def encode_response(message: dict[str, Any]) -> bytes:
    try:
        return _encode_frame(message, MAX_RESPONSE_BYTES)
    except _FrameTooLarge:
        error = f"Ghidra response exceeds {MAX_RESPONSE_BYTES} bytes; narrow the query"
    except ValueError:
        error = "Ghidra returned an invalid JSON response"
    failure = {"id": message["id"], "ok": False, "error_code": GhidraError.code, "error": error}
    if message.get("worker_exiting") is True:
        failure["worker_exiting"] = True
    return _JSON_ENCODER.encode(failure).encode("utf-8")


def decode_response(line: bytes, req_id: int) -> dict[str, Any]:
    if not line.endswith(b"\n"):
        raise ValueError("unterminated JSON line")
    if len(line) - 1 > MAX_RESPONSE_BYTES:
        raise ValueError("JSON line exceeds worker response limit")
    response = decode_document(line)
    if not isinstance(response, dict) or type(response.get("id")) is not int or response["id"] != req_id:
        raise ValueError("unexpected response envelope or request ID")
    ok = response.get("ok")
    if ok is True and len(response) == 3 and isinstance(response.get("result"), dict):
        return response
    code = response.get("error_code")
    if (
        ok is False
        and isinstance(code, str)
        and code in _ERROR_CODES
        and (
            len(response) == 4
            or (len(response) == 5 and response.get("worker_exiting") is True and code == GhidraError.code)
        )
        and isinstance(response.get("error"), str)
        and response["error"]
    ):
        return response
    raise ValueError("unexpected success or error response")
