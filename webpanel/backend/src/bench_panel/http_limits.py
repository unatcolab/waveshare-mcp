"""Shared preflight for HTTP request body limits."""

from typing import Literal


def content_length_error(value: str | None, limit: int) -> Literal[400, 413] | None:
    if value is None:
        return None
    if not value.isascii() or not value.isdecimal():
        return 400
    digits = value.lstrip("0")
    bound = str(limit)
    # Compare decimal strings without converting an unbounded header to int.
    if len(digits) > len(bound) or (len(digits) == len(bound) and digits > bound):
        return 413
    return None
