"""Ownership helpers for workers that cannot be interrupted inside filesystem calls."""

from __future__ import annotations

import asyncio
from collections.abc import Callable
from typing import TypeVar

from anyio import CancelScope

FileIOResult = TypeVar("FileIOResult")


async def join_file_io(
    pending: asyncio.Future[FileIOResult], *, on_cancel: Callable[[], None] | None = None,
) -> FileIOResult:
    """Wait for an owned file operation before closing any resource it uses."""
    try:
        return await asyncio.shield(pending)
    except asyncio.CancelledError:
        if on_cancel is not None:
            on_cancel()
        with CancelScope(shield=True):
            while not pending.done():
                try:
                    await asyncio.wait((pending,))
                except asyncio.CancelledError:
                    # Direct Task.cancel() can still interrupt an AnyIO shield.
                    continue
        if not pending.cancelled():
            pending.exception()
        raise
