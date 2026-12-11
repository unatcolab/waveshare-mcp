"""Structured completion for work owned across an MCP cancellation."""

from __future__ import annotations

import asyncio
import logging
from collections.abc import Callable
from contextvars import copy_context
from threading import Event
from typing import Any, TypeVar

from anyio import CancelScope
from anyio.lowlevel import checkpoint_if_cancelled

logger = logging.getLogger(__name__)
_T = TypeVar("_T")


class WorkCancelled(Exception):
    """The async request cancelled its worker."""


def _check_cancelled(cancel: Event | None) -> None:
    if cancel is not None and cancel.is_set():
        raise WorkCancelled


async def run_cancellable(work: Callable[[Event], _T]) -> _T:
    """Signal an owned thread and join it before acknowledging cancellation."""
    await checkpoint_if_cancelled()
    cancel = Event()
    worker = asyncio.get_running_loop().run_in_executor(None, copy_context().run, work, cancel)
    try:
        return await asyncio.shield(worker)
    except asyncio.CancelledError:
        cancel.set()
        try:
            await finish_owned(worker)
        except WorkCancelled:
            pass
        except Exception:
            logger.exception("Analysis worker failed during cancellation")
        raise


async def finish_owned(pending: asyncio.Future[Any]) -> None:
    """Join work before releasing its resources, even under repeated cancellation."""
    cancellation = None
    with CancelScope(shield=True):
        while not pending.done():
            try:
                await asyncio.wait((pending,))
            except asyncio.CancelledError as exc:
                # Direct Task.cancel() can still interrupt an AnyIO shield.
                cancellation = exc
    if cancellation is not None:
        if not pending.cancelled():
            pending.exception()
        raise cancellation
    pending.result()
