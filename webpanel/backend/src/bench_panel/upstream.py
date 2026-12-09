"""Own MCP stdio sessions and wait for forwarded operations independently of HTTP callers."""

from __future__ import annotations

import asyncio
import logging
from collections.abc import AsyncIterator, Awaitable, Callable, Coroutine
from contextlib import asynccontextmanager
from typing import Any, TypeVar, cast

from anyio import BrokenResourceError, ClosedResourceError, EndOfStream
from anyio.abc import ObjectReceiveStream
from anyio.streams.memory import MemoryObjectReceiveStream
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client
from mcp.shared.exceptions import McpError
from mcp.shared.message import SessionMessage
from mcp.types import CONNECTION_CLOSED, PaginatedRequestParams, PaginatedResult

from .config import McpCommandSpec

logger = logging.getLogger(__name__)

_RUNNER_GRACE_SECONDS = 6.0
_RUNNER_CANCEL_SECONDS = 2.0
_REQUEST_CANCEL_SECONDS = 2.0

_Message = SessionMessage | Exception
_T = TypeVar("_T")
_Page = TypeVar("_Page", bound=PaginatedResult)


def transport_lost(exc: Exception) -> bool:
    return isinstance(exc, (ConnectionError, EOFError, BrokenResourceError, ClosedResourceError, EndOfStream)) or (
        isinstance(exc, McpError) and exc.error.code == CONNECTION_CLOSED and exc.error.message == "Connection closed"
    )


class _ObservedReadStream(ObjectReceiveStream[_Message]):
    def __init__(self, stream: MemoryObjectReceiveStream[_Message], stopped: asyncio.Event) -> None:
        self._stream = stream
        self._stopped = stopped

    async def receive(self) -> _Message:
        return await self._stream.receive()

    async def aclose(self) -> None:
        try:
            await self._stream.aclose()
        finally:
            # ClientSession closes its read context after delivering EOF to pending requests.
            self._stopped.set()


@asynccontextmanager
async def open_upstream(spec: McpCommandSpec, stopped: asyncio.Event) -> AsyncIterator[ClientSession]:
    params = StdioServerParameters(
        command=spec.command, args=list(spec.args), env=spec.env, cwd=str(spec.cwd) if spec.cwd else None
    )
    async with stdio_client(params) as (reader, writer):
        # The SDK's receive loop uses only the object stream protocol, not memory-stream methods.
        observed = cast(MemoryObjectReceiveStream[_Message], _ObservedReadStream(reader, stopped))
        async with ClientSession(observed, writer) as session:
            await session.initialize()
            yield session


async def discovery_pages(
    fetch: Callable[..., Awaitable[_Page]], stopped: asyncio.Event
) -> AsyncIterator[_Page]:
    cursor: str | None = None
    seen: set[str] | None = None
    while not stopped.is_set():
        page = await fetch() if cursor is None else await fetch(params=PaginatedRequestParams(cursor=cursor))
        if stopped.is_set():
            break
        yield page
        cursor = page.nextCursor
        if cursor is None:
            return
        if seen is None:
            seen = {cursor}
        elif cursor in seen:
            raise ValueError("Upstream discovery repeated a pagination cursor")
        else:
            seen.add(cursor)
    raise ConnectionError("stdio stream closed during discovery")


async def stop_runner(task: asyncio.Task[None]) -> bool:
    """Wait briefly for shutdown, retaining a runner that is still unwinding."""
    # asyncio.wait does not recancel the task if the join times out or the caller leaves.
    if not task.done() and not task.cancelling():
        done, _ = await asyncio.wait((task,), timeout=_RUNNER_GRACE_SECONDS)
        if not done:
            logger.warning("Timed out stopping %s; cancelling runner task", task.get_name())
            task.cancel()
    if not task.done():
        done, _ = await asyncio.wait((task,), timeout=_RUNNER_CANCEL_SECONDS)
        if not done:
            logger.warning("%s runner did not exit after cancellation", task.get_name())
            return False
    if not task.cancelled():
        task.result()
    return True


class UpstreamRequests:
    """Keep work alive when a waiter leaves; cancel it only when the bridge stops."""

    def __init__(self) -> None:
        self._pending: set[asyncio.Task[Any]] = set()

    def start(self, request: Coroutine[Any, Any, _T]) -> asyncio.Task[_T]:
        task = asyncio.create_task(request)
        self._pending.add(task)
        task.add_done_callback(self._done)
        return task

    def _done(self, task: asyncio.Task[Any]) -> None:
        self._pending.discard(task)
        if not task.cancelled():
            task.exception()  # The original waiter may have disconnected.

    async def run(self, request: Coroutine[Any, Any, _T]) -> _T:
        return await asyncio.shield(self.start(request))

    async def cancel_all(self) -> bool:
        if not self._pending:
            return True
        tasks = tuple(self._pending)
        for task in tasks:
            if not task.cancelling():
                task.cancel()
        _, pending = await asyncio.wait(tasks, timeout=_REQUEST_CANCEL_SECONDS)
        if pending:
            logger.warning("%d upstream request(s) still closing after cancellation", len(pending))
        return not pending
