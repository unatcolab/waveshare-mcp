"""Own MCP stdio sessions and wait for forwarded operations independently of HTTP callers."""

from __future__ import annotations

import asyncio
import logging
from collections.abc import AsyncIterator, Awaitable, Callable, Coroutine, Sequence
from contextlib import AsyncExitStack, asynccontextmanager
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
from .events import McpRequest

logger = logging.getLogger(__name__)

STDIO_START_TIMEOUT = 20
_RUNNER_GRACE_SECONDS = 6.0
_RUNNER_CANCEL_SECONDS = 2.0
_REQUEST_CANCEL_SECONDS = 2.0
_MAX_DISCOVERY_PAGES = 64
_MAX_DISCOVERY_ENTRIES = 1024

_Message = SessionMessage | Exception
_T = TypeVar("_T")
_Page = TypeVar("_Page", bound=PaginatedResult)
_Entry = TypeVar("_Entry")


class CatalogDiscoveryError(ValueError):
    """A panel-generated catalog diagnostic that does not include peer input."""


def transport_lost(exc: Exception) -> bool:
    return isinstance(exc, (ConnectionError, EOFError, BrokenResourceError, ClosedResourceError, EndOfStream)) or (
        isinstance(exc, McpError) and exc.error.code == CONNECTION_CLOSED and exc.error.message == "Connection closed"
    )


def stdio_failure_detail(exc: Exception) -> str:
    """Describe a transport failure without printing peer text or subprocess arguments."""
    if isinstance(exc, CatalogDiscoveryError):
        return str(exc)
    if transport_lost(exc):
        return "stdio stream closed"
    if isinstance(exc, McpError):
        return f"MCP error {exc.error.code}"
    if isinstance(exc, OSError) and exc.errno is not None:
        if exc.strerror:
            return f"{type(exc).__name__} (errno {exc.errno}: {exc.strerror})"
        return f"{type(exc).__name__} (errno {exc.errno})"
    return type(exc).__name__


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
async def open_upstream(
    spec: McpCommandSpec, stopped: asyncio.Event, closing: asyncio.Event
) -> AsyncIterator[ClientSession]:
    """Own the transport and SDK session; the caller initializes it inside the context."""
    params = StdioServerParameters(
        command=spec.command, args=list(spec.args), env=spec.env, cwd=str(spec.cwd) if spec.cwd else None
    )
    async with AsyncExitStack() as stack:
        try:
            reader, writer = await stack.enter_async_context(stdio_client(params))
            # The SDK's receive loop uses only the object stream protocol, not memory-stream methods.
            observed = cast(MemoryObjectReceiveStream[_Message], _ObservedReadStream(reader, stopped))
            session = await stack.enter_async_context(ClientSession(observed, writer))
            yield session
        finally:
            # Keep the SDK exits in the same task as their entries. Once they start,
            # a reconnect must not interrupt the SDK's child-process reaping.
            closing.set()


async def discovery_pages(
    fetch: Callable[..., Awaitable[_Page]],
    entries: Callable[[_Page], Sequence[_Entry]],
    stopped: asyncio.Event,
) -> AsyncIterator[Sequence[_Entry]]:
    """Yield bounded catalog batches; callers publish only after the final page."""
    cursor: str | None = None
    seen: set[str] | None = None
    count = 0
    for _ in range(_MAX_DISCOVERY_PAGES):
        if stopped.is_set():
            raise ConnectionError("stdio stream closed during discovery")
        page = await fetch() if cursor is None else await fetch(params=PaginatedRequestParams(cursor=cursor))
        if stopped.is_set():
            raise ConnectionError("stdio stream closed during discovery")
        batch = entries(page)
        count += len(batch)
        if count > _MAX_DISCOVERY_ENTRIES:
            raise CatalogDiscoveryError(f"Upstream discovery exceeded {_MAX_DISCOVERY_ENTRIES} catalog entries")
        yield batch
        cursor = page.nextCursor
        if cursor is None:
            return
        if seen is None:
            seen = {cursor}
        elif cursor in seen:
            raise CatalogDiscoveryError("Upstream discovery repeated a pagination cursor")
        else:
            seen.add(cursor)
    raise CatalogDiscoveryError(f"Upstream discovery exceeded {_MAX_DISCOVERY_PAGES} pages")


async def stop_runner(task: asyncio.Task[None], closing: asyncio.Event) -> bool:
    """Wait briefly for shutdown, retaining a runner that is still unwinding."""
    # asyncio.wait does not recancel the task if the join times out or the caller leaves.
    if not task.done() and not task.cancelling():
        done, _ = await asyncio.wait((task,), timeout=_RUNNER_GRACE_SECONDS)
        if not done and not task.cancelling():
            if closing.is_set():
                logger.warning("%s runner is still closing its stdio session", task.get_name())
                return False
            logger.warning("Timed out stopping %s; cancelling runner task", task.get_name())
            task.cancel()
    if not task.done():
        done, _ = await asyncio.wait((task,), timeout=_RUNNER_CANCEL_SECONDS)
        if not done:
            logger.warning("%s runner did not exit after cancellation", task.get_name())
            return False
    if not task.cancelled() and (error := task.exception()) is not None:
        logger.error("%s runner exited with an error: %s", task.get_name(), type(error).__name__)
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

    async def run(
        self, request: Coroutine[Any, Any, _T], *, mcp_request: McpRequest | None, forwarded: bool = True,
    ) -> _T:
        task = self.start(request)
        if mcp_request is not None:
            mcp_request.own_worker(task, forwarded=forwarded)
        return await asyncio.shield(task)

    @property
    def drained(self) -> bool:
        return not self._pending or all(task.done() for task in self._pending)

    async def cancel_all(self) -> None:
        if not self._pending:
            return
        tasks = tuple(self._pending)
        for task in tasks:
            if not task.cancelling():
                task.cancel()
        _, pending = await asyncio.wait(tasks, timeout=_REQUEST_CANCEL_SECONDS)
        if pending:
            logger.warning("%d upstream request(s) still closing after cancellation", len(pending))
