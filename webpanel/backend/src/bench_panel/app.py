"""FastAPI application factory for the slim dark-mode Hardware Bench Web Panel."""

from __future__ import annotations

import asyncio
import hmac
import ipaddress
import logging
import re
from base64 import b64decode, urlsafe_b64encode
from collections.abc import AsyncGenerator, AsyncIterator, Callable
from contextlib import ExitStack, aclosing, asynccontextmanager
from functools import partial
from pathlib import Path
from threading import Event
from typing import Any
from urllib.parse import urlparse

from anyio import CancelScope, to_thread
from anyio.lowlevel import checkpoint_if_cancelled
from fastapi import FastAPI, HTTPException, Query, Request, Response
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field
from starlette.datastructures import FormData, Headers, UploadFile
from starlette.formparsers import MultiPartException, MultiPartParser
from starlette.requests import ClientDisconnect
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from . import __version__
from .analysis_bridge import AnalysisBridge
from .audit_tail import AUDIT_PAGE_MAX, AUDIT_PAGE_SIZE, ReadOnlyAuditTailer
from .bridge import McpBridge, watch_workspace_loop
from .config import AUTH_TOKEN_MAX_LENGTH, PanelConfig
from .copilot_gate import CoPilotGate
from .diffing import diff_can_logs_panel, diff_workspace_binaries_panel, read_hex_diff_slice
from .events import EventHub, EventSubscription, encode_sse_frame
from .file_io import FileIOResult, join_file_io
from .http_limits import content_length_error
from .mcp_proxy import build_mcp_proxy_router, multiplex_tool_descriptors, tool_provider
from .session_journal import ActivityJournal, build_markdown_report, select_report_activity
from .workspace import (
    MAX_UPLOAD_BIN_BYTES,
    FileReadCancelled,
    WorkspaceAccessError,
    _ArtifactSnapshot,
    _check_file_read_cancelled,
    _open_artifact_snapshot,
    _pread_exact,
    extract_strings,
    list_artifacts,
    load_devices_yaml_preview,
    pin_workspace_root,
    read_can_log,
    read_hex_slice,
    save_uploaded_stream,
)

STATIC_DIR = Path(__file__).resolve().parent / "static"
_STATIC_ROOT = STATIC_DIR.resolve()
_SAFE_DOWNLOAD_NAME_RE = re.compile(r"[^A-Za-z0-9._-]+")
_DOWNLOAD_CHUNK_BYTES = 256 * 1024
_MAX_API_JSON_BYTES = 1 * 1024 * 1024
_UPLOAD_MULTIPART_OVERHEAD_BYTES = 262_144
_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "::1", "localhost"})
_HOST_IPV6_RE = re.compile(r"^\[([^\]]+)\](?::(\d{1,5}))?$")
_COOKIE_OCTETS_RE = re.compile(r"[\x21\x23-\x2b\x2d-\x3a\x3c-\x5b\x5d-\x7e]+")
_SSE_PATH = "/api/events"
_SSE_KEEPALIVE_SECONDS = 15.0
_SSE_STALL_SECONDS = 15.0

logger = logging.getLogger("bench_panel.app")


class _RequestBodyTooLargeError(Exception):
    pass


class _ArtifactUploadFile(UploadFile):
    async def write(self, data: bytes) -> None:
        # SpooledTemporaryFile rolls on the write that crosses its limit.
        limit = getattr(self.file, "_max_size", 0)
        if self._in_memory and (not limit or self.file.tell() + len(data) <= limit):
            self.file.write(data)
        else:
            await _run_file_io(self.file.write, data)
        if self.size is not None:
            self.size += len(data)

    async def seek(self, offset: int) -> None:
        if self._in_memory:
            self.file.seek(offset)
        else:
            await _run_file_io(self.file.seek, offset)


class _ArtifactUploadParser(MultiPartParser):
    def __init__(self, headers: Headers, stream: AsyncGenerator[bytes, None]) -> None:
        self._complete = False
        self._upload: _ArtifactUploadFile | None = None
        super().__init__(headers, self._require_closing_boundary(stream), max_files=1, max_fields=0)

    def on_headers_finished(self) -> None:
        super().on_headers_finished()
        part = self._current_part
        if (file := part.file) is not None:
            self._upload = part.file = _ArtifactUploadFile(
                file.file, size=file.size, filename=file.filename, headers=file.headers,
            )

    async def parse(self) -> FormData:
        try:
            return await super().parse()
        except BaseException:
            upload = self._upload
            if upload is not None and not upload.file.closed:
                with CancelScope(shield=True):
                    await join_file_io(asyncio.create_task(upload.close()))
            raise

    def on_end(self) -> None:
        self._complete = True

    async def _require_closing_boundary(self, stream: AsyncGenerator[bytes, None]) -> AsyncGenerator[bytes, None]:
        async for chunk in stream:
            yield chunk
        if not self._complete:
            # Fail inside the parser's stream loop so it closes even the unfinished file part.
            raise MultiPartException("Multipart upload is missing its closing boundary.")


class ToolCallRequest(BaseModel):
    arguments: dict[str, Any] = Field(default_factory=dict)


class AuthLoginRequest(BaseModel):
    token: str = Field(max_length=AUTH_TOKEN_MAX_LENGTH)


class ApprovalDecisionRequest(BaseModel):
    decision: str = Field(pattern="^(approve|deny)$")
    reason: str | None = Field(default=None, max_length=256)


def _tokens_match(supplied: str | None, expected: str) -> bool:
    """Compare tokens in UTF-8 bytes because hmac.compare_digest(str, str) raises TypeError on non-ASCII."""
    if not supplied:
        return False
    return hmac.compare_digest(supplied.encode("utf-8"), expected.encode("utf-8"))


def _parse_host_header(raw_host: str) -> str | None:
    stripped = raw_host.strip().lower()
    if not stripped or any(ch.isspace() or ch in "/@\\" for ch in stripped):
        return None
    if stripped.startswith("["):
        match = _HOST_IPV6_RE.fullmatch(stripped)
        if match is None:
            return None
        host_only, port_str = match[1], match[2]
        if port_str is not None and not 1 <= int(port_str) <= 65535:
            return None
        try:
            ipaddress.IPv6Address(host_only)
        except ValueError:
            return None
        return host_only
    if ":" in stripped:
        host_only, sep, port_str = stripped.partition(":")
        if ":" in port_str or not port_str.isdecimal() or not 1 <= int(port_str) <= 65535:
            return None
        return host_only or None
    return stripped


def _is_ip_literal(hostname: str) -> bool:
    try:
        ipaddress.ip_address(hostname)
        return True
    except ValueError:
        return False


def _is_trusted_host(request: Request, config: PanelConfig) -> bool:
    """Defend /api/* and /mcp against DNS rebinding while allowing IP-literal LAN and localhost access."""
    hosts = request.headers.getlist("host")
    if len(hosts) != 1:
        return False
    hostname = _parse_host_header(hosts[0])
    if hostname is None:
        return False
    if hostname == "testserver" and request.client is not None and request.client.host == "testclient":
        return True
    explicit = set(config.allowed_hosts)
    bind_host = config.host.strip().lower()
    if bind_host in _LOOPBACK_HOSTS:
        return hostname in _LOOPBACK_HOSTS or hostname in explicit
    return (
        hostname in _LOOPBACK_HOSTS
        or hostname == bind_host
        or hostname in explicit
        or _is_ip_literal(hostname)
    )


def _extract_token(request: Request, *, encoded_cookie: bool) -> str | None:
    auth = request.headers.get("authorization", "")
    if auth.lower().startswith("bearer "):
        return auth[7:].strip()
    header_tok = request.headers.get("x-bench-token")
    if header_tok:
        return header_tok.strip()
    cookie_tok = request.cookies.get("bench_token")
    if cookie_tok:
        if encoded_cookie:
            try:
                return b64decode(cookie_tok, altchars=b"-_", validate=True).decode("utf-8")
            except ValueError:
                return None
        return cookie_tok.strip()
    query_tok = request.query_params.get("token")
    if query_tok:
        return query_tok.strip()
    return None


def _normalize_origin_host(netloc: str, scheme: str) -> str:
    """Strip default port (:80 for http, :443 for https) so proxy/browser origins compare cleanly."""
    lower = netloc.strip().lower()
    default_port = ":443" if scheme == "https" else ":80" if scheme == "http" else ""
    if default_port and lower.endswith(default_port):
        candidate = lower[: -len(default_port)]
        if candidate and (candidate.endswith("]") or ":" not in candidate):
            return candidate
    return lower


def _is_same_origin(request: Request) -> bool:
    sec_fetch_site = request.headers.get("sec-fetch-site")
    if sec_fetch_site is not None and sec_fetch_site.strip().lower() not in ("same-origin", "none"):
        return False
    origin = request.headers.get("origin")
    if origin is None:
        return True
    host = (request.headers.get("host") or "").strip().lower()
    if not host:
        return False
    try:
        parsed = urlparse(origin)
    except ValueError:
        return False
    scheme = request.url.scheme.lower()
    return (
        parsed.scheme.lower() == scheme
        and _normalize_origin_host(parsed.netloc, scheme) == _normalize_origin_host(host, scheme)
        and not (parsed.path or parsed.params or parsed.query or parsed.fragment)
        and len(request.headers.getlist("origin")) == 1
    )


class _SseWriteDeadline:
    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http" or scope["method"] != "GET" or not scope["path"].endswith(_SSE_PATH):
            await self.app(scope, receive, send)
            return

        async def bounded_send(message: Message) -> None:
            async with asyncio.timeout(_SSE_STALL_SECONDS):
                await send(message)

        await self.app(scope, receive, bounded_send)


class _InitialSseStatus:
    """Keep one status read in flight even when every subscribing socket leaves."""

    def __init__(self, bridge: McpBridge) -> None:
        self._bridge = bridge
        self._task: asyncio.Task[dict[str, Any] | None] | None = None

    async def _load(self) -> dict[str, Any] | None:
        try:
            async with asyncio.timeout(_SSE_STALL_SECONDS) as deadline:
                return await self._bridge.status_snapshot()
        except TimeoutError:
            if not deadline.expired():
                raise
            return None

    @staticmethod
    def _observe(task: asyncio.Task[dict[str, Any] | None]) -> None:
        if not task.cancelled():
            task.exception()

    def start(self) -> asyncio.Task[dict[str, Any] | None]:
        if self._task is None or self._task.done():
            self._task = asyncio.create_task(self._load(), name="sse-initial-status")
            self._task.add_done_callback(self._observe)
        return self._task

    async def close(self) -> None:
        task = self._task
        if task is not None and not task.done():
            task.cancel()
            await join_file_io(asyncio.gather(task, return_exceptions=True))


class _EventStreamResponse(Response):
    def __init__(self, events: EventHub, initial_status: _InitialSseStatus, draining: asyncio.Event) -> None:
        self._events = events
        self._initial_status = initial_status
        self._draining = draining
        super().__init__(
            media_type="text/event-stream",
            headers={
                "Cache-Control": "no-cache, no-transform",
                "Connection": "keep-alive",
                "X-Accel-Buffering": "no",
            },
        )
        del self.headers["content-length"]

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if self._draining.is_set():
            await JSONResponse({"detail": "Bench panel shutting down"}, status_code=503)(scope, receive, send)
            return
        # Reserve a slot before sending headers and release it even if iteration never starts.
        try:
            queue = self._events.subscribe()
        except RuntimeError as exc:
            await JSONResponse({"detail": str(exc)}, status_code=429)(scope, receive, send)
            return
        try:
            await send({"type": "http.response.start", "status": self.status_code, "headers": self.raw_headers})
            with CancelScope() as disconnected:
                async with _watch_disconnect(receive, disconnected.cancel), aclosing(self._frames(queue)) as frames:
                    async for frame in frames:
                        await send({"type": "http.response.body", "body": frame, "more_body": True})
                    await send({"type": "http.response.body", "body": b"", "more_body": False})
        finally:
            self._events.unsubscribe(queue)

    async def _frames(self, queue: EventSubscription) -> AsyncIterator[bytes]:
        if queue.closed:
            return
        snapshot = self._initial_status.start()
        # No cancellation of an individual stream should cancel the shared snapshot.
        ready, _ = await asyncio.wait(
            (snapshot, queue.when_closed()), timeout=_SSE_STALL_SECONDS, return_when=asyncio.FIRST_COMPLETED,
        )
        if queue.closed or snapshot not in ready or (snap := snapshot.result()) is None:
            return
        yield encode_sse_frame("status", snap)
        while True:
            try:
                async with asyncio.timeout(_SSE_KEEPALIVE_SECONDS):
                    frame = await queue.get()
            except TimeoutError:
                yield b": keepalive\n\n"
            else:
                if frame is None:
                    return
                yield frame


async def _run_file_io(fn: Callable[..., FileIOResult], *args: Any) -> FileIOResult:
    await checkpoint_if_cancelled()
    result = await join_file_io(asyncio.get_running_loop().run_in_executor(None, fn, *args))
    await checkpoint_if_cancelled()
    return result


@asynccontextmanager
async def _watch_disconnect(receive: Receive, on_disconnect: Callable[[], None]) -> AsyncIterator[None]:
    async def watch() -> None:
        while (await receive())["type"] != "http.disconnect":
            pass
        on_disconnect()

    watcher = asyncio.create_task(watch())
    try:
        yield
    finally:
        watcher.cancel()
        with CancelScope(shield=True):
            await asyncio.gather(watcher, return_exceptions=True)


async def _run_cancellable_file_io(
    receive: Receive, fn: Callable[..., FileIOResult], *args: Any, **kwargs: Any,
) -> FileIOResult:
    await checkpoint_if_cancelled()
    stop = Event()
    async with _watch_disconnect(receive, stop.set):
        try:
            pending = asyncio.get_running_loop().run_in_executor(None, partial(fn, *args, **kwargs, stop=stop))
            result = await join_file_io(pending, on_cancel=stop.set)
            _check_file_read_cancelled(stop)
            return result
        except FileReadCancelled as exc:
            raise HTTPException(status_code=499, detail="Client disconnected") from exc


async def _publish_upload(workspace: Path, file: UploadFile, events: EventHub) -> dict[str, Any]:
    saved = await to_thread.run_sync(save_uploaded_stream, workspace, file.filename or "", file.file)
    events.publish_nowait("artifact_changed", {"workspace_dir": str(workspace), "uploaded": saved["path"]})
    return saved


class _ArtifactDownloadResponse(Response):
    def __init__(self, workspace: Path, path: str) -> None:
        self._workspace = workspace
        self._path = path
        super().__init__(media_type="application/octet-stream")

    def _open(self, files: ExitStack, *, stop: Event) -> _ArtifactSnapshot:
        _check_file_read_cancelled(stop)
        # Register ownership in the request's stack before returning from the worker.
        snapshot = files.enter_context(_open_artifact_snapshot(self._workspace, self._path))
        snapshot.require_current()
        return snapshot

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        with ExitStack() as files:
            snapshot = await _run_cancellable_file_io(receive, self._open, files)
            filename = _SAFE_DOWNLOAD_NAME_RE.sub("_", Path(snapshot.path).name).strip(".") or "artifact"
            self.headers["Content-Disposition"] = f'attachment; filename="{filename}"'
            self.headers["Content-Length"] = str(snapshot.stat.st_size)
            await send({"type": "http.response.start", "status": self.status_code, "headers": self.raw_headers})
            with CancelScope() as disconnected:
                async with _watch_disconnect(receive, disconnected.cancel):
                    for offset in range(0, snapshot.stat.st_size, _DOWNLOAD_CHUNK_BYTES):
                        count = min(snapshot.stat.st_size - offset, _DOWNLOAD_CHUNK_BYTES)
                        chunk = await _run_file_io(self._read_chunk, snapshot, offset, count)
                        await send({"type": "http.response.body", "body": chunk, "more_body": True})
                    await send({"type": "http.response.body", "body": b"", "more_body": False})

    @staticmethod
    def _read_chunk(snapshot: _ArtifactSnapshot, offset: int, count: int) -> bytes:
        try:
            chunk = _pread_exact(snapshot.fd, count, offset, snapshot.path)
            snapshot.require_current()
            return chunk
        except WorkspaceAccessError as exc:
            # Headers are committed; abort the transfer instead of sending an API error body.
            raise RuntimeError(f"Artifact changed during download: {exc}") from exc


def create_app(
    config: PanelConfig,
    *,
    session_override: Any | None = None,
    analysis_session_override: Any | None = None,
    enable_watcher: bool = True,
) -> FastAPI:
    auth_token = config.auth_token
    # Keep existing cookie-safe tokens verbatim. The config selects the cookie format,
    # so ASCII tokens cannot collide with an encoding prefix.
    encoded_cookie_value = None
    if auth_token and not _COOKIE_OCTETS_RE.fullmatch(auth_token):
        encoded_cookie_value = urlsafe_b64encode(auth_token.encode("utf-8")).decode("ascii")
    events = EventHub()
    draining = asyncio.Event()
    watcher_stop = asyncio.Event()
    audit_tailer = ReadOnlyAuditTailer(config.workspace)
    audit_history_lock = asyncio.Lock()
    analysis_bridge = AnalysisBridge(
        config=config,
        events=events,
        session_override=analysis_session_override,
    )
    copilot_gate = CoPilotGate(
        enabled=config.copilot_gate,
        workspace=config.workspace,
        events=events,
        timeout_sec=config.copilot_gate_timeout_sec,
    )
    bridge = McpBridge(
        config=config,
        events=events,
        audit_tailer=audit_tailer,
        session_override=session_override,
        analysis_status_provider=analysis_bridge.status_dict,
        approvals_provider=copilot_gate.pending_list,
    )
    initial_sse_status = _InitialSseStatus(bridge)
    journal = ActivityJournal(config.workspace)

    def begin_shutdown() -> None:
        draining.set()
        watcher_stop.set()
        events.close_streams()
        copilot_gate.cancel_all()

    @asynccontextmanager
    async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
        async with journal.ordered_writer() as persist_activity:
            events.set_activity_sink_selector(lambda: persist_activity if bridge.connected else None)
            draining.clear()
            watcher_stop.clear()
            watcher_task: asyncio.Task[None] | None = None
            try:
                persisted = await to_thread.run_sync(journal.load_recent, 120)
                events.hydrate_activity(persisted)
                async with asyncio.TaskGroup() as startup:
                    startup.create_task(bridge.start())
                    startup.create_task(analysis_bridge.start())
                if enable_watcher:
                    watcher_task = asyncio.create_task(
                        watch_workspace_loop(config.workspace, audit_tailer, events, watcher_stop),
                        name="workspace-watcher",
                    )
                yield
            finally:
                begin_shutdown()
                try:
                    if watcher_task is not None:
                        # The native watcher observes the stop signal; wait up to a bounded grace window.
                        deadline = asyncio.get_running_loop().time() + 5.0
                        cancelled = False
                        with CancelScope(shield=True):
                            while not watcher_task.done():
                                remaining = deadline - asyncio.get_running_loop().time()
                                if remaining <= 0:
                                    break
                                try:
                                    await asyncio.wait((watcher_task,), timeout=remaining)
                                except asyncio.CancelledError:
                                    cancelled = True
                            if not watcher_task.done():
                                logger.warning("Workspace watcher did not stop within 5s; cancelling")
                                watcher_task.cancel()
                                await asyncio.wait((watcher_task,), timeout=1.0)
                        if cancelled:
                            raise asyncio.CancelledError
                finally:
                    try:
                        try:
                            await initial_sse_status.close()
                        finally:
                            await asyncio.gather(bridge.stop(), analysis_bridge.stop())
                    finally:
                        events.set_activity_sink_selector(None)

    app = FastAPI(
        title="Waveshare Hardware Bench Panel",
        version=__version__,
        lifespan=lifespan,
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
    )
    app.state.config = config
    app.state.events = events
    app.state.begin_shutdown = begin_shutdown
    app.state.audit_tailer = audit_tailer
    app.state.bridge = bridge
    app.state.analysis_bridge = analysis_bridge
    app.state.journal = journal
    app.state.copilot_gate = copilot_gate

    @app.middleware("http")
    async def security_middleware(request: Request, call_next: Any) -> Response:
        path = request.url.path
        is_mcp = path == "/mcp" or path.startswith("/mcp/")
        is_api = path == "/api" or path.startswith("/api/")
        is_protected = is_mcp or is_api

        if is_protected and not _is_trusted_host(request, config):
            return JSONResponse(
                status_code=403,
                content={
                    "ok": False,
                    "error_code": "untrusted_host",
                    "message": "Untrusted Host header refused (DNS rebinding protection).",
                },
            )

        # Validate Origin/Sec-Fetch-Site for all MCP methods, SSE streams, /api/resources/read,
        # and mutating panel routes (prevents cross-origin SSE subscriber slot exhaustion).
        checks_origin = (
            is_mcp
            or path in ("/api/resources/read", _SSE_PATH)
            or (is_api and request.method in ("POST", "PUT", "PATCH", "DELETE"))
        )
        if checks_origin and not _is_same_origin(request):
            return JSONResponse(
                status_code=403,
                content={
                    "ok": False,
                    "error_code": "csrf_origin_mismatch",
                    "message": "Cross-origin request refused.",
                },
            )

        # Optional --auth-token guard on /api/* and /mcp (UI shell itself stays readable so login modal renders)
        if auth_token and is_protected:
            if path not in ("/api/auth/login", "/api/auth/status"):
                supplied = _extract_token(request, encoded_cookie=encoded_cookie_value is not None)
                if not _tokens_match(supplied, auth_token):
                    return JSONResponse(
                        status_code=401,
                        content={
                            "ok": False,
                            "error_code": "auth_required",
                            "message": "Valid bench auth token required.",
                        },
                    )

        # Enforce streaming body caps before FastAPI/python-multipart buffers or spools /api/* payloads.
        body_limit_exceeded = False
        if is_api and request.method in ("POST", "PUT", "PATCH"):
            max_body = (
                MAX_UPLOAD_BIN_BYTES + _UPLOAD_MULTIPART_OVERHEAD_BYTES
                if path == "/api/artifacts/upload"
                else _MAX_API_JSON_BYTES
            )
            size_error = content_length_error(request.headers.get("content-length"), max_body)
            if size_error == 400:
                return JSONResponse(
                    status_code=400,
                    content={"ok": False, "error_code": "tool_input_error", "message": "Invalid Content-Length."},
                )
            if size_error == 413:
                return JSONResponse(
                    status_code=413,
                    content={
                        "ok": False,
                        "error_code": "payload_too_large",
                        "message": f"Request body exceeds {max_body} byte limit.",
                    },
                )
            orig_receive = request._receive
            seen_bytes = 0

            async def bounded_receive() -> dict[str, Any]:
                nonlocal seen_bytes, body_limit_exceeded
                message = await orig_receive()
                if message.get("type") == "http.request":
                    seen_bytes += len(message.get("body", b""))
                    if seen_bytes > max_body:
                        body_limit_exceeded = True
                        raise _RequestBodyTooLargeError()
                return message

            request._receive = bounded_receive

        try:
            response: Response = await call_next(request)
        except _RequestBodyTooLargeError:
            return JSONResponse(
                status_code=413,
                content={
                    "ok": False,
                    "error_code": "payload_too_large",
                    "message": "Request body exceeds maximum permitted size.",
                },
            )
        except Exception:
            if body_limit_exceeded:
                return JSONResponse(
                    status_code=413,
                    content={
                        "ok": False,
                        "error_code": "payload_too_large",
                        "message": "Request body exceeds maximum permitted size.",
                    },
                )
            raise
        if body_limit_exceeded:
            return JSONResponse(
                status_code=413,
                content={
                    "ok": False,
                    "error_code": "payload_too_large",
                    "message": "Request body exceeds maximum permitted size.",
                },
            )
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "same-origin")
        return response

    # Bound actual socket writes outside BaseHTTPMiddleware's in-process response channel.
    app.add_middleware(_SseWriteDeadline)

    @app.exception_handler(WorkspaceAccessError)
    async def handle_workspace_error(_request: Request, exc: WorkspaceAccessError) -> JSONResponse:
        return JSONResponse(
            status_code=exc.status_code,
            content={"ok": False, "error_code": "workspace_violation", "message": exc.message},
        )

    # ── Auth helpers (active when --auth-token is configured) ─────────────────
    @app.get("/api/auth/status")
    async def auth_status(request: Request) -> dict[str, Any]:
        if not auth_token:
            return {"auth_required": False, "authenticated": True}
        supplied = _extract_token(request, encoded_cookie=encoded_cookie_value is not None)
        authed = _tokens_match(supplied, auth_token)
        return {"auth_required": True, "authenticated": authed}

    @app.post("/api/auth/login")
    async def auth_login(payload: AuthLoginRequest, response: Response) -> dict[str, Any]:
        if not auth_token:
            return {"ok": True}
        if not (_tokens_match(payload.token.strip(), auth_token) or _tokens_match(payload.token, auth_token)):
            raise HTTPException(status_code=401, detail="Invalid token")
        response.set_cookie(
            key="bench_token",
            value=encoded_cookie_value or auth_token,
            httponly=True,
            samesite="strict",
            path="/",
        )
        return {"ok": True}

    # ── Status, Hardware, Tools & Bridge lifecycle ────────────────────────────
    @app.get("/api/status")
    async def get_status() -> dict[str, Any]:
        if config.devices is None:
            snap = await bridge.status_snapshot()
            snap["devices_map_preview"] = []
            return snap
        snap, devices_preview = await asyncio.gather(
            bridge.status_snapshot(),
            asyncio.to_thread(load_devices_yaml_preview, config.devices),
        )
        snap["devices_map_preview"] = devices_preview
        return snap

    @app.get("/api/tools")
    async def get_tools() -> dict[str, Any]:
        return {
            "mode": bridge.mode,
            "connected": bridge.connected,
            "analysis_connected": analysis_bridge.connected,
            "tools": multiplex_tool_descriptors(bridge, analysis_bridge),
        }

    @app.get("/api/resources")
    async def get_resources() -> dict[str, Any]:
        return {
            "connected": bridge.connected,
            "resources": bridge.resource_descriptors(),
        }

    @app.get("/api/resources/read")
    async def read_mcp_resource(uri: str = Query(..., min_length=1, max_length=512)) -> dict[str, Any]:
        return (await bridge.read_resource(uri, source="web-ui")).to_panel()

    @app.post("/api/hardware/refresh")
    async def refresh_hardware() -> dict[str, Any]:
        return await bridge.refresh_inventory(source="web-ui")

    @app.post("/api/bridge/reconnect")
    async def reconnect_bridge() -> dict[str, Any]:
        snap = await bridge.try_reconnect()
        return {"ok": bridge.connected, "status": snap}

    @app.post("/api/analysis/reconnect")
    async def reconnect_analysis() -> dict[str, Any]:
        st = await analysis_bridge.try_reconnect()
        return {"ok": analysis_bridge.connected, "analysis": st}

    @app.post("/api/tools/{tool_name}")
    async def call_mcp_tool(tool_name: str, body: ToolCallRequest) -> dict[str, Any]:
        provider = tool_provider(bridge, analysis_bridge, tool_name)
        return (await provider.call_tool(tool_name, body.arguments, source="web-ui")).panel

    # ── Live SSE Stream ───────────────────────────────────────────────────────
    @app.get(_SSE_PATH)
    async def sse_events() -> Response:
        return _EventStreamResponse(events, initial_sse_status, draining)

    # ── Workspace Artifacts, Hex Slicing, Strings, CAN Logs & Safe Uploads ───
    @app.get("/api/artifacts")
    async def get_artifacts() -> dict[str, Any]:
        return await asyncio.to_thread(list_artifacts, config.workspace)

    @app.get("/api/artifacts/hex")
    async def get_artifact_hex(
        request: Request,
        path: str = Query(..., min_length=1, max_length=512),
        offset: int = Query(0, ge=0),
        length: int = Query(4096, ge=1, le=65536),
        revision: str | None = Query(None, min_length=64, max_length=64),
    ) -> dict[str, Any]:
        return await _run_cancellable_file_io(
            request.receive, read_hex_slice, config.workspace, path, offset=offset, length=length, revision=revision,
        )

    @app.get("/api/artifacts/strings")
    async def get_artifact_strings(
        request: Request,
        path: str = Query(..., min_length=1, max_length=512),
        min_len: int = Query(4, ge=3, le=64),
        q: str = Query("", max_length=128),
        limit: int = Query(200, ge=1, le=500),
        revision: str | None = Query(None, min_length=64, max_length=64),
    ) -> dict[str, Any]:
        return await _run_cancellable_file_io(
            request.receive, extract_strings, config.workspace, path, min_len=min_len, query=q,
            limit=limit, revision=revision,
        )

    @app.get("/api/artifacts/can")
    async def get_artifact_can(
        request: Request,
        path: str = Query(..., min_length=1, max_length=512),
        offset: int = Query(0, ge=0),
        limit: int = Query(200, ge=1, le=500),
        arb_id: str | None = Query(None, max_length=32),
        data_q: str | None = Query(None, max_length=64),
        dbc: str | None = Query(None, max_length=512),
        revision: str | None = Query(None, min_length=64, max_length=64),
    ) -> dict[str, Any]:
        return await _run_cancellable_file_io(
            request.receive,
            read_can_log,
            config.workspace,
            path,
            offset=offset,
            limit=limit,
            arb_id=arb_id,
            data_query=data_q,
            dbc_rel_path=dbc or None,
            revision=revision,
        )

    @app.get("/api/artifacts/diff")
    async def get_artifact_diff(
        request: Request,
        path_a: str = Query(..., min_length=1, max_length=512),
        path_b: str = Query(..., min_length=1, max_length=512),
        max_regions: int = Query(256, ge=1, le=1000),
        pad_byte: int | None = Query(None, ge=0, le=255),
    ) -> dict[str, Any]:
        return await _run_cancellable_file_io(
            request.receive,
            diff_workspace_binaries_panel,
            config.workspace,
            path_a,
            path_b,
            max_regions=max_regions,
            pad_byte=pad_byte,
        )

    @app.get("/api/artifacts/hex_diff")
    async def get_artifact_hex_diff(
        request: Request,
        path_a: str = Query(..., min_length=1, max_length=512),
        path_b: str = Query(..., min_length=1, max_length=512),
        offset: int = Query(0, ge=0),
        length: int = Query(2048, ge=1, le=65536),
        pad_byte: int | None = Query(None, ge=0, le=255),
        revision: str | None = Query(None, min_length=64, max_length=64),
    ) -> dict[str, Any]:
        return await _run_cancellable_file_io(
            request.receive,
            read_hex_diff_slice,
            config.workspace,
            path_a,
            path_b,
            offset=offset,
            length=length,
            pad_byte=pad_byte,
            revision=revision,
        )

    @app.get("/api/artifacts/can/diff")
    async def get_artifact_can_diff(
        request: Request,
        baseline: str = Query(..., min_length=1, max_length=512),
        action: str = Query(..., min_length=1, max_length=512),
    ) -> dict[str, Any]:
        return await _run_cancellable_file_io(request.receive, diff_can_logs_panel, config.workspace, baseline, action)

    @app.get("/api/artifacts/download")
    async def download_artifact(path: str = Query(..., min_length=1, max_length=512)) -> Response:
        return _ArtifactDownloadResponse(config.workspace, path)

    @app.post(
        "/api/artifacts/upload",
        openapi_extra={
            "requestBody": {
                "required": True,
                "content": {
                    "multipart/form-data": {
                        "schema": {
                            "type": "object",
                            "required": ["file"],
                            "properties": {"file": {"type": "string", "format": "binary"}},
                            "additionalProperties": False,
                        }
                    }
                },
            }
        },
    )
    async def upload_artifact(request: Request) -> dict[str, Any]:
        media_type = request.headers.get("content-type", "").partition(";")[0].strip().lower()
        if media_type != "multipart/form-data":
            raise WorkspaceAccessError("Expected a multipart upload with one file field.")
        async with aclosing(request.stream()) as stream:
            try:
                form = await _ArtifactUploadParser(request.headers, stream).parse()
            except MultiPartException as exc:
                raise WorkspaceAccessError(exc.message) from exc
            except ClientDisconnect as exc:
                raise WorkspaceAccessError("Upload disconnected before completion.") from exc
            try:
                file = form.get("file")
                if not isinstance(file, UploadFile):
                    raise WorkspaceAccessError("Expected a multipart upload with one file field.")
                await checkpoint_if_cancelled()
                # The publisher owns the spool through copy, validation and
                # notification even if the HTTP request loses its reader.
                saved = await join_file_io(asyncio.create_task(_publish_upload(config.workspace, file, events)))
                await checkpoint_if_cancelled()
            finally:
                with CancelScope(shield=True):
                    await join_file_io(asyncio.create_task(form.close()))
        return {"ok": True, "artifact": saved}

    # ── Read-Only Audit Ledger & Session Report ───────────────────────────────
    @app.get("/api/audit")
    async def get_audit(
        offset: int = Query(0, ge=0, le=2**53 - 1),
        limit: int = Query(AUDIT_PAGE_SIZE, ge=1, le=AUDIT_PAGE_MAX),
        phase: str = Query("", max_length=32),
        q: str = Query("", max_length=200),
    ) -> Response:
        # Limit concurrent history builds without blocking status or SSE summary reads.
        async with audit_history_lock:
            body = await to_thread.run_sync(audit_tailer.snapshot_json, offset, limit, phase, q)
        return Response(body, media_type="application/json", headers={"Cache-Control": "no-store"})

    @app.get("/api/audit/{audit_id}")
    async def get_audit_transaction(audit_id: str, record: int | None = Query(None, ge=0)) -> Response:
        async with audit_history_lock:
            body = await to_thread.run_sync(audit_tailer.transaction_json, audit_id, record)
        if body is None:
            raise HTTPException(404, "Audit transaction or record not found", headers={"Cache-Control": "no-store"})
        return Response(body, media_type="application/json", headers={"Cache-Control": "no-store"})

    @app.get("/api/session/report")
    async def export_session_report(
        download: bool = Query(False),
        limit: int = Query(500, ge=1, le=2000),
    ) -> Response:
        live = events.activity_snapshot()
        status = {
            "mode": bridge.mode,
            "connected": bridge.connected,
            "workspace_dir": str(config.workspace),
            "inventory": bridge.inventory_snapshot,
        }

        def render() -> Response:
            with pin_workspace_root(config.workspace) as root:
                artifacts = list_artifacts(config.workspace, root=root)
                persisted = journal.load_recent(limit, root=root)
                activity = select_report_activity(live, persisted, limit)
                audit = audit_tailer.report_snapshot(
                    (entry.audit_id for _, entry in activity if entry.audit_id), root=root,
                )
                markdown, filename, stats = build_markdown_report(
                    status=status, artifacts_snapshot=artifacts, audit_snapshot=audit, activity=activity,
                )
                root.require_current()
            if download:
                return Response(
                    content=markdown,
                    media_type="text/markdown",
                    headers={
                        "Content-Disposition": f'attachment; filename="{filename}"',
                        "Cache-Control": "no-store",
                    },
                )
            return JSONResponse(
                content={"ok": True, "filename": filename, "stats": stats, "markdown": markdown},
                headers={"Cache-Control": "no-store"},
            )

        return await to_thread.run_sync(render)

    @app.get("/api/approvals")
    async def list_approvals() -> dict[str, Any]:
        return {
            "enabled": copilot_gate.enabled,
            "timeout_sec": copilot_gate.timeout_sec,
            "pending": copilot_gate.pending_list(),
        }

    @app.post("/api/approvals/{approval_id}/decide")
    async def decide_approval(approval_id: str, body: ApprovalDecisionRequest) -> dict[str, Any]:
        if not copilot_gate.enabled:
            raise HTTPException(status_code=400, detail="Co-Pilot Gate is not enabled on this server.")
        ok, outcome = copilot_gate.decide(
            approval_id,
            approve=(body.decision == "approve"),
            reason=body.reason,
        )
        if not ok:
            raise HTTPException(status_code=409, detail=outcome)
        return {"ok": True, "approval_id": approval_id, "decision": outcome}

    # ── MCP Streamable HTTP Proxy (/mcp) ──────────────────────────────────────
    app.include_router(
        build_mcp_proxy_router(
            bridge, draining=draining, analysis_bridge=analysis_bridge, copilot_gate=copilot_gate
        )
    )

    # ── Built Svelte 5 Static Frontend ────────────────────────────────────────
    assets_dir = STATIC_DIR / "assets"
    if assets_dir.is_dir():
        app.mount("/assets", StaticFiles(directory=assets_dir), name="assets")

    @app.get("/{full_path:path}")
    async def serve_spa(full_path: str) -> Response:
        if full_path == "api" or full_path.startswith("api/") or full_path == "mcp" or full_path.startswith("mcp/"):
            raise HTTPException(status_code=404, detail="Not found")
        index_html = STATIC_DIR / "index.html"
        if index_html.is_file():
            candidate = (STATIC_DIR / full_path).resolve()
            if full_path and _STATIC_ROOT in candidate.parents and candidate.is_file():
                return FileResponse(candidate)
            return FileResponse(index_html)
        return JSONResponse(
            status_code=503,
            content={
                "message": "Frontend assets not built yet. Run `npm --prefix frontend run build`.",
            },
        )

    return app
