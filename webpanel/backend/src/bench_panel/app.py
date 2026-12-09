"""FastAPI application factory for the slim dark-mode Hardware Bench Web Panel."""

from __future__ import annotations

import asyncio
import hmac
import ipaddress
import json
import os
import re
from collections.abc import AsyncIterator, Iterator
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Annotated, Any
from urllib.parse import urlparse

from anyio import to_thread
from fastapi import FastAPI, File, HTTPException, Query, Request, Response, UploadFile
from fastapi.responses import FileResponse, JSONResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field
from starlette.types import Receive, Scope, Send

from . import __version__
from .analysis_bridge import AnalysisBridge
from .audit_tail import ReadOnlyAuditTailer
from .bridge import McpBridge, watch_workspace_loop
from .config import PanelConfig
from .copilot_gate import CoPilotGate
from .diffing import diff_can_logs_panel, diff_workspace_binaries_panel, read_hex_diff_slice
from .events import TOOL_LOCK_GROUP, EventHub, EventSubscription, safe_json_dumps
from .http_limits import content_length_error
from .mcp_proxy import build_mcp_proxy_router
from .session_journal import ActivityJournal, build_markdown_report
from .workspace import (
    MAX_UPLOAD_BIN_BYTES,
    WorkspaceAccessError,
    extract_strings,
    list_artifacts,
    load_devices_yaml_preview,
    open_workspace_file_ro,
    read_can_log,
    read_hex_slice,
    save_uploaded_stream,
)

STATIC_DIR = Path(__file__).resolve().parent / "static"
_STATIC_ROOT = STATIC_DIR.resolve()
_SAFE_DOWNLOAD_NAME_RE = re.compile(r"[^A-Za-z0-9._-]+")
_MAX_API_JSON_BYTES = 1 * 1024 * 1024
_UPLOAD_MULTIPART_OVERHEAD_BYTES = 262_144
_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "::1", "localhost"})
_HOST_IPV6_RE = re.compile(r"^\[([^\]]+)\](?::(\d{1,5}))?$")
_SSE_KEEPALIVE_SECONDS = 15.0


class _RequestBodyTooLargeError(Exception):
    pass


class ToolCallRequest(BaseModel):
    arguments: dict[str, Any] = Field(default_factory=dict)


class AuthLoginRequest(BaseModel):
    token: str = Field(max_length=512)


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


def _extract_token(request: Request) -> str | None:
    auth = request.headers.get("authorization", "")
    if auth.lower().startswith("bearer "):
        return auth[7:].strip()
    header_tok = request.headers.get("x-bench-token")
    if header_tok:
        return header_tok.strip()
    cookie_tok = request.cookies.get("bench_token")
    if cookie_tok:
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


class _EventStreamResponse(StreamingResponse):
    def __init__(self, events: EventHub, bridge: McpBridge) -> None:
        self._events = events
        self._bridge = bridge
        self._queue: EventSubscription
        super().__init__(
            self._frames(),
            media_type="text/event-stream",
            headers={
                "Cache-Control": "no-cache, no-transform",
                "Connection": "keep-alive",
                "X-Accel-Buffering": "no",
            },
        )

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        # Reserve a slot before sending headers and release it even if iteration never starts.
        try:
            self._queue = self._events.subscribe()
        except RuntimeError as exc:
            await JSONResponse({"detail": str(exc)}, status_code=429)(scope, receive, send)
            return
        try:
            await super().__call__(scope, receive, send)
        finally:
            self._events.unsubscribe(self._queue)

    async def _frames(self) -> AsyncIterator[str]:
        queue = self._queue
        snap = await self._bridge.status_snapshot()
        if queue.overflowed:
            return
        yield f"event: status\ndata: {safe_json_dumps(snap)}\n\n"
        while True:
            try:
                async with asyncio.timeout(_SSE_KEEPALIVE_SECONDS):
                    frame = await queue.get()
            except TimeoutError:
                yield ": keepalive\n\n"
            else:
                queue.task_done()
                if frame is None:
                    return
                yield frame


class _ArtifactDownloadResponse(StreamingResponse):
    def __init__(self, workspace: Path, path: str) -> None:
        self._workspace = workspace
        self._path = path
        super().__init__(self._chunks(), media_type="application/octet-stream")

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        fd, st, clean_rel = await to_thread.run_sync(open_workspace_file_ro, self._workspace, self._path)
        try:
            self._fd = fd
            self._size = st.st_size
            filename = _SAFE_DOWNLOAD_NAME_RE.sub("_", Path(clean_rel).name).strip(".") or "artifact"
            self.headers["Content-Disposition"] = f'attachment; filename="{filename}"'
            self.headers["Content-Length"] = str(self._size)
            await super().__call__(scope, receive, send)
        finally:
            os.close(fd)

    def _chunks(self) -> Iterator[bytes]:
        remaining = self._size
        while remaining:
            chunk = os.read(self._fd, min(remaining, 65536))
            if not chunk:
                raise RuntimeError("Artifact shortened during download")
            remaining -= len(chunk)
            yield chunk


def create_app(
    config: PanelConfig,
    *,
    session_override: Any | None = None,
    analysis_session_override: Any | None = None,
    enable_watcher: bool = True,
) -> FastAPI:
    events = EventHub()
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
    journal = ActivityJournal(
        config.workspace,
        can_write=lambda: not config.observe_only and bridge.mode == "bridge",
    )
    events.set_activity_sink(journal.append)

    @asynccontextmanager
    async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
        watcher_stop = asyncio.Event()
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
            watcher_stop.set()
            try:
                if watcher_task is not None:
                    watcher_task.cancel()
                    try:
                        await watcher_task
                    except asyncio.CancelledError:
                        pass
            finally:
                copilot_gate.cancel_all("Bench panel shutting down")
                await asyncio.gather(bridge.stop(), analysis_bridge.stop())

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
            or path in ("/api/resources/read", "/api/events")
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
        if config.auth_token and is_protected:
            if path not in ("/api/auth/login", "/api/auth/status"):
                supplied = _extract_token(request)
                if not _tokens_match(supplied, config.auth_token):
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

    @app.exception_handler(WorkspaceAccessError)
    async def handle_workspace_error(_request: Request, exc: WorkspaceAccessError) -> JSONResponse:
        return JSONResponse(
            status_code=exc.status_code,
            content={"ok": False, "error_code": "workspace_violation", "message": exc.message},
        )

    # ── Auth helpers (active when --auth-token is configured) ─────────────────
    @app.get("/api/auth/status")
    async def auth_status(request: Request) -> dict[str, Any]:
        if not config.auth_token:
            return {"auth_required": False, "authenticated": True}
        supplied = _extract_token(request)
        authed = _tokens_match(supplied, config.auth_token)
        return {"auth_required": True, "authenticated": authed}

    @app.post("/api/auth/login")
    async def auth_login(payload: AuthLoginRequest, response: Response) -> dict[str, Any]:
        if not config.auth_token:
            return {"ok": True}
        if not _tokens_match(payload.token.strip(), config.auth_token):
            raise HTTPException(status_code=401, detail="Invalid token")
        response.set_cookie(
            key="bench_token",
            value=config.auth_token,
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
        hw_tools = bridge.tool_descriptors()
        seen = {t["name"] for t in hw_tools}
        an_tools = [t for t in analysis_bridge.tool_descriptors() if t["name"] not in seen]
        return {
            "mode": bridge.mode,
            "connected": bridge.connected,
            "analysis_connected": analysis_bridge.connected,
            "tools": [*hw_tools, *an_tools],
        }

    @app.get("/api/resources")
    async def get_resources() -> dict[str, Any]:
        return {
            "connected": bridge.connected,
            "resources": bridge.resource_descriptors(),
        }

    @app.get("/api/resources/read")
    async def read_mcp_resource(uri: str = Query(..., min_length=1, max_length=512)) -> dict[str, Any]:
        return await bridge.read_resource(uri, source="web-ui")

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
        hw_owns = bridge.connected and bridge.has_tool(tool_name)
        is_analysis = (analysis_bridge.connected and analysis_bridge.has_tool(tool_name)) or (
            TOOL_LOCK_GROUP.get(tool_name) in ("analysis", "ghidra", "sandbox")
        )
        if is_analysis and not hw_owns:
            return (await analysis_bridge.call_tool(tool_name, body.arguments, source="web-ui")).panel
        return (await bridge.call_tool(tool_name, body.arguments, source="web-ui")).panel

    # ── Live SSE Stream ───────────────────────────────────────────────────────
    @app.get("/api/events")
    async def sse_events() -> StreamingResponse:
        return _EventStreamResponse(events, bridge)

    # ── Workspace Artifacts, Hex Slicing, Strings, CAN Logs & Safe Uploads ───
    @app.get("/api/artifacts")
    async def get_artifacts() -> dict[str, Any]:
        return await asyncio.to_thread(list_artifacts, config.workspace)

    @app.get("/api/artifacts/hex")
    async def get_artifact_hex(
        path: str = Query(..., min_length=1, max_length=512),
        offset: int = Query(0, ge=0),
        length: int = Query(4096, ge=1, le=65536),
    ) -> dict[str, Any]:
        return await asyncio.to_thread(read_hex_slice, config.workspace, path, offset=offset, length=length)

    @app.get("/api/artifacts/strings")
    async def get_artifact_strings(
        path: str = Query(..., min_length=1, max_length=512),
        min_len: int = Query(4, ge=3, le=64),
        q: str = Query("", max_length=128),
        limit: int = Query(200, ge=1, le=500),
    ) -> dict[str, Any]:
        return await asyncio.to_thread(
            extract_strings, config.workspace, path, min_len=min_len, query=q, limit=limit
        )

    @app.get("/api/artifacts/can")
    async def get_artifact_can(
        path: str = Query(..., min_length=1, max_length=512),
        offset: int = Query(0, ge=0),
        limit: int = Query(200, ge=1, le=500),
        arb_id: str | None = Query(None, max_length=32),
        data_q: str | None = Query(None, max_length=64),
        dbc: str | None = Query(None, max_length=512),
    ) -> dict[str, Any]:
        return await asyncio.to_thread(
            read_can_log,
            config.workspace,
            path,
            offset=offset,
            limit=limit,
            arb_id=arb_id,
            data_query=data_q,
            dbc_rel_path=dbc or None,
        )

    @app.get("/api/artifacts/diff")
    async def get_artifact_diff(
        path_a: str = Query(..., min_length=1, max_length=512),
        path_b: str = Query(..., min_length=1, max_length=512),
        max_regions: int = Query(256, ge=1, le=1000),
        pad_byte: int | None = Query(None, ge=0, le=255),
    ) -> dict[str, Any]:
        return await asyncio.to_thread(
            diff_workspace_binaries_panel,
            config.workspace,
            path_a,
            path_b,
            max_regions=max_regions,
            pad_byte=pad_byte,
        )

    @app.get("/api/artifacts/hex_diff")
    async def get_artifact_hex_diff(
        path_a: str = Query(..., min_length=1, max_length=512),
        path_b: str = Query(..., min_length=1, max_length=512),
        offset: int = Query(0, ge=0),
        length: int = Query(2048, ge=1, le=65536),
        pad_byte: int | None = Query(None, ge=0, le=255),
    ) -> dict[str, Any]:
        return await asyncio.to_thread(
            read_hex_diff_slice,
            config.workspace,
            path_a,
            path_b,
            offset=offset,
            length=length,
            pad_byte=pad_byte,
        )

    @app.get("/api/artifacts/can/diff")
    async def get_artifact_can_diff(
        baseline: str = Query(..., min_length=1, max_length=512),
        action: str = Query(..., min_length=1, max_length=512),
    ) -> dict[str, Any]:
        return await asyncio.to_thread(
            diff_can_logs_panel,
            config.workspace,
            baseline,
            action,
        )

    @app.get("/api/artifacts/download")
    async def download_artifact(path: str = Query(..., min_length=1, max_length=512)) -> StreamingResponse:
        return _ArtifactDownloadResponse(config.workspace, path)

    @app.post("/api/artifacts/upload")
    async def upload_artifact(file: Annotated[UploadFile, File(...)]) -> dict[str, Any]:
        # FastAPI closes the multipart file when the request scope exits.
        saved = await to_thread.run_sync(save_uploaded_stream, config.workspace, file.filename or "", file.file)
        events.publish_nowait("artifact_changed", {"workspace_dir": str(config.workspace), "uploaded": saved["path"]})
        return {"ok": True, "artifact": saved}

    # ── Read-Only Audit Ledger & Session Report ───────────────────────────────
    @app.get("/api/audit")
    async def get_audit() -> Response:
        # Limit concurrent history builds without blocking status or SSE summary reads.
        async with audit_history_lock:
            body = await to_thread.run_sync(audit_tailer.snapshot_json)
        return Response(body, media_type="application/json", headers={"Cache-Control": "no-store"})

    @app.get("/api/session/report")
    async def export_session_report(
        download: bool = Query(False),
        limit: int = Query(500, ge=1, le=2000),
    ) -> Response:
        async with audit_history_lock:
            status_snap, artifacts_snap, audit_raw, persisted = await asyncio.gather(
                bridge.status_snapshot(),
                to_thread.run_sync(list_artifacts, config.workspace),
                to_thread.run_sync(audit_tailer.snapshot_json),
                to_thread.run_sync(journal.load_recent, limit),
            )
        audit_snap = json.loads(audit_raw)
        # Merge persisted journal entries with live in-memory activity (deduplicated by op_id)
        seen_ops: set[str] = set()
        merged_activity: list[dict[str, Any]] = []
        for entry_dict in status_snap.get("recent_activity", []):
            if len(merged_activity) >= limit:
                break
            oid = entry_dict.get("op_id")
            if isinstance(oid, str) and oid not in seen_ops:
                seen_ops.add(oid)
                merged_activity.append(entry_dict)
        for entry in persisted:
            if len(merged_activity) >= limit:
                break
            if entry.op_id not in seen_ops:
                seen_ops.add(entry.op_id)
                merged_activity.append(entry.to_dict())

        markdown, filename, stats = build_markdown_report(
            status=status_snap,
            artifacts_snapshot=artifacts_snap,
            audit_snapshot=audit_snap,
            activity=merged_activity,
        )
        if download:
            return Response(
                content=markdown.encode("utf-8"),
                media_type="text/markdown; charset=utf-8",
                headers={
                    "Content-Disposition": f'attachment; filename="{filename}"',
                    "Cache-Control": "no-store",
                },
            )
        return JSONResponse(
            content={"ok": True, "filename": filename, "stats": stats, "markdown": markdown},
            headers={"Cache-Control": "no-store"},
        )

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
        build_mcp_proxy_router(bridge, analysis_bridge=analysis_bridge, copilot_gate=copilot_gate)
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
