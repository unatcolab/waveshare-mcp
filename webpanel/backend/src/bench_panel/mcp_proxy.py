"""MCP Streamable HTTP JSON-RPC proxy sharing the single owned waveshare-bench-mcp bridge.

Allows AI agents (Claude, Codex, Antigravity, etc.) and the human web panel to
operate concurrently through one waveshare-bench-mcp instance without fighting
over workspace/.audit/write_audit.jsonl's exclusive flock.
"""

from __future__ import annotations

import re
from typing import Any, Literal

from fastapi import APIRouter, Request, Response
from fastapi.responses import JSONResponse
from mcp.types import CallToolResult, InitializeRequestParams, TextContent
from pydantic import BaseModel, ValidationError
from starlette.requests import ClientDisconnect

from . import __version__
from .analysis_bridge import AnalysisBridge
from .bridge import McpBridge
from .copilot_gate import CoPilotGate
from .events import TOOL_LOCK_GROUP
from .http_limits import content_length_error
from .wire_json import decode_wire_json

_PROTOCOL_VERSION = "2025-11-25"
_SUPPORTED_PROTOCOL_VERSIONS = frozenset({"2025-11-25", "2025-06-18", "2025-03-26"})
_SESSION_ID_RE = re.compile(r"[A-Za-z0-9._-]{1,128}")
_MAX_MCP_BODY_BYTES = 4 * 1024 * 1024


async def _read_rpc_body(request: Request) -> bytes | bytearray | None:
    """Reject excess bytes before accumulating them, including chunked requests."""
    body: bytes | bytearray = b""
    async for chunk in request.stream():
        if not chunk:
            continue
        if len(chunk) > _MAX_MCP_BODY_BYTES - len(body):
            return None
        if not body:
            body = chunk
        else:
            if isinstance(body, bytes):
                body = bytearray(body)
            body.extend(chunk)
    return body


def _jsonrpc_result(req_id: str | int, result: dict[str, Any], session_id: str) -> JSONResponse:
    return JSONResponse(
        content={"jsonrpc": "2.0", "id": req_id, "result": result},
        headers={"Mcp-Session-Id": session_id},
    )


class _ToolResponse(BaseModel):
    jsonrpc: Literal["2.0"] = "2.0"
    id: str | int
    result: CallToolResult


def _jsonrpc_error(
    req_id: str | int | None,
    code: int,
    message: str,
    session_id: str | None = None,
    *,
    status_code: int = 200,
) -> JSONResponse:
    headers = {"Mcp-Session-Id": session_id} if session_id else {}
    return JSONResponse(
        status_code=status_code,
        content={"jsonrpc": "2.0", "id": req_id, "error": {"code": code, "message": message}},
        headers=headers,
    )


def build_mcp_proxy_router(
    bridge: McpBridge,
    *,
    analysis_bridge: AnalysisBridge | None = None,
    copilot_gate: CoPilotGate | None = None,
) -> APIRouter:
    router = APIRouter()

    def require_session(request: Request, req_id: str | int | None = None) -> str | JSONResponse:
        session_id = request.headers.get("mcp-session-id")
        if session_id is None or not _SESSION_ID_RE.fullmatch(session_id):
            return _jsonrpc_error(req_id, -32600, "Valid Mcp-Session-Id required", status_code=400)
        session_protocol = bridge.events.mcp_session_protocol(session_id)
        if session_protocol is None:
            return _jsonrpc_error(req_id, -32000, "MCP session not found", status_code=404)
        version = request.headers.get("mcp-protocol-version", session_protocol)
        if version != session_protocol:
            return _jsonrpc_error(req_id, -32600, "Unsupported MCP-Protocol-Version", status_code=400)
        return session_id

    @router.get("/mcp")
    async def mcp_get_unsupported(request: Request) -> Response:
        if "mcp-session-id" in request.headers:
            session = require_session(request)
            if isinstance(session, Response):
                return session
        elif request.headers.get("mcp-protocol-version", _PROTOCOL_VERSION) not in _SUPPORTED_PROTOCOL_VERSIONS:
            return _jsonrpc_error(None, -32600, "Unsupported MCP-Protocol-Version", status_code=400)
        # This server returns JSON responses to POST and does not offer a standalone SSE stream.
        return Response(status_code=405, headers={"Allow": "POST, DELETE"})

    @router.post("/mcp")
    async def mcp_rpc(request: Request) -> Response:
        size_error = content_length_error(request.headers.get("content-length"), _MAX_MCP_BODY_BYTES)
        if size_error == 400:
            return _jsonrpc_error(None, -32600, "Invalid Content-Length", status_code=400)
        if size_error == 413:
            return _jsonrpc_error(None, -32600, "Request body exceeds 4 MiB limit", status_code=413)
        try:
            raw_body = await _read_rpc_body(request)
        except ClientDisconnect:
            return Response(status_code=400)
        if raw_body is None:
            return _jsonrpc_error(None, -32600, "Request body exceeds 4 MiB limit", status_code=413)
        try:
            body = decode_wire_json(raw_body)
        except (ValueError, RecursionError):
            return _jsonrpc_error(None, -32700, "Parse error: invalid JSON", status_code=400)

        if not isinstance(body, dict) or body.get("jsonrpc") != "2.0":
            return _jsonrpc_error(None, -32600, "Expected a JSON-RPC 2.0 object", status_code=400)

        has_id = "id" in body
        req_id = body.get("id")
        if has_id and type(req_id) not in (str, int):
            return _jsonrpc_error(None, -32600, "Request ID must be a string or integer", status_code=400)

        # JSON-RPC 2.0 client responses carry result/error without method; accept with 202 after session check.
        if has_id and "method" not in body and ("result" in body or "error" in body):
            session_id = require_session(request, req_id)
            if isinstance(session_id, Response):
                return session_id
            bridge.events.touch_mcp_session(session_id)
            return Response(status_code=202)

        method = body.get("method")
        params = body["params"] if "params" in body else {}
        if not has_id:
            session_id = require_session(request, None)
            if isinstance(session_id, Response):
                return session_id
            if not isinstance(method, str) or not method or not isinstance(params, dict):
                return Response(status_code=400)
            bridge.events.touch_mcp_session(session_id)
            return Response(status_code=202)

        if not isinstance(method, str) or not method:
            return _jsonrpc_error(req_id, -32600, "Invalid Request: 'method' string required", status_code=400)
        if not isinstance(params, dict):
            return _jsonrpc_error(req_id, -32602, "Invalid params: expected JSON object", status_code=400)

        if method == "initialize":
            if "mcp-session-id" in request.headers:
                return _jsonrpc_error(req_id, -32600, "Initialize without a session header", status_code=400)
            if request.headers.get("mcp-protocol-version", _PROTOCOL_VERSION) not in _SUPPORTED_PROTOCOL_VERSIONS:
                return _jsonrpc_error(req_id, -32600, "Unsupported MCP-Protocol-Version", status_code=400)
            try:
                init = InitializeRequestParams.model_validate(params)
            except ValidationError:
                return _jsonrpc_error(req_id, -32602, "Invalid initialize parameters", status_code=400)
            negotiated = (
                init.protocolVersion
                if init.protocolVersion in _SUPPORTED_PROTOCOL_VERSIONS
                else _PROTOCOL_VERSION
            )
            session_id = bridge.events.register_mcp_session(
                client_name=init.clientInfo.name[:64],
                client_version=init.clientInfo.version[:32],
                protocol_version=negotiated,
            )
            return _jsonrpc_result(
                req_id,
                {
                    "protocolVersion": negotiated,
                    "capabilities": {
                        "tools": {"listChanged": False},
                        "resources": {"subscribe": False, "listChanged": False},
                    },
                    "serverInfo": {
                        "name": "waveshare-bench-mcp-proxy",
                        "version": __version__,
                    },
                },
                session_id,
            )

        session_id = require_session(request, req_id)
        if isinstance(session_id, Response):
            return session_id

        if method not in ("resources/read", "tools/call"):
            bridge.events.touch_mcp_session(session_id)
        if method == "ping":
            return _jsonrpc_result(req_id, {}, session_id)

        if method == "resources/list":
            cursor = params.get("cursor")
            if cursor is not None and cursor != "":
                return _jsonrpc_error(req_id, -32602, "Invalid params: unknown pagination cursor", session_id)
            if not bridge.connected:
                if analysis_bridge is not None and analysis_bridge.connected:
                    return _jsonrpc_result(req_id, {"resources": []}, session_id)
                return _jsonrpc_error(
                    req_id,
                    -32000,
                    "Bench panel is currently in read-only Observer Mode; no owned waveshare-bench-mcp session.",
                    session_id,
                )
            return _jsonrpc_result(req_id, {"resources": bridge.resource_descriptors()}, session_id)

        if method == "resources/read":
            uri = params.get("uri")
            if not isinstance(uri, str) or not uri:
                return _jsonrpc_error(req_id, -32602, "Invalid params: 'uri' string required", session_id)
            if not bridge.connected:
                return _jsonrpc_error(
                    req_id,
                    -32000,
                    "Bench panel is currently in read-only Observer Mode; no owned waveshare-bench-mcp session.",
                    session_id,
                )
            bridge.events.touch_mcp_session(session_id, increment_calls=True)
            res = await bridge.read_resource(uri, source="mcp-client", session_id=session_id)
            if res["ok"]:
                return _jsonrpc_result(req_id, {"contents": res["contents"]}, session_id)
            rpc_code = -32002 if res.get("error_code") == "resource_not_found" else -32000
            return _jsonrpc_error(req_id, rpc_code, f"{res['error_code']}: {res['message']}", session_id)

        if method == "tools/list":
            cursor = params.get("cursor")
            if cursor is not None and cursor != "":
                return _jsonrpc_error(req_id, -32602, "Invalid params: unknown pagination cursor", session_id)
            hw_tools = bridge.tool_descriptors() if bridge.connected else []
            seen_names = {t["name"] for t in hw_tools}
            an_tools = (
                [t for t in analysis_bridge.tool_descriptors() if t["name"] not in seen_names]
                if analysis_bridge is not None and analysis_bridge.connected
                else []
            )
            if not bridge.connected and not an_tools:
                return _jsonrpc_error(
                    req_id,
                    -32000,
                    "Bench panel is currently in read-only Observer Mode; no owned waveshare-bench-mcp session.",
                    session_id,
                )
            return _jsonrpc_result(req_id, {"tools": [*hw_tools, *an_tools]}, session_id)

        if method == "tools/call":
            tool_name = params.get("name")
            if not isinstance(tool_name, str) or not tool_name:
                return _jsonrpc_error(req_id, -32602, "Invalid params: 'name' string required", session_id)
            raw_args = params.get("arguments")
            arguments = {} if raw_args is None else raw_args
            if not isinstance(arguments, dict):
                return _jsonrpc_error(req_id, -32602, "Invalid params: 'arguments' must be an object", session_id)

            bridge.events.touch_mcp_session(session_id, increment_calls=True)
            hw_owns = bridge.connected and bridge.has_tool(tool_name)
            use_analysis = analysis_bridge is not None and not hw_owns and (
                (analysis_bridge.connected and analysis_bridge.has_tool(tool_name))
                or TOOL_LOCK_GROUP.get(tool_name) in ("analysis", "ghidra", "sandbox")
            )
            if use_analysis:
                assert analysis_bridge is not None
                res = await analysis_bridge.call_tool(
                    tool_name, arguments, source="mcp-client", session_id=session_id
                )
            else:
                forwarded_args = arguments
                if copilot_gate is not None and copilot_gate.enabled and hw_owns:
                    approved, forwarded_args, gate_err_code, gate_err_msg = await copilot_gate.await_approval(
                        tool_name=tool_name,
                        arguments=arguments,
                        session_id=session_id,
                        is_disconnected=request.is_disconnected,
                    )
                    if not approved:
                        denied_op = bridge.events.start_op(
                            tool_name,
                            source="mcp-client",
                            arguments=arguments,
                            session_id=session_id,
                        )
                        bridge.events.finish_op(
                            denied_op,
                            ok=False,
                            error_code=gate_err_code,
                            error_message=gate_err_msg,
                        )
                        native = CallToolResult(
                            content=[TextContent(type="text", text=f"{gate_err_code}: {gate_err_msg}")],
                            isError=True,
                        )
                        return Response(
                            _ToolResponse(id=req_id, result=native).model_dump_json(by_alias=True, exclude_none=True),
                            media_type="application/json",
                            headers={"Mcp-Session-Id": session_id},
                        )
                res = await bridge.call_tool(tool_name, forwarded_args, source="mcp-client", session_id=session_id)
            native = res.upstream
            if native is None:
                error = res.panel
                native = CallToolResult(
                    content=[TextContent(type="text", text=f"{error['error_code']}: {error['message']}")],
                    isError=True,
                )
            return Response(
                _ToolResponse(id=req_id, result=native).model_dump_json(by_alias=True, exclude_none=True),
                media_type="application/json",
                headers={"Mcp-Session-Id": session_id},
            )

        return _jsonrpc_error(req_id, -32601, "Method not found", session_id)

    @router.delete("/mcp")
    async def mcp_close(request: Request) -> Response:
        session_id = require_session(request)
        if isinstance(session_id, Response):
            return session_id
        bridge.events.unregister_mcp_session(session_id)
        return Response(status_code=204)

    return router
