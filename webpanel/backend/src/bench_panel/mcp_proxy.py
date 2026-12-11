"""MCP Streamable HTTP JSON-RPC proxy sharing the single owned waveshare-bench-mcp bridge.

Allows AI agents (Claude, Codex, Antigravity, etc.) and the human web panel to
operate concurrently through one waveshare-bench-mcp instance without fighting
over the workspace's exclusive ownership lease.
"""

from __future__ import annotations

import asyncio
import json
import re
from typing import Any, Literal

from fastapi import APIRouter, Request, Response
from fastapi.responses import JSONResponse
from mcp.types import CallToolResult, InitializeRequestParams, ReadResourceResult, ResourceLink, TextContent
from pydantic import BaseModel, ValidationError
from starlette.requests import ClientDisconnect

from . import __version__
from .analysis_bridge import AnalysisBridge
from .bridge import TASK_REQUIRED_MESSAGE, McpBridge, ToolInvocation
from .copilot_gate import ApprovalRejection, CoPilotGate
from .events import TOOL_LOCK_GROUP, McpRequest, McpRequestCapacity, McpRequestConflict
from .http_limits import content_length_error
from .wire_json import decode_wire_json

_PROTOCOL_VERSION = "2025-11-25"
_MARCH_PROTOCOL = "2025-03-26"
_JUNE_PROTOCOL = "2025-06-18"
_SUPPORTED_PROTOCOL_VERSIONS = frozenset({_PROTOCOL_VERSION, _JUNE_PROTOCOL, _MARCH_PROTOCOL})
_MARCH_CONTENT_FIELDS = {"meta": True, "annotations": {"lastModified"}, "resource": {"meta"}}
_MARCH_TOOL_EXCLUDE = {"result": {"content": {"__all__": _MARCH_CONTENT_FIELDS}}}
_MARCH_RESOURCE_EXCLUDE = {"result": {"contents": {"__all__": {"meta"}}}}
_JUNE_TOOL_EXCLUDE = {"result": {"content": {"__all__": {"icons"}}}}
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


class _NativeResponse(BaseModel):
    jsonrpc: Literal["2.0"] = "2.0"
    id: str | int
    result: CallToolResult | ReadResourceResult


def _march_tool_result(result: CallToolResult) -> CallToolResult:
    has_links = any(isinstance(block, ResourceLink) for block in result.content)
    if not has_links and result.structuredContent is None:
        return result
    content = result.content
    if has_links:
        content = [
            TextContent(type="text", text=block.model_dump_json(by_alias=True, exclude_none=True))
            if isinstance(block, ResourceLink) else block
            for block in content
        ]
    if result.structuredContent is not None:
        text = json.dumps(result.structuredContent, ensure_ascii=False)
        if not any(isinstance(block, TextContent) and block.text == text for block in content):
            if content is result.content:
                content = content.copy()
            content.append(TextContent(type="text", text=text))
    return result.model_copy(update={"content": content, "structuredContent": None})


def _native_response(
    req_id: str | int, result: CallToolResult | ReadResourceResult, session_id: str, version: str,
) -> Response:
    exclude: dict[str, Any] | None = None
    if isinstance(result, CallToolResult):
        if version == _MARCH_PROTOCOL:
            result = _march_tool_result(result)
            exclude = _MARCH_TOOL_EXCLUDE
        elif version == _JUNE_PROTOCOL:
            exclude = _JUNE_TOOL_EXCLUDE
    elif version == _MARCH_PROTOCOL:
        exclude = _MARCH_RESOURCE_EXCLUDE
    return Response(
        _NativeResponse(id=req_id, result=result).model_dump_json(by_alias=True, exclude_none=True, exclude=exclude),
        media_type="application/json",
        headers={"Mcp-Session-Id": session_id},
    )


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


def _transport_headers(
    request: Request, req_id: str | int | None = None,
) -> tuple[str | None, str | None] | JSONResponse:
    session_ids = request.headers.getlist("mcp-session-id")
    versions = request.headers.getlist("mcp-protocol-version")
    if len(session_ids) > 1 or len(versions) > 1:
        return _jsonrpc_error(req_id, -32600, "Duplicate MCP session or protocol header", status_code=400)
    version = versions[0] if versions else None
    if version is not None and version not in _SUPPORTED_PROTOCOL_VERSIONS:
        return _jsonrpc_error(req_id, -32600, "Unsupported MCP-Protocol-Version", status_code=400)
    return session_ids[0] if session_ids else None, version


def _valid_client_response(body: dict[str, Any], req_id: str | int | None) -> bool:
    if "params" in body:
        return False
    if "result" in body:
        return req_id is not None and isinstance(body["result"], dict) and "error" not in body
    error = body["error"]
    return isinstance(error, dict) and type(error.get("code")) is int and isinstance(error.get("message"), str)


def tool_provider(
    bridge: McpBridge, analysis_bridge: AnalysisBridge | None, name: str,
) -> McpBridge | AnalysisBridge:
    if analysis_bridge is not None and not bridge.has_tool(name) and not bridge.requires_task(name):
        if (
            analysis_bridge.has_tool(name)
            or analysis_bridge.requires_task(name)
            or TOOL_LOCK_GROUP.get(name) in ("analysis", "ghidra", "sandbox")
        ):
            return analysis_bridge
    return bridge


def multiplex_tool_descriptors(
    bridge: McpBridge, analysis_bridge: AnalysisBridge | None,
) -> list[dict[str, Any]]:
    hardware = bridge.tool_descriptors()
    if analysis_bridge is None or not analysis_bridge.connected:
        return hardware
    analysis = analysis_bridge.tool_descriptors()
    if not hardware and not bridge.connected:
        return analysis
    if analysis:
        hardware_names = {tool["name"] for tool in hardware}
        for tool in analysis:
            name = tool["name"]
            if name not in hardware_names and not bridge.requires_task(name):
                hardware.append(tool)
    return hardware


def build_mcp_proxy_router(
    bridge: McpBridge,
    *,
    draining: asyncio.Event,
    analysis_bridge: AnalysisBridge | None = None,
    copilot_gate: CoPilotGate | None = None,
) -> APIRouter:
    router = APIRouter()
    pending_approval_sessions = None
    if copilot_gate is not None and copilot_gate.enabled:
        bridge.events.set_mcp_session_closed_handler(copilot_gate.cancel_session)
        pending_approval_sessions = copilot_gate.pending_session_ids

    def require_session(
        session_id: str | None, version: str | None, req_id: str | int | None = None,
    ) -> tuple[str, str] | JSONResponse:
        if session_id is None or not _SESSION_ID_RE.fullmatch(session_id):
            return _jsonrpc_error(req_id, -32600, "Valid Mcp-Session-Id required", status_code=400)
        session_protocol = bridge.events.mcp_session_protocol(session_id)
        if session_protocol is None:
            return _jsonrpc_error(req_id, -32000, "MCP session not found", status_code=404)
        if version is not None and version != session_protocol:
            return _jsonrpc_error(req_id, -32600, "Unsupported MCP-Protocol-Version", status_code=400)
        return session_id, session_protocol

    @router.get("/mcp")
    async def mcp_get_unsupported(request: Request) -> Response:
        headers = _transport_headers(request)
        if isinstance(headers, Response):
            return headers
        if headers[0] is not None:
            session = require_session(*headers)
            if isinstance(session, Response):
                return session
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

        req_id = body.get("id")
        is_client_error = "error" in body and "method" not in body and "result" not in body
        if "id" in body and type(req_id) not in (str, int) and not (is_client_error and req_id is None):
            return _jsonrpc_error(None, -32600, "Request ID must be a string or integer", status_code=400)

        method = body.get("method")
        if "result" in body or "error" in body:
            if "method" in body:
                return _jsonrpc_error(req_id, -32600, "Request and response fields cannot be mixed", status_code=400)
            if not _valid_client_response(body, req_id):
                return Response(status_code=400)
            headers = _transport_headers(request, req_id)
            if isinstance(headers, Response):
                return headers
            selected = require_session(*headers, req_id)
            if isinstance(selected, Response):
                return selected
            bridge.events.touch_mcp_session(selected[0])
            return Response(status_code=202)

        params = body["params"] if "params" in body else {}
        if req_id is None:
            if not isinstance(method, str) or not method or method == "initialize" or not isinstance(params, dict):
                return Response(status_code=400)
            if params.get("_meta") is not None and not isinstance(params["_meta"], dict):
                return Response(status_code=400)
            cancelled_id = None
            if method == "notifications/cancelled":
                cancelled_id = params.get("requestId")
                if type(cancelled_id) not in (str, int) or (
                    params.get("reason") is not None and not isinstance(params["reason"], str)
                ):
                    return Response(status_code=400)
            headers = _transport_headers(request)
            if isinstance(headers, Response):
                return headers
            selected = require_session(*headers)
            if isinstance(selected, Response):
                return selected
            session_id, _ = selected
            if cancelled_id is not None and copilot_gate is not None:
                copilot_gate.cancel_request(session_id, cancelled_id)
            bridge.events.touch_mcp_session(session_id)
            return Response(status_code=202)

        if not isinstance(method, str) or not method:
            return _jsonrpc_error(req_id, -32600, "Invalid Request: 'method' string required", status_code=400)
        if method.startswith("notifications/"):
            return _jsonrpc_error(req_id, -32600, "Notifications cannot include a request ID", status_code=400)
        if not isinstance(params, dict):
            return _jsonrpc_error(req_id, -32602, "Invalid params: expected JSON object", status_code=400)

        headers = _transport_headers(request, req_id)
        if isinstance(headers, Response):
            return headers

        if method == "initialize":
            if headers[0] is not None:
                return _jsonrpc_error(req_id, -32600, "Initialize without a session header", status_code=400)
            offered_version = params.get("protocolVersion")
            if not isinstance(offered_version, str) or not offered_version.strip() or params.get("task") is not None:
                return _jsonrpc_error(req_id, -32602, "Invalid initialize parameters", status_code=400)
            try:
                init = InitializeRequestParams.model_validate(params, strict=True)
            except ValidationError:
                return _jsonrpc_error(req_id, -32602, "Invalid initialize parameters", status_code=400)
            negotiated = offered_version if offered_version in _SUPPORTED_PROTOCOL_VERSIONS else _PROTOCOL_VERSION
            session_id = bridge.events.register_mcp_session(
                client_name=init.clientInfo.name[:64],
                client_version=init.clientInfo.version[:32],
                protocol_version=negotiated,
                pending_approval_sessions=pending_approval_sessions,
            )
            if session_id is None:
                response = _jsonrpc_error(req_id, -32000, "MCP session capacity is busy; retry", status_code=503)
                response.headers["Retry-After"] = "1"
                return response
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

        selected = require_session(*headers, req_id)
        if isinstance(selected, Response):
            return selected
        session_id, version = selected
        if params.get("task") is not None:
            return _jsonrpc_error(req_id, -32601, "Task-augmented requests are not supported", session_id)

        try:
            ownership = bridge.events.admit_mcp_request(
                session_id, req_id, own_work=method in ("resources/read", "tools/call"),
            )
        except McpRequestConflict:
            return _jsonrpc_error(req_id, -32600, "Request ID is already in progress", session_id, status_code=409)
        except McpRequestCapacity:
            busy = _jsonrpc_error(req_id, -32000, "MCP request capacity is busy; retry", session_id, status_code=503)
            busy.headers["Retry-After"] = "1"
            return busy
        try:
            return await dispatch_session_request(request, session_id, version, req_id, method, params, ownership)
        finally:
            if ownership is not None:
                ownership.finish_http()

    async def dispatch_session_request(
        request: Request,
        session_id: str,
        version: str,
        req_id: str | int,
        method: str,
        params: dict[str, Any],
        ownership: McpRequest | None,
    ) -> Response:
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
            res = await bridge.read_resource(uri, source="mcp-client", mcp_request=ownership)
            if res.upstream is not None:
                return _native_response(req_id, res.upstream, session_id, version)
            code = res.panel["error_code"]
            rpc_code = {"resource_not_found": -32002, "tool_input_error": -32602}.get(code, -32000)
            return _jsonrpc_error(req_id, rpc_code, f"{code}: {res.panel['message']}", session_id)

        if method == "tools/list":
            cursor = params.get("cursor")
            if cursor is not None and cursor != "":
                return _jsonrpc_error(req_id, -32602, "Invalid params: unknown pagination cursor", session_id)
            if not bridge.connected and (analysis_bridge is None or not analysis_bridge.connected):
                return _jsonrpc_error(
                    req_id,
                    -32000,
                    "Bench panel is currently in read-only Observer Mode; no owned waveshare-bench-mcp session.",
                    session_id,
                )
            tools = multiplex_tool_descriptors(bridge, analysis_bridge)
            if version != _PROTOCOL_VERSION:
                omit = {"outputSchema", "title", "icons", "_meta"} if version == _MARCH_PROTOCOL else {"icons"}
                for index, tool in enumerate(tools):
                    if not omit.isdisjoint(tool):
                        tools[index] = {key: value for key, value in tool.items() if key not in omit}
            return _jsonrpc_result(req_id, {"tools": tools}, session_id)

        if method == "tools/call":
            tool_name = params.get("name")
            if not isinstance(tool_name, str) or not tool_name:
                return _jsonrpc_error(req_id, -32602, "Invalid params: 'name' string required", session_id)
            raw_args = params.get("arguments")
            arguments = {} if raw_args is None else raw_args
            if not isinstance(arguments, dict):
                return _jsonrpc_error(req_id, -32602, "Invalid params: 'arguments' must be an object", session_id)

            provider = tool_provider(bridge, analysis_bridge, tool_name)
            if provider.requires_task(tool_name):
                return _jsonrpc_error(req_id, -32601, TASK_REQUIRED_MESSAGE, session_id)
            bridge.events.touch_mcp_session(session_id, increment_calls=True)
            if provider is not bridge:
                res = await provider.call_tool(
                    tool_name, arguments, source="mcp-client", mcp_request=ownership,
                )
            else:
                if copilot_gate is not None and copilot_gate.enabled and bridge.has_tool(tool_name):
                    transport = bridge.transport_token

                    def invalid_reason() -> str | None:
                        if draining.is_set():
                            return "Bench panel shutting down"
                        if bridge.events.mcp_session_protocol(session_id) is None:
                            return "MCP session closed before forwarding."
                        if transport is None or bridge.transport_token is not transport:
                            return "Hardware transport changed before forwarding."
                        return None

                    async def wait_disconnected() -> None:
                        # The RPC body is already drained; wait until ASGI delivers disconnect.
                        # A zero-timeout is_disconnected probe can cancel before receive runs.
                        while (await request.receive()).get("type") != "http.disconnect":
                            pass

                    async with copilot_gate.authorize(
                        tool_name=tool_name,
                        arguments=arguments,
                        session_id=session_id,
                        request_id=req_id,
                        wait_disconnected=wait_disconnected,
                        invalid_reason=invalid_reason,
                    ) as approval:
                        if not isinstance(approval, ApprovalRejection):
                            res = await bridge.call_tool(
                                tool_name, approval.arguments, source="mcp-client", mcp_request=ownership,
                                begin_dispatch=approval.begin_dispatch,
                            )
                    if isinstance(approval, ApprovalRejection):
                        denied_op = bridge.events.start_op(
                            tool_name,
                            source="mcp-client",
                            arguments=arguments,
                            session_id=session_id,
                        )
                        await bridge.events.finish_op(
                            denied_op,
                            ok=False,
                            error_code=approval.code,
                            error_message=approval.message,
                        )
                        res = ToolInvocation.failed(approval.code, approval.message)
                else:
                    res = await bridge.call_tool(tool_name, arguments, source="mcp-client", mcp_request=ownership)
            native = res.upstream
            if native is None:
                error = res.panel
                native = CallToolResult(
                    content=[TextContent(type="text", text=f"{error['error_code']}: {error['message']}")],
                    isError=True,
                )
            return _native_response(req_id, native, session_id, version)

        return _jsonrpc_error(req_id, -32601, "Method not found", session_id)

    @router.delete("/mcp")
    async def mcp_close(request: Request) -> Response:
        headers = _transport_headers(request)
        if isinstance(headers, Response):
            return headers
        selected = require_session(*headers)
        if isinstance(selected, Response):
            return selected
        bridge.events.unregister_mcp_session(selected[0])
        return Response(status_code=204)

    return router
