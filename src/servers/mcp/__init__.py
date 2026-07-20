"""MCP server surface for code-runner-mcp-server.

Provides tools/list and tools/call via JSON-RPC 2.0 at /mcp.
"""

from __future__ import annotations

import json

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse

from .tools import TOOLS, handle_tool_call

router = APIRouter(prefix="/mcp", tags=["mcp"])


@router.get("/health")
async def mcp_health():
    return {
        "server": "mcp",
        "status": "healthy",
        "tools_count": len(TOOLS),
        "endpoints": {"streamable_http": "/mcp", "tools": "/mcp/tools"},
    }


@router.get("/tools")
async def mcp_tools_list():
    return {"tools": TOOLS}


@router.post("")
async def mcp_jsonrpc(request: Request):
    """Handle JSON-RPC 2.0 MCP calls (tools/list, tools/call)."""
    try:
        body = await request.json()
    except Exception:
        return JSONResponse(
            {"jsonrpc": "2.0", "error": {"code": -32700, "message": "Parse error"}, "id": None},
            status_code=400,
        )

    method = body.get("method", "")
    params = body.get("params", {})
    req_id = body.get("id")

    if method == "initialize":
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocolVersion": params.get("protocolVersion", "2024-11-05"),
                "serverInfo": {"name": "code-runner-mcp-server", "version": "0.1.0"},
                "capabilities": {"tools": {"listChanged": False}},
            },
        }

    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": TOOLS}}

    if method == "tools/call":
        tool_name = params.get("name", "")
        arguments = params.get("arguments", {})
        # W28I-1240: carry the authenticated caller's identity so RBAC-gated tools
        # (service egress) enforce the same effective allowlist as the REST surface.
        state = request.state
        context = {
            "permissions": set(getattr(state, "permissions", None) or set()),
            "subject": str(getattr(state, "user_id", "") or ""),
            "roles": sorted(getattr(state, "roles", None) or set()),
            "correlation_id": str(getattr(state, "correlation_id", "") or ""),
            "client_ip": request.client.host if request.client else "",
        }
        result = await handle_tool_call(tool_name, arguments, context)
        is_error = "error" in result or result.get("status") in ("not_implemented", "generation_failed")
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "content": [{"type": "text", "text": json.dumps(result)}],
                "structuredContent": result,
                "isError": is_error,
            },
        }

    return JSONResponse(
        {"jsonrpc": "2.0", "error": {"code": -32601, "message": f"Method not found: {method}"}, "id": req_id},
        status_code=400,
    )
