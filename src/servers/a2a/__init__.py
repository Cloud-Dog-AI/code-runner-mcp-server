"""A2A server surface for code-runner-mcp-server.

Provides /.well-known/agent.json and /a2a/tasks endpoint.
"""

from __future__ import annotations

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse

from cloud_dog_logging import set_correlation_id

from .agent_card import AGENT_CARD, build_agent_card
from ..mcp.tools import handle_tool_call
from src.config.loader import load_runtime_config

router = APIRouter(tags=["a2a"])


def _bind_inbound_correlation(request: Request) -> str:
    """W28I-1218: bind a consumer's inbound X-Correlation-Id onto the cloud_dog_logging
    correlation context so code-runner's AUDIT records link back to the calling service
    (chat-client / expert-agent / sql-agent). The audit event is emitted after the handler,
    so setting it here makes the audit (and downstream logs) use the consumer's id.
    Accepts the header or a payload `correlation_id` field; returns the bound id ("" if none).
    """
    cid = request.headers.get("x-correlation-id") or request.headers.get("x-request-id") or ""
    if cid:
        set_correlation_id(cid)
    return cid


def _public_origin(request: Request) -> str:
    """Use typed public-origin config, otherwise the proxied request origin."""
    configured = load_runtime_config().code_runner.public_origin.strip()
    if configured:
        return configured.rstrip("/")
    proto = request.headers.get("x-forwarded-proto") or request.url.scheme
    host = request.headers.get("x-forwarded-host") or request.headers.get("host", "")
    if not host:
        raise RuntimeError("A2A public origin is not configured and request host is absent")
    return f"{proto}://{host}"


@router.get("/.well-known/agent.json")
async def agent_card(request: Request):
    return build_agent_card(_public_origin(request))


@router.get("/a2a/health")
async def a2a_health():
    return {"server": "a2a", "status": "healthy", "agent": AGENT_CARD["name"]}


@router.post("/a2a/tasks")
async def a2a_task(request: Request):
    """Handle A2A task submission — maps skill_id to MCP tool calls."""
    # W28I-1218: link this task to the consumer's correlation-id for cross-service audit.
    correlation_id = _bind_inbound_correlation(request)
    try:
        body = await request.json()
    except Exception:
        return JSONResponse({"error": "Invalid JSON"}, status_code=400)

    # A consumer may also carry the correlation-id in the payload (belt + braces).
    if not correlation_id and isinstance(body, dict) and body.get("correlation_id"):
        correlation_id = str(body["correlation_id"])
        set_correlation_id(correlation_id)

    skill_id = body.get("skill_id", "")
    input_data = body.get("input", {})

    valid_skills = {s["id"] for s in AGENT_CARD.get("skills", [])}
    if skill_id not in valid_skills:
        return JSONResponse(
            {"error": f"Unknown skill: {skill_id}", "available": sorted(valid_skills)},
            status_code=400,
        )

    # Map A2A skill to MCP tool call. W28I-1218: code.execute is the canonical
    # cross-service alias of the execute_code tool.
    tool_name = "execute_code" if skill_id == "code.execute" else skill_id
    # W28I-1240: carry the caller's identity so egress skills enforce the same RBAC.
    state = request.state
    context = {
        "permissions": set(getattr(state, "permissions", None) or set()),
        "subject": str(getattr(state, "user_id", "") or ""),
        "roles": sorted(getattr(state, "roles", None) or set()),
        "correlation_id": correlation_id or str(getattr(state, "correlation_id", "") or ""),
        "client_ip": request.client.host if request.client else "",
    }
    result = await handle_tool_call(tool_name, input_data, context)
    return {
        "task_id": body.get("task_id", ""),
        "skill_id": skill_id,
        "status": "completed" if result.get("status") == "ok" else "failed",
        "result": result,
        "correlation_id": correlation_id,
    }
