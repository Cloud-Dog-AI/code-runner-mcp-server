"""Session (FR2.1) + Template (FR2.3) CRUD and cross-entity endpoints (W28I-1219).

- Sessions group executions under an owner; a non-owner cannot list another owner's
  session executions (Suite A ownership).
- Templates carry ${PARAM} placeholders; an execution resolved from a template records
  template_id, and deleting a referenced template returns 409 (Suite D).

All persistence via cloud_dog_db stores (NF1.1). Template mutations require code.admin.
"""

from __future__ import annotations

from typing import Any, Optional
from uuid import uuid4

from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel, Field

router = APIRouter(prefix="/api", tags=["sessions-templates"])


# ---- wiring ----------------------------------------------------------------
_session_store: Any = None
_template_store: Any = None
_execution_store: Any = None
_executor: Any = None


def set_entity_services(*, session_store: Any = None, template_store: Any = None,
                        execution_store: Any = None, executor: Any = None) -> None:
    global _session_store, _template_store, _execution_store, _executor
    if session_store is not None:
        _session_store = session_store
    if template_store is not None:
        _template_store = template_store
    if execution_store is not None:
        _execution_store = execution_store
    if executor is not None:
        _executor = executor


def _owner(request: Request) -> str:
    return str(getattr(getattr(request, "state", None), "user_id", "") or "")


def _require_admin(request: Request) -> None:
    perms = getattr(request.state, "permissions", None) or set()
    if "code:admin" not in perms:
        raise HTTPException(status_code=403, detail="code.admin required")


def _need(store: Any, what: str) -> Any:
    if store is None:
        raise HTTPException(status_code=503, detail=f"{what} not configured")
    return store


# ---- Sessions (FR2.1 / Suite A) -------------------------------------------
class SessionCreate(BaseModel):
    name: str = Field(default="", max_length=200)


@router.post("/sessions", status_code=201)
async def create_session(body: SessionCreate, request: Request) -> dict[str, Any]:
    return _need(_session_store, "Session store").create(
        id=uuid4().hex, name=body.name, owner_user_id=_owner(request))


@router.get("/sessions")
async def list_sessions(request: Request) -> dict[str, Any]:
    rows = _need(_session_store, "Session store").list(owner_user_id=_owner(request))
    return {"sessions": rows, "count": len(rows)}


@router.get("/sessions/{session_id}")
async def get_session(session_id: str, request: Request) -> dict[str, Any]:
    row = _need(_session_store, "Session store").get(session_id)
    if row is None:
        raise HTTPException(status_code=404, detail=f"Session not found: {session_id}")
    # Suite A: only the owner may read another's session.
    if row["owner_user_id"] and row["owner_user_id"] != _owner(request):
        raise HTTPException(status_code=403, detail="Not the session owner")
    return row


@router.get("/sessions/{session_id}/executions")
async def list_session_executions(session_id: str, request: Request) -> dict[str, Any]:
    sess = _need(_session_store, "Session store").get(session_id)
    if sess is None:
        raise HTTPException(status_code=404, detail=f"Session not found: {session_id}")
    if sess["owner_user_id"] and sess["owner_user_id"] != _owner(request):
        # Suite A sad-path: a non-owner cannot list a session's executions.
        raise HTTPException(status_code=403, detail="Not the session owner")
    rows = _need(_execution_store, "Execution store").list_for_session(session_id)
    return {"session_id": session_id, "executions": rows, "count": len(rows)}


@router.delete("/sessions/{session_id}")
async def delete_session(session_id: str, request: Request) -> dict[str, Any]:
    store = _need(_session_store, "Session store")
    row = store.get(session_id)
    if row is None:
        raise HTTPException(status_code=404, detail=f"Session not found: {session_id}")
    if row["owner_user_id"] and row["owner_user_id"] != _owner(request):
        raise HTTPException(status_code=403, detail="Not the session owner")
    store.delete(session_id)
    return {"deleted": session_id}


# ---- Templates (FR2.3 / Suite D) ------------------------------------------
class TemplateCreate(BaseModel):
    name: str = Field(min_length=1, max_length=200)
    language: str = Field(default="python", pattern="^(python|node)$")
    code: str = ""


class TemplateUpdate(BaseModel):
    name: Optional[str] = Field(default=None, max_length=200)
    language: Optional[str] = Field(default=None, pattern="^(python|node)$")
    code: Optional[str] = None


class TemplateRun(BaseModel):
    params: dict[str, str] = Field(default_factory=dict)
    timeout_seconds: int = Field(default=30, ge=1, le=300)
    session_id: str = ""


@router.post("/templates", status_code=201)
async def create_template(body: TemplateCreate, request: Request) -> dict[str, Any]:
    _require_admin(request)
    return _need(_template_store, "Template store").create(
        id=uuid4().hex, name=body.name, language=body.language, code=body.code)


@router.get("/templates")
async def list_templates() -> dict[str, Any]:
    rows = _need(_template_store, "Template store").list()
    return {"templates": rows, "count": len(rows)}


@router.get("/templates/{template_id}")
async def get_template(template_id: str) -> dict[str, Any]:
    row = _need(_template_store, "Template store").get(template_id)
    if row is None:
        raise HTTPException(status_code=404, detail=f"Template not found: {template_id}")
    return row


@router.put("/templates/{template_id}")
async def update_template(template_id: str, body: TemplateUpdate, request: Request) -> dict[str, Any]:
    _require_admin(request)
    updated = _need(_template_store, "Template store").update(
        template_id, **body.model_dump(exclude_none=True))
    if updated is None:
        raise HTTPException(status_code=404, detail=f"Template not found: {template_id}")
    return updated


@router.delete("/templates/{template_id}")
async def delete_template(template_id: str, request: Request) -> dict[str, Any]:
    _require_admin(request)
    # Suite D: deleting a template referenced by an execution returns 409.
    if _execution_store is not None and _execution_store.is_template_referenced(template_id):
        raise HTTPException(
            status_code=409,
            detail=f"Template {template_id} is referenced by an execution and cannot be deleted")
    if not _need(_template_store, "Template store").delete(template_id):
        raise HTTPException(status_code=404, detail=f"Template not found: {template_id}")
    return {"deleted": template_id}


@router.post("/templates/{template_id}/execute")
async def execute_template(template_id: str, body: TemplateRun, request: Request) -> dict[str, Any]:
    """Suite D: resolve a template's ${PARAM}s and execute; record template_id (+ session)."""
    from src.code_runner_server.db.store import TemplateStore
    from src.code_runner_server.execution import ExecutionRequest

    tmpl = _need(_template_store, "Template store").get(template_id)
    if tmpl is None:
        raise HTTPException(status_code=404, detail=f"Template not found: {template_id}")
    if _executor is None:
        raise HTTPException(status_code=503, detail="Executor not configured")
    resolved = TemplateStore.resolve(tmpl["code"], body.params)
    exec_req = ExecutionRequest(
        code=resolved, language=tmpl["language"], timeout_seconds=body.timeout_seconds,
        sandbox_id=uuid4().hex)
    result = await _executor.execute(exec_req)
    if _execution_store is not None:
        try:
            _execution_store.record(
                owner_user_id=_owner(request), language=tmpl["language"], status="ok",
                exit_code=result.exit_code, duration_ms=result.duration_ms,
                template_id=template_id, session_id=body.session_id)
        except Exception:  # noqa: BLE001 — persistence is best-effort
            pass
    return {
        "status": "ok", "template_id": template_id, "resolved_code": resolved,
        "stdout": result.stdout, "stderr": result.stderr, "exit_code": result.exit_code,
        "duration_ms": result.duration_ms,
    }
