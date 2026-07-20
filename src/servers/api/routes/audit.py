"""Authorized HTTP query routes for platform audit and application logs."""

from __future__ import annotations

from fastapi import APIRouter, HTTPException, Query, Request

from cloud_dog_idam import AUDIT_LOG_GRANT_PERMISSIONS

from src.code_runner_server.audit import (
    AuditEntryNotFound,
    LogQuery,
    LogSourceError,
    get_audit_event,
    list_application_logs,
    list_audit_events,
)

router = APIRouter(prefix="/api/v1", tags=["audit"])


def require_audit_log_access(request: Request) -> None:
    """Require the canonical cross-cutting platform audit-log grant."""
    permissions = set(getattr(request.state, "permissions", None) or set())
    if "*" in permissions or AUDIT_LOG_GRANT_PERMISSIONS.issubset(permissions):
        return
    roles = sorted(getattr(request.state, "roles", None) or set())
    role = roles[0] if roles else "unknown"
    raise HTTPException(
        status_code=403,
        detail=f"Insufficient permissions: role '{role}' lacks the platform audit-log grant",
    )


def _query(
    *,
    limit: int,
    offset: int,
    cursor: str,
    query: str,
    event_type: str,
    outcome: str,
    severity: str,
    actor: str,
    target: str,
    correlation_id: str,
    started_at: str,
    ended_at: str,
) -> LogQuery:
    try:
        return LogQuery(
            limit=limit,
            offset=offset,
            cursor=cursor,
            query=query,
            event_type=event_type,
            outcome=outcome,
            severity=severity,
            actor=actor,
            target=target,
            correlation_id=correlation_id,
            started_at=started_at,
            ended_at=ended_at,
        )
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


def _service_error(exc: LogSourceError) -> HTTPException:
    return HTTPException(status_code=503, detail=str(exc))


@router.get("/audit/events")
async def audit_events(
    request: Request,
    limit: int = Query(100, ge=1, le=200),
    offset: int = Query(0, ge=0),
    cursor: str = "",
    query: str = "",
    event_type: str = "",
    outcome: str = "",
    severity: str = "",
    actor: str = "",
    target: str = "",
    correlation_id: str = "",
    started_at: str = "",
    ended_at: str = "",
) -> dict:
    require_audit_log_access(request)
    params = _query(
        limit=limit, offset=offset, cursor=cursor, query=query, event_type=event_type,
        outcome=outcome, severity=severity, actor=actor, target=target,
        correlation_id=correlation_id, started_at=started_at, ended_at=ended_at,
    )
    try:
        return list_audit_events(params)
    except LogSourceError as exc:
        raise _service_error(exc) from exc


@router.get("/audit/events/{event_id}")
async def audit_event_detail(event_id: str, request: Request) -> dict:
    require_audit_log_access(request)
    try:
        return get_audit_event(event_id)
    except AuditEntryNotFound as exc:
        raise HTTPException(status_code=404, detail="Audit event not found") from exc
    except LogSourceError as exc:
        raise _service_error(exc) from exc


@router.get("/logs")
async def application_logs(
    request: Request,
    limit: int = Query(100, ge=1, le=200),
    offset: int = Query(0, ge=0),
    cursor: str = "",
    query: str = "",
    severity: str = "",
    correlation_id: str = "",
    started_at: str = "",
    ended_at: str = "",
) -> dict:
    require_audit_log_access(request)
    params = _query(
        limit=limit, offset=offset, cursor=cursor, query=query, event_type="", outcome="",
        severity=severity, actor="", target="", correlation_id=correlation_id,
        started_at=started_at, ended_at=ended_at,
    )
    try:
        return list_application_logs(params)
    except LogSourceError as exc:
        raise _service_error(exc) from exc
