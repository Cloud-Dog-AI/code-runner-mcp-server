"""Allowlisted programme-service egress API routes (W28I-1240).

Surfaces the managed service-egress broker over REST. Canonical prefix ``/api/egress`` with
a ``/api/v1/egress`` alias (mirrors the code-runner ``/api`` + ``/api/v1/api`` pattern). The
app-level ``authorize_request`` dependency already enforces authentication (401) and the
coarse read/execute gate; these handlers enforce the fine-grained egress permissions
(CR-EGRESS-006) BEFORE any outbound attempt.
"""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel, ConfigDict, Field

from src.code_runner_server.egress.resolver import (
    PERM_ADMIN,
    PERM_AUDIT,
    PERM_EXECUTE,
)

router = APIRouter(prefix="/api/egress", tags=["egress"])
versioned_router = APIRouter(prefix="/api/v1/egress", tags=["egress"])


class EgressOperationModel(BaseModel):
    model_config = ConfigDict(populate_by_name=True)
    service_id: str = Field(min_length=1)
    method: str = "GET"
    path: str = "/"
    query: dict[str, str] = Field(default_factory=dict)
    body: Any = None
    op: str = "read"
    # A raw URL is never accepted (CR-EGRESS-004). If supplied it is passed through so the
    # broker can loudly deny it with reason=arbitrary_url_denied.
    url: str = ""


class EgressExecuteRequest(BaseModel):
    model_config = ConfigDict(populate_by_name=True)
    profile: str = ""
    operations: list[EgressOperationModel] = Field(default_factory=list)
    run_async: bool = Field(default=False, alias="async")


_egress_service: Any = None
_egress_job_coordinator: Any = None


def set_egress_services(*, service: Any = None, job_coordinator: Any = None) -> None:
    """Wire the EgressService (+ optional async EgressJobCoordinator)."""
    global _egress_service, _egress_job_coordinator
    _egress_service = service
    _egress_job_coordinator = job_coordinator


def _service() -> Any:
    if _egress_service is None:
        raise HTTPException(status_code=503, detail="Service egress not configured")
    return _egress_service


def _principal(request: Request) -> tuple[set[str], str, list[str], str, str]:
    state = request.state
    perms = set(getattr(state, "permissions", None) or set())
    subject = str(getattr(state, "user_id", "") or "")
    roles = sorted(getattr(state, "roles", None) or set())
    corr = str(getattr(state, "correlation_id", "") or "")
    client_ip = request.client.host if request.client else ""
    return perms, subject, roles, corr, client_ip


def _require(perm: str, perms: set[str], roles: list[str]) -> None:
    if perm not in perms:
        role = roles[0] if roles else "unknown"
        raise HTTPException(
            status_code=403,
            detail=f"Insufficient permissions: role '{role}' lacks '{perm}'",
        )


@router.get("/status")
async def egress_status(request: Request) -> dict:
    """Caller-facing egress status + redacted effective allowlist (CR-EGRESS-011).

    Any authenticated principal may view their own status; it reflects whether they can
    egress and, if so, the effective allowlist they would get.
    """
    perms, _subject, _roles, _corr, _ip = _principal(request)
    profile = request.query_params.get("profile", "")
    return _service().status(permissions=perms, profile=profile)


@router.get("/allowlist")
async def egress_allowlist(request: Request) -> dict:
    """Full SERVICE-LEVEL allowlist for administrators (CR-EGRESS-002/006)."""
    perms, _subject, roles, _corr, _ip = _principal(request)
    _require(PERM_ADMIN, perms, roles)
    return _service().admin_allowlist()


@router.get("/audit")
async def egress_audit(request: Request) -> dict:
    """Recent outbound-call trace / audit rows, redacted (CR-EGRESS-007/011)."""
    perms, _subject, roles, _corr, _ip = _principal(request)
    _require(PERM_AUDIT, perms, roles)
    try:
        limit = int(request.query_params.get("limit", "100"))
    except ValueError:
        limit = 100
    rows = _service().trace(limit=max(1, min(limit, 500)))
    return {"count": len(rows), "trace": rows}


@router.post("/execute")
async def egress_execute(body: EgressExecuteRequest, request: Request) -> dict:
    """Run a batch of named-service operations (sync) or submit as an async AJOBS job."""
    perms, subject, roles, corr, client_ip = _principal(request)
    _require(PERM_EXECUTE, perms, roles)
    svc = _service()
    ops = [o.model_dump() for o in body.operations]

    if body.run_async and _egress_job_coordinator is not None:
        job_id = await _egress_job_coordinator.submit(
            ops,
            profile=body.profile,
            permissions=perms,
            subject=subject,
            roles=roles,
            correlation_id=corr,
            client_ip=client_ip,
        )
        return {"status": "submitted", "job_id": job_id, "mode": "async"}

    summary = await svc.execute(
        ops,
        permissions=perms,
        profile=body.profile,
        subject=subject,
        roles=roles,
        correlation_id=corr,
        client_ip=client_ip,
    )
    summary["mode"] = "sync"
    return summary


@router.get("/jobs/{job_id}")
async def egress_job_status(job_id: str, request: Request) -> dict:
    """Async egress job status/result (CR-EGRESS-009)."""
    perms, _subject, roles, _corr, _ip = _principal(request)
    _require(PERM_EXECUTE, perms, roles)
    if _egress_job_coordinator is None:
        raise HTTPException(status_code=503, detail="Async service egress not configured")
    return await _egress_job_coordinator.get_status(job_id)


# The /api/v1/egress alias registers the same handlers on the versioned prefix.
versioned_router.add_api_route("/status", egress_status, methods=["GET"])
versioned_router.add_api_route("/allowlist", egress_allowlist, methods=["GET"])
versioned_router.add_api_route("/audit", egress_audit, methods=["GET"])
versioned_router.add_api_route("/execute", egress_execute, methods=["POST"])
versioned_router.add_api_route("/jobs/{job_id}", egress_job_status, methods=["GET"])
