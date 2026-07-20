"""Generation-profile CRUD API routes (FR2.2).

A *generation profile* is a reusable LLM-generation preset (model, temperature,
system prompt) that an execution can be chained from (FR1.8 / cross-entity Suite C).
CRUD is gated to ``code:admin`` for mutations; reads require ``code:read`` (enforced
by the app-level ``authorize_request`` dependency + this module's admin guard).

Backed by the cloud_dog_db ``GenerationProfileStore`` (NF1.1) — no bespoke storage.
"""

from __future__ import annotations

from typing import Any, Optional
from uuid import uuid4

from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel, Field

router = APIRouter(prefix="/api/generation-profiles", tags=["generation-profiles"])


class ProfileCreate(BaseModel):
    name: str = Field(min_length=1, max_length=200)
    description: str = ""
    llm_model: str = ""
    temperature: float = Field(default=0.2, ge=0.0, le=2.0)
    system_prompt: str = ""


class ProfileUpdate(BaseModel):
    name: Optional[str] = Field(default=None, max_length=200)
    description: Optional[str] = None
    llm_model: Optional[str] = None
    temperature: Optional[float] = Field(default=None, ge=0.0, le=2.0)
    system_prompt: Optional[str] = None


_profile_store: Any = None


def set_profile_store(store: Any) -> None:
    """Wire the cloud_dog_db-backed GenerationProfileStore (FR2.2)."""
    global _profile_store
    _profile_store = store


def _store() -> Any:
    if _profile_store is None:
        raise HTTPException(status_code=503, detail="Generation-profile store not configured")
    return _profile_store


def _require_admin(request: Request) -> None:
    """FR2.2 / Suite B: generation-profile CRUD is ``code.admin`` only."""
    permissions = getattr(request.state, "permissions", None) or set()
    if "code:admin" not in permissions:
        roles = getattr(request.state, "roles", None) or set()
        role = next(iter(roles), "unknown")
        raise HTTPException(
            status_code=403,
            detail=f"Insufficient permissions: role '{role}' cannot manage generation profiles (code.admin required)",
        )


@router.get("")
async def list_profiles() -> dict[str, Any]:
    profiles = _store().list()
    return {"profiles": profiles, "count": len(profiles)}


@router.post("", status_code=201)
async def create_profile(body: ProfileCreate, request: Request) -> dict[str, Any]:
    _require_admin(request)
    return _store().create(
        id=uuid4().hex,
        name=body.name,
        description=body.description,
        llm_model=body.llm_model,
        temperature=body.temperature,
        system_prompt=body.system_prompt,
    )


@router.get("/{profile_id}")
async def get_profile(profile_id: str) -> dict[str, Any]:
    profile = _store().get(profile_id)
    if profile is None:
        raise HTTPException(status_code=404, detail=f"Generation profile not found: {profile_id}")
    return profile


@router.put("/{profile_id}")
async def update_profile(profile_id: str, body: ProfileUpdate, request: Request) -> dict[str, Any]:
    _require_admin(request)
    updated = _store().update(profile_id, **body.model_dump(exclude_none=True))
    if updated is None:
        raise HTTPException(status_code=404, detail=f"Generation profile not found: {profile_id}")
    return updated


@router.delete("/{profile_id}", status_code=200)
async def delete_profile(profile_id: str, request: Request) -> dict[str, Any]:
    _require_admin(request)
    # Suite C: deleting a profile referenced by an execution returns 409.
    if _is_referenced(profile_id):
        raise HTTPException(
            status_code=409,
            detail=f"Generation profile {profile_id} is referenced by an execution and cannot be deleted",
        )
    if not _store().delete(profile_id):
        raise HTTPException(status_code=404, detail=f"Generation profile not found: {profile_id}")
    return {"deleted": profile_id}


_execution_store: Any = None


def set_execution_store_ref(store: Any) -> None:
    """Reference to the ExecutionStore so delete can enforce the 409 reference guard."""
    global _execution_store
    _execution_store = store


def _is_referenced(profile_id: str) -> bool:
    if _execution_store is None:
        return False
    checker = getattr(_execution_store, "is_profile_referenced", None)
    if checker is None:
        return False
    try:
        return bool(checker(profile_id))
    except Exception:  # never let the guard fail the request open — fail closed is admin-only anyway
        return False
