"""Code Runner WebUI username/password cookie sessions."""

from __future__ import annotations

import hmac
import secrets
import time
from dataclasses import dataclass
from typing import Any

from fastapi import HTTPException, Request, Response
from http.cookies import SimpleCookie
from src.config.loader import load_runtime_config

COOKIE_NAME = "code_runner_session"


@dataclass(frozen=True)
class WebIdentity:
    username: str
    password: str
    role: str
    roles: tuple[str, ...]
    api_key: str
    user_id: str


_sessions: dict[str, dict[str, Any]] = {}


def _ttl_seconds() -> int:
    return max(60, load_runtime_config().web_server.session_ttl_seconds)


def _identity(slot: str) -> WebIdentity | None:
    runtime = load_runtime_config()
    role = {"admin": "code.admin", "user": "code.user", "readonly": "code.viewer"}[slot]
    user_id = {"admin": "code-admin", "user": "code-user", "readonly": "code-viewer"}[slot]
    identities = {
        "admin": (
            runtime.web_server.username,
            runtime.web_server.password,
            runtime.api_server.apikey,
        ),
        "user": (
            runtime.web_server.user_username,
            runtime.web_server.user_password,
            runtime.api_server.user_apikey,
        ),
        "readonly": (
            runtime.web_server.readonly_username,
            runtime.web_server.readonly_password,
            runtime.api_server.readonly_apikey,
        ),
    }
    username, password, api_key = identities[slot]
    if not username or not password or not api_key:
        return None
    return WebIdentity(
        username=username,
        password=password,
        role=role,
        roles=(role,),
        api_key=api_key,
        user_id=user_id,
    )


def configured_identities() -> dict[str, WebIdentity]:
    return {
        identity.username: identity
        for slot in ("admin", "user", "readonly")
        if (identity := _identity(slot)) is not None
    }


def reset_sessions() -> None:
    _sessions.clear()


def _session_payload(token: str) -> dict[str, Any] | None:
    payload = _sessions.get(token)
    if not payload:
        return None
    if float(payload.get("expires_at", 0)) <= time.time():
        _sessions.pop(token, None)
        return None
    return payload


def resolve_cookie_api_key(request: Request) -> str | None:
    raw_cookie = b""
    for key, value in request.scope.get("headers", []):
        if key == b"cookie":
            raw_cookie = value
            break
    token = ""
    if raw_cookie:
        parsed = SimpleCookie()
        parsed.load(raw_cookie.decode("latin-1"))
        morsel = parsed.get(COOKIE_NAME)
        token = morsel.value.strip() if morsel is not None else ""
    if not token:
        return None
    payload = _session_payload(token)
    if not payload:
        return None
    return str(payload.get("api_key") or "").strip() or None


def current_user(request: Request) -> dict[str, Any]:
    token = (request.cookies.get(COOKIE_NAME) or "").strip()
    payload = _session_payload(token) if token else None
    if payload is None:
        raise HTTPException(status_code=401, detail="Not authenticated")
    return {
        "id": payload["user_id"],
        "username": payload["username"],
        "displayName": payload["username"],
        "roles": payload["roles"],
        "role": payload["role"],
    }


async def login(request: Request, response: Response) -> dict[str, Any]:
    try:
        body = await request.json()
    except Exception as exc:  # noqa: BLE001
        raise HTTPException(status_code=400, detail="Invalid login payload") from exc

    username = str(body.get("username") or "").strip()
    password = str(body.get("password") or "")
    identity = configured_identities().get(username)
    if identity is None or not hmac.compare_digest(password, identity.password):
        raise HTTPException(status_code=401, detail="Invalid credentials")

    token = secrets.token_urlsafe(32)
    ttl = _ttl_seconds()
    _sessions[token] = {
        "username": identity.username,
        "role": identity.role,
        "roles": list(identity.roles),
        "api_key": identity.api_key,
        "user_id": identity.user_id,
        "expires_at": time.time() + ttl,
    }
    response.set_cookie(
        COOKIE_NAME,
        token,
        max_age=ttl,
        httponly=True,
        secure=True,
        samesite="lax",
        path="/",
    )
    return {
        "ok": True,
        "user": {
            "id": identity.user_id,
            "username": identity.username,
            "displayName": identity.username,
            "roles": list(identity.roles),
            "role": identity.role,
        },
    }


def logout(request: Request, response: Response) -> dict[str, bool]:
    token = (request.cookies.get(COOKIE_NAME) or "").strip()
    if token:
        _sessions.pop(token, None)
    response.delete_cookie(COOKIE_NAME, path="/")
    return {"ok": True}
