"""Code Runner WebUI username/password cookie sessions."""

from __future__ import annotations

import hmac
import secrets
import time
from dataclasses import dataclass
from typing import Any

from cloud_dog_config import get_config, load_config
from fastapi import HTTPException, Request, Response
from http.cookies import SimpleCookie

COOKIE_NAME = "code_runner_session"
DEFAULT_SESSION_TTL_SECONDS = 3600


@dataclass(frozen=True)
class WebIdentity:
    username: str
    password: str
    role: str
    roles: tuple[str, ...]
    api_key: str
    user_id: str


_sessions: dict[str, dict[str, Any]] = {}


def _cfg(key: str, default: str = "") -> str:
    try:
        value = get_config(key)
    except Exception:
        load_config(vault_enabled=False)
        value = get_config(key)
    return str(value if value is not None else default).strip()


def _ttl_seconds() -> int:
    raw = _cfg("web_server.session_ttl_seconds", str(DEFAULT_SESSION_TTL_SECONDS))
    try:
        return max(60, int(raw))
    except ValueError:
        return DEFAULT_SESSION_TTL_SECONDS


def _identity(slot: str) -> WebIdentity | None:
    api_key_key = {
        "admin": "api_server.apikey",
        "user": "api_server.user_apikey",
        "readonly": "api_server.readonly_apikey",
    }[slot]
    role = {"admin": "code.admin", "user": "code.user", "readonly": "code.viewer"}[slot]
    user_id = {"admin": "code-admin", "user": "code-user", "readonly": "code-viewer"}[slot]
    fallback_username = {"admin": "admin", "user": "operator", "readonly": "read-only"}[slot]

    username = (
        _cfg(f"web_login.{slot}.username")
        or _cfg(f"web_server.{slot}_username")
        or (_cfg("web_server.username") if slot == "admin" else "")
        or fallback_username
    )
    password = (
        _cfg(f"web_login.{slot}.password")
        or _cfg(f"web_server.{slot}_password")
        or (_cfg("web_server.password") if slot == "admin" else "")
    )
    api_key = _cfg(api_key_key)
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
