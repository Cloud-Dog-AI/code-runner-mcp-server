"""Canonical auth + RBAC for code-runner-mcp-server via cloud_dog_idam.

NF1.5 / RULES §1.4: all authn/authz flows through the canonical
``cloud_dog_idam.AuthContextMiddleware`` + ``RBACEngine`` — no bespoke middleware.

- API keys are validated by ``APIKeyManager`` and presented via the ``X-API-Key``
  header. Bearer JWTs are accepted where an IDAM token service is configured.
- ``AuthContextMiddleware`` performs authentication (401 on missing/invalid
  credentials) and attaches ``request.state.roles`` / ``request.state.permissions``.
- ``authorize_request`` is the per-route authorization dependency that enforces
  403 for an authenticated principal lacking the required permission.

Roles per W28I-1202 §6: ``code.admin`` / ``code.user`` / ``code.viewer``.
"""

from __future__ import annotations

from dataclasses import dataclass
from uuid import uuid4

from fastapi import FastAPI, HTTPException, Request

from cloud_dog_idam import APIKeyManager, RBACEngine
from cloud_dog_idam.api.fastapi.middleware import AuthContextMiddleware
from cloud_dog_idam.api_keys.manager import ApiKey, hash_api_key

# Path prefixes that carry the authenticated API surfaces. GET/HEAD requests to any
# other path are SPA/static and served publicly (W28I-1217).
_API_PREFIXES: tuple[str, ...] = (
    "/api", "/mcp", "/a2a", "/v1",
    "/.well-known",
    "/webapi", "/webmcp", "/weba2a", "/webapi-openapi.json", "/webapi-docs",
    "/health", "/ready", "/live", "/status", "/docs", "/redoc", "/openapi.json",
)


def _is_api_surface_path(path: str) -> bool:
    return any(path == prefix or path.startswith(f"{prefix}/") for prefix in _API_PREFIXES)


# PS-WEBUI-URL-CANONICAL v1.0: bare API-prefix paths that ALSO name a developer WebUI
# console. A *browser navigation* (GET/HEAD) to the exact prefix is a legacy WebUI alias
# and must 308-redirect to the canonical console page — the same guarantee the SPA router
# declares (apps/code-runner /mcp -> /developer/mcp-console). This runs in the outer auth
# gate, ahead of the 401, because these prefixes are protected API surfaces; the real
# protocol traffic (JSON-RPC POST /mcp, POST /a2a/tasks, and every /mcp/* or /a2a/* sub-path)
# is untouched because only the EXACT prefix with method GET/HEAD is matched here.
_BROWSER_PREFIX_CONSOLE_REDIRECTS: dict[str, str] = {
    "/mcp": "/developer/mcp-console",
    "/a2a": "/developer/a2a-console",
}


def _emit_auth_denial_audit(request: Request, path: str, had_credential: bool) -> None:
    """req: NF-002 — emit a PS-AUDIT-LOG security event for an outer-gate 401.

    ``anon.deny`` when no credential was presented; ``auth.login.failure`` when a
    credential was presented but rejected. ``cloud_dog_idam`` actors are limited to
    ``user``/``service``/``system`` (no ``anonymous`` type), so an anonymous caller
    is recorded as ``Actor(type="user", id="anonymous")`` per the platform
    convention. Never raises — audit emission must not break the request.
    """
    try:
        from cloud_dog_logging import get_audit_logger
        from cloud_dog_logging.audit_schema import Actor, Target

        client_ip = request.client.host if request.client else "unknown"
        ua = next(
            (v.decode("latin-1") for k, v in request.scope.get("headers", []) if k == b"user-agent"),
            None,
        )
        actor = Actor(type="user", id="anonymous", roles=[], ip=client_ip, user_agent=ua)
        target = Target(type="endpoint", id=path, name=f"{request.method} {path}")
        logger = get_audit_logger()
        # _build_event is the canonical builder every log_* wrapper delegates to; it
        # auto-fills service / correlation_id / timestamp / request_id from the logging
        # context. We use it directly only to set the precise PS-AUDIT-LOG §2 event_type
        # (security.authenticate from log_security would not be the canonical anon.deny).
        event = logger._build_event(  # noqa: SLF001 — canonical platform builder
            event_type="auth.login.failure" if had_credential else "anon.deny",
            actor=actor,
            action="authenticate",
            outcome="denied",
            target=target,
            severity="WARNING",
            status_code=401,
            method=request.method,
            client_ip=client_ip,
        )
        logger.emit(event)
    except Exception:  # noqa: BLE001 — never break the request on audit emission
        pass

# Role -> permission map (W28I-1202 §6). Consumed by RBACEngine.
#
# W28I-1240 CR-EGRESS-006 — allowlisted programme-service egress permissions:
#   code:egress:execute  run an execution that uses service egress
#   code:egress:admin    administer/view the full service-level egress allowlist
#   code:egress:audit    read egress audit / status / call trace
#   code:egress:profile:<name>  profile-specific service use (granted per profile)
# Viewers never egress. Users may egress. Admins may egress + administer + read audit.
ROLE_PERMISSIONS: dict[str, set[str]] = {
    "code.admin": {
        "code:read", "code:write", "code:execute", "code:admin",
        "code:egress:execute", "code:egress:admin", "code:egress:audit",
    },
    "code.user": {"code:read", "code:write", "code:execute", "code:egress:execute"},
    "code.viewer": {"code:read"},
}

# Owner-user id seeded for each configured key (stable, deterministic).
# "read-only" is the programme-canonical slot value (CBD-02); "readonly" is
# retained as an accepted input alias and normalised to "read-only" in
# build_auth_runtime so existing seeded keys/slots continue to work.
_KEY_OWNERS: tuple[tuple[str, str], ...] = (
    ("admin", "code-admin"),
    ("user", "code-user"),
    ("read-only", "code-viewer"),
    ("restricted", "code-restricted"),
)
_OWNER_ROLES = {
    # The administrative identity also holds the canonical cross-cutting audit
    # grant. Non-admin service roles remain deliberately outside that grant.
    "code-admin": ("code.admin", "audit-log"),
    "code-user": ("code.user",),
    "code-viewer": ("code.viewer",),
    "code-restricted": ("restricted",),
}

# Paths open to anonymous access (no authentication). Includes the bespoke health
# routes plus the cloud_dog_api_kit shell routes.
OPEN_PATHS: frozenset[str] = frozenset(
    {
        "/api/auth/login",
        "/api/v1/auth/login",
        "/v1/auth/login",
        "/webapi/auth/login",
        "/webapi/v1/auth/login",
        "/api/ping",
        "/mcp/health",
        "/a2a/health",
        "/health",
        "/ready",
        "/live",
        "/status",
        "/docs",
        "/redoc",
        "/openapi.json",
        "/api/v1/version",
    }
)


@dataclass
class AuthRuntime:
    """Canonical auth objects mounted on the app."""

    api_key_manager: APIKeyManager
    rbac_engine: RBACEngine


class CodeRunnerAuthContextMiddleware(AuthContextMiddleware):
    """Canonical AuthContextMiddleware extended for OpenAI-protocol compatibility.

    The OpenAI-compatible surface (``/v1/*``) and OpenAI SDK clients present the
    API key in the ``Authorization: Bearer`` header (OpenAI convention). When the
    bearer value is a *valid* API key, this shim re-presents it as ``x-api-key`` so
    the canonical parent authenticates it as api-key auth. All authentication and
    authorization decisions remain in the canonical parent + RBACEngine; this only
    normalizes how a key is carried (cf. imap-mcp PrefixAwareAuthContextMiddleware).
    """

    async def dispatch(self, request: Request, call_next):  # type: ignore[override]
        path = request.url.path
        # W28I-1218: this middleware is outermost (added after create_app), so it runs
        # before the audit middleware captures the correlation context. Bind a consumer's
        # inbound X-Correlation-Id here so code-runner's AUDIT records link back to the
        # calling service (chat-client / expert-agent / sql-agent) — enduring cross-service
        # session tracking, not just the api_kit response echo.
        # NB: read the RAW scope headers, NOT request.headers — accessing request.headers
        # caches the Headers object, which would defeat the Bearer->x-api-key scope rewrite
        # below (the parent would then authenticate against the stale cached headers).
        _scope_headers = request.scope.get("headers", [])
        _inbound = b""
        for _k, _v in _scope_headers:
            if _k == b"x-correlation-id":
                _inbound = _v
                break
            if _k == b"x-request-id" and not _inbound:
                _inbound = _v
        if _inbound:
            try:
                from cloud_dog_logging import set_correlation_id as _set_corr
                _set_corr(_inbound.decode("latin-1"))
            except Exception:  # noqa: BLE001 — never break the request on correlation binding
                pass
        # PS-WEBUI-URL-CANONICAL v1.0: a browser navigation (GET/HEAD) to a bare
        # API-prefix that names a developer console (/mcp, /a2a) is a legacy WebUI
        # alias — 308-redirect it to the canonical console page BEFORE the 401 auth
        # gate. Only the EXACT prefix is matched, so the JSON-RPC POST /mcp and every
        # /mcp/* or /a2a/* protocol sub-path remain protected API surfaces.
        if request.method in ("GET", "HEAD"):
            console_target = _BROWSER_PREFIX_CONSOLE_REDIRECTS.get(path)
            if console_target is not None:
                from fastapi.responses import RedirectResponse
                query = request.url.query
                target = f"{console_target}?{query}" if query else console_target
                return RedirectResponse(target, status_code=308)
        # W28I-1217: the SPA + its static assets are public (the app must load before
        # login). Only the API surfaces require authentication.
        if not _is_api_surface_path(path):
            return await call_next(request)
        if request.method in ("GET", "HEAD") and (
            path == "/runtime-config.js"
            or path.startswith("/assets/")
        ):
            return await call_next(request)
        raw = request.scope.get("headers", [])
        had_credential = False
        if path not in self._skip_paths:
            has_api_key = any(k == b"x-api-key" for k, _ in raw)
            authorization = next((v for k, v in raw if k == b"authorization"), b"")
            has_session_cookie = any(
                k == b"cookie" and b"code_runner_session=" in v for k, v in raw
            )
            had_credential = has_api_key or bool(authorization) or has_session_cookie
            if not has_api_key and authorization[:7].lower() == b"bearer ":
                token = authorization[7:].decode("latin-1").strip()
                if token and self._api_key_manager is not None and self._api_key_manager.validate(token) is not None:
                    # Re-present as x-api-key and DROP the Authorization header, so the
                    # canonical parent (auth_scheme="any", which tries bearer/JWT first)
                    # authenticates via the api-key path instead of failing on JWT.
                    request.scope["headers"] = [
                        (k, v) for k, v in raw if k != b"authorization"
                    ] + [(b"x-api-key", token.encode("latin-1"))]
            elif not has_api_key:
                try:
                    from src.servers.web.session_auth import resolve_cookie_api_key
                    cookie_key = resolve_cookie_api_key(request)
                except Exception:  # noqa: BLE001
                    cookie_key = None
                if cookie_key:
                    request.scope["headers"] = raw + [(b"x-api-key", cookie_key.encode("latin-1"))]
        response = await super().dispatch(request, call_next)
        # req: NF-002 — PS-AUDIT-LOG §2 anon.deny / auth.login.failure. The canonical
        # api_kit AuditMiddleware is mounted INSIDE create_app, so it never runs for a
        # request that this outer auth gate rejects with 401 (W28I-1218 ordering). Emit
        # the missing security audit event here so anonymous and bad-credential denials
        # on a protected surface are auditable with actor / target / outcome / correlation.
        if (
            getattr(response, "status_code", 200) == 401
            and _is_api_surface_path(path)
            and path not in self._skip_paths
        ):
            _emit_auth_denial_audit(request, path, had_credential)
        return response


def _register_static_api_key(manager: APIKeyManager, raw_key: str, owner_id: str) -> None:
    """Register a deterministic API key so APIKeyManager.validate() recognises it."""
    key_prefix = raw_key.split("_", 1)[0] + "_" if "_" in raw_key else "cd_"
    manager._keys[str(uuid4())] = ApiKey(  # noqa: SLF001 — canonical seed pattern (cf. imap-mcp)
        api_key_id=str(uuid4()),
        owner_user_id=owner_id,
        key_prefix=key_prefix,
        key_hash=hash_api_key(raw_key),
        status="active",
        expires_at=None,
    )


def build_auth_runtime(
    *,
    admin_key: str = "",
    user_key: str = "",
    readonly_key: str = "",
    restricted_key: str = "",
) -> AuthRuntime:
    """Build APIKeyManager + RBACEngine seeded from configured API keys."""
    manager = APIKeyManager()
    # req: FR-004 — consume the shared cloud_dog_idam six-entry baseline via role_overlay=
    # (PS-IDAM-ROLE-CASCADE §3): the service code.* roles are MERGED on top of the PS-82
    # baseline (admin/group-admin/user/restricted/job-control/audit-log) rather than
    # replacing it. role_permissions= is the deprecated, baseline-erasing form (W28A-741
    # D-NO-BASELINE-1); role_overlay= preserves the undeletable baseline grants.
    rbac = RBACEngine(role_overlay={role: set(perms) for role, perms in ROLE_PERMISSIONS.items()})
    # "readonly" is accepted as an alias for "read-only" (CBD-02 alias-safe).
    keys = {
        "admin": admin_key,
        "user": user_key,
        "read-only": readonly_key,
        "readonly": readonly_key,
        "restricted": restricted_key,
    }
    for slot, owner_id in _KEY_OWNERS:
        raw = (keys.get(slot) or "").strip()
        if not raw:
            continue
        _register_static_api_key(manager, raw, owner_id)
        for role in _OWNER_ROLES[owner_id]:
            rbac.assign_role_to_user(owner_id, role)
    return AuthRuntime(api_key_manager=manager, rbac_engine=rbac)


def install_auth_middleware(app: FastAPI, runtime: AuthRuntime) -> None:
    """Mount the canonical AuthContextMiddleware app-wide (authn + state attach)."""
    app.add_middleware(
        CodeRunnerAuthContextMiddleware,
        api_key_manager=runtime.api_key_manager,
        rbac_engine=runtime.rbac_engine,
        auth_scheme="any",
        skip_paths=set(OPEN_PATHS),
    )


async def authorize_request(request: Request) -> None:
    """Per-route authorization. Authentication (401) is handled by the middleware;
    here we enforce 403 for an authenticated principal lacking the permission.

    Read operations (GET) require ``code:read``; mutating operations require
    ``code:execute``.
    """
    path = request.url.path
    if path in OPEN_PATHS:
        return
    permissions = getattr(request.state, "permissions", None) or set()
    required = "code:read" if request.method == "GET" else "code:execute"
    if required not in permissions:
        roles = getattr(request.state, "roles", None) or set()
        role = next(iter(roles), "unknown")
        raise HTTPException(
            status_code=403,
            detail=f"Insufficient permissions: role '{role}' cannot {request.method} {path}",
        )
