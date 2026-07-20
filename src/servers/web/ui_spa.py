"""Serve the apps/code-runner SPA from ui/dist (W28I-1217).

The monorepo app (apps/code-runner) is built and synced into the service ui/dist
(scripts/sync-ui-dist.sh). This mounts it on the API app: static assets, an
env-injected runtime-config.js, and an SPA index fallback for browser-history routes.
"""

from __future__ import annotations

from pathlib import Path

from cloud_dog_config import get_config
from fastapi import FastAPI, HTTPException, Query, Request, Response as FastAPIResponse
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, RedirectResponse, Response
from fastapi.staticfiles import StaticFiles

_DEFAULT_UI_DIST = "ui/dist"

# Path prefixes that belong to the API surfaces (never served by the SPA).
API_PREFIXES = (
    "/api", "/mcp", "/a2a", "/v1",
    "/webapi", "/webmcp", "/weba2a", "/webapi-openapi.json", "/webapi-docs",
    "/health", "/ready", "/live", "/status", "/docs", "/redoc", "/openapi.json",
)


def _is_api_surface_path(path: str) -> bool:
    return any(path == prefix or path.startswith(f"{prefix}/") for prefix in API_PREFIXES)


# PS-WEBUI-URL-CANONICAL v1.0: the WebUI exposes ONE canonical URL per page; the
# historical aliases are kept working only as permanent (308) redirects to the
# canonical path. The 308 status preserves the request method and tells crawlers
# the move is permanent, and the redirect carries the original query + fragment
# so deep links survive. The server issues the 308 for direct navigation /
# refresh; the SPA also mounts the legacy aliases (defense in depth) so an
# in-app client-side transition still renders. These never collide with the API
# surfaces — only the WebUI alias paths in _LEGACY_WEBUI_REDIRECTS are matched.
_CANONICAL_WEBUI_ROUTES = frozenset(
    {
        "/",
        "/login",
        "/executions",
        "/sessions",
        "/profiles",
        "/templates",
        "/examples",
        "/sandboxes",
        "/egress",
        "/service-egress",
        "/audit-log",
        "/admin/users",
        "/admin/groups",
        "/admin/api-keys",
        "/admin/roles",
        "/admin/rbac",
        "/developer/api-docs",
        "/developer/mcp-console",
        "/developer/a2a-console",
        "/system/jobs",
        "/system/settings",
        "/system/about",
    }
)


_LEGACY_WEBUI_REDIRECTS = {
    "/ui/login": "/login",
    "/auth/login": "/login",
    "/audit": "/audit-log",
    "/logs": "/audit-log",
    "/diagnostics-audit": "/audit-log",
    "/observability": "/audit-log",
    "/idam/users": "/admin/users",
    "/idam/groups": "/admin/groups",
    "/idam/api-keys": "/admin/api-keys",
    "/apikeys": "/admin/api-keys",
    "/api-keys": "/admin/api-keys",
    "/idam/roles": "/admin/roles",
    "/idam/rbac": "/admin/rbac",
    "/rbac": "/admin/rbac",
    "/api-docs": "/developer/api-docs",
    "/docs": "/developer/api-docs",
    "/openapi": "/developer/api-docs",
    "/mcp-console": "/developer/mcp-console",
    "/a2a-console": "/developer/a2a-console",
    "/jobs": "/system/jobs",
    "/settings": "/system/settings",
    "/about": "/system/about",
    "/generation-profiles": "/profiles",
}


def _redirect_with_request_parts(request: Request, target_path: str) -> RedirectResponse:
    """Build a permanent (308) redirect to ``target_path`` preserving query + fragment."""
    query = request.url.query
    fragment = request.url.fragment
    target = target_path
    if query:
        target = f"{target}?{query}"
    if fragment:
        target = f"{target}#{fragment}"
    return RedirectResponse(target, status_code=308)


def is_static_or_spa_path(method: str, path: str) -> bool:
    """A public (no-auth) SPA/static GET: assets, runtime-config, or a client route."""
    if method not in ("GET", "HEAD"):
        return False
    if path == "/runtime-config.js" or path.startswith("/assets/"):
        return True
    return not _is_api_surface_path(path)


def _first_header_value(value: str) -> str:
    """Return the first value from a comma-separated proxy header."""
    return value.split(",", 1)[0].strip()


def _public_origin(request: Request) -> str:
    """Resolve the browser-facing origin for runtime-config.js.

    Traefik terminates TLS before forwarding to Uvicorn over HTTP, so
    ``request.base_url`` can be the internal hop. The SPA needs the public
    browser origin to avoid mixed-content API/MCP calls on HTTPS pages.
    """
    # RULES §1.4.1: explicit public-origin override resolved via cloud_dog_config (no direct
    # os.environ read). Maps to env CLOUD_DOG__CODE_RUNNER__PUBLIC_ORIGIN / defaults
    # code_runner.public_origin. Tolerates config-not-loaded (e.g. a bare test app) by
    # falling through to the forwarded request headers below — the same graceful behaviour
    # the previous os.environ read had.
    try:
        explicit = str(get_config("code_runner.public_origin") or "").strip().rstrip("/")
    except Exception:  # noqa: BLE001 — config not loaded; derive origin from headers
        explicit = ""
    if explicit:
        return explicit

    forwarded = request.headers.get("forwarded", "")
    forwarded_proto = ""
    forwarded_host = ""
    if forwarded:
        for part in _first_header_value(forwarded).split(";"):
            key, sep, value = part.strip().partition("=")
            if not sep:
                continue
            normalized = key.lower()
            cleaned = value.strip().strip('"')
            if normalized == "proto":
                forwarded_proto = cleaned
            elif normalized == "host":
                forwarded_host = cleaned

    proto = _first_header_value(
        request.headers.get("x-forwarded-proto", "") or forwarded_proto or request.url.scheme
    )
    host = _first_header_value(
        request.headers.get("x-forwarded-host", "") or forwarded_host or request.headers.get("host", "")
    )

    if not host:
        return str(request.base_url).rstrip("/")

    host_without_port = host.rsplit(":", 1)[0] if host.count(":") == 1 else host
    local_hosts = {"localhost", "127.0.0.1", "0.0.0.0", "::1"}
    if proto == "http" and host_without_port not in local_hosts:
        proto = "https"
    if proto not in {"http", "https"}:
        proto = "https"
    return f"{proto}://{host}".rstrip("/")


def mount_spa(app: FastAPI, *, environment: str = "dev", app_version: str = "0.1.0") -> None:
    def _cfg(key: str) -> object:
        try:
            return get_config(key)
        except Exception:
            return None

    ui_dist = _cfg("CODE_RUNNER_UI_DIST") or _cfg("code_runner.ui_dist") or _DEFAULT_UI_DIST
    dist = Path(str(ui_dist))
    assets = dist / "assets"
    if assets.is_dir():
        app.mount("/assets", StaticFiles(directory=str(assets)), name="ui-assets")

    # The SPA config schema only accepts dev|staging|production.
    _env = {"preprod": "staging", "prod": "production", "production": "production",
            "staging": "staging", "dev": "dev"}.get(str(environment).lower(), "dev")

    @app.middleware("http")
    async def canonical_webui_redirects(request: Request, call_next):
        # PS-WEBUI-URL-CANONICAL v1.0: 308-redirect a legacy WebUI alias to its
        # canonical path BEFORE it reaches the SPA catch-all. Only GET/HEAD
        # browser navigations are redirected. Exact legacy WebUI aliases are
        # checked before the API-surface guard so historical `/docs` and
        # `/openapi` redirect while `/openapi.json` stays untouched.
        if request.method in ("GET", "HEAD"):
            redirect_target = _LEGACY_WEBUI_REDIRECTS.get(request.url.path)
            if redirect_target is not None:
                return _redirect_with_request_parts(request, redirect_target)
        return await call_next(request)

    @app.get("/runtime-config.js", include_in_schema=False)
    async def runtime_config(request: Request) -> Response:
        origin = _public_origin(request)
        body = (
            "window.__RUNTIME_CONFIG__ = {\n"
            f'  "ENV": "{_env}",\n'
            f'  "API_BASE_URL": "{origin}",\n'
            f'  "MCP_BASE_URL": "{origin}",\n'
            f'  "A2A_BASE_URL": "{origin}",\n'
            '  "AUTH_MODE": "cookie",\n'
            f'  "APP_VERSION": "{app_version}"\n'
            "};\n"
        )
        return Response(content=body, media_type="application/javascript")

    @app.post("/auth/login", include_in_schema=False)
    @app.post("/api/auth/login", include_in_schema=False)
    @app.post("/api/v1/auth/login", include_in_schema=False)
    @app.post("/v1/auth/login", include_in_schema=False)
    @app.post("/webapi/auth/login", include_in_schema=False)
    @app.post("/webapi/v1/auth/login", include_in_schema=False)
    async def web_auth_login(request: Request, response: FastAPIResponse) -> JSONResponse:
        from src.servers.web.session_auth import login
        payload = await login(request, response)
        return JSONResponse(payload, headers=dict(response.headers))

    @app.get("/auth/me", include_in_schema=False)
    @app.get("/api/auth/me", include_in_schema=False)
    @app.get("/api/v1/auth/me", include_in_schema=False)
    @app.get("/v1/auth/me", include_in_schema=False)
    @app.get("/webapi/auth/me", include_in_schema=False)
    @app.get("/webapi/v1/auth/me", include_in_schema=False)
    async def web_auth_me(request: Request) -> JSONResponse:
        from src.servers.web.session_auth import current_user
        return JSONResponse({"user": current_user(request)})

    @app.post("/auth/logout", include_in_schema=False)
    @app.post("/api/auth/logout", include_in_schema=False)
    @app.post("/api/v1/auth/logout", include_in_schema=False)
    @app.post("/v1/auth/logout", include_in_schema=False)
    @app.post("/webapi/auth/logout", include_in_schema=False)
    @app.post("/webapi/v1/auth/logout", include_in_schema=False)
    async def web_auth_logout(request: Request, response: FastAPIResponse) -> JSONResponse:
        from src.servers.web.session_auth import logout
        payload = logout(request, response)
        return JSONResponse(payload, headers=dict(response.headers))

    @app.get("/webapi-openapi.json", include_in_schema=False)
    async def webapi_openapi() -> JSONResponse:
        return JSONResponse(app.openapi())

    async def _authorize(request: Request) -> None:
        if not hasattr(request.state, "permissions") and request.headers.get("x-api-key"):
            return
        from src.servers.auth import authorize_request
        await authorize_request(request)

    @app.get("/webapi/v1/ping", include_in_schema=False)
    @app.get("/webapi/ping", include_in_schema=False)
    async def webapi_ping() -> JSONResponse:
        return JSONResponse({"status": "ok", "service": "code-runner-mcp-server", "surface": "webapi"})

    @app.get("/webapi/v1/config", include_in_schema=False)
    @app.get("/webapi/config", include_in_schema=False)
    async def webapi_config(request: Request) -> JSONResponse:
        await _authorize(request)
        from src.config.loader import get_service_config
        return JSONResponse(get_service_config())

    @app.post("/webapi/generate", include_in_schema=False)
    async def webapi_generate(request: Request):
        await _authorize(request)
        from src.servers.api.routes.code import GenerateRequest, generate_code
        return await generate_code(GenerateRequest.model_validate(await request.json()))

    @app.post("/webapi/execute", include_in_schema=False)
    async def webapi_execute(request: Request):
        await _authorize(request)
        from src.servers.api.routes.code import ExecuteRequest, execute_code
        return await execute_code(ExecuteRequest.model_validate(await request.json()), request)

    @app.post("/webapi/generate-and-run", include_in_schema=False)
    async def webapi_generate_and_run(request: Request):
        await _authorize(request)
        from src.servers.api.routes.code import GenerateAndRunRequest, generate_and_run
        return await generate_and_run(GenerateAndRunRequest.model_validate(await request.json()))

    @app.post("/webapi/executions/{sandbox_id}/cancel", include_in_schema=False)
    async def webapi_cancel_execution(sandbox_id: str, request: Request):
        await _authorize(request)
        from src.servers.api.routes.code import cancel_execution
        return await cancel_execution(sandbox_id)

    @app.get("/webapi/jobs/{job_id}", include_in_schema=False)
    async def webapi_get_job(job_id: str, request: Request):
        await _authorize(request)
        from src.servers.api.routes.code import get_job_status
        return await get_job_status(job_id)

    @app.post("/webapi/jobs/{job_id}/cancel", include_in_schema=False)
    async def webapi_cancel_job(job_id: str, request: Request):
        await _authorize(request)
        from src.servers.api.routes.code import cancel_job
        return await cancel_job(job_id)

    @app.get("/webapi/cache/stats", include_in_schema=False)
    async def webapi_cache_stats(request: Request):
        await _authorize(request)
        from src.servers.api.routes.code import cache_stats
        return await cache_stats()

    @app.get("/webapi/v1/jobs/health", include_in_schema=False)
    @app.get("/webapi/jobs/health", include_in_schema=False)
    async def webapi_jobs_health(request: Request):
        await _authorize(request)
        from src.servers.api.routes.code import jobs_health
        return await jobs_health()

    @app.get("/webapi/v1/metrics", include_in_schema=False)
    @app.get("/webapi/metrics", include_in_schema=False)
    async def webapi_metrics(request: Request):
        await _authorize(request)
        from src.code_runner_server.diagnostics import resource_metrics
        return resource_metrics()

    @app.get("/webapi/generation-profiles", include_in_schema=False)
    async def webapi_list_profiles(request: Request):
        await _authorize(request)
        from src.servers.api.routes.profiles import list_profiles
        return await list_profiles()

    @app.get("/webapi/sessions", include_in_schema=False)
    async def webapi_list_sessions(request: Request):
        await _authorize(request)
        from src.servers.api.routes.entities import list_sessions
        return await list_sessions(request)

    @app.get("/webapi/templates", include_in_schema=False)
    async def webapi_list_templates(request: Request):
        await _authorize(request)
        from src.servers.api.routes.entities import list_templates
        return await list_templates()

    # W28I-1240: WebUI bridge for allowlisted programme-service egress. Each handler
    # authorizes (coarse gate) then delegates to the egress route function, which enforces
    # the fine-grained egress RBAC from request.state (same as the REST/MCP/A2A surfaces).
    @app.get("/webapi/v1/egress/status", include_in_schema=False)
    @app.get("/webapi/egress/status", include_in_schema=False)
    async def webapi_egress_status(request: Request):
        await _authorize(request)
        from src.servers.api.routes.egress import egress_status
        return await egress_status(request)

    @app.get("/webapi/v1/egress/allowlist", include_in_schema=False)
    @app.get("/webapi/egress/allowlist", include_in_schema=False)
    async def webapi_egress_allowlist(request: Request):
        await _authorize(request)
        from src.servers.api.routes.egress import egress_allowlist
        return await egress_allowlist(request)

    @app.get("/webapi/v1/egress/audit", include_in_schema=False)
    @app.get("/webapi/egress/audit", include_in_schema=False)
    async def webapi_egress_audit(request: Request):
        await _authorize(request)
        from src.servers.api.routes.egress import egress_audit
        return await egress_audit(request)

    @app.post("/webapi/v1/egress/execute", include_in_schema=False)
    @app.post("/webapi/egress/execute", include_in_schema=False)
    async def webapi_egress_execute(request: Request):
        await _authorize(request)
        from src.servers.api.routes.egress import EgressExecuteRequest, egress_execute
        return await egress_execute(EgressExecuteRequest.model_validate(await request.json()), request)

    @app.get("/webapi/idam/{section:path}", include_in_schema=False)
    async def webapi_idam_pending(section: str) -> JSONResponse:
        return JSONResponse(
            {
                "status": "PENDING_1229",
                "section": section,
                "detail": "IDAM JSON web alias awaits backend-owned route closure.",
            },
            status_code=501,
        )

    @app.get("/webapi/v1/audit/events", include_in_schema=False)
    @app.get("/webapi/audit/events", include_in_schema=False)
    async def webapi_audit_events(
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
    ):
        await _authorize(request)
        from src.servers.api.routes.audit import audit_events
        return await audit_events(
            request=request,
            limit=limit, offset=offset, cursor=cursor, query=query, event_type=event_type,
            outcome=outcome, severity=severity, actor=actor, target=target,
            correlation_id=correlation_id, started_at=started_at, ended_at=ended_at,
        )

    @app.get("/webapi/v1/audit/events/{event_id}", include_in_schema=False)
    @app.get("/webapi/audit/events/{event_id}", include_in_schema=False)
    async def webapi_audit_event_detail(event_id: str, request: Request):
        await _authorize(request)
        from src.servers.api.routes.audit import audit_event_detail
        return await audit_event_detail(event_id, request)

    @app.get("/webapi/v1/logs", include_in_schema=False)
    @app.get("/webapi/logs", include_in_schema=False)
    async def webapi_application_logs(
        request: Request,
        limit: int = Query(100, ge=1, le=200),
        offset: int = Query(0, ge=0),
        cursor: str = "",
        query: str = "",
        severity: str = "",
        correlation_id: str = "",
        started_at: str = "",
        ended_at: str = "",
    ):
        await _authorize(request)
        from src.servers.api.routes.audit import application_logs
        return await application_logs(
            request=request,
            limit=limit, offset=offset, cursor=cursor, query=query, severity=severity,
            correlation_id=correlation_id, started_at=started_at, ended_at=ended_at,
        )

    @app.get("/webmcp/health", include_in_schema=False)
    async def webmcp_health(request: Request):
        await _authorize(request)
        from src.servers.mcp import mcp_health
        return await mcp_health()

    @app.get("/webmcp/tools", include_in_schema=False)
    async def webmcp_tools(request: Request):
        await _authorize(request)
        from src.servers.mcp import mcp_tools_list
        return await mcp_tools_list()

    @app.post("/webmcp/tools/{tool_name:path}", include_in_schema=False)
    async def webmcp_tool_call(tool_name: str, request: Request):
        await _authorize(request)
        from src.servers.mcp.tools import handle_tool_call
        return await handle_tool_call(tool_name, await request.json())

    @app.get("/weba2a/.well-known/agent.json", include_in_schema=False)
    async def weba2a_agent_card(request: Request):
        await _authorize(request)
        from src.servers.a2a import agent_card
        return await agent_card()

    @app.get("/weba2a/health", include_in_schema=False)
    async def weba2a_health(request: Request):
        await _authorize(request)
        from src.servers.a2a import a2a_health
        return await a2a_health()

    @app.post("/weba2a/tasks", include_in_schema=False)
    async def weba2a_tasks(request: Request):
        await _authorize(request)
        from src.servers.a2a import a2a_task
        return await a2a_task(request)

    @app.get("/{full_path:path}", include_in_schema=False, response_model=None)
    async def spa_index(full_path: str, request: Request):
        index = dist / "index.html"
        if not index.is_file():
            raise HTTPException(
                status_code=503,
                detail="UI dist is missing. Build apps/code-runner and sync it into ui/dist.",
            )
        requested_path = "/" + full_path.strip("/")
        # PS-WEBUI-URL-CANONICAL v1.0 (defense in depth): re-apply the legacy
        # alias -> canonical 308 here too, in case a request reaches the catch-all
        # without passing the http middleware (e.g. a sub-mounted test client).
        if requested_path != "/":
            redirect_target = _LEGACY_WEBUI_REDIRECTS.get(requested_path)
            if redirect_target is not None:
                return _redirect_with_request_parts(request, redirect_target)
        # Serve a real built static file (favicon, runtime-config.example.js, etc.)
        # directly when it exists inside the dist tree.
        candidate = dist / full_path
        if full_path and candidate.is_file() and dist in candidate.resolve().parents:
            return FileResponse(str(candidate))
        # PS-WEBUI-URL-CANONICAL v1.0 (WURL-007 + §1 Binding Rule): the SPA index
        # is served ONLY for known canonical WebUI routes (BrowserRouter then does
        # client-side routing). SPA fallback MUST NOT mask URL drift — an unknown
        # WebUI path returns a route-level 404 instead of silently rendering the
        # shell. API/MCP/A2A/health/asset surfaces are matched by their own routes
        # above and never reach here.
        if requested_path in _CANONICAL_WEBUI_ROUTES:
            return HTMLResponse(index.read_text("utf-8"))
        return HTMLResponse(
            "<!doctype html><html><head><title>Not found</title></head>"
            "<body><main><h1>Not found</h1></main></body></html>",
            status_code=404,
        )
