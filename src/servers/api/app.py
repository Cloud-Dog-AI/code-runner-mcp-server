"""API server FastAPI application with MCP, A2A, OpenAI surfaces and auth."""

from typing import Any

from fastapi import Depends, FastAPI

from cloud_dog_api_kit import create_app
from cloud_dog_logging import setup_logging

from src.servers.api.routes.health import router as health_router
from src.servers.api.routes.code import (
    router as code_router,
    versioned_compat_router as code_versioned_compat_router,
    set_services as set_api_services,
    set_execution_store,
)
from src.servers.api.routes.profiles import (
    router as profiles_router,
    set_profile_store,
    set_execution_store_ref,
)
from src.servers.api.routes.entities import (
    router as entities_router,
    set_entity_services,
)
from src.servers.api.routes.egress import (
    router as egress_router,
    versioned_router as egress_versioned_router,
    set_egress_services,
)
from src.servers.api.routes.audit import router as audit_router
from src.servers.mcp import router as mcp_router
from src.servers.mcp.tools import (
    set_services as set_mcp_services,
    set_profile_store as set_mcp_profile_store,
    set_egress_service as set_mcp_egress_service,
)
from src.servers.a2a import router as a2a_router
from src.code_runner_server.openai_compat import router as openai_router, set_services as set_openai_services
from src.servers.auth import authorize_request, build_auth_runtime, install_auth_middleware
from src.code_runner_server.generation import FakeCodeGenerator, LLMCodeGenerator
from src.code_runner_server.execution import ExecutionOrchestrator
from src.code_runner_server.sandbox.local_docker import (
    LocalDockerSandboxProvider,
    _DEFAULT_PYTHON_IMAGE,
    _DEFAULT_NODE_IMAGE,
)
from src.code_runner_server.sandbox.hardening import policy_from_config
from src.code_runner_server.jobs import ExecutionJobCoordinator
from src.code_runner_server.cache import ExecutionCache
from src.code_runner_server.db import (
    ExecutionStore,
    GenerationProfileStore,
    SessionStore,
    TemplateStore,
    database_health,
    initialise_database,
)
from src.config.loader import get_platform_logging_config, get_service_config


def _resolve_sandbox_image(configured: str, default: str) -> str:
    """Resolve the sandbox runtime image to a HARDENED registry image.

    The plain ``python:3.12-slim`` / ``node:20-slim`` and the never-built placeholder
    ``code-runner-sandbox:*`` have a ROOT-owned ``/sandbox`` workdir, so the non-root
    sandbox user (1000) cannot write its CWD or receive injected files (1207 file I/O).
    The hardened ``code-sandbox-*`` registry images own ``/sandbox`` as ``sandbox:1000``.
    Use the hardened default unless a real registry path is explicitly configured.
    """
    candidate = (configured or "").strip()
    non_writable_workdir = {
        "", "python:3.12-slim", "node:20-slim",
        "code-runner-sandbox:python", "code-runner-sandbox:node",
    }
    if candidate in non_writable_workdir or candidate.startswith("<sandbox-registry>/"):
        return default
    return candidate


def _create_services() -> tuple:
    """Create generator, executor, job coordinator, and cache from config."""
    try:
        config = get_service_config(mask=False)
    except Exception:
        config = {}

    gen_config = config.get("generation", {})
    sandbox_config = config.get("sandbox", {})
    jobs_config = config.get("jobs", {})
    cache_config = config.get("cache", {})

    # NF1.6: LLM config resolved from cloud_dog_config (Vault dev.models.* in deploy env).
    # get_service_config() omits the top-level `llm` section, so read it via get_config.
    from cloud_dog_config import get_config as _cfg

    def _llm(key: str, default: str = "") -> Any:
        try:
            value = _cfg(f"llm.{key}")
        except Exception:
            return default
        return value if value is not None else default

    llm_base_url = str(_llm("base_url") or gen_config.get("llm_base_url", "")).strip()
    llm_model = str(_llm("model") or gen_config.get("llm_model", "")).strip()
    llm_provider = (str(_llm("provider")).strip() or "ollama")
    llm_fallback = str(_llm("fallback_base_url")).strip()
    llm_api_key = str(_llm("api_key") or gen_config.get("llm_api_key", "")).strip()
    llm_allow_fake = str(_llm("allow_fake_generator", "")).strip().lower() in {"1", "true", "yes"}
    llm_temperature = float(gen_config.get("temperature", 0.2) or 0.2)
    llm_timeout = float(_llm("timeout_seconds", "360") or 360)

    if llm_base_url and llm_model:
        generator = LLMCodeGenerator(
            provider=llm_provider,
            model=llm_model,
            base_url=llm_base_url,
            fallback_base_url=llm_fallback,
            api_key=llm_api_key,
            temperature=llm_temperature,
            timeout_seconds=llm_timeout,
        )
    elif llm_allow_fake:
        # Explicit unit/dev escape only. Preprod/prod set llm.base_url+model via Vault.
        from cloud_dog_logging import get_logger
        get_logger(__name__).warning(
            "llm.base_url/model not configured — using FakeCodeGenerator (dev/test only, NOT production)"
        )
        generator = FakeCodeGenerator()
    else:
        raise RuntimeError(
            "LLM config missing: set llm.base_url and llm.model, or set "
            "llm.allow_fake_generator=true only in unit/dev test envs."
        )

    # W28I-1235: enforced sandbox hardening policy (seccomp/no-new-privileges/cap-drop/
    # pids/ulimit/ipc/network=none + output leakage scan + image provenance + pre-exec gate).
    hardening_policy = policy_from_config(sandbox_config)
    provider = LocalDockerSandboxProvider(
        docker_host=str(sandbox_config.get("docker_host", "")).strip(),
        python_image=_resolve_sandbox_image(sandbox_config.get("python_image", ""), _DEFAULT_PYTHON_IMAGE),
        node_image=_resolve_sandbox_image(sandbox_config.get("node_image", ""), _DEFAULT_NODE_IMAGE),
        whisper_model_host_path=str(sandbox_config.get("whisper_model_host_path", "")).strip(),
        policy=hardening_policy,
    )
    executor = ExecutionOrchestrator(
        provider=provider,
        redact_output=hardening_policy.output_secret_scan,
        redact_internal_hosts=hardening_policy.redact_internal_hosts,
    )

    max_concurrent = int(sandbox_config.get("max_concurrent", 4))
    jobs_db = str(jobs_config.get("database_url", "")).strip()
    jobs_payload_max_bytes = int(jobs_config.get("payload_max_bytes", 5_242_880))
    job_coordinator = ExecutionJobCoordinator(
        executor,
        max_concurrent=max_concurrent,
        payload_max_bytes=jobs_payload_max_bytes,
        database_url=jobs_db,
    )

    cache_enabled = cache_config.get("enabled", True)
    cache_ttl = int(cache_config.get("ttl_seconds", 3600))
    cache_backend = str(cache_config.get("backend", "sqlite")).strip()
    execution_cache = ExecutionCache(ttl=cache_ttl, enabled=cache_enabled, backend=cache_backend)

    return generator, executor, job_coordinator, execution_cache


def create_api_app() -> FastAPI:
    from cloud_dog_config import load_config
    try:
        load_config()
    except Exception:
        load_config(vault_enabled=False)
    # NF1.8: structured logging via cloud_dog_logging
    setup_logging(get_platform_logging_config())

    # NF1.1: durable state via cloud_dog_db (SQLite local / PostgreSQL preprod).
    db_runtime = None
    try:
        db_runtime = initialise_database()
    except Exception:  # noqa: BLE001 — service still serves if DB is unavailable
        db_runtime = None

    async def _db_health_check() -> dict:
        return database_health()

    # NF1.5/NF1.9: canonical app shell via cloud_dog_api_kit (correlation, audit,
    # timing, timeout, health + /api/v1/version) instead of a bespoke FastAPI().
    app = create_app(
        title="Code Runner MCP Server — API",
        version="0.1.0",
        description="Sandboxed code generation and execution service.",
        api_prefix="/api/v1",
        enable_audit_logging=True,
        health_checks={"database": _db_health_check},
        # LLM generation + sandboxed execution exceed the 30s default (RULES: LLM needs 300s+).
        timeout_seconds=600.0,
    )

    # NF1.5 / RULES §1.4: canonical authn/authz via cloud_dog_idam
    # AuthContextMiddleware (app-wide) + per-route authorization dependency.
    from cloud_dog_config import get_config as _raw_config
    auth_runtime = build_auth_runtime(
        admin_key=str(_raw_config("api_server.apikey") or "").strip(),
        user_key=str(_raw_config("api_server.user_apikey") or "").strip(),
        readonly_key=str(_raw_config("api_server.readonly_apikey") or "").strip(),
    )
    install_auth_middleware(app, auth_runtime)

    # Health routes — open (no auth)
    app.include_router(health_router)
    # Protected routes — middleware authenticates; authorize_request enforces RBAC
    app.include_router(code_router, dependencies=[Depends(authorize_request)])
    app.include_router(code_versioned_compat_router, dependencies=[Depends(authorize_request)])
    app.include_router(profiles_router, dependencies=[Depends(authorize_request)])
    app.include_router(entities_router, dependencies=[Depends(authorize_request)])
    # W28I-1240: allowlisted programme-service egress (fine-grained egress RBAC inside).
    app.include_router(egress_router, dependencies=[Depends(authorize_request)])
    app.include_router(egress_versioned_router, dependencies=[Depends(authorize_request)])
    app.include_router(audit_router, dependencies=[Depends(authorize_request)])
    app.include_router(mcp_router, dependencies=[Depends(authorize_request)])
    app.include_router(a2a_router, dependencies=[Depends(authorize_request)])
    app.include_router(openai_router, dependencies=[Depends(authorize_request)])

    @app.get("/version", include_in_schema=False)
    async def root_version() -> dict[str, str]:
        return {
            "api_version": "v1",
            "application": "Code Runner MCP Server — API",
            "version": "0.1.0",
            "source_revision": str(_raw_config("service.source_revision") or "unknown"),
        }

    generator, executor, job_coordinator, execution_cache = _create_services()
    set_api_services(generator=generator, executor=executor, job_coordinator=job_coordinator, execution_cache=execution_cache)
    set_mcp_services(generator=generator, executor=executor, job_coordinator=job_coordinator, execution_cache=execution_cache)
    set_openai_services(generator=generator, executor=executor)

    # W28I-1240 CR-EGRESS-*: managed service-egress broker + async AJOBS coordinator.
    # The service-level allowlist is loaded from cloud_dog_config ('egress' section); a
    # missing/disabled section yields default-deny (no reachable services).
    from src.code_runner_server.egress import EgressService
    from src.code_runner_server.egress.jobs import EgressJobCoordinator

    try:
        max_egress_concurrent = int(_raw_config("egress.max_concurrent") or 4)
    except Exception:  # noqa: BLE001
        max_egress_concurrent = 4
    egress_service = EgressService()
    try:
        egress_jobs = EgressJobCoordinator(egress_service, max_concurrent=max_egress_concurrent)
    except Exception:  # noqa: BLE001 — async path optional; sync egress still serves
        egress_jobs = None
    set_egress_services(service=egress_service, job_coordinator=egress_jobs)
    set_mcp_egress_service(egress_service)

    # NF1.1: wire the cloud_dog_db-backed execution-metadata store.
    if db_runtime is not None:
        execution_store = ExecutionStore(db_runtime.session_manager)
        set_execution_store(execution_store)
        # FR2.2: generation-profile CRUD store + execution reference guard (Suite C 409).
        profile_store = GenerationProfileStore(db_runtime.session_manager)
        set_profile_store(profile_store)
        set_execution_store_ref(execution_store)
        # FR2.2 across surfaces: MCP/A2A generation-profile tools use the same store.
        set_mcp_profile_store(profile_store)
        # FR2.1/FR2.3 (Suites A/D): session + template stores + executor for execute-from-template.
        set_entity_services(
            session_store=SessionStore(db_runtime.session_manager),
            template_store=TemplateStore(db_runtime.session_manager),
            execution_store=execution_store,
            executor=executor,
        )

    # W28I-1217: serve the apps/code-runner SPA from ui/dist (mounted last so API
    # routes take precedence; the SPA catch-all only serves unmatched browser routes).
    from src.servers.web.ui_spa import mount_spa
    from cloud_dog_config import get_config as _cfg
    # NF1.6 / RULES §1.4.1: the deploy-time environment selector is resolved via
    # cloud_dog_config (no direct os.environ read). The deployment sets CLOUD_DOG_ENV, which
    # cloud_dog_config picks up because the key is declared in defaults.yaml; it falls through
    # to service.environment then "dev".
    environment = str(_cfg("CLOUD_DOG_ENV") or _cfg("service.environment") or "dev")
    mount_spa(app, environment=environment, app_version="0.1.0")

    return app
