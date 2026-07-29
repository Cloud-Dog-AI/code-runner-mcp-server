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
from src.code_runner_server.sandbox.local_docker import LocalDockerSandboxProvider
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
from src.config.loader import get_platform_logging_config, load_runtime_config


def _create_services() -> tuple:
    """Create generator, executor, job coordinator, and cache from config."""
    runtime = load_runtime_config()
    generation = runtime.generation
    sandbox = runtime.sandbox
    jobs = runtime.jobs
    cache = runtime.cache
    llm = runtime.llm

    llm_base_url = llm.base_url.strip()
    llm_model = llm.model.strip()
    llm_provider = llm.provider.strip()
    llm_fallback = llm.fallback_base_url.strip()
    llm_api_key = llm.api_key.strip()
    llm_allow_fake = llm.allow_fake_generator
    llm_temperature = generation.temperature
    llm_timeout = llm.timeout_seconds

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
    hardening_policy = policy_from_config(sandbox.model_dump())
    provider = LocalDockerSandboxProvider(
        docker_host=sandbox.docker_host,
        python_image=sandbox.python_image,
        node_image=sandbox.node_image,
        whisper_model_host_path=sandbox.whisper_model_host_path,
        policy=hardening_policy,
    )
    executor = ExecutionOrchestrator(
        provider=provider,
        redact_output=hardening_policy.output_secret_scan,
        redact_internal_hosts=hardening_policy.redact_internal_hosts,
    )

    max_concurrent = sandbox.max_concurrent
    jobs_db = jobs.database_url
    jobs_payload_max_bytes = jobs.payload_max_bytes
    job_coordinator = ExecutionJobCoordinator(
        executor,
        max_concurrent=max_concurrent,
        payload_max_bytes=jobs_payload_max_bytes,
        database_url=jobs_db,
    )

    execution_cache = ExecutionCache(
        ttl=cache.ttl_seconds,
        enabled=cache.enabled,
        backend=cache.backend,
    )

    return generator, executor, job_coordinator, execution_cache


def create_api_app() -> FastAPI:
    runtime = load_runtime_config()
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
        version=runtime.service.version,
        description="Sandboxed code generation and execution service.",
        api_prefix="/api/v1",
        enable_audit_logging=True,
        health_checks={"database": _db_health_check},
        # LLM generation + sandboxed execution exceed the 30s default (RULES: LLM needs 300s+).
        timeout_seconds=600.0,
    )

    # NF1.5 / RULES §1.4: canonical authn/authz via cloud_dog_idam
    # AuthContextMiddleware (app-wide) + per-route authorization dependency.
    auth_runtime = build_auth_runtime(
        admin_key=runtime.api_server.apikey,
        user_key=runtime.api_server.user_apikey,
        readonly_key=runtime.api_server.readonly_apikey,
        restricted_key=runtime.api_server.restricted_apikey,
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
            "version": runtime.service.version,
            "source_revision": runtime.service.source_revision,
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

    egress_service = EgressService()
    try:
        egress_jobs = EgressJobCoordinator(
            egress_service,
            max_concurrent=runtime.egress.max_concurrent,
        )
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
    mount_spa(app, environment=runtime.environment, app_version=runtime.service.version)

    return app
