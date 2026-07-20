"""MCP tool definitions and handler for code-runner-mcp-server."""

from __future__ import annotations

from typing import Any

TOOLS = [
    {
        "name": "generate_code",
        "description": "Generate Python or Node.js code from a natural-language description.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "description": {"type": "string", "description": "What the code should do."},
                "language": {"type": "string", "enum": ["python", "node"], "default": "python"},
                "context": {"type": "string", "description": "Optional context: available variables, imports, prior output."},
            },
            "required": ["description"],
        },
    },
    {
        "name": "execute_code",
        "description": "Execute Python or Node.js code in a sandboxed container with resource limits.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "code": {"type": "string", "description": "Code to execute."},
                "language": {"type": "string", "enum": ["python", "node"], "default": "python"},
                "timeout_seconds": {"type": "integer", "default": 30, "maximum": 300},
                "files_in": {"type": "array", "items": {"type": "object"}, "description": "Input files [{path,content}] injected into the CWD (1207)."},
                "extract_paths": {"type": "array", "items": {"type": "string"}, "description": "Output file paths to extract -> files_out (1207)."},
                "params": {"type": "object", "description": "Runtime parameters injected as CODE_RUNNER_PARAM_<KEY> env vars (F7)."},
            },
            "required": ["code"],
        },
    },
    {
        "name": "generate_and_run",
        "description": "Generate code from a description and execute it in a sandbox. Returns both generated code and execution result.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "description": {"type": "string"},
                "language": {"type": "string", "enum": ["python", "node"], "default": "python"},
                "timeout_seconds": {"type": "integer", "default": 60, "maximum": 300},
                "context": {"type": "string"},
            },
            "required": ["description"],
        },
    },
    {
        "name": "get_job_status",
        "description": "Get the status and result of a code execution job.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "job_id": {"type": "string", "description": "The job identifier."},
            },
            "required": ["job_id"],
        },
    },
    {
        "name": "list_generation_profiles",
        "description": "List reusable LLM generation profiles (FR2.2).",
        "inputSchema": {"type": "object", "properties": {}, "required": []},
    },
    {
        "name": "create_generation_profile",
        "description": "Create a generation profile (model/temperature/system-prompt). Requires code.admin.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "name": {"type": "string"},
                "description": {"type": "string", "default": "", "description": "Human-readable description of what this profile is for."},
                "llm_model": {"type": "string", "default": ""},
                "temperature": {"type": "number", "default": 0.2},
                "system_prompt": {"type": "string", "default": ""},
            },
            "required": ["name"],
        },
    },
    {
        "name": "delete_generation_profile",
        "description": "Delete a generation profile by id. Requires code.admin; 409 if referenced.",
        "inputSchema": {
            "type": "object",
            "properties": {"profile_id": {"type": "string"}},
            "required": ["profile_id"],
        },
    },
    # W28I-1240 — allowlisted programme-service egress tools. Same broker + effective
    # allowlist + RBAC as the REST surface (CR-EGRESS-005).
    {
        "name": "execute_service_egress",
        "description": (
            "Perform allowlisted programme-service egress: move/get/manipulate data through a "
            "controlled set of confirmed Cloud-Dog service endpoints, addressed by service_id "
            "(never a URL). Default-deny; requires code:egress:execute. A profile can only "
            "narrow the service-level allowlist."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "profile": {"type": "string", "default": "", "description": "Optional egress profile that narrows the allowlist."},
                "operations": {
                    "type": "array",
                    "description": "Named-service operations to broker.",
                    "items": {
                        "type": "object",
                        "properties": {
                            "service_id": {"type": "string", "description": "Confirmed programme-service id (never a URL)."},
                            "method": {"type": "string", "default": "GET"},
                            "path": {"type": "string", "default": "/", "description": "Service-relative path (never a URL)."},
                            "query": {"type": "object"},
                            "body": {"description": "Optional request body (JSON/text)."},
                            "op": {"type": "string", "default": "read", "description": "read|write|transform (audit label)."},
                        },
                        "required": ["service_id"],
                    },
                },
            },
            "required": ["operations"],
        },
    },
    {
        "name": "get_service_egress_status",
        "description": "Return the caller's effective service-egress allowlist (redacted) and preflight status.",
        "inputSchema": {
            "type": "object",
            "properties": {"profile": {"type": "string", "default": ""}},
            "required": [],
        },
    },
    {
        "name": "get_service_egress_allowlist",
        "description": "Return the full service-level egress allowlist (admin). Requires code:egress:admin.",
        "inputSchema": {"type": "object", "properties": {}, "required": []},
    },
]


_generator: Any = None
_executor: Any = None
_job_coordinator: Any = None
_execution_cache: Any = None
_profile_store: Any = None
_egress_service: Any = None  # W28I-1240


def set_egress_service(service: Any) -> None:
    """Wire the W28I-1240 EgressService for the service-egress MCP tools."""
    global _egress_service
    _egress_service = service


def set_services(
    *,
    generator: Any = None,
    executor: Any = None,
    job_coordinator: Any = None,
    execution_cache: Any = None,
) -> None:
    # Reset-on-None semantics (tests rely on set_services(generator=None) clearing it).
    global _generator, _executor, _job_coordinator, _execution_cache
    _generator = generator
    _executor = executor
    _job_coordinator = job_coordinator
    _execution_cache = execution_cache


def set_profile_store(store: Any) -> None:
    """Wire the FR2.2 generation-profile store independently of set_services."""
    global _profile_store
    _profile_store = store


def _cacheable_execution(arguments: dict) -> bool:
    """Only pure code executions are cacheable; file I/O and runtime params change output."""
    return not (arguments.get("files_in") or arguments.get("extract_paths") or arguments.get("params"))


def _execution_payload(result: Any, *, job_id: str = "", cached: bool = False) -> dict:
    payload = {
        "status": "ok",
        "stdout": result.stdout,
        "stderr": result.stderr,
        "exit_code": result.exit_code,
        "duration_ms": result.duration_ms,
        "files_out": result.files_out,
        "stdout_truncated": getattr(result, "stdout_truncated", False),
        "stdout_storage_ref": getattr(result, "stdout_storage_ref", ""),
        "artifacts": getattr(result, "artifacts", []),
    }
    if job_id:
        payload["job_id"] = job_id
    if cached:
        payload["cached"] = True
    return payload


async def handle_tool_call(name: str, arguments: dict, context: dict | None = None) -> dict:
    """Handle MCP tool/call — dispatches to generation/execution/egress services.

    ``context`` (optional) carries the authenticated caller's identity for RBAC-gated tools:
    ``{permissions:set, subject:str, roles:list, correlation_id:str, client_ip:str}``. The
    MCP and A2A routers build it from ``request.state`` so the service-egress tools enforce
    the SAME effective allowlist + RBAC as the REST surface (CR-EGRESS-005/006).
    """
    if name not in {t["name"] for t in TOOLS}:
        return {"error": f"Unknown tool: {name}"}
    context = context or {}

    language = arguments.get("language", "python")

    if name == "generate_code":
        if _generator is None:
            return {"status": "not_implemented", "message": "Generator not configured."}
        result = await _generator.generate(
            description=arguments["description"],
            language=language,
            context=arguments.get("context", ""),
        )
        return {"status": "ok", "code": result.code, "language": result.language, "explanation": result.explanation}

    if name == "execute_code":
        if _executor is None:
            return {"status": "not_implemented", "message": "Executor not configured."}
        from src.code_runner_server.execution import ExecutionRequest
        exec_req = ExecutionRequest(
            code=arguments["code"],
            language=language,
            timeout_seconds=arguments.get("timeout_seconds", 30),
            files_in=arguments.get("files_in"),
            extract_paths=arguments.get("extract_paths"),
            params=arguments.get("params"),
        )

        cacheable = _cacheable_execution(arguments)

        if _execution_cache is not None and cacheable:
            cached = await _execution_cache.get(exec_req)
            if cached is not None:
                return _execution_payload(cached, cached=True)

        # Execute via job coordinator
        if _job_coordinator is not None:
            job_result = await _job_coordinator.execute_sync(exec_req)
            if job_result.status == "succeeded" and job_result.result:
                r = job_result.result
                if _execution_cache is not None and cacheable:
                    await _execution_cache.put(exec_req, r)
                return _execution_payload(r, job_id=job_result.job_id)
            return {"status": job_result.status, "job_id": job_result.job_id, "error": job_result.error}

        result = await _executor.execute(exec_req)
        if _execution_cache is not None and cacheable:
            await _execution_cache.put(exec_req, result)
        return _execution_payload(result)

    if name == "generate_and_run":
        if _generator is None or _executor is None:
            return {"status": "not_implemented", "message": "Generator and executor required."}
        gen_result = await _generator.generate(
            description=arguments["description"],
            language=language,
            context=arguments.get("context", ""),
        )
        if not gen_result.code:
            return {"status": "generation_failed", "explanation": gen_result.explanation}
        from src.code_runner_server.execution import ExecutionRequest
        exec_req = ExecutionRequest(
            code=gen_result.code,
            language=gen_result.language,
            timeout_seconds=arguments.get("timeout_seconds", 60),
        )

        if _job_coordinator is not None:
            job_result = await _job_coordinator.execute_sync(exec_req)
            if job_result.status == "succeeded" and job_result.result:
                r = job_result.result
                return {
                    "status": "ok",
                    "job_id": job_result.job_id,
                    "generated_code": gen_result.code,
                    "language": gen_result.language,
                    "explanation": gen_result.explanation,
                    "stdout": r.stdout,
                    "stderr": r.stderr,
                    "exit_code": r.exit_code,
                    "duration_ms": r.duration_ms,
                    "files_out": r.files_out,
                }
            return {
                "status": job_result.status,
                "job_id": job_result.job_id,
                "error": job_result.error,
                "generated_code": gen_result.code,
            }

        exec_result = await _executor.execute(exec_req)
        return {
            "status": "ok",
            "generated_code": gen_result.code,
            "language": gen_result.language,
            "explanation": gen_result.explanation,
            "stdout": exec_result.stdout,
            "stderr": exec_result.stderr,
            "exit_code": exec_result.exit_code,
            "duration_ms": exec_result.duration_ms,
            "files_out": exec_result.files_out,
        }

    if name == "get_job_status":
        if _job_coordinator is None:
            return {"status": "not_implemented"}
        return await _job_coordinator.get_status(arguments["job_id"])

    if name == "list_generation_profiles":
        if _profile_store is None:
            return {"status": "not_implemented", "message": "Profile store not configured."}
        profiles = _profile_store.list()
        return {"status": "ok", "profiles": profiles, "count": len(profiles)}

    if name == "create_generation_profile":
        if _profile_store is None:
            return {"status": "not_implemented", "message": "Profile store not configured."}
        from uuid import uuid4
        profile = _profile_store.create(
            id=uuid4().hex,
            name=arguments["name"],
            description=arguments.get("description", ""),
            llm_model=arguments.get("llm_model", ""),
            temperature=float(arguments.get("temperature", 0.2)),
            system_prompt=arguments.get("system_prompt", ""),
        )
        return {"status": "ok", "profile": profile}

    if name == "delete_generation_profile":
        if _profile_store is None:
            return {"status": "not_implemented", "message": "Profile store not configured."}
        deleted = _profile_store.delete(arguments["profile_id"])
        return {"status": "ok" if deleted else "not_found", "deleted": bool(deleted)}

    # -- W28I-1240 service-egress tools -------------------------------------------
    if name in {"execute_service_egress", "get_service_egress_status", "get_service_egress_allowlist"}:
        if _egress_service is None:
            return {"status": "not_implemented", "message": "Service egress not configured."}
        from src.code_runner_server.egress.resolver import PERM_ADMIN, PERM_EXECUTE

        perms = set(context.get("permissions") or set())
        subject = str(context.get("subject", "") or "")
        roles = list(context.get("roles") or [])
        corr = str(context.get("correlation_id", "") or "")
        client_ip = str(context.get("client_ip", "") or "")

        if name == "get_service_egress_status":
            return {"status": "ok", **_egress_service.status(permissions=perms, profile=arguments.get("profile", ""))}

        if name == "get_service_egress_allowlist":
            if PERM_ADMIN not in perms:
                return {"status": "denied", "error": "code:egress:admin required", "reason": "rbac_denied"}
            return {"status": "ok", **_egress_service.admin_allowlist()}

        # execute_service_egress
        if PERM_EXECUTE not in perms:
            return {"status": "denied", "error": "code:egress:execute required", "reason": "rbac_denied"}
        summary = await _egress_service.execute(
            arguments.get("operations", []),
            permissions=perms,
            profile=arguments.get("profile", ""),
            subject=subject,
            roles=roles,
            correlation_id=corr,
            client_ip=client_ip,
        )
        return summary

    return {"error": f"Unhandled tool: {name}"}
