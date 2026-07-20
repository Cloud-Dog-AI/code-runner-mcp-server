"""Code generation and execution API routes."""

from typing import Any, Optional

from fastapi import APIRouter, Request
from pydantic import BaseModel, Field

router = APIRouter(prefix="/api", tags=["code"])
versioned_compat_router = APIRouter(prefix="/api/v1/api", tags=["code"])


class GenerateRequest(BaseModel):
    description: str
    language: str = Field(default="python", pattern="^(python|node)$")
    context: Optional[str] = None


class ExecuteRequest(BaseModel):
    code: str
    language: str = Field(default="python", pattern="^(python|node)$")
    timeout_seconds: int = Field(default=30, ge=1, le=300)
    # 1207 file I/O: inject input files into the sandbox CWD before the code runs, and
    # extract named output files afterwards (returned in `files_out`).
    files_in: Optional[list[dict[str, str]]] = None
    extract_paths: Optional[list[str]] = None
    # F7 runtime parameters: injected into the sandbox process as CODE_RUNNER_PARAM_<KEY>
    # env vars (read via os.environ at run time) — NOT template text substitution.
    params: Optional[dict[str, str]] = None


class GenerateAndRunRequest(BaseModel):
    description: str
    language: str = Field(default="python", pattern="^(python|node)$")
    timeout_seconds: int = Field(default=60, ge=1, le=300)
    context: Optional[str] = None


_generator: Any = None
_executor: Any = None
_job_coordinator: Any = None
_execution_cache: Any = None
_execution_store: Any = None


def set_services(
    *,
    generator: Any = None,
    executor: Any = None,
    job_coordinator: Any = None,
    execution_cache: Any = None,
) -> None:
    global _generator, _executor, _job_coordinator, _execution_cache
    _generator = generator
    _executor = executor
    _job_coordinator = job_coordinator
    _execution_cache = execution_cache


def set_execution_store(store: Any) -> None:
    """Wire the cloud_dog_db-backed ExecutionStore (NF1.1 execution metadata)."""
    global _execution_store
    _execution_store = store


def _record_execution(
    http_request: Request | None,
    *,
    language: str,
    status: str,
    exit_code: int = 0,
    duration_ms: int = 0,
    job_id: str = "",
) -> None:
    """Best-effort durable execution record. Never fails the request."""
    if _execution_store is None:
        return
    try:
        state = getattr(http_request, "state", None)
        owner = str(getattr(state, "user_id", "") or "") if state is not None else ""
        request_id = str(getattr(state, "correlation_id", "") or "") if state is not None else ""
        _execution_store.record(
            request_id=request_id,
            job_id=job_id,
            owner_user_id=owner,
            language=language,
            status=status,
            exit_code=int(exit_code),
            duration_ms=int(duration_ms),
        )
    except Exception:  # noqa: BLE001 — persistence is best-effort
        pass


@router.post("/generate")
async def generate_code(request: GenerateRequest):
    if _generator is None:
        return {"status": "not_implemented", "message": "Generator not configured."}
    result = await _generator.generate(
        description=request.description,
        language=request.language,
        context=request.context or "",
    )
    return {
        "status": "ok",
        "code": result.code,
        "language": result.language,
        "explanation": result.explanation,
    }


@router.post("/execute")
async def execute_code(request: ExecuteRequest, http_request: Request):
    if _executor is None:
        return {"status": "not_implemented", "message": "Executor not configured."}
    from src.code_runner_server.execution import ExecutionRequest
    exec_req = ExecutionRequest(
        code=request.code,
        language=request.language,
        timeout_seconds=request.timeout_seconds,
        files_in=request.files_in,
        extract_paths=request.extract_paths,
        params=request.params,
    )

    # Check cache first — but never serve a cached result for a file-I/O or parameterised
    # request, whose output depends on the injected files / runtime params (1207 / F7).
    _has_files = bool(request.files_in) or bool(request.extract_paths) or bool(request.params)
    if _execution_cache is not None and not _has_files:
        cached = await _execution_cache.get(exec_req)
        if cached is not None:
            return {
                "status": "ok",
                "stdout": cached.stdout,
                "stderr": cached.stderr,
                "exit_code": cached.exit_code,
                "duration_ms": cached.duration_ms,
                "files_out": cached.files_out,
                "cached": True,
            }

    # Execute via job coordinator if available, else direct
    if _job_coordinator is not None:
        job_result = await _job_coordinator.execute_sync(exec_req)
        if job_result.status == "succeeded" and job_result.result:
            r = job_result.result
            if _execution_cache is not None and not _has_files:
                await _execution_cache.put(exec_req, r)
            _record_execution(
                http_request, language=request.language, status="ok",
                exit_code=r.exit_code, duration_ms=r.duration_ms, job_id=job_result.job_id,
            )
            return {
                "status": "ok",
                "job_id": job_result.job_id,
                "stdout": r.stdout,
                "stderr": r.stderr,
                "exit_code": r.exit_code,
                "duration_ms": r.duration_ms,
                "files_out": r.files_out,
                # CR-DEF-003: PS-99 output leakage redaction signal.
                "secrets_redacted": getattr(r, "secrets_redacted", False),
                "secret_findings": getattr(r, "secret_findings", 0),
            }
        return {
            "status": job_result.status,
            "job_id": job_result.job_id,
            "error": job_result.error,
        }

    result = await _executor.execute(exec_req)
    if _execution_cache is not None and not _has_files:
        await _execution_cache.put(exec_req, result)
    _record_execution(
        http_request, language=request.language, status="ok",
        exit_code=result.exit_code, duration_ms=result.duration_ms,
    )
    return {
        "status": "ok",
        "stdout": result.stdout,
        "stderr": result.stderr,
        "exit_code": result.exit_code,
        "duration_ms": result.duration_ms,
        "files_out": result.files_out,
        # F6/F8: overflow stdout + extracted artefacts in shared storage.
        "stdout_truncated": getattr(result, "stdout_truncated", False),
        "stdout_storage_ref": getattr(result, "stdout_storage_ref", ""),
        "artifacts": getattr(result, "artifacts", []),
        # CR-DEF-003: PS-99 output leakage redaction signal.
        "secrets_redacted": getattr(result, "secrets_redacted", False),
        "secret_findings": getattr(result, "secret_findings", 0),
    }


@versioned_compat_router.post("/execute")
async def execute_code_v1_api_alias(request: ExecuteRequest, http_request: Request):
    """Compatibility alias for the platform `/api/v1` prefixed REST path."""
    return await execute_code(request, http_request)


@router.post("/executions/{sandbox_id}/cancel")
async def cancel_execution(sandbox_id: str):
    """F10: cancel an in-flight execution by its sandbox_id (killed within ~5s)."""
    if _executor is None:
        return {"status": "not_implemented", "message": "Executor not configured."}
    cancelled = await _executor.cancel(sandbox_id)
    return {"status": "ok" if cancelled else "not_found", "sandbox_id": sandbox_id, "cancelled": cancelled}


@router.post("/generate-and-run")
async def generate_and_run(request: GenerateAndRunRequest):
    if _generator is None or _executor is None:
        return {
            "status": "not_implemented",
            "message": "Generate-and-run requires both generator and executor.",
        }
    gen_result = await _generator.generate(
        description=request.description,
        language=request.language,
        context=request.context or "",
    )
    if not gen_result.code:
        return {
            "status": "generation_failed",
            "explanation": gen_result.explanation,
        }
    from src.code_runner_server.execution import ExecutionRequest
    exec_req = ExecutionRequest(
        code=gen_result.code,
        language=gen_result.language,
        timeout_seconds=request.timeout_seconds,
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


@router.get("/jobs/{job_id}")
async def get_job_status(job_id: str):
    if _job_coordinator is None:
        return {"status": "not_implemented"}
    return await _job_coordinator.get_status(job_id)


@router.post("/jobs/{job_id}/cancel")
async def cancel_job(job_id: str):
    if _job_coordinator is None:
        return {"status": "not_implemented"}
    cancelled = await _job_coordinator.cancel(job_id)
    return {"job_id": job_id, "cancelled": cancelled}


async def jobs_health():
    """Return the configured cloud_dog_jobs backend and queue health."""
    if _job_coordinator is None:
        return {"status": "error", "healthy": False, "queue_status": {}}
    healthy = bool(_job_coordinator.health())
    return {
        "status": "ok" if healthy else "error",
        "healthy": healthy,
        "queue_status": _job_coordinator.queue_status(),
        "active": _job_coordinator.active_count,
        "capacity": _job_coordinator.max_concurrent,
    }


@router.get("/cache/stats")
async def cache_stats():
    if _execution_cache is None:
        return {"enabled": False}
    return await _execution_cache.stats()
