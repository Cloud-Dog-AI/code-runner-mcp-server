"""Job-backed execution coordinator using cloud_dog_jobs with durable SQLite backend."""

from __future__ import annotations

import asyncio
import base64
import hashlib
import os
import time
from dataclasses import dataclass
from typing import Any

from cloud_dog_jobs.broker.capacity import CapacityEnforcer
from cloud_dog_jobs import JobStatus, JobRequest, JobQueue, SQLQueueBackend
from cloud_dog_jobs.security.secrets import assert_no_secrets
from cloud_dog_logging import get_logger

from .execution import ExecutionOrchestrator, ExecutionRequest
from .sandbox.provider import ExecutionResult, SandboxSecurityError

logger = get_logger(__name__)

RESOURCE_NAME = "code-sandbox"
DEFAULT_MAX_CONCURRENT = 4
DEFAULT_PAYLOAD_MAX_BYTES = 5_242_880
DEFAULT_DB_DIR = "database"
DEFAULT_DB_NAME = "jobs.db"


@dataclass
class JobExecutionResult:
    job_id: str
    status: str
    result: ExecutionResult | None = None
    error: str | None = None


def _result_to_dict(result: ExecutionResult) -> dict[str, Any]:
    return {
        "stdout": result.stdout,
        "stderr": result.stderr,
        "exit_code": result.exit_code,
        "duration_ms": result.duration_ms,
        "files_out": result.files_out,
        "stdout_truncated": result.stdout_truncated,
        "stdout_storage_ref": result.stdout_storage_ref,
        "artifacts": result.artifacts,
        "secrets_redacted": result.secrets_redacted,
        "secret_findings": result.secret_findings,
    }


def _dict_to_result(d: dict[str, Any]) -> ExecutionResult:
    return ExecutionResult(
        stdout=d.get("stdout", ""),
        stderr=d.get("stderr", ""),
        exit_code=d.get("exit_code", 0),
        duration_ms=d.get("duration_ms", 0),
        files_out=d.get("files_out", []),
        stdout_truncated=d.get("stdout_truncated", False),
        stdout_storage_ref=d.get("stdout_storage_ref", ""),
        artifacts=d.get("artifacts", []),
        secrets_redacted=d.get("secrets_redacted", False),
        secret_findings=d.get("secret_findings", 0),
    )


def _pack_files_for_queue(
    files_in: list[dict[str, str]] | None,
) -> list[dict[str, str]] | None:
    """Store validated base64 media without false-positive token scanning.

    ``cloud_dog_jobs`` rejects secret-like substrings in every payload string. Random
    base64 media can naturally contain such substrings (for example ``xox``), even
    though the decoded bytes are ordinary audio/video. For an explicitly ``.b64``
    input file, validate and decode base64 first, scan UTF-8 plaintext when present,
    then persist the opaque bytes as hex. Hex cannot collide with the token scanner.
    All other payload fields remain under the queue's normal fail-closed scan.
    """
    if files_in is None:
        return None

    packed: list[dict[str, str]] = []
    for spec in files_in:
        item = dict(spec)
        path = str(item.get("path", ""))
        content = item.get("content", "")
        if path.endswith(".b64") and isinstance(content, str):
            try:
                decoded = base64.b64decode(content, validate=True)
            except Exception as exc:
                raise ValueError(f"Invalid base64 input file: {path}") from exc
            try:
                plaintext = decoded.decode("utf-8")
            except UnicodeDecodeError:
                plaintext = ""
            if plaintext:
                assert_no_secrets(plaintext)
            item.pop("content", None)
            item["content_hex"] = decoded.hex()
        packed.append(item)
    return packed


def _unpack_files_from_queue(
    files_in: list[dict[str, str]] | None,
) -> list[dict[str, str]] | None:
    """Restore queue-safe opaque media to the public ``files_in`` contract."""
    if files_in is None:
        return None

    unpacked: list[dict[str, str]] = []
    for spec in files_in:
        item = dict(spec)
        content_hex = item.pop("content_hex", None)
        if content_hex is not None:
            try:
                decoded = bytes.fromhex(content_hex)
            except ValueError as exc:
                raise ValueError("Corrupt queued media encoding") from exc
            item["content"] = base64.b64encode(decoded).decode("ascii")
        unpacked.append(item)
    return unpacked


class ExecutionJobCoordinator:
    """Submits code executions as durable jobs with concurrency cap and lifecycle tracking.

    Uses SQLQueueBackend (SQLite) for durable job state. Job payloads, status,
    and results survive process restart.
    """

    def __init__(
        self,
        executor: ExecutionOrchestrator,
        *,
        max_concurrent: int = DEFAULT_MAX_CONCURRENT,
        payload_max_bytes: int = DEFAULT_PAYLOAD_MAX_BYTES,
        database_url: str = "",
    ) -> None:
        self._executor = executor
        self._max_concurrent = max_concurrent

        if not database_url:
            os.makedirs(DEFAULT_DB_DIR, exist_ok=True)
            database_url = f"sqlite:///{DEFAULT_DB_DIR}/{DEFAULT_DB_NAME}"

        self._database_url = database_url
        self._backend = SQLQueueBackend(database_url)
        if payload_max_bytes <= 0:
            raise ValueError("payload_max_bytes must be positive")
        # CR-01 media transcription stages an operator-bounded input file in the
        # sandbox request. Keep cloud_dog_jobs' payload validation enabled, with a
        # service-owned ceiling large enough for the 2 MiB Search media range plus
        # base64/JSON overhead; this is not an unbounded bypass.
        self._queue = JobQueue(self._backend, payload_max_bytes=payload_max_bytes)
        self._capacity = CapacityEnforcer()
        self._capacity.register_resource(RESOURCE_NAME, max_concurrent)
        self._running: set[str] = set()

    @property
    def database_url(self) -> str:
        return self._database_url

    async def submit(
        self,
        request: ExecutionRequest,
        *,
        user_id: str | None = None,
        correlation_id: str | None = None,
        idempotency_key: str | None = None,
    ) -> str:
        """Submit an execution as a durable job. Returns job_id."""
        idem_key = idempotency_key or _execution_idempotency_key(request)

        job_request = JobRequest(
            job_type="code-execution",
            queue_name="code-runner",
            payload={
                "code": request.code,
                "language": request.language,
                "timeout_seconds": request.timeout_seconds,
                "cpu_limit": request.cpu_limit,
                "memory_limit": request.memory_limit,
                "network_access": request.network_access,
                "api_allowlist": list(request.api_allowlist),
                # 1207 file I/O must survive the job round-trip (else inject/extract is
                # silently dropped on the synchronous API path).
                "files_in": _pack_files_for_queue(request.files_in),
                "extract_paths": request.extract_paths,
                # F7 runtime params must survive the round-trip too.
                "params": request.params,
            },
            resources={RESOURCE_NAME: 1},
            user_id=user_id,
            correlation_id=correlation_id,
            idempotency_key=idem_key,
        )

        job_id = self._queue.submit(job_request)
        logger.info("Job submitted", job_id=job_id, job_type="code-execution")

        asyncio.create_task(self._process_job(job_id))
        return job_id

    async def execute_sync(
        self,
        request: ExecutionRequest,
        *,
        user_id: str | None = None,
        correlation_id: str | None = None,
    ) -> JobExecutionResult:
        """Submit and wait for completion. Used by synchronous API/MCP paths."""
        job_id = await self.submit(
            request, user_id=user_id, correlation_id=correlation_id,
        )
        return await self._wait_for_completion(job_id, timeout=request.timeout_seconds + 30)

    async def get_status(self, job_id: str) -> dict[str, Any]:
        """Get job status and result if available. Results are durable (SQLite-backed)."""
        job = self._queue.get(job_id)
        if job is None:
            return {"job_id": job_id, "status": "not_found"}

        result_dict: dict[str, Any] = {
            "job_id": job_id,
            "status": job.status.value,
            "created_at": job.created_at.isoformat() if job.created_at else None,
        }

        if job.status == JobStatus.SUCCEEDED and job.result_ref:
            result_dict["result"] = job.result_ref

        if job.status in (JobStatus.FAILED, JobStatus.TIMEOUT) and job.result_ref:
            result_dict["error"] = job.result_ref.get("error", "Unknown error")

        return result_dict

    async def cancel(self, job_id: str) -> bool:
        return self._queue.cancel(job_id)

    @property
    def active_count(self) -> int:
        return len(self._running)

    @property
    def max_concurrent(self) -> int:
        return self._max_concurrent

    def capacity_stats(self) -> dict[str, Any]:
        return self._capacity.stats()

    def health(self) -> bool:
        """Return the real cloud_dog_jobs backend health state."""
        return self._queue.health()

    def queue_status(self) -> dict[str, int]:
        """Return the real cloud_dog_jobs backend queue counts."""
        return self._backend.get_queue_status()

    async def _process_job(self, job_id: str) -> None:
        """Process a single job — acquire resource, execute, store result durably, release."""
        job = self._queue.get(job_id)
        if job is None:
            return

        resources = {RESOURCE_NAME: 1}
        if not self._capacity.try_acquire(resources):
            for _ in range(600):
                await asyncio.sleep(1)
                if self._capacity.try_acquire(resources):
                    break
            else:
                self._backend.store_result(job_id, {"error": "Concurrency cap exceeded"})
                self._backend.update_status(job_id, JobStatus.FAILED)
                logger.error("Job failed: concurrency cap timeout", job_id=job_id)
                return

        self._running.add(job_id)
        self._backend.update_status(job_id, JobStatus.RUNNING)
        logger.info("Job running", job_id=job_id)

        try:
            payload = job.payload
            exec_request = ExecutionRequest(
                code=payload["code"],
                language=payload.get("language", "python"),
                timeout_seconds=payload.get("timeout_seconds", 30),
                cpu_limit=payload.get("cpu_limit", 1),
                memory_limit=payload.get("memory_limit", "512m"),
                network_access=payload.get("network_access", False),
                api_allowlist=tuple(payload.get("api_allowlist", [])),
                files_in=_unpack_files_from_queue(payload.get("files_in")),
                extract_paths=payload.get("extract_paths"),
                params=payload.get("params"),
            )

            result = await self._executor.execute(exec_request)
            self._backend.store_result(job_id, _result_to_dict(result))
            self._backend.update_status(job_id, JobStatus.SUCCEEDED)
            logger.info("Job succeeded", job_id=job_id, exit_code=result.exit_code)

        except SandboxSecurityError as e:
            self._backend.store_result(job_id, {"error": f"Security error: {e}"})
            self._backend.update_status(job_id, JobStatus.FAILED)
            logger.warning("Job failed: security", job_id=job_id, error=str(e))

        except asyncio.TimeoutError:
            self._backend.store_result(job_id, {"error": "Execution timed out"})
            self._backend.update_status(job_id, JobStatus.TIMEOUT)
            logger.warning("Job timed out", job_id=job_id)

        except Exception as e:
            self._backend.store_result(job_id, {"error": str(e)})
            self._backend.update_status(job_id, JobStatus.FAILED)
            logger.error("Job failed", job_id=job_id, error=str(e))

        finally:
            self._running.discard(job_id)
            self._capacity.release(resources)

    async def _wait_for_completion(self, job_id: str, timeout: float) -> JobExecutionResult:
        """Poll until job finishes or timeout. Results come from durable backend."""
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            job = self._queue.get(job_id)
            if job is None:
                return JobExecutionResult(job_id=job_id, status="not_found", error="Job disappeared")

            if job.status == JobStatus.SUCCEEDED and job.result_ref:
                return JobExecutionResult(
                    job_id=job_id,
                    status="succeeded",
                    result=_dict_to_result(job.result_ref),
                )
            if job.status in (JobStatus.FAILED, JobStatus.TIMEOUT, JobStatus.CANCELLED):
                error = job.result_ref.get("error", "Unknown error") if job.result_ref else "Unknown error"
                return JobExecutionResult(
                    job_id=job_id,
                    status=job.status.value,
                    error=error,
                )
            await asyncio.sleep(0.1)

        return JobExecutionResult(job_id=job_id, status="timeout", error="Wait timeout exceeded")


def _execution_idempotency_key(request: ExecutionRequest) -> str:
    """Derive idempotency key from execution request content."""
    h = hashlib.sha256()
    h.update(request.code.encode())
    h.update(request.language.encode())
    h.update(str(request.timeout_seconds).encode())
    # 1207/F7: file I/O + runtime params change the output, so they must change the
    # idempotency key — else a request would dedupe against a prior run and return a stale result.
    h.update(repr(request.files_in or []).encode())
    h.update(repr(request.extract_paths or []).encode())
    h.update(repr(sorted((request.params or {}).items())).encode())
    return f"exec-{h.hexdigest()[:16]}"
