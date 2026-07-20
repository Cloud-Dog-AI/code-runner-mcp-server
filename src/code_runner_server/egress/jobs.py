"""Async AJOBS coordinator for service egress (W28I-1240, CR-EGRESS-009).

Long-running or rate-limited egress batches run as durable ``cloud_dog_jobs`` jobs: queue
state, retry/backoff, timeout, and final failure are all visible and audited. Concurrency is
capped by a ``cloud_dog_jobs`` ``CapacityEnforcer`` resource (``code-egress``) — not a
service-local semaphore. Read-only operations that hit a transient upstream error/timeout
are retried with exponential backoff; write operations are never auto-retried.
"""

from __future__ import annotations

import asyncio
from typing import Any

from cloud_dog_jobs import JobQueue, JobRequest, JobStatus, SQLQueueBackend
from cloud_dog_jobs.broker.capacity import CapacityEnforcer
from cloud_dog_logging import get_logger

logger = get_logger(__name__)

RESOURCE_NAME = "code-egress"
_TRANSIENT = {"upstream_error", "egress_timeout"}
_IDEMPOTENT = {"GET", "HEAD"}


class EgressJobCoordinator:
    """Submits service-egress batches as durable jobs with concurrency cap + retry/backoff."""

    def __init__(
        self,
        egress_service: Any,
        *,
        max_concurrent: int = 4,
        database_url: str = "",
        max_retries: int = 2,
        backoff_seconds: float = 0.5,
    ) -> None:
        self._service = egress_service
        self._max_concurrent = max_concurrent
        self._max_retries = max_retries
        self._backoff = backoff_seconds
        if not database_url:
            import os

            os.makedirs("database", exist_ok=True)
            database_url = "sqlite:///database/egress-jobs.db"
        self._database_url = database_url
        self._backend = SQLQueueBackend(database_url)
        self._queue = JobQueue(self._backend)
        self._capacity = CapacityEnforcer()
        self._capacity.register_resource(RESOURCE_NAME, max_concurrent)
        self._running: set[str] = set()

    @property
    def database_url(self) -> str:
        return self._database_url

    @property
    def max_concurrent(self) -> int:
        return self._max_concurrent

    def capacity_stats(self) -> dict[str, Any]:
        return self._capacity.stats()

    async def submit(
        self,
        operations: list[dict],
        *,
        profile: str = "",
        permissions: set[str] | None = None,
        subject: str = "",
        roles: list[str] | None = None,
        correlation_id: str = "",
        client_ip: str = "",
    ) -> str:
        job_request = JobRequest(
            job_type="service-egress",
            queue_name="code-egress",
            payload={
                "operations": operations,
                "profile": profile,
                # permissions/roles must survive the round-trip as lists.
                "permissions": sorted(permissions or set()),
                "subject": subject,
                "roles": list(roles or []),
                "correlation_id": correlation_id,
                "client_ip": client_ip,
            },
            resources={RESOURCE_NAME: 1},
            user_id=subject or None,
            correlation_id=correlation_id or None,
        )
        job_id = self._queue.submit(job_request)
        logger.info("Egress job submitted", job_id=job_id, job_type="service-egress")
        asyncio.create_task(self._process_job(job_id))
        return job_id

    async def get_status(self, job_id: str) -> dict[str, Any]:
        job = self._queue.get(job_id)
        if job is None:
            return {"job_id": job_id, "status": "not_found"}
        out: dict[str, Any] = {
            "job_id": job_id,
            "status": job.status.value,
            "created_at": job.created_at.isoformat() if job.created_at else None,
        }
        if job.status == JobStatus.SUCCEEDED and job.result_ref:
            out["result"] = job.result_ref
        if job.status in (JobStatus.FAILED, JobStatus.TIMEOUT) and job.result_ref:
            out["error"] = job.result_ref.get("error", "Unknown error")
            out["result"] = job.result_ref
        return out

    async def cancel(self, job_id: str) -> bool:
        return self._queue.cancel(job_id)

    async def _process_job(self, job_id: str) -> None:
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
                return
        self._running.add(job_id)
        self._backend.update_status(job_id, JobStatus.RUNNING)
        try:
            payload = job.payload
            ops = list(payload.get("operations", []))
            summary = await self._service.execute(
                ops,
                permissions=set(payload.get("permissions", [])),
                profile=payload.get("profile", ""),
                subject=payload.get("subject", ""),
                roles=payload.get("roles", []),
                correlation_id=payload.get("correlation_id", ""),
                client_ip=payload.get("client_ip", ""),
                job_id=job_id,
            )
            summary = await self._retry_transient(ops, summary, payload, job_id)
            self._backend.store_result(job_id, summary)
            self._backend.update_status(job_id, JobStatus.SUCCEEDED)
            logger.info(
                "Egress job done", job_id=job_id,
                allowed=summary.get("allowed_count"), denied=summary.get("denied_count"),
            )
        except Exception as exc:  # noqa: BLE001 — fail closed with a visible error
            self._backend.store_result(job_id, {"error": str(exc)})
            self._backend.update_status(job_id, JobStatus.FAILED)
            logger.error("Egress job failed", job_id=job_id, error=str(exc))
        finally:
            self._running.discard(job_id)
            self._capacity.release(resources)

    async def _retry_transient(
        self, ops: list[dict], summary: dict, payload: dict, job_id: str
    ) -> dict:
        """Retry only idempotent operations that hit a transient upstream failure."""
        results = summary.get("results", [])
        for attempt in range(self._max_retries):
            failed = [
                i
                for i, r in enumerate(results)
                if r.get("reason") in _TRANSIENT
                and str(ops[i].get("method", "GET")).upper() in _IDEMPOTENT
            ]
            if not failed:
                break
            await asyncio.sleep(self._backoff * (2 ** attempt))
            retry_summary = await self._service.execute(
                [ops[i] for i in failed],
                permissions=set(payload.get("permissions", [])),
                profile=payload.get("profile", ""),
                subject=payload.get("subject", ""),
                roles=payload.get("roles", []),
                correlation_id=payload.get("correlation_id", ""),
                client_ip=payload.get("client_ip", ""),
                job_id=job_id,
            )
            for j, i in enumerate(failed):
                results[i] = retry_summary["results"][j]
        allowed = sum(1 for r in results if r.get("allowed"))
        summary["results"] = results
        summary["allowed_count"] = allowed
        summary["denied_count"] = len(results) - allowed
        summary["retried"] = True
        return summary
