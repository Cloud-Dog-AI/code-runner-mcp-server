"""Execution result caching using cloud_dog_cache with durable SQLite backend."""

from __future__ import annotations

from typing import Any

from cloud_dog_cache.keys import cache_key, hash_text
from cloud_dog_cache.manager import CacheManager
from cloud_dog_cache.models import CacheConfig
from cloud_dog_logging import get_logger

from .execution import ExecutionRequest
from .sandbox.provider import ExecutionResult

logger = get_logger(__name__)

_SECRET_PATTERNS = ("password", "secret", "token", "api_key", "credential", "bearer")

DEFAULT_TTL = 3600


class ExecutionCache:
    """Cache execution results by content hash with durable SQLite backend.

    Skips secret-bearing inputs and outputs.
    """

    def __init__(
        self,
        *,
        ttl: int = DEFAULT_TTL,
        enabled: bool = True,
        backend: str = "sqlite",
    ) -> None:
        self._ttl = ttl
        self._enabled = enabled
        self._manager: CacheManager | None = None
        if enabled:
            config = CacheConfig(enabled=True, backend=backend, ttl_seconds=ttl)
            self._manager = CacheManager(config)

    @property
    def enabled(self) -> bool:
        return self._enabled and self._manager is not None

    async def get(self, request: ExecutionRequest) -> ExecutionResult | None:
        if not self.enabled:
            return None
        if _contains_secrets(request.code):
            logger.debug("Cache skip: secret-bearing code")
            return None
        key = _make_cache_key(request)
        cached = await self._manager.get(key)
        if cached is None:
            logger.debug("Cache miss", cache_key=key[:16])
            return None
        logger.info("Cache hit", cache_key=key[:16])
        return _dict_to_result(cached)

    async def put(self, request: ExecutionRequest, result: ExecutionResult) -> None:
        if not self.enabled:
            return
        if _contains_secrets(request.code):
            return
        if _contains_secrets(result.stdout) or _contains_secrets(result.stderr):
            logger.debug("Cache skip: secret-bearing output")
            return
        key = _make_cache_key(request)
        value = _result_to_dict(result)
        await self._manager.set(key, value, ttl=self._ttl)
        logger.debug("Cache set", cache_key=key[:16])

    async def stats(self) -> dict[str, Any]:
        if not self.enabled or self._manager is None:
            return {"enabled": False}
        s = await self._manager.stats()
        return {"enabled": True, **s.to_dict()}


def _make_cache_key(request: ExecutionRequest) -> str:
    return cache_key(
        "code_execution",
        params={
            "code_hash": hash_text(request.code),
            "language": request.language,
            "timeout": request.timeout_seconds,
            "cpu": request.cpu_limit,
            "memory": request.memory_limit,
            "network": request.network_access,
            "allowlist": ",".join(sorted(request.api_allowlist)),
        },
    )


def _contains_secrets(text: str) -> bool:
    lower = text.lower()
    return any(p in lower for p in _SECRET_PATTERNS)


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
