"""Execution orchestrator — coordinates sandbox lifecycle and code execution."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from ..sandbox.provider import ExecutionResult, SandboxConfig, SandboxSecurityError
from ..security import pre_exec_gate
from ..security.output_scan import redact_output_channels


@dataclass(frozen=True)
class ExecutionRequest:
    code: str
    language: str = "python"
    timeout_seconds: int = 30
    cpu_limit: int = 1
    memory_limit: str = "512m"
    network_access: bool = False
    api_allowlist: tuple[str, ...] = ()
    files_in: list[dict[str, str]] | None = None
    # 1207: named output files to extract from the sandbox CWD after the run (-> files_out).
    extract_paths: list[str] | None = None
    # F7: runtime parameters injected into the sandbox process as CODE_RUNNER_PARAM_<KEY>.
    params: dict[str, str] | None = None
    # F10: caller may pre-supply a sandbox_id so it can cancel the run mid-flight.
    sandbox_id: str = ""


class ExecutionOrchestrator:
    """Coordinates sandbox creation, code execution, and cleanup."""

    def __init__(
        self,
        *,
        provider: Any,
        redact_output: bool = True,
        redact_internal_hosts: bool = False,
    ) -> None:
        self.provider = provider
        # CR-DEF-003 defence-in-depth: a provider-agnostic redaction net on the RETURN
        # path (the local/remote providers already redact before storage; this catches
        # any future provider that does not). Idempotent — re-scan finds nothing new.
        self.redact_output = redact_output
        self.redact_internal_hosts = redact_internal_hosts

    async def execute(self, request: ExecutionRequest) -> ExecutionResult:
        # CR-DEF-006: minimal pre-execution static gate BEFORE any sandbox is created.
        policy = getattr(self.provider, "policy", None)
        if policy is not None:
            gate = pre_exec_gate.evaluate(request.code, request.language, policy=policy)
            if not gate.allowed:
                raise SandboxSecurityError(f"Pre-execution gate denied: {gate.reason}")

        config = SandboxConfig(
            language=request.language,
            cpu_limit=request.cpu_limit,
            memory_limit=request.memory_limit,
            timeout_seconds=request.timeout_seconds,
            network_access=request.network_access,
            api_allowlist=request.api_allowlist,
        )
        sandbox = await self.provider.create(config, request.sandbox_id) \
            if request.sandbox_id else await self.provider.create(config)
        try:
            # 1207: files are injected inside execute() (after container create, before start)
            # so they exist when the code runs.
            result = await sandbox.execute(
                request.code,
                request.language,
                float(request.timeout_seconds),
                files=request.files_in or None,
                extract_paths=request.extract_paths or None,
                params=request.params or None,
            )
            if self.redact_output:
                so, se, files, extra = redact_output_channels(
                    result.stdout, result.stderr, result.files_out,
                    redact_internal=self.redact_internal_hosts,
                )
                result.stdout, result.stderr, result.files_out = so, se, files
                result.secret_findings += extra
                result.secrets_redacted = result.secret_findings > 0
            return result
        except SandboxSecurityError:
            raise
        finally:
            await sandbox.cleanup()

    async def cancel(self, sandbox_id: str) -> bool:
        """F10: cancel an in-flight execution by sandbox_id (kill within SLA)."""
        canceller = getattr(self.provider, "cancel", None)
        if canceller is None:
            return False
        return await canceller(sandbox_id)
