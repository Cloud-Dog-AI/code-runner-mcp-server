"""Sandbox provider protocol and result types (scaffold)."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Protocol, runtime_checkable


class SandboxSecurityError(Exception):
    """Raised when a sandbox security boundary is violated."""
    pass


@dataclass(frozen=True)
class SandboxConfig:
    language: str = "python"
    cpu_limit: int = 1
    memory_limit: str = "512m"
    timeout_seconds: int = 30
    network_access: bool = False
    api_allowlist: tuple[str, ...] = ()
    max_output_bytes: int = 1048576
    # F3: hard disk quota — the sandbox workdir is a size-bounded tmpfs.
    disk_limit: str = "64m"


@dataclass
class ExecutionResult:
    stdout: str = ""
    stderr: str = ""
    exit_code: int = 0
    duration_ms: int = 0
    files_out: list[dict] = field(default_factory=list)
    # F6: when stdout exceeds max_output_bytes it is streamed to shared storage
    # instead of being RAM-buffered; this carries the storage reference + flag.
    stdout_truncated: bool = False
    stdout_storage_ref: str = ""
    # F8: extracted binary artefacts written to shared storage, returned as refs/URLs.
    artifacts: list[dict] = field(default_factory=list)
    # CR-DEF-003: set when the PS-99 output leakage scan redacted a credential from
    # stdout/stderr/files_out before return/persistence. secret_findings is the count.
    secrets_redacted: bool = False
    secret_findings: int = 0


@runtime_checkable
class SandboxProvider(Protocol):
    async def create(self, config: SandboxConfig) -> Sandbox: ...
    async def destroy(self, sandbox_id: str) -> None: ...
    async def list_active(self) -> list[dict]: ...


@runtime_checkable
class Sandbox(Protocol):
    sandbox_id: str

    async def execute(self, code: str, language: str, timeout: float) -> ExecutionResult: ...
    async def inject_file(self, path: str, content: bytes) -> None: ...
    async def extract_file(self, path: str) -> bytes: ...
    async def cleanup(self) -> None: ...
