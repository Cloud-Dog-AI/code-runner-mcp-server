"""LocalDockerSandbox — per-run isolated container via Docker Engine API."""

from __future__ import annotations

import asyncio
import os
import secrets
import time
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

from ..security.output_scan import scan_and_redact
from ..security.provenance import verify_image_provenance
from .hardening import (
    HardeningPolicy,
    egress_proxy_env,
    security_host_config,
)
from .provider import ExecutionResult, SandboxConfig, SandboxSecurityError

if TYPE_CHECKING:
    import httpx

_SANDBOX_WORKDIR = "/sandbox"

# Hardened sandbox runtime images (non-root sandbox:1000, /sandbox workdir). Built from
# sandbox-runtimes/ and published to a sandbox registry; the sandbox host pre-pulls them
# (deploy) and the provider self-heals via _docker_ensure_image if one is missing.
#
# No internal registry host is committed here. The sandbox runtime images live in an
# operator-configured registry supplied at runtime.
_DEFAULT_SANDBOX_REGISTRY = ""

# The registry host/path is config-driven and supplied by the operator at runtime. The
# effective value normally comes from defaults.yaml (sandbox.python_image / node_image,
# which expand CODE_RUNNER__SANDBOX_REGISTRY); these module constants are only the
# code-level fallback used by _resolve_sandbox_image when nothing is configured. The
# committed default registry is EMPTY (non-internal), so deployments MUST set
# CODE_RUNNER__SANDBOX_REGISTRY to the registry that publishes the hardened images.
_SANDBOX_REGISTRY = os.getenv("CODE_RUNNER__SANDBOX_REGISTRY", "") or _DEFAULT_SANDBOX_REGISTRY
_DEFAULT_PYTHON_IMAGE = f"{_SANDBOX_REGISTRY}/code-sandbox-python:3.12-w28r3020"
_DEFAULT_NODE_IMAGE = f"{_SANDBOX_REGISTRY}/code-sandbox-node:20"
_WHISPER_MODEL_TARGET = "/opt/models/faster-whisper-base"


@dataclass
class LocalDockerSandbox:
    """Isolated container sandbox for code execution.

    Each execution creates a fresh container, runs the code, and destroys it.
    Network is disabled by default. Runs as non-root (sandbox:1000) where
    the image supports it.
    """

    sandbox_id: str = ""
    config: SandboxConfig = field(default_factory=SandboxConfig)
    docker_host: str = ""
    python_image: str = _DEFAULT_PYTHON_IMAGE
    node_image: str = _DEFAULT_NODE_IMAGE
    whisper_model_host_path: str = ""
    # W28I-1235 CR-DEF-001/002/004/005: enforced runtime hardening policy (seccomp,
    # no-new-privileges, cap-drop=ALL, pids/ulimit, ipc=private, network=none default).
    # Provider-level, NOT user-settable via SandboxConfig — user code cannot weaken it.
    policy: HardeningPolicy = field(default_factory=HardeningPolicy)
    # F6/F8: shared storage for overflow stdout + extracted artefacts (one backend per
    # deployment, reused across all runs/variants — not one per run).
    storage_io: Any = None
    _container_id: str = ""

    # F10: a class-level registry of in-flight executions (sandbox_id -> container_id) so a
    # cancel request can kill the running container within the SLA. Shared across instances.
    @classmethod
    def _active_registry(cls) -> "dict[str, str]":
        reg = cls.__dict__.get("_ACTIVE_GLOBAL")
        if reg is None:
            reg = {}
            setattr(cls, "_ACTIVE_GLOBAL", reg)
        return reg

    @classmethod
    async def cancel(cls, sandbox_id: str, *, docker_host: str = "") -> bool:
        """F10: kill the in-flight container for sandbox_id (best-effort, within SLA)."""
        reg = cls._active_registry()
        container_id = reg.get(sandbox_id, "")
        if not container_id:
            return False
        inst = cls(sandbox_id=sandbox_id, docker_host=docker_host)
        await inst._docker_kill(container_id)
        reg.pop(sandbox_id, None)
        return True

    @staticmethod
    def validate_network_allowlist(allowlist: tuple[str, ...]) -> None:
        """Validate allowlist entries are protocol://host:port or host:port format."""
        import re
        pattern = re.compile(r"^(https?://)?[a-zA-Z0-9._-]+(:\d+)?(/.*)?$")
        for entry in allowlist:
            if not pattern.match(entry.strip()):
                raise SandboxSecurityError(
                    f"Invalid allowlist entry: '{entry}'. Expected protocol://host:port or host:port"
                )

    @staticmethod
    def _param_env(params: dict[str, str] | None) -> list[str]:
        """F7: runtime parameter passing — each param is injected into the sandbox process
        as ``CODE_RUNNER_PARAM_<KEY>`` so the executed code reads it from os.environ at run
        time (distinct from FR2.3 template ${PARAM} substitution, which rewrites code text).
        Keys are upper-cased and restricted to [A-Z0-9_]; non-conforming keys are dropped.
        """
        import re
        env: list[str] = []
        for key, value in (params or {}).items():
            safe = re.sub(r"[^A-Z0-9_]", "_", str(key).upper())
            if not safe or safe[0].isdigit():
                continue
            env.append(f"CODE_RUNNER_PARAM_{safe}={value}")
        return env

    async def execute(
        self,
        code: str,
        language: str,
        timeout: float,
        files: list[dict[str, Any]] | None = None,
        extract_paths: list[str] | None = None,
        params: dict[str, str] | None = None,
    ) -> ExecutionResult:
        image = self.python_image if language == "python" else self.node_image

        # CR-DEF-007: verify the sandbox image signature/provenance BEFORE any container
        # work. No-op when disabled; raises SandboxSecurityError (refused at run) otherwise.
        verify_image_provenance(image, policy=self.policy)

        # CR-DEF-004: egress is enforced at the CONTAINER/NETWORK layer (runtime-agnostic),
        # not by a language-specific code wrapper. Default is network=none for BOTH python
        # and node; an allowlist is validated for shape only (the prior Python-only
        # socket.connect() wrapper is removed — it gave node no isolation).
        if self.config.network_access and self.config.api_allowlist:
            self.validate_network_allowlist(self.config.api_allowlist)

        cmd = ["python3", "-c", code] if language == "python" else ["node", "-e", code]

        container_name = f"coderunner-{self.sandbox_id}"
        network_access = self.config.network_access
        host_config: dict[str, Any] = {
            "Memory": self._parse_memory(self.config.memory_limit),
            # MemorySwap == Memory disables swap, so the memory limit is a HARD cap
            # (otherwise cgroup v2 lets the container overflow into swap). (1211)
            "MemorySwap": self._parse_memory(self.config.memory_limit),
            "NanoCpus": self.config.cpu_limit * 1_000_000_000,
            "AutoRemove": False,
            # F3 (disk quota): /tmp is a size-bounded tmpfs so a runaway temp-file write
            # fails with ENOSPC instead of filling the host disk (mode=1777 lets the
            # non-root sandbox user 1000 write). The tmpfs is deliberately NOT on the
            # workdir /sandbox: a /sandbox tmpfs mounts at container START and would (a)
            # overlay the input files injected BEFORE start and (b) be unmounted on exit,
            # before output files are extracted — breaking 1207 archive PUT/GET file I/O.
            # The overlay2 driver here has no per-container writable-layer quota
            # (StorageOpt size needs xfs+pquota, unavailable), so /sandbox writes are
            # bounded by the wall-clock timeout + the ephemeral per-run container.
            "Tmpfs": {
                "/tmp": f"size={self._parse_memory(self.config.disk_limit)},mode=1777",
            },
        }
        # CR-DEF-001/002/005: merge the ENFORCED security policy — seccomp + no-new-privileges
        # + cap-drop=ALL + pids-limit + ulimit(nofile/nproc) + ipc=private + NetworkMode.
        host_config.update(security_host_config(self.policy, network_access=network_access))

        # CR-01: model weights are already held in the operator-owned server5 cache.
        # Mount only that configured model directory, read-only, into Python sandboxes.
        # This keeps network=none and avoids package/model installation at job runtime.
        if language == "python" and self.whisper_model_host_path:
            host_config["Binds"] = [
                f"{self._validated_whisper_model_path()}:{_WHISPER_MODEL_TARGET}:ro"
            ]

        # network=none unless egress is explicitly enabled via the operator egress proxy.
        net_denied = host_config.get("NetworkMode") == "none"
        create_payload: dict[str, Any] = {
            "Image": image,
            "Cmd": cmd,
            # F7: runtime parameters as CODE_RUNNER_PARAM_<KEY> env vars; CR-DEF-004: proxy
            # env injected only when egress is enabled (empty list otherwise).
            "Env": self._param_env(params)
            + egress_proxy_env(self.policy, network_access=network_access),
            "NetworkDisabled": net_denied,
            "HostConfig": host_config,
            "User": "1000:1000",
            "WorkingDir": _SANDBOX_WORKDIR,
        }

        start_time = time.monotonic()
        files_out: list[dict[str, str]] = []
        artifacts: list[dict[str, str]] = []
        stdout_truncated = False
        stdout_storage_ref = ""
        secret_findings = 0  # CR-DEF-003: credentials redacted from output
        try:
            await self._docker_ensure_image(image)
            container_id = await self._docker_create(container_name, create_payload)
            self._container_id = container_id
            # 1207: inject input files into the created (not-yet-started) container via
            # cloud_dog_storage-backed tar, so the code sees them at runtime.
            for spec in files or []:
                content = spec.get("content", b"")
                if isinstance(content, str):
                    content = content.encode("utf-8")
                await self.inject_file(spec["path"], content)
            await self._docker_start(container_id)
            # F10: register the running container so cancel() can reach it.
            self._active_registry()[self.sandbox_id] = container_id
            stdout, stderr, exit_code = await asyncio.wait_for(
                self._docker_wait_and_logs(container_id),
                timeout=timeout,
            )
            # CR-DEF-003: PS-99 leakage scan + redaction of stdout/stderr BEFORE the
            # cloud_dog_storage offload and the return — a printed credential never reaches
            # the caller, the durable job result, or shared storage.
            if self.policy.output_secret_scan:
                ri = self.policy.redact_internal_hosts
                _so = scan_and_redact(stdout, redact_internal=ri)
                _se = scan_and_redact(stderr, redact_internal=ri)
                stdout, stderr = _so.text, _se.text
                secret_findings += _so.credential_findings + _se.credential_findings
            # F6: large stdout is streamed to shared storage instead of RAM-returned.
            stdout, stdout_truncated, stdout_storage_ref = self._offload_large_stdout(stdout)
            # 1207/F8: extract requested output files before the container is removed.
            # Small text files stay inline (files_out); every artefact is also written to
            # shared storage and returned as a reference/URL (F8, binary-safe). CR-DEF-003:
            # text artefacts are leakage-scanned + redacted before BOTH storage and return.
            for out_path in extract_paths or []:
                try:
                    data = await self.extract_file(out_path)
                    store_bytes = data
                    try:
                        decoded: str | None = data.decode("utf-8")
                    except UnicodeDecodeError:
                        decoded = None  # binary — available via the artefact ref only
                    if decoded is not None and self.policy.output_secret_scan:
                        fs = scan_and_redact(decoded, redact_internal=self.policy.redact_internal_hosts)
                        secret_findings += fs.credential_findings
                        decoded = fs.text
                        store_bytes = decoded.encode("utf-8")
                    ref = self._store_artifact(out_path, store_bytes)
                    if ref:
                        artifacts.append(ref)
                    if decoded is not None:
                        files_out.append({"path": out_path, "content": decoded})
                except Exception:  # noqa: BLE001 — a missing output file is not fatal
                    pass
        except asyncio.TimeoutError:
            if self._container_id:
                await self._docker_kill(self._container_id)
            duration_ms = int((time.monotonic() - start_time) * 1000)
            return ExecutionResult(
                stdout="",
                stderr=f"Execution timed out after {timeout}s",
                exit_code=124,
                duration_ms=duration_ms,
            )
        except Exception as exc:
            duration_ms = int((time.monotonic() - start_time) * 1000)
            return ExecutionResult(
                stdout="",
                stderr=f"Sandbox error: {exc}",
                exit_code=1,
                duration_ms=duration_ms,
            )
        finally:
            # F10: clear the cancel registry for this run.
            self._active_registry().pop(self.sandbox_id, None)
            # 1209: no orphan containers — remove after logs are captured (AutoRemove=False
            # so logs survive the container exit; we delete it explicitly here).
            if self._container_id:
                await self._docker_remove(self._container_id)
                self._container_id = ""

        duration_ms = int((time.monotonic() - start_time) * 1000)
        return ExecutionResult(
            stdout=stdout,
            stderr=stderr,
            exit_code=exit_code,
            files_out=files_out,
            duration_ms=duration_ms,
            stdout_truncated=stdout_truncated,
            stdout_storage_ref=stdout_storage_ref,
            artifacts=artifacts,
            secrets_redacted=secret_findings > 0,
            secret_findings=secret_findings,
        )

    def _validated_whisper_model_path(self) -> str:
        """Return the operator model path or fail closed on path traversal/scope."""
        from pathlib import PurePosixPath

        raw = self.whisper_model_host_path.strip()
        path = PurePosixPath(raw)
        if not path.is_absolute() or ".." in path.parts or path.parts[:3] != ("/", "opt", "llms"):
            raise SandboxSecurityError(
                "sandbox.whisper_model_host_path must be an absolute /opt/llms path"
            )
        return str(path)

    def _storage(self) -> Any:
        """Lazily build the shared SandboxStorageIO (F6/F8). One backend per deployment."""
        if self.storage_io is None:
            from .storage_io import SandboxStorageIO
            self.storage_io = SandboxStorageIO()
        return self.storage_io

    def _offload_large_stdout(self, stdout: str) -> tuple[str, bool, str]:
        """F6: if stdout exceeds max_output_bytes, write the full output to shared storage
        and return a truncated inline copy + the storage reference (no RAM blow-up downstream)."""
        cap = self.config.max_output_bytes
        raw = stdout.encode("utf-8", "replace")
        if len(raw) <= cap:
            return stdout, False, ""
        try:
            ref = self._storage().write_output(
                f"stdout/{self.sandbox_id or secrets.token_hex(8)}.txt", raw
            )
        except Exception:  # noqa: BLE001 — storage failure must not lose the result
            ref = ""
        head = raw[:cap].decode("utf-8", "replace")
        return head + f"\n…[truncated: {len(raw)} bytes -> shared storage]", True, ref

    def _store_artifact(self, path: str, data: bytes) -> "dict[str, str]":
        """F8: write an extracted artefact to shared storage; return a reference (+ signed
        URL when the backend supports it). Binary-safe."""
        try:
            ref = self._storage().write_output(
                f"artifacts/{self.sandbox_id or secrets.token_hex(8)}/{path}", data
            )
        except Exception:  # noqa: BLE001
            return {}
        out = {"path": path, "storage_ref": ref, "size": str(len(data))}
        backend = getattr(self._storage(), "_backend", None)
        signer = getattr(backend, "generate_signed_url", None) or getattr(backend, "signed_url", None)
        if callable(signer):
            try:
                out["signed_url"] = signer(f"artifacts/{self.sandbox_id}/{path}")
            except Exception:  # noqa: BLE001
                pass
        return out

    @staticmethod
    def _validate_sandbox_path(path: str) -> str:
        """Validate path stays within sandbox working directory."""
        import posixpath
        normalized = posixpath.normpath(path)
        if normalized.startswith("/") or normalized.startswith(".."):
            raise SandboxSecurityError(
                f"Filesystem escape denied: path '{path}' resolves outside sandbox boundary"
            )
        full = posixpath.normpath(posixpath.join(_SANDBOX_WORKDIR, normalized))
        if not full.startswith(_SANDBOX_WORKDIR):
            raise SandboxSecurityError(
                f"Filesystem escape denied: resolved path '{full}' is outside {_SANDBOX_WORKDIR}"
            )
        return full

    async def inject_file(self, path: str, content: bytes) -> None:
        """Inject a file into the sandbox via SandboxStorageIO + Docker tar."""
        from .storage_io import SandboxStorageIO
        SandboxStorageIO.validate_sandbox_path(path)
        if not self._container_id:
            raise RuntimeError("Cannot inject file: no container running")
        tar_bytes = SandboxStorageIO.build_tar({path: content})
        async with self._make_client(timeout=30) as client:
            resp = await client.put(
                f"/containers/{self._container_id}/archive",
                params={"path": _SANDBOX_WORKDIR},
                content=tar_bytes,
                headers={"Content-Type": "application/x-tar"},
            )
            resp.raise_for_status()

    async def extract_file(self, path: str) -> bytes:
        """Extract a file from the sandbox via SandboxStorageIO + Docker tar."""
        from .storage_io import SandboxStorageIO
        full_path = SandboxStorageIO.validate_sandbox_path(path)
        if not self._container_id:
            raise RuntimeError("Cannot extract file: no container running")
        async with self._make_client(timeout=30) as client:
            resp = await client.get(
                f"/containers/{self._container_id}/archive",
                params={"path": full_path},
            )
            resp.raise_for_status()
        extracted = SandboxStorageIO.extract_tar(resp.content)
        for content in extracted.values():
            return content
        return b""

    async def inspect_container(self) -> dict:
        """Inspect the current container — returns Docker inspect JSON."""
        if not self._container_id:
            return {}
        async with self._make_client(timeout=10) as client:
            resp = await client.get(f"/containers/{self._container_id}/json")
            resp.raise_for_status()
            return resp.json()

    async def cleanup(self) -> None:
        if self._container_id:
            try:
                await self._docker_kill(self._container_id)
            except Exception:
                pass
            self._container_id = ""

    def _make_client(self, timeout: float = 30) -> "httpx.AsyncClient":
        """Create an httpx client with the correct Docker transport."""
        import httpx
        if self.docker_host:
            base_url = self.docker_host.replace("tcp://", "http://")
            return httpx.AsyncClient(base_url=base_url, timeout=timeout)
        transport = httpx.AsyncHTTPTransport(uds="/var/run/docker.sock")
        return httpx.AsyncClient(transport=transport, base_url="http://localhost", timeout=timeout)

    async def _docker_ensure_image(self, image: str) -> None:
        """Ensure the runtime image is present (docker create does NOT auto-pull).

        Hosts pre-pull the sandbox runtimes at deploy time; this self-heals if one is
        missing by pulling it (streaming /images/create to completion).
        """
        async with self._make_client(timeout=600) as client:
            head = await client.get(f"/images/{image}/json")
            if head.status_code == 200:
                return
            async with client.stream("POST", "/images/create", params={"fromImage": image}) as resp:
                resp.raise_for_status()
                async for _ in resp.aiter_bytes():
                    pass
            verify = await client.get(f"/images/{image}/json")
            if verify.status_code != 200:
                raise SandboxSecurityError(f"Sandbox runtime image unavailable: {image}")

    async def _docker_create(self, name: str, payload: dict) -> str:
        async with self._make_client(timeout=30) as client:
            resp = await client.post(
                f"/containers/create?name={name}",
                json=payload,
            )
            resp.raise_for_status()
            return resp.json()["Id"]

    async def _docker_start(self, container_id: str) -> None:
        async with self._make_client(timeout=30) as client:
            resp = await client.post(f"/containers/{container_id}/start")
            if resp.status_code not in (200, 204, 304):
                resp.raise_for_status()

    async def _docker_wait_and_logs(self, container_id: str) -> tuple[str, str, int]:
        async with self._make_client(timeout=600) as client:
            wait_resp = await client.post(f"/containers/{container_id}/wait")
            wait_resp.raise_for_status()
            exit_code = wait_resp.json().get("StatusCode", 1)

            stdout_resp = await client.get(
                f"/containers/{container_id}/logs",
                params={"stdout": "true", "stderr": "false"},
            )
            stderr_resp = await client.get(
                f"/containers/{container_id}/logs",
                params={"stdout": "false", "stderr": "true"},
            )
            stdout = self._strip_docker_log_headers(stdout_resp.content)
            stderr = self._strip_docker_log_headers(stderr_resp.content)
            return stdout, stderr, exit_code

    async def _docker_remove(self, container_id: str) -> None:
        try:
            async with self._make_client(timeout=15) as client:
                await client.delete(f"/containers/{container_id}?force=true")
        except Exception:
            pass

    async def _docker_kill(self, container_id: str) -> None:
        try:
            async with self._make_client(timeout=10) as client:
                await client.post(f"/containers/{container_id}/kill")
                await client.delete(f"/containers/{container_id}?force=true")
        except Exception:
            pass

    @staticmethod
    def _parse_memory(limit: str) -> int:
        limit = limit.strip().lower()
        if limit.endswith("g"):
            return int(float(limit[:-1]) * 1024 * 1024 * 1024)
        if limit.endswith("m"):
            return int(float(limit[:-1]) * 1024 * 1024)
        if limit.endswith("k"):
            return int(float(limit[:-1]) * 1024)
        return int(limit)

    @staticmethod
    def _strip_docker_log_headers(raw: bytes) -> str:
        lines = []
        pos = 0
        while pos < len(raw):
            if pos + 8 <= len(raw):
                header = raw[pos:pos + 8]
                size = int.from_bytes(header[4:8], "big")
                pos += 8
                chunk = raw[pos:pos + size]
                lines.append(chunk.decode("utf-8", errors="replace"))
                pos += size
            else:
                lines.append(raw[pos:].decode("utf-8", errors="replace"))
                break
        return "".join(lines)


class LocalDockerSandboxProvider:
    """Creates per-run LocalDockerSandbox instances."""

    def __init__(
        self,
        *,
        docker_host: str = "",
        python_image: str = _DEFAULT_PYTHON_IMAGE,
        node_image: str = _DEFAULT_NODE_IMAGE,
        whisper_model_host_path: str = "",
        policy: HardeningPolicy | None = None,
    ) -> None:
        self.docker_host = docker_host
        self.python_image = python_image
        self.node_image = node_image
        self.whisper_model_host_path = whisper_model_host_path
        # W28I-1235: enforced runtime hardening policy applied to every sandbox.
        self.policy = policy or HardeningPolicy()
        self._active: dict[str, LocalDockerSandbox] = {}

    async def create(self, config: SandboxConfig, sandbox_id: str = "") -> LocalDockerSandbox:
        sandbox_id = sandbox_id or secrets.token_hex(8)
        sandbox = LocalDockerSandbox(
            sandbox_id=sandbox_id,
            config=config,
            docker_host=self.docker_host,
            python_image=self.python_image,
            node_image=self.node_image,
            whisper_model_host_path=self.whisper_model_host_path,
            policy=self.policy,
        )
        self._active[sandbox_id] = sandbox
        return sandbox

    async def destroy(self, sandbox_id: str) -> None:
        sandbox = self._active.pop(sandbox_id, None)
        if sandbox:
            await sandbox.cleanup()

    async def cancel(self, sandbox_id: str) -> bool:
        """F10: kill the in-flight container for sandbox_id within the SLA."""
        return await LocalDockerSandbox.cancel(sandbox_id, docker_host=self.docker_host)

    async def list_active(self) -> list[dict]:
        return [{"sandbox_id": sid} for sid in self._active]
