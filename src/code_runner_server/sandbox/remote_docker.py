"""RemoteDockerSandbox — execute on a REMOTE Docker host (W28I-1212).

LocalDockerSandbox runs containers on the service host's own Docker socket.
RemoteDockerSandbox runs them on a dedicated remote Docker host (a separate
isolation domain), so untrusted code never shares the service host's daemon.
It reuses the same Docker Engine API execution path; only the transport differs
(a required ``docker_host`` instead of the local unix socket).
"""

from __future__ import annotations

import secrets

from src.config.loader import load_runtime_config

from .hardening import HardeningPolicy, policy_from_config
from .local_docker import LocalDockerSandbox
from .provider import SandboxConfig, SandboxSecurityError


class RemoteDockerSandbox(LocalDockerSandbox):
    """A sandbox bound to a remote Docker host (separate isolation domain)."""


class RemoteDockerSandboxProvider:
    """Creates per-run RemoteDockerSandbox instances on a remote Docker host."""

    def __init__(
        self,
        *,
        docker_host: str,
        python_image: str | None = None,
        node_image: str | None = None,
        policy: HardeningPolicy | None = None,
    ) -> None:
        if not docker_host or not docker_host.strip():
            raise SandboxSecurityError(
                "RemoteDockerSandboxProvider requires a remote docker_host (e.g. tcp://sandbox-host:2375)"
            )
        self.docker_host = docker_host.strip()
        config = load_runtime_config().sandbox
        self.python_image = config.python_image if python_image is None else python_image
        self.node_image = config.node_image if node_image is None else node_image
        # Enforced policy comes from the same typed configuration authority.
        self.policy = policy or policy_from_config(config.model_dump())
        self._active: dict[str, RemoteDockerSandbox] = {}

    async def create(self, config: SandboxConfig) -> RemoteDockerSandbox:
        sandbox_id = secrets.token_hex(8)
        sandbox = RemoteDockerSandbox(
            sandbox_id=sandbox_id,
            config=config,
            docker_host=self.docker_host,
            python_image=self.python_image,
            node_image=self.node_image,
            policy=self.policy,
        )
        self._active[sandbox_id] = sandbox
        return sandbox

    async def destroy(self, sandbox_id: str) -> None:
        self._active.pop(sandbox_id, None)

    async def list_active(self) -> list[dict]:
        return [{"sandbox_id": sid, "docker_host": self.docker_host} for sid in self._active]
