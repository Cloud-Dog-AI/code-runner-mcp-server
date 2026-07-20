"""RemoteDockerSandbox — execute on a REMOTE Docker host (W28I-1212).

LocalDockerSandbox runs containers on the service host's own Docker socket.
RemoteDockerSandbox runs them on a dedicated remote Docker host (a separate
isolation domain), so untrusted code never shares the service host's daemon.
It reuses the same Docker Engine API execution path; only the transport differs
(a required ``docker_host`` instead of the local unix socket).
"""

from __future__ import annotations

import secrets

from .hardening import HardeningPolicy
from .local_docker import _DEFAULT_NODE_IMAGE, _DEFAULT_PYTHON_IMAGE, LocalDockerSandbox
from .provider import SandboxConfig, SandboxSecurityError


class RemoteDockerSandbox(LocalDockerSandbox):
    """A sandbox bound to a remote Docker host (separate isolation domain)."""


class RemoteDockerSandboxProvider:
    """Creates per-run RemoteDockerSandbox instances on a remote Docker host."""

    def __init__(
        self,
        *,
        docker_host: str,
        python_image: str = _DEFAULT_PYTHON_IMAGE,
        node_image: str = _DEFAULT_NODE_IMAGE,
        policy: HardeningPolicy | None = None,
    ) -> None:
        if not docker_host or not docker_host.strip():
            raise SandboxSecurityError(
                "RemoteDockerSandboxProvider requires a remote docker_host (e.g. tcp://sandbox-host:2375)"
            )
        self.docker_host = docker_host.strip()
        self.python_image = python_image
        self.node_image = node_image
        # W28I-1235: enforced runtime hardening policy applied to every remote sandbox.
        self.policy = policy or HardeningPolicy()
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
