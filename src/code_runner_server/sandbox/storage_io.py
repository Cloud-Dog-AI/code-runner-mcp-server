"""Sandbox file I/O through the approved cloud_dog_storage abstraction.

Files are staged through a StorageBackend instance (local filesystem by default)
and then transferred to/from the Docker sandbox container via tar archives.
This ensures all file operations use the platform storage path and cannot
escape the configured output boundary.
"""

from __future__ import annotations

import io
import os
import tarfile
import tempfile

from cloud_dog_storage import StorageBackend
from cloud_dog_storage.factory import LocalStorage

from .provider import SandboxSecurityError

_SANDBOX_WORKDIR = "/sandbox"


class SandboxStorageIO:
    """Manages file import/export between platform storage and Docker sandbox."""

    def __init__(self, *, output_root: str = "", backend: StorageBackend | None = None) -> None:
        self.output_root = output_root.rstrip("/") or os.path.join(
            tempfile.gettempdir(), "code-runner-output"
        )
        self._backend = backend or LocalStorage(root_path=self.output_root)

    @staticmethod
    def validate_sandbox_path(path: str) -> str:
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

    def read_input(self, storage_ref: str) -> bytes:
        """Read file content from platform storage for injection into sandbox."""
        return self._backend.read_bytes(storage_ref)

    def write_output(self, path: str, content: bytes) -> str:
        """Write extracted sandbox output to platform storage."""
        import os
        import posixpath
        normalized = posixpath.normpath(path)
        if normalized.startswith("..") or normalized.startswith("/"):
            raise SandboxSecurityError(
                f"Output boundary escape denied: '{path}'"
            )
        full_path = os.path.join(self.output_root, normalized)
        parent = os.path.dirname(full_path)
        if parent and not os.path.exists(parent):
            os.makedirs(parent, exist_ok=True)
        self._backend.write_bytes(normalized, content)
        return full_path

    @staticmethod
    def build_tar(files: dict[str, bytes]) -> bytes:
        """Build a tar archive for Docker container injection."""
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w") as tar:
            for name, content in files.items():
                info = tarfile.TarInfo(name=name)
                info.size = len(content)
                tar.addfile(info, io.BytesIO(content))
        return buf.getvalue()

    @staticmethod
    def extract_tar(data: bytes) -> dict[str, bytes]:
        """Extract files from a Docker container tar archive."""
        result: dict[str, bytes] = {}
        buf = io.BytesIO(data)
        with tarfile.open(fileobj=buf, mode="r") as tar:
            for member in tar.getmembers():
                f = tar.extractfile(member)
                if f is not None:
                    result[member.name] = f.read()
        return result
