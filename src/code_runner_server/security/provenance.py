"""CR-DEF-007 — sandbox image signature / provenance verification before run.

Verification is done over the **registry HTTP API** (httpx), NOT a host subprocess: the
code-runner security model forbids any host code execution path (all untrusted code runs
only inside the sandboxed Docker containers — see tests/unit/test_no_execution.py). The
default verifier resolves the image to its content digest and checks that a cosign
signature artefact (``sha256-<hex>.sig``) exists in the registry for that digest; an image
with no signature artefact is refused (fail-closed).

Default is OFF with a recorded design decision: the internal ``code-sandbox-*`` registry
images are not yet cosign-signed (image signing + key distribution is an infra/publication
action outside the W28I-1235 remediation boundary). The ENFORCEMENT hook is implemented and
fail-closed; once the images are signed, set ``sandbox.verify_image_signature: true``.

The verifier is injectable so callers/tests can supply offline cryptographic verification
(e.g. a sigstore/cosign sidecar) without changing the enforcement seam.

Standard: PS-99 §2 (cosign verification) extended to the sandbox supply chain.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Callable

from cloud_dog_logging import get_logger

from ..sandbox.provider import SandboxSecurityError

logger = get_logger(__name__)


@dataclass
class ProvenanceResult:
    verified: bool
    method: str
    detail: str = ""


# verifier(image, policy) -> ProvenanceResult
Verifier = Callable[[str, object], ProvenanceResult]


def split_image_ref(image: str) -> "tuple[str, str, str, bool]":
    """Split ``registry[:port]/repo[:tag|@sha256:...]`` into (registry, repo, ref, is_digest)."""
    if "@" in image:
        name, digest = image.rsplit("@", 1)
        ref, is_digest = digest, True
    else:
        name, ref, is_digest = image, "", False
    first = name.split("/", 1)
    if len(first) == 2 and ("." in first[0] or ":" in first[0] or first[0] == "localhost"):
        registry, repo = first[0], first[1]
    else:
        registry, repo = "registry-1.docker.io", name
    if not is_digest:
        # tag is the segment after the last ':' that follows the last '/'
        last_slash = repo.rfind("/")
        tail = repo[last_slash + 1:]
        if ":" in tail:
            repo_tail, ref = tail.rsplit(":", 1)
            repo = repo[: last_slash + 1] + repo_tail
        else:
            ref = "latest"
    return registry, repo, ref, is_digest


def registry_signature_verifier(image: str, policy) -> ProvenanceResult:
    """Default verifier: cosign signature-artefact presence in the registry (no subprocess).

    Resolves the image digest via the registry v2 manifest API, then checks the cosign
    signature tag ``sha256-<hex>.sig`` exists for that digest. Best-effort + fail-closed:
    any error or a missing signature returns ``verified=False``.
    """
    import httpx  # local import keeps the module import-light

    try:
        registry, repo, ref, is_digest = split_image_ref(image)
        base = f"https://{registry}"
        accept = (
            "application/vnd.docker.distribution.manifest.v2+json,"
            "application/vnd.oci.image.manifest.v1+json,"
            "application/vnd.oci.image.index.v1+json"
        )
        headers = {"Accept": accept}
        # Internal registry behind the platform ICAP/CA proxy (PLATFORM-TLS-PROXY-GUIDANCE):
        # certificate validation is delegated to the proxy, mirroring the Docker daemon pull.
        with httpx.Client(verify=False, timeout=15.0) as client:  # noqa: S501
            if is_digest:
                digest = ref
            else:
                r = client.get(f"{base}/v2/{repo}/manifests/{ref}", headers=headers)
                if r.status_code != 200:
                    return ProvenanceResult(False, "registry-manifest", f"manifest status {r.status_code}")
                digest = r.headers.get("Docker-Content-Digest", "")
            if not digest or not digest.startswith("sha256:"):
                return ProvenanceResult(False, "registry-manifest", f"no content digest ({digest!r})")
            sig_tag = digest.replace(":", "-") + ".sig"
            rs = client.get(f"{base}/v2/{repo}/manifests/{sig_tag}", headers=headers)
            if rs.status_code == 200:
                return ProvenanceResult(True, "cosign-signature-present", f"digest={digest}")
            return ProvenanceResult(
                False, "cosign-signature-present",
                f"no cosign signature artefact for {digest} (status {rs.status_code})",
            )
    except Exception as exc:  # noqa: BLE001 — fail-closed on any verification error
        return ProvenanceResult(False, "error", f"verification error: {exc}")


def verify_image_provenance(image: str, *, policy, verifier: Verifier | None = None) -> None:
    """Verify image provenance before run. No-op when disabled; raises SandboxSecurityError
    when enabled and the image cannot be verified (refused at run)."""
    if not getattr(policy, "verify_image_signature", False):
        return  # disabled by design decision (images not yet signed) — see module docstring
    verify = verifier or registry_signature_verifier
    result = verify(image, policy)
    if not result.verified:
        logger.warning(
            "Sandbox image provenance verification FAILED",
            image=image, method=result.method, detail=result.detail,
        )
        raise SandboxSecurityError(
            f"Image provenance verification FAILED for {image} "
            f"[{result.method}]: {result.detail}"
        )
    logger.info("Sandbox image provenance verified", image=image, method=result.method)
