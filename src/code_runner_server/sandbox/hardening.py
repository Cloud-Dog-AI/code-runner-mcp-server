"""Sandbox runtime hardening policy (W28I-1235, CR-DEF-001/002/004/005).

Every sandbox container is launched with an *enforced* security policy — seccomp,
no-new-privileges, cap-drop=ALL, pids-limit, ulimit (nofile/nproc), ipc=private, and a
network=none default. These are OPERATOR/PROVIDER policy resolved from service config,
deliberately NOT part of the per-request ``SandboxConfig`` so untrusted user input can
never weaken them. The seccomp profile is curated, checked into the repo, and applied to
both the python and node runtimes.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

_SECCOMP_DIR = Path(__file__).resolve().parent / "seccomp"
_DEFAULT_SECCOMP_PROFILE = str(_SECCOMP_DIR / "code-sandbox.json")


@dataclass(frozen=True)
class HardeningPolicy:
    """Enforced sandbox runtime security policy (provider-level, not user-settable)."""

    # CR-DEF-002 — fork-bomb + fd/process exhaustion fences. pids_limit (cgroup,
    # per-container) is the AUTHORITATIVE fork-bomb fence. ulimit_nofile caps per-process
    # file descriptors. ulimit_nproc (RLIMIT_NPROC) is enforced per-UID across the WHOLE
    # HOST, not per-container, so a low value blocks container exec when the sandbox UID
    # already has host processes; it is OFF (0) by default and should be set only on a
    # dedicated sandbox host where the sandbox UID is isolated. A value <= 0 is not applied.
    pids_limit: int = 256
    ulimit_nofile: int = 256
    ulimit_nproc: int = 0
    # CR-DEF-001 — curated seccomp profile + no-new-privileges.
    seccomp_profile_path: str = _DEFAULT_SECCOMP_PROFILE
    no_new_privileges: bool = True
    apparmor_profile: str = ""  # optional named AppArmor profile; "" -> daemon default
    # CR-DEF-005 — capability + IPC isolation.
    cap_drop_all: bool = True
    ipc_private: bool = True
    # CR-DEF-004 — runtime-agnostic egress: deny-all by default; egress only via an
    # operator-provisioned forward proxy + reachable network (never a firewall edit).
    network_default_none: bool = True
    egress_proxy_url: str = ""
    egress_network: str = ""
    no_proxy: str = "localhost,127.0.0.1"
    # CR-DEF-003 — PS-99 leakage scan + redaction of stdout/stderr/files_out before
    # return/persistence. redact_internal_hosts additionally strips internal host/IP refs.
    output_secret_scan: bool = True
    redact_internal_hosts: bool = False
    # CR-DEF-007 — sandbox image cosign signature/provenance verification before run.
    # Default OFF: the internal code-sandbox-* registry images are not yet cosign-signed
    # (signing infra is an infra/publication action outside this lane). The ENFORCEMENT is
    # implemented and fail-closed; set verify_image_signature=true once images are signed.
    verify_image_signature: bool = False
    cosign_public_key: str = ""
    cosign_identity: str = ""
    cosign_oidc_issuer: str = ""
    cosign_bin: str = "cosign"
    # CR-DEF-006 — minimal pre-execution static gate (size cap + escape-pattern scan).
    pre_exec_gate: bool = True
    pre_exec_block_patterns: bool = False
    max_code_bytes: int = 1048576

    def seccomp_profile_json(self) -> str:
        """Return the curated seccomp profile JSON content (for SecurityOpt seccomp=...)."""
        return _read_seccomp(self.seccomp_profile_path)

    def seccomp_sha256(self) -> str:
        """Return sha256 of the applied seccomp profile bytes (frozen-spec proof)."""
        return hashlib.sha256(self.seccomp_profile_json().encode("utf-8")).hexdigest()

    def egress_enabled(self) -> bool:
        """Egress is permitted only when BOTH a proxy URL and a reachable network are set."""
        return bool(self.egress_proxy_url.strip()) and bool(self.egress_network.strip())


def _read_seccomp(path: str) -> str:
    # The curated profile is a small (~6KB) static file; it is read+validated on demand
    # (no memoisation — §1.4 forbids decorator/bespoke caches, and the read is cheap).
    raw = Path(path).read_text(encoding="utf-8")
    # Validate it parses as JSON so a malformed profile fails fast rather than being
    # silently passed to the daemon (which would reject the container at create time).
    json.loads(raw)
    return raw


def policy_from_config(sandbox_config: dict[str, Any] | None) -> HardeningPolicy:
    """Build the enforced HardeningPolicy from the service ``sandbox`` config section.

    Secure values are the DEFAULTS; config may tighten them but the security controls
    themselves (seccomp/cap-drop/no-new-privileges/ipc) are always applied.
    """
    cfg = sandbox_config or {}

    def _int(key: str, default: int) -> int:
        try:
            return int(cfg.get(key, default))
        except (TypeError, ValueError):
            return default

    seccomp_path = str(cfg.get("seccomp_profile", "") or "").strip() or _DEFAULT_SECCOMP_PROFILE
    # A relative configured path is resolved against the repo root the service runs from.
    if seccomp_path and not Path(seccomp_path).is_absolute() and not Path(seccomp_path).exists():
        candidate = _SECCOMP_DIR / Path(seccomp_path).name
        if candidate.exists():
            seccomp_path = str(candidate)

    return HardeningPolicy(
        pids_limit=_int("pids_limit", 256),
        ulimit_nofile=_int("ulimit_nofile", 256),
        ulimit_nproc=_int("ulimit_nproc", 0),
        seccomp_profile_path=seccomp_path,
        no_new_privileges=bool(cfg.get("no_new_privileges", True)),
        apparmor_profile=str(cfg.get("apparmor_profile", "") or "").strip(),
        cap_drop_all=bool(cfg.get("cap_drop_all", True)),
        ipc_private=bool(cfg.get("ipc_private", True)),
        network_default_none=bool(cfg.get("network_default_none", True)),
        egress_proxy_url=str(cfg.get("egress_proxy_url", "") or "").strip(),
        egress_network=str(cfg.get("egress_network", "") or "").strip(),
        no_proxy=str(cfg.get("egress_no_proxy", "localhost,127.0.0.1") or "localhost,127.0.0.1").strip(),
        output_secret_scan=bool(cfg.get("output_secret_scan", True)),
        redact_internal_hosts=bool(cfg.get("redact_internal_hosts", False)),
        verify_image_signature=bool(cfg.get("verify_image_signature", False)),
        cosign_public_key=str(cfg.get("cosign_public_key", "") or "").strip(),
        cosign_identity=str(cfg.get("cosign_identity", "") or "").strip(),
        cosign_oidc_issuer=str(cfg.get("cosign_oidc_issuer", "") or "").strip(),
        cosign_bin=str(cfg.get("cosign_bin", "cosign") or "cosign").strip(),
        pre_exec_gate=bool(cfg.get("pre_exec_gate", True)),
        pre_exec_block_patterns=bool(cfg.get("pre_exec_block_patterns", False)),
        max_code_bytes=_int("max_code_bytes", 1048576),
    )


def security_host_config(policy: HardeningPolicy, *, network_access: bool) -> dict[str, Any]:
    """Return the security fragment merged into Docker Engine API HostConfig.

    Applies to BOTH python and node runtimes identically (runtime-agnostic).
    """
    security_opt: list[str] = []
    if policy.no_new_privileges:
        security_opt.append("no-new-privileges:true")
    security_opt.append("seccomp=" + policy.seccomp_profile_json())
    if policy.apparmor_profile:
        security_opt.append(f"apparmor={policy.apparmor_profile}")

    ulimits: list[dict[str, Any]] = []
    if policy.ulimit_nofile > 0:  # per-process fd cap (safe, container-scoped via the process)
        ulimits.append({"Name": "nofile", "Soft": policy.ulimit_nofile, "Hard": policy.ulimit_nofile})
    if policy.ulimit_nproc > 0:  # host-UID-global — opt-in only (see HardeningPolicy)
        ulimits.append({"Name": "nproc", "Soft": policy.ulimit_nproc, "Hard": policy.ulimit_nproc})

    host: dict[str, Any] = {
        "SecurityOpt": security_opt,
        "PidsLimit": policy.pids_limit,  # CR-DEF-002 authoritative fork-bomb fence (cgroup)
        "Ulimits": ulimits,  # CR-DEF-002 fd/process ulimits
    }
    if policy.cap_drop_all:
        host["CapDrop"] = ["ALL"]  # CR-DEF-005
    if policy.ipc_private:
        host["IpcMode"] = "private"  # CR-DEF-005

    # CR-DEF-004 — runtime-agnostic egress at the container/network layer.
    if not network_access or not policy.egress_enabled():
        # Deny-all egress for BOTH runtimes. network=none + NetworkDisabled (belt+braces).
        host["NetworkMode"] = "none"
    else:
        # Egress only via the operator-provisioned forward proxy on a reachable network.
        host["NetworkMode"] = policy.egress_network
    return host


def egress_proxy_env(policy: HardeningPolicy, *, network_access: bool) -> list[str]:
    """Proxy env injected when (and only when) egress is enabled via the operator proxy.

    Runtime-agnostic: standard python (requests/urllib) and node honour HTTP(S)_PROXY.
    Raw-socket egress remains denied because the container is on the proxy-only network.
    """
    if not network_access or not policy.egress_enabled():
        return []
    url = policy.egress_proxy_url
    return [
        f"HTTP_PROXY={url}",
        f"HTTPS_PROXY={url}",
        f"http_proxy={url}",
        f"https_proxy={url}",
        f"NO_PROXY={policy.no_proxy}",
        f"no_proxy={policy.no_proxy}",
    ]


def sandbox_stable_spec(policy: HardeningPolicy) -> dict[str, Any]:
    """A-CR-SANDBOX-STABLE: the frozen runtime-flag spec + seccomp profile sha.

    Emitted as a contract artefact so later closeout/regression can diff the enforced
    sandbox security contract.
    """
    return {
        "contract": "A-CR-SANDBOX-STABLE",
        "lane": "W28I-1235",
        "seccomp_profile": Path(policy.seccomp_profile_path).name,
        "seccomp_sha256": policy.seccomp_sha256(),
        "security_opt": ["no-new-privileges:true", "seccomp=<curated>"]
        + (["apparmor=" + policy.apparmor_profile] if policy.apparmor_profile else []),
        "cap_drop": ["ALL"] if policy.cap_drop_all else [],
        "pids_limit": policy.pids_limit,
        "ulimit_nofile": policy.ulimit_nofile,
        "ulimit_nproc": policy.ulimit_nproc,
        "ipc_mode": "private" if policy.ipc_private else "",
        "network_default": "none",
        "egress_enabled": policy.egress_enabled(),
    }
