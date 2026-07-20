"""Service-egress data model (W28I-1240).

Immutable value types for the service-level allowlist, profile-level narrowing, the
resolved effective allowlist, a requested operation, and the broker result. No secrets
are stored on any of these — credentials are resolved by the broker at call time via
``cloud_dog_config`` and never persisted or logged.
"""

from __future__ import annotations

from dataclasses import dataclass, field, replace


@dataclass(frozen=True)
class ServiceEndpoint:
    """A single confirmed programme-service endpoint in the SERVICE-LEVEL allowlist.

    ``service_id`` is the only handle a caller may use — never a URL. ``base_url`` and
    ``auth_config_key`` are resolved from platform config (Vault/env), never from the
    request. ``path_patterns`` are glob-style (``*`` within a path segment, ``**`` across
    segments) matched against the request path.
    """

    service_id: str
    base_url: str = ""
    methods: tuple[str, ...] = ()
    path_patterns: tuple[str, ...] = ()
    auth_mode: str = "none"                 # none | api_key | bearer
    auth_config_key: str = ""               # cloud_dog_config key for the credential (never inline)
    auth_header: str = "X-API-Key"          # header name for api_key mode
    max_request_bytes: int = 1_048_576
    max_response_bytes: int = 4_194_304
    timeout_seconds: float = 10.0
    rate_limit_per_minute: int = 60
    allow_redirects: bool = False

    def with_narrowing(
        self,
        *,
        methods: tuple[str, ...] | None = None,
        path_patterns: tuple[str, ...] | None = None,
    ) -> "ServiceEndpoint":
        """Return a copy narrowed to a SUBSET of methods/paths.

        A profile can only narrow: the resulting methods/paths are the intersection with
        the service-level set. It can never introduce a method/path the service level did
        not already allow (CR-EGRESS-003).
        """
        new_methods = self.methods
        if methods is not None:
            new_methods = tuple(m for m in self.methods if m in set(methods))
        new_paths = self.path_patterns
        if path_patterns is not None:
            req = set(path_patterns)
            new_paths = tuple(p for p in self.path_patterns if p in req)
        return replace(self, methods=new_methods, path_patterns=new_paths)


@dataclass(frozen=True)
class EgressProfile:
    """PROFILE-LEVEL narrowing selector.

    A profile selects a SUBSET of service ids and may narrow each service's methods/paths.
    It cannot add a service, endpoint, method, host, or credential (CR-EGRESS-003). When
    ``require_permission`` is set the caller must additionally hold
    ``code:egress:profile:<name>`` (CR-EGRESS-006).
    """

    name: str
    services: dict[str, dict] = field(default_factory=dict)   # service_id -> {methods?, path_patterns?}
    require_permission: bool = False


@dataclass(frozen=True)
class EffectiveAllowlist:
    """The resolved effective allowlist = service-level ∩ profile ∩ caller-RBAC.

    ``endpoints`` maps service_id -> the effective (narrowed) ServiceEndpoint the caller
    may use for this execution. ``profile`` is the applied profile name ("" = none).
    """

    endpoints: dict[str, ServiceEndpoint] = field(default_factory=dict)
    profile: str = ""
    caller_can_egress: bool = False

    def service_ids(self) -> list[str]:
        return sorted(self.endpoints)

    def redacted_view(self) -> dict:
        """A secret-free, base-url-free debug/status view (CR-EGRESS-002/007/011)."""
        return {
            "profile": self.profile,
            "caller_can_egress": self.caller_can_egress,
            "services": {
                sid: {
                    "methods": sorted(ep.methods),
                    "path_patterns": sorted(ep.path_patterns),
                    "auth_mode": ep.auth_mode,
                    "max_request_bytes": ep.max_request_bytes,
                    "max_response_bytes": ep.max_response_bytes,
                    "timeout_seconds": ep.timeout_seconds,
                    "rate_limit_per_minute": ep.rate_limit_per_minute,
                    "allow_redirects": ep.allow_redirects,
                    # base_url and auth_config_key are DELIBERATELY omitted.
                }
                for sid, ep in sorted(self.endpoints.items())
            },
        }


@dataclass(frozen=True)
class EgressOperation:
    """A single named-service operation requested by an execution.

    The caller addresses a service by ``service_id`` + ``path`` (never a full URL). ``op``
    is a free-form capability label (read | write | transform | ...) for audit/trace only.
    """

    service_id: str
    method: str = "GET"
    path: str = "/"
    query: dict[str, str] = field(default_factory=dict)
    body: object = None                      # dict/list/str/None; serialised as JSON when dict/list
    op: str = "read"
    # Guard: a raw URL supplied here is a hard denial (CR-EGRESS-004/008). Callers must
    # never pass a URL; this field lets the broker detect and reject the attempt loudly.
    raw_url: str = ""


@dataclass
class EgressResult:
    """The outcome of one brokered outbound call (or its denial)."""

    service_id: str
    method: str
    path: str
    op: str = "read"
    allowed: bool = False
    reason: str = ""                         # "" when allowed; a REASON_* code when denied
    status_code: int = 0                     # upstream HTTP status when the call was made
    response_json: object = None
    response_text: str = ""
    request_bytes: int = 0
    response_bytes: int = 0
    latency_ms: int = 0
    secrets_redacted: bool = False
    secret_findings: int = 0
    correlation_id: str = ""

    def to_payload(self) -> dict:
        """API/MCP/A2A-facing payload (secret-free; no resolved URL or credential)."""
        out = {
            "service_id": self.service_id,
            "method": self.method,
            "path": self.path,
            "op": self.op,
            "allowed": self.allowed,
            "status_code": self.status_code,
            "request_bytes": self.request_bytes,
            "response_bytes": self.response_bytes,
            "latency_ms": self.latency_ms,
            "secrets_redacted": self.secrets_redacted,
            "secret_findings": self.secret_findings,
        }
        if self.reason:
            out["reason"] = self.reason
        if self.allowed:
            if self.response_json is not None:
                out["response_json"] = self.response_json
            if self.response_text:
                out["response_text"] = self.response_text
        return out
