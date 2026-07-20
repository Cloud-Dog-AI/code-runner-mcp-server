"""Service-egress denial errors and stable reason codes (W28I-1240).

Every denial carries a stable ``reason`` code so the API/MCP/A2A/WebUI/audit surfaces
report the SAME machine-readable reason for the SAME condition (CR-EGRESS-005). Denials
never leak the resolved target URL or any credential.
"""

from __future__ import annotations


class EgressError(Exception):
    """Base class for service-egress errors."""


# Stable denial reason codes (CR-EGRESS-005/007/008). These are contract values —
# tests, audit rows, and the WebUI badge map all key off them.
REASON_EGRESS_DISABLED = "egress_disabled"                 # service-level egress off (default-deny)
REASON_RBAC_DENIED = "rbac_denied"                         # caller lacks code:egress:execute
REASON_PROFILE_NOT_FOUND = "profile_not_found"             # named profile does not exist
REASON_PROFILE_RBAC_DENIED = "profile_rbac_denied"         # caller lacks code:egress:profile:<name>
REASON_SERVICE_NOT_ALLOWED = "service_not_allowed"         # service id not in effective allowlist
REASON_SERVICE_NOT_CONFIGURED = "service_not_configured"   # allowed but no base_url resolved
REASON_METHOD_NOT_ALLOWED = "method_not_allowed"           # HTTP method not permitted
REASON_PATH_NOT_ALLOWED = "path_not_allowed"               # path matches no allowed pattern
REASON_ARBITRARY_URL = "arbitrary_url_denied"              # a raw URL was supplied instead of service id
REASON_UNCONFIGURED_HOST = "unconfigured_host_denied"      # resolved host != configured host
REASON_IP_LITERAL = "ip_literal_denied"                    # target resolves to an IP literal
REASON_LOOPBACK = "loopback_denied"                        # localhost / 127.0.0.0/8 / ::1
REASON_METADATA = "metadata_denied"                        # link-local / cloud metadata range
REASON_REDIRECT_UNALLOWED = "redirect_to_unallowed_host"   # 3xx Location to a non-allowed host
REASON_REQUEST_TOO_LARGE = "request_too_large"             # request body over max_request_bytes
REASON_RESPONSE_TOO_LARGE = "response_too_large"           # response body over max_response_bytes
REASON_RATE_LIMITED = "rate_limited"                       # per-service/per-caller rate cap hit
REASON_TIMEOUT = "egress_timeout"                          # outbound call exceeded timeout
REASON_UPSTREAM_ERROR = "upstream_error"                   # transport error reaching the service


class EgressDenied(EgressError):
    """Raised (or returned as a decision) when an outbound attempt is denied.

    ``reason`` is one of the stable REASON_* codes above. ``detail`` is a
    human-readable, secret-free explanation. ``status_class`` gives the HTTP status
    class an API surface should map to (403 for RBAC/policy, 400 for request shape,
    429 for rate limit, 502 for upstream/timeout).
    """

    def __init__(self, reason: str, detail: str = "", *, status_class: int = 403) -> None:
        self.reason = reason
        self.detail = detail or reason
        self.status_class = status_class
        super().__init__(f"{reason}: {self.detail}")
