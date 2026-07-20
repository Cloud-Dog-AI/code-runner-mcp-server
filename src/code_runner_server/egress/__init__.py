"""Code Runner allowlisted programme-service egress (W28I-1240).

Default-deny, allowlisted egress broker: executed workloads can move/get/manipulate data
through a controlled set of confirmed Cloud-Dog programme-service API endpoints, addressed
by service ID (never a URL). The sandbox container stays ``network=none``; all outbound
calls are performed by this code-runner-owned broker under the effective allowlist
(service-level ∩ profile-narrowing ∩ caller RBAC).
"""

from __future__ import annotations

from . import errors
from .broker import ServiceEgressBroker, validate_target_host
from .config import EgressConfig, load_egress_config, parse_egress_config
from .models import (
    EffectiveAllowlist,
    EgressOperation,
    EgressProfile,
    EgressResult,
    ServiceEndpoint,
)
from .resolver import (
    PERM_ADMIN,
    PERM_AUDIT,
    PERM_EXECUTE,
    PERM_PROFILE_PREFIX,
    EffectiveAllowlistResolver,
    path_matches,
)
from .service import EgressService

__all__ = [
    "errors",
    "EgressConfig",
    "EgressService",
    "ServiceEgressBroker",
    "EffectiveAllowlistResolver",
    "EffectiveAllowlist",
    "EgressOperation",
    "EgressProfile",
    "EgressResult",
    "ServiceEndpoint",
    "load_egress_config",
    "parse_egress_config",
    "validate_target_host",
    "path_matches",
    "PERM_EXECUTE",
    "PERM_ADMIN",
    "PERM_AUDIT",
    "PERM_PROFILE_PREFIX",
]
