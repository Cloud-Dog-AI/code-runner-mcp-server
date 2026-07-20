"""Effective service-egress allowlist resolver (W28I-1240, CR-EGRESS-003/004/006).

The effective allowlist a caller may use for an execution is:

    service-level(config)  ∩  profile-level(narrowing)  ∩  caller RBAC  ∩  request selection

A profile can only NARROW; RBAC can only REMOVE; the request can only SELECT a subset.
Nothing here can introduce a service, endpoint, method, host, or credential that the
service-level config did not already confirm.
"""

from __future__ import annotations

import re

from . import errors
from .config import EgressConfig
from .models import EffectiveAllowlist, ServiceEndpoint

# RBAC permissions (CR-EGRESS-006). Mirrored into src/servers/auth.py ROLE_PERMISSIONS.
PERM_EXECUTE = "code:egress:execute"          # run an execution that uses service egress
PERM_ADMIN = "code:egress:admin"              # administer/view the full service allowlist
PERM_AUDIT = "code:egress:audit"              # read egress audit / status
PERM_PROFILE_PREFIX = "code:egress:profile:"  # profile-specific: code:egress:profile:<name>


def path_matches(pattern: str, path: str) -> bool:
    """Glob-style path match. ``*`` matches within one segment, ``**`` across segments.

    Matching is exact end-to-end (anchored) and never allows traversal: the request path
    is normalised first and a normalised path that escaped the root ('..') never matches.
    """
    pattern = pattern.strip()
    path = path.strip()
    if not pattern:
        return False
    if pattern == path:
        return True
    # Build an anchored regex from the glob. Order matters: replace ** before *.
    out = []
    i = 0
    while i < len(pattern):
        c = pattern[i]
        if c == "*":
            if pattern[i:i + 2] == "**":
                out.append(".*")
                i += 2
                continue
            out.append("[^/]*")
            i += 1
            continue
        out.append(re.escape(c))
        i += 1
    regex = "^" + "".join(out) + "$"
    return re.match(regex, path) is not None


def normalise_request_path(path: str) -> str:
    """Normalise a request path and reject traversal / absolute-URL smuggling.

    Returns the cleaned path (always starting with '/'). Raises EgressDenied(ARBITRARY_URL)
    if the value looks like a URL (has a scheme or '//host') or escapes the root.
    """
    import posixpath

    raw = (path or "/").strip()
    lowered = raw.lower()
    if "://" in lowered or lowered.startswith("//") or raw.startswith("\\"):
        raise errors.EgressDenied(
            errors.REASON_ARBITRARY_URL,
            "path must be a service-relative path, not a URL",
            status_class=400,
        )
    if "@" in raw.split("?", 1)[0]:
        raise errors.EgressDenied(
            errors.REASON_ARBITRARY_URL, "userinfo not permitted in path", status_class=400
        )
    if not raw.startswith("/"):
        raw = "/" + raw
    # Split query off before normalising the path portion.
    path_part, _, query = raw.partition("?")
    # Reject any '..' segment outright — even one that would clamp safely at root — so a
    # traversal attempt is a loud, explicit denial rather than a silently-rewritten path.
    if ".." in path_part.split("/"):
        raise errors.EgressDenied(
            errors.REASON_PATH_NOT_ALLOWED, "path traversal denied", status_class=400
        )
    norm = posixpath.normpath(path_part)
    if norm == ".":
        norm = "/"
    if norm.startswith("..") or "/.." in norm:
        raise errors.EgressDenied(
            errors.REASON_PATH_NOT_ALLOWED, "path traversal denied", status_class=400
        )
    if not norm.startswith("/"):
        norm = "/" + norm
    return norm + (("?" + query) if query else "")


class EffectiveAllowlistResolver:
    """Resolves the effective allowlist for a caller + profile + request selection."""

    def __init__(self, config: EgressConfig) -> None:
        self.config = config

    # -- preconditions (precise reason codes) --------------------------------------
    def preflight(self, *, permissions: set[str], profile_name: str = "") -> str | None:
        """Return a REASON_* code if egress cannot proceed at all for this caller, else None."""
        if not self.config.enabled:
            return errors.REASON_EGRESS_DISABLED
        if PERM_EXECUTE not in (permissions or set()):
            return errors.REASON_RBAC_DENIED
        if profile_name:
            profile = self.config.profiles.get(profile_name)
            if profile is None:
                return errors.REASON_PROFILE_NOT_FOUND
            if profile.require_permission and (PERM_PROFILE_PREFIX + profile_name) not in permissions:
                return errors.REASON_PROFILE_RBAC_DENIED
        return None

    # -- effective allowlist -------------------------------------------------------
    def resolve(
        self,
        *,
        permissions: set[str],
        profile_name: str = "",
        requested_service_ids: list[str] | None = None,
    ) -> EffectiveAllowlist:
        """Compute the effective allowlist (service ∩ profile ∩ RBAC ∩ request).

        When a precondition fails (egress disabled, no execute perm, unknown/forbidden
        profile) the returned allowlist has no endpoints; ``caller_can_egress`` still
        reflects whether the caller holds the execute permission.
        """
        permissions = permissions or set()
        can_egress = PERM_EXECUTE in permissions
        if self.preflight(permissions=permissions, profile_name=profile_name) is not None:
            return EffectiveAllowlist(endpoints={}, profile=profile_name, caller_can_egress=can_egress)

        # 1. service-level set
        base: dict[str, ServiceEndpoint] = dict(self.config.endpoints)

        # 2. profile narrowing (SELECT subset + narrow methods/paths)
        if profile_name:
            profile = self.config.profiles[profile_name]
            narrowed: dict[str, ServiceEndpoint] = {}
            for sid, sel in profile.services.items():
                ep = base.get(sid)
                if ep is None:
                    continue  # a profile cannot introduce a new service
                narrowed[sid] = ep.with_narrowing(
                    methods=sel.get("methods"),
                    path_patterns=sel.get("path_patterns"),
                )
            base = narrowed

        # 3. request selection (SELECT subset only)
        if requested_service_ids:
            wanted = set(requested_service_ids)
            base = {sid: ep for sid, ep in base.items() if sid in wanted}

        # 4. drop endpoints emptied by narrowing (no methods or no paths left)
        effective = {
            sid: ep for sid, ep in base.items() if ep.methods and ep.path_patterns
        }
        return EffectiveAllowlist(
            endpoints=effective, profile=profile_name, caller_can_egress=can_egress
        )
