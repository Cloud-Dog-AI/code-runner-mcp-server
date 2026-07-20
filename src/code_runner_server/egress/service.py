"""EgressService facade (W28I-1240).

Ties the config → resolver → broker together and provides the operations the API / MCP /
A2A / AJOBS / WebUI surfaces call. Guarantees consistent allow/deny results across every
surface (CR-EGRESS-005): they all go through this one object with the same effective
allowlist and the same broker. Keeps a bounded, redacted, in-process call trace for the
run-history / audit-view surfaces (durable audit still goes to ``cloud_dog_logging``).
"""

from __future__ import annotations

from collections import deque
from typing import Any

from .broker import ServiceEgressBroker
from .config import EgressConfig, load_egress_config
from .models import EffectiveAllowlist, EgressOperation, EgressResult
from .resolver import EffectiveAllowlistResolver


def _coerce_operations(raw: Any) -> list[EgressOperation]:
    ops: list[EgressOperation] = []
    for item in raw or []:
        if isinstance(item, EgressOperation):
            ops.append(item)
            continue
        if not isinstance(item, dict):
            continue
        ops.append(
            EgressOperation(
                service_id=str(item.get("service_id", "") or "").strip(),
                method=str(item.get("method", "GET") or "GET").strip().upper(),
                path=str(item.get("path", "/") or "/"),
                query={str(k): str(v) for k, v in (item.get("query") or {}).items()},
                body=item.get("body"),
                op=str(item.get("op", "read") or "read"),
                raw_url=str(item.get("url", "") or item.get("raw_url", "") or "").strip(),
            )
        )
    return ops


class EgressService:
    """High-level service-egress capability."""

    def __init__(
        self,
        config: EgressConfig | None = None,
        *,
        broker: ServiceEgressBroker | None = None,
        trace_size: int = 200,
    ) -> None:
        self.config = config or load_egress_config()
        self.resolver = EffectiveAllowlistResolver(self.config)
        self.broker = broker or ServiceEgressBroker(verify_tls=self.config.verify_tls)
        self._trace: deque[dict] = deque(maxlen=trace_size)

    # -- read/status surfaces ------------------------------------------------------
    def preflight(self, *, permissions: set[str], profile: str = "") -> str | None:
        return self.resolver.preflight(permissions=permissions, profile_name=profile)

    def effective_allowlist(
        self,
        *,
        permissions: set[str],
        profile: str = "",
        requested_service_ids: list[str] | None = None,
    ) -> EffectiveAllowlist:
        return self.resolver.resolve(
            permissions=permissions,
            profile_name=profile,
            requested_service_ids=requested_service_ids,
        )

    def status(self, *, permissions: set[str], profile: str = "") -> dict:
        """Caller-facing egress status: enabled flag, preflight reason, redacted effective
        allowlist, and available profile names (CR-EGRESS-011)."""
        reason = self.preflight(permissions=permissions, profile=profile)
        eff = self.effective_allowlist(permissions=permissions, profile=profile)
        return {
            "enabled": self.config.enabled,
            "can_egress": eff.caller_can_egress,
            "preflight_reason": reason or "",
            "profile": profile,
            "available_profiles": sorted(self.config.profiles),
            "effective_allowlist": eff.redacted_view(),
        }

    def admin_allowlist(self) -> dict:
        """Full SERVICE-LEVEL allowlist for administrators (code:egress:admin).

        Shows configured service ids, base-URL host, methods, path patterns, auth mode, and
        limits. Never shows the resolved credential (only the config KEY name is exposed).
        """
        from urllib.parse import urlsplit

        return {
            "enabled": self.config.enabled,
            "services": {
                sid: {
                    "host": (urlsplit(ep.base_url).hostname or ""),
                    "methods": sorted(ep.methods),
                    "path_patterns": sorted(ep.path_patterns),
                    "auth_mode": ep.auth_mode,
                    "auth_config_key": ep.auth_config_key,  # key NAME, not the secret
                    "max_request_bytes": ep.max_request_bytes,
                    "max_response_bytes": ep.max_response_bytes,
                    "timeout_seconds": ep.timeout_seconds,
                    "rate_limit_per_minute": ep.rate_limit_per_minute,
                    "allow_redirects": ep.allow_redirects,
                }
                for sid, ep in sorted(self.config.endpoints.items())
            },
            "profiles": {
                name: {
                    "services": {sid: dict(sel) for sid, sel in prof.services.items()},
                    "require_permission": prof.require_permission,
                }
                for name, prof in sorted(self.config.profiles.items())
            },
        }

    def trace(self, limit: int = 100) -> list[dict]:
        """Recent redacted outbound-call trace rows (run history / audit view)."""
        rows = list(self._trace)
        return rows[-limit:][::-1]

    # -- execute -------------------------------------------------------------------
    async def execute(
        self,
        operations: Any,
        *,
        permissions: set[str],
        profile: str = "",
        subject: str = "",
        roles: list[str] | None = None,
        tenant: str = "",
        execution_id: str = "",
        job_id: str = "",
        client_ip: str = "",
        correlation_id: str = "",
    ) -> dict:
        """Run a batch of named-service operations under the caller's effective allowlist.

        Every operation is evaluated + brokered + audited. When a precondition fails
        (egress disabled / no RBAC / unknown-or-forbidden profile) all operations are denied
        with that reason and nothing is dispatched.
        """
        ops = _coerce_operations(operations)
        reason = self.preflight(permissions=permissions, profile=profile)
        if reason is not None:
            results = [
                EgressResult(
                    service_id=o.service_id, method=o.method, path=o.path, op=o.op,
                    allowed=False, reason=reason, correlation_id=correlation_id,
                )
                for o in ops
            ]
            return self._summarise(results, profile=profile, preflight_reason=reason)

        eff = self.effective_allowlist(
            permissions=permissions,
            profile=profile,
            requested_service_ids=[o.service_id for o in ops] or None,
        )
        results: list[EgressResult] = []
        for op in ops:
            res = await self.broker.call(
                op,
                effective=eff,
                subject=subject,
                roles=roles,
                tenant=tenant,
                profile=profile,
                execution_id=execution_id,
                job_id=job_id,
                client_ip=client_ip,
                correlation_id=correlation_id,
            )
            results.append(res)
            self._record_trace(res, subject=subject, profile=profile, execution_id=execution_id, job_id=job_id)
        return self._summarise(results, profile=profile, preflight_reason="")

    def _record_trace(
        self, res: EgressResult, *, subject: str, profile: str, execution_id: str, job_id: str
    ) -> None:
        row = res.to_payload()
        # response bodies are NOT stored in the trace (only in the immediate response).
        row.pop("response_json", None)
        row.pop("response_text", None)
        row.update(
            {
                "subject": subject or "anonymous",
                "profile": profile,
                "execution_id": execution_id,
                "job_id": job_id,
            }
        )
        self._trace.append(row)

    @staticmethod
    def _summarise(results: list[EgressResult], *, profile: str, preflight_reason: str) -> dict:
        payloads = [r.to_payload() for r in results]
        allowed = sum(1 for r in results if r.allowed)
        denied = len(results) - allowed
        return {
            "status": "ok" if denied == 0 and results else ("empty" if not results else "denied"),
            "profile": profile,
            "preflight_reason": preflight_reason,
            "allowed_count": allowed,
            "denied_count": denied,
            "results": payloads,
        }
