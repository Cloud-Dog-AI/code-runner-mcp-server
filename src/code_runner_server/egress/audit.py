"""Service-egress audit emission (W28I-1240, CR-EGRESS-007).

Every allowed or denied outbound attempt emits a PS-AUDIT-LOG event through
``cloud_dog_logging`` (never stdlib logging, never a bespoke audit writer). Recorded
fields: execution/job id, caller subject + roles, tenant/profile, requested service id,
allowed/denied outcome, reason, method + path template, target service id, status class,
byte counts, latency, correlation id, and request/response payload HASHES. Raw secrets,
credentials, request bodies, and response bodies are never logged.
"""

from __future__ import annotations

import hashlib

from .models import EgressResult


def _hash(data: object) -> str:
    """Stable non-reversible hash of a payload for audit correlation (never the raw value)."""
    if data is None:
        return ""
    if isinstance(data, bytes):
        raw = data
    elif isinstance(data, str):
        raw = data.encode("utf-8", "replace")
    else:
        import json

        try:
            raw = json.dumps(data, sort_keys=True, default=str).encode("utf-8", "replace")
        except Exception:  # noqa: BLE001
            raw = repr(data).encode("utf-8", "replace")
    return "sha256:" + hashlib.sha256(raw).hexdigest()[:32]


def emit_egress_audit(
    result: EgressResult,
    *,
    subject: str = "",
    roles: list[str] | None = None,
    tenant: str = "",
    profile: str = "",
    execution_id: str = "",
    job_id: str = "",
    request_body: object = None,
    client_ip: str = "",
) -> None:
    """Emit one PS-AUDIT-LOG egress event. Never raises (audit must not break a request)."""
    try:
        from cloud_dog_logging import get_audit_logger
        from cloud_dog_logging.audit_schema import Actor, Target

        actor = Actor(
            type="user" if subject and subject != "anonymous" else "user",
            id=subject or "anonymous",
            roles=list(roles or []),
            ip=client_ip or None,
        )
        target = Target(
            type="programme-service",
            id=result.service_id,
            name=f"{result.method} {result.service_id}{result.path.split('?', 1)[0]}",
        )
        outcome = "success" if result.allowed else "denied"
        event_type = "egress.call" if result.allowed else "egress.deny"
        severity = "INFO" if result.allowed else "WARNING"
        logger = get_audit_logger()
        event = logger._build_event(  # noqa: SLF001 — canonical platform builder (cf. auth.py)
            event_type=event_type,
            actor=actor,
            action=result.op or "egress",
            outcome=outcome,
            target=target,
            severity=severity,
            status_code=result.status_code or 0,
            method=result.method,
        )
        # Attach the CR-EGRESS-007 detail fields to the event's structured metadata.
        details = {
            "egress_service_id": result.service_id,
            "egress_method": result.method,
            "egress_path_template": result.path.split("?", 1)[0],
            "egress_op": result.op,
            "egress_allowed": result.allowed,
            "egress_reason": result.reason or "",
            "egress_profile": profile,
            "egress_tenant": tenant,
            "egress_execution_id": execution_id,
            "egress_job_id": job_id,
            "egress_status_code": result.status_code,
            "egress_request_bytes": result.request_bytes,
            "egress_response_bytes": result.response_bytes,
            "egress_latency_ms": result.latency_ms,
            "egress_correlation_id": result.correlation_id,
            # NB: key names avoid the substring "secret"/"token"/"password" so the
            # cloud_dog_logging mask does not blank these non-sensitive flags/counts.
            "egress_redaction_applied": result.secrets_redacted,
            "egress_redaction_count": result.secret_findings,
            "egress_request_hash": _hash(request_body),
            "egress_response_hash": _hash(result.response_text or result.response_json),
        }
        # cloud_dog_logging events carry a details/metadata dict; set it defensively.
        for attr in ("details", "metadata", "extra"):
            if hasattr(event, attr):
                current = getattr(event, attr) or {}
                if isinstance(current, dict):
                    current.update(details)
                    setattr(event, attr, current)
                break
        logger.emit(event)
    except Exception:  # noqa: BLE001 — never break the request on audit emission
        pass
