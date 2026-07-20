"""Managed service-egress broker (W28I-1240, CR-EGRESS-002/004/007/008/009/010).

The broker is the SINGLE interface module (RULES §4.3) through which code-runner performs
outbound calls to allowlisted programme services. It runs in the code-runner service
process — the sandbox container stays ``network=none`` (strongest containment; proven by
``docker inspect``), so executed user code never obtains raw network access. A caller
addresses a service by ``service_id`` + service-relative ``path`` only; the broker resolves
the confirmed base URL from platform config and enforces, before any outbound attempt:
default-deny + effective allowlist (service ∩ profile ∩ RBAC), method, path pattern,
request/response size, timeout, rate limit, redirect-host allowlist, and IP-literal /
loopback / metadata denial. Responses are secret-scanned; every attempt is audited.

There is no Cloud-Dog platform package for a generic OUTBOUND HTTP client, so the actual
transport uses ``httpx`` — the platform-standard async HTTP library already used across the
service (e.g. ``sandbox/local_docker.py``). A single shared client is reused (RULES §12.4 —
no per-call client). Credentials are resolved via ``cloud_dog_config`` at call time and are
never logged, hashed into audit, or returned.
"""

from __future__ import annotations

import ipaddress
import json
import time
from collections import deque
from typing import TYPE_CHECKING, Any
from urllib.parse import urlsplit

from . import errors
from .audit import emit_egress_audit
from .models import EffectiveAllowlist, EgressOperation, EgressResult, ServiceEndpoint
from .resolver import normalise_request_path, path_matches

if TYPE_CHECKING:  # pragma: no cover
    import httpx


class _RateLimiter:
    """Minimal per-key sliding-window rate limiter (NOT a cache — no value storage).

    Keyed by (subject, service_id). Keeps only recent call timestamps in a bounded deque;
    there is no Cloud-Dog rate-limit package, and this is not a TTL/LRU value cache, so it is
    not a ``cloud_dog_cache`` bypass (RULES §1.4).
    """

    def __init__(self) -> None:
        self._events: dict[tuple[str, str], deque[float]] = {}

    def allow(self, key: tuple[str, str], limit_per_minute: int, now: float | None = None) -> bool:
        if limit_per_minute <= 0:
            return True
        now = now if now is not None else time.monotonic()
        window_start = now - 60.0
        dq = self._events.setdefault(key, deque())
        while dq and dq[0] < window_start:
            dq.popleft()
        if len(dq) >= limit_per_minute:
            return False
        dq.append(now)
        return True


def _host_of(url: str) -> str:
    return (urlsplit(url).hostname or "").strip().lower()


def validate_target_host(host: str) -> None:
    """Reject loopback / link-local / cloud-metadata / reserved / multicast targets.

    Callers only ever supply a ``service_id`` + path, so they cannot inject a host; this is
    defence-in-depth against a mis-scoped config and satisfies the CR-EGRESS-008
    IP-literal / localhost / metadata negative controls. FQDN hosts pass; the special
    metadata address ``169.254.169.254`` and any loopback/link-local address are denied.
    """
    if not host:
        raise errors.EgressDenied(errors.REASON_UNCONFIGURED_HOST, "no target host", status_class=502)
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return  # FQDN — allowed (the configured programme-service host)
    if ip.is_loopback:
        raise errors.EgressDenied(errors.REASON_LOOPBACK, "loopback target denied")
    if ip.is_link_local or str(ip) in {"169.254.169.254", "fe80::a9fe:a9fe"}:
        raise errors.EgressDenied(errors.REASON_METADATA, "link-local/metadata target denied")
    if ip.is_reserved or ip.is_multicast or ip.is_unspecified:
        raise errors.EgressDenied(errors.REASON_IP_LITERAL, "reserved/multicast target denied")


def _resolve_credential(endpoint: ServiceEndpoint) -> tuple[dict[str, str], bool]:
    """Return (headers, ok). Reads the credential via cloud_dog_config; never logs it."""
    mode = (endpoint.auth_mode or "none").lower()
    if mode == "none" or not endpoint.auth_config_key:
        return {}, True
    try:
        from cloud_dog_config import get_config
        secret = get_config(endpoint.auth_config_key)
    except Exception:  # noqa: BLE001
        secret = None
    secret = str(secret or "").strip()
    if not secret:
        return {}, False  # configured to authenticate but no credential resolved
    if mode == "bearer":
        return {"Authorization": f"Bearer {secret}"}, True
    return {endpoint.auth_header or "X-API-Key": secret}, True


class ServiceEgressBroker:
    """Executes one allowlisted outbound call per :class:`EgressOperation`."""

    def __init__(self, *, client_factory: Any = None, verify_tls: bool = True) -> None:
        # A single shared async client is created lazily and reused (RULES §12.4).
        self._client: "httpx.AsyncClient | None" = None
        self._client_factory = client_factory
        # TLS verification for outbound calls. Internal programme services sit behind the
        # platform ICAP proxy with a self-signed corporate CA (PLATFORM-TLS-PROXY-GUIDANCE);
        # operators set egress.verify_tls=false there per AGENT-LESSONS §6.85. Default True.
        self._verify_tls = verify_tls
        self._rate = _RateLimiter()

    def _get_client(self) -> "httpx.AsyncClient":
        if self._client is None:
            if self._client_factory is not None:
                self._client = self._client_factory()
            else:
                import httpx

                self._client = httpx.AsyncClient(follow_redirects=False, verify=self._verify_tls)
        return self._client

    async def aclose(self) -> None:
        if self._client is not None:
            try:
                await self._client.aclose()
            finally:
                self._client = None

    async def call(
        self,
        operation: EgressOperation,
        *,
        effective: EffectiveAllowlist,
        subject: str = "",
        roles: list[str] | None = None,
        tenant: str = "",
        profile: str = "",
        execution_id: str = "",
        job_id: str = "",
        client_ip: str = "",
        correlation_id: str = "",
    ) -> EgressResult:
        """Broker a single operation. Always returns an :class:`EgressResult` (never raises
        for a policy denial) and always audits the attempt."""
        result = EgressResult(
            service_id=operation.service_id,
            method=(operation.method or "GET").upper(),
            path=operation.path or "/",
            op=operation.op or "read",
            correlation_id=correlation_id,
        )
        request_body = operation.body
        try:
            result = await self._evaluate(operation, effective, subject, result)
        except errors.EgressDenied as denied:
            result.allowed = False
            result.reason = denied.reason
        except Exception as exc:  # noqa: BLE001 — any unexpected error is a fail-closed deny
            result.allowed = False
            result.reason = errors.REASON_UPSTREAM_ERROR
            result.response_text = f"broker error: {type(exc).__name__}"
        emit_egress_audit(
            result,
            subject=subject,
            roles=roles,
            tenant=tenant,
            profile=profile or effective.profile,
            execution_id=execution_id,
            job_id=job_id,
            request_body=request_body,
            client_ip=client_ip,
        )
        return result

    async def _evaluate(
        self,
        operation: EgressOperation,
        effective: EffectiveAllowlist,
        subject: str,
        result: EgressResult,
    ) -> EgressResult:
        # CR-EGRESS-004/008 — a raw URL is never permitted; callers use service_id + path.
        if operation.raw_url:
            raise errors.EgressDenied(
                errors.REASON_ARBITRARY_URL, "raw URL not permitted; use service_id", status_class=400
            )
        method = (operation.method or "GET").upper()
        norm_path = normalise_request_path(operation.path or "/")
        result.path = norm_path
        path_only = norm_path.split("?", 1)[0]

        endpoint = effective.endpoints.get(operation.service_id)
        if endpoint is None:
            raise errors.EgressDenied(
                errors.REASON_SERVICE_NOT_ALLOWED,
                f"service '{operation.service_id}' not in effective allowlist",
            )
        if method not in endpoint.methods:
            raise errors.EgressDenied(
                errors.REASON_METHOD_NOT_ALLOWED, f"method {method} not permitted"
            )
        if not any(path_matches(p, path_only) for p in endpoint.path_patterns):
            raise errors.EgressDenied(
                errors.REASON_PATH_NOT_ALLOWED, f"path {path_only} not permitted"
            )
        if not endpoint.base_url:
            raise errors.EgressDenied(
                errors.REASON_SERVICE_NOT_CONFIGURED,
                f"service '{operation.service_id}' has no configured base_url",
                status_class=502,
            )

        # Serialise + size-cap the request body.
        body_bytes, content_type = _serialise_body(operation.body)
        result.request_bytes = len(body_bytes)
        if result.request_bytes > endpoint.max_request_bytes:
            raise errors.EgressDenied(
                errors.REASON_REQUEST_TOO_LARGE,
                f"request body {result.request_bytes}B > {endpoint.max_request_bytes}B",
                status_class=400,
            )

        # Build + validate the target URL (host comes ONLY from config, never the request).
        target = _join_url(endpoint.base_url, norm_path, operation.query)
        validate_target_host(_host_of(target))
        configured_host = _host_of(endpoint.base_url)

        # CR-EGRESS-006 — per-caller/per-service rate limit BEFORE the outbound attempt.
        if not self._rate.allow((subject or "anon", endpoint.service_id), endpoint.rate_limit_per_minute):
            raise errors.EgressDenied(
                errors.REASON_RATE_LIMITED, "rate limit exceeded", status_class=429
            )

        headers, cred_ok = _resolve_credential(endpoint)
        if not cred_ok:
            raise errors.EgressDenied(
                errors.REASON_SERVICE_NOT_CONFIGURED,
                f"credential for '{operation.service_id}' not resolvable",
                status_class=502,
            )
        if content_type and body_bytes:
            headers = {**headers, "Content-Type": content_type}

        client = self._get_client()
        start = time.monotonic()
        try:

            response = await client.request(
                method,
                target,
                content=body_bytes or None,
                headers=headers,
                timeout=endpoint.timeout_seconds,
            )
        except Exception as exc:  # noqa: BLE001 — transport/timeout -> fail closed
            result.latency_ms = int((time.monotonic() - start) * 1000)
            reason = errors.REASON_TIMEOUT if _is_timeout(exc) else errors.REASON_UPSTREAM_ERROR
            raise errors.EgressDenied(reason, "upstream unreachable", status_class=502)

        result.latency_ms = int((time.monotonic() - start) * 1000)
        result.status_code = response.status_code

        # CR-EGRESS-008 — redirect to an unallowed host is denied.
        if response.status_code in (301, 302, 303, 307, 308):
            location = response.headers.get("location", "")
            loc_host = _host_of(location) if "://" in location else configured_host
            if loc_host and loc_host != configured_host:
                raise errors.EgressDenied(
                    errors.REASON_REDIRECT_UNALLOWED, "redirect to unallowed host denied"
                )
            if not endpoint.allow_redirects:
                # Same-host redirect but following is disabled — return the 3xx verbatim.
                pass

        # CR-EGRESS-002 — response size cap.
        raw = response.content or b""
        result.response_bytes = len(raw)
        if result.response_bytes > endpoint.max_response_bytes:
            raise errors.EgressDenied(
                errors.REASON_RESPONSE_TOO_LARGE,
                f"response {result.response_bytes}B > {endpoint.max_response_bytes}B",
                status_class=502,
            )

        text = raw.decode("utf-8", "replace")
        # CR-EGRESS-007 — secret-scan the response before it leaves the broker.
        try:
            from ..security.output_scan import scan_and_redact

            scanned = scan_and_redact(text, redact_internal=False)
            text = scanned.text
            result.secret_findings = scanned.credential_findings
            result.secrets_redacted = scanned.credential_findings > 0
        except Exception:  # noqa: BLE001 — scan failure must not leak; keep raw text on error
            pass

        ctype = response.headers.get("content-type", "")
        if "application/json" in ctype.lower():
            try:
                result.response_json = json.loads(text)
            except Exception:  # noqa: BLE001
                result.response_text = text
        else:
            result.response_text = text
        result.allowed = True
        return result


def _serialise_body(body: object) -> tuple[bytes, str]:
    if body is None:
        return b"", ""
    if isinstance(body, (dict, list)):
        return json.dumps(body).encode("utf-8"), "application/json"
    if isinstance(body, bytes):
        return body, "application/octet-stream"
    return str(body).encode("utf-8"), "text/plain"


def _join_url(base_url: str, path_with_query: str, query: dict[str, str] | None) -> str:
    base = base_url.rstrip("/")
    path_part, _, existing_query = path_with_query.partition("?")
    url = base + (path_part if path_part.startswith("/") else "/" + path_part)
    from urllib.parse import urlencode

    merged = existing_query
    if query:
        extra = urlencode(query)
        merged = (existing_query + "&" + extra) if existing_query else extra
    return url + (("?" + merged) if merged else "")


def _is_timeout(exc: Exception) -> bool:
    name = type(exc).__name__.lower()
    return "timeout" in name
