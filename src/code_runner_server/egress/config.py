"""Service-egress configuration loading (W28I-1240, CR-EGRESS-002).

The SERVICE-LEVEL allowlist and profile-narrowing definitions are loaded through
``cloud_dog_config`` from the startup/env/config context (Vault/env/defaults.yaml). There
are NO hardcoded FQDNs, URLs, ports, API keys, tokens, or Vault paths in code — every
operational value comes from the resolved config section. A relative/empty config yields a
default-deny (disabled) egress policy.

``cloud_dog_config`` returns nested config as ``Mapping`` objects (``mappingproxy``), and it
represents env-var-indexed lists (``CLOUD_DOG__EGRESS__SERVICES__0__ID`` ...) as a mapping
keyed by the string indices ``"0"``, ``"1"`` .... This loader accepts both the YAML list form
and that index-keyed mapping form so the same policy can be expressed in defaults.yaml or via
deploy env vars.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field

from .models import EgressProfile, ServiceEndpoint

_ALLOWED_METHODS = ("GET", "POST", "PUT", "PATCH", "DELETE", "HEAD")


@dataclass(frozen=True)
class EgressConfig:
    """The parsed service-level egress policy."""

    enabled: bool = False
    verify_tls: bool = True
    endpoints: dict[str, ServiceEndpoint] = field(default_factory=dict)
    profiles: dict[str, EgressProfile] = field(default_factory=dict)

    def service_ids(self) -> list[str]:
        return sorted(self.endpoints)


def _as_bool(value: object, default: bool = False) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        return value.strip().lower() in {"1", "true", "yes", "on"}
    if value is None:
        return default
    return bool(value)


def _as_int(value: object, default: int) -> int:
    try:
        return int(value)  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return default


def _as_float(value: object, default: float) -> float:
    try:
        return float(value)  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return default


def _as_list(value: object) -> list:
    """Normalise a value into a list.

    Accepts a list/tuple as-is, and an index-keyed Mapping (``{"0": .., "1": ..}`` — the
    env-var list form from cloud_dog_config) as an ordered list. A non-index-keyed Mapping or
    a scalar is wrapped in a single-element list.
    """
    if value is None:
        return []
    if isinstance(value, (list, tuple)):
        return list(value)
    if isinstance(value, Mapping):
        keys = list(value.keys())
        if keys and all(str(k).isdigit() for k in keys):
            return [value[k] for k in sorted(keys, key=lambda k: int(str(k)))]
        return [value]
    return [value]


def _is_index_mapping(value: object) -> bool:
    if not isinstance(value, Mapping):
        return False
    keys = list(value.keys())
    return bool(keys) and all(str(k).isdigit() for k in keys)


def _upper_methods(raw: object, default: tuple[str, ...] = ()) -> tuple[str, ...]:
    items = _as_list(raw)
    if not items:
        return default
    out: list[str] = []
    for m in items:
        u = str(m).strip().upper()
        if u in _ALLOWED_METHODS and u not in out:
            out.append(u)
    return tuple(out) or default


def _str_tuple(raw: object) -> tuple[str, ...]:
    items = _as_list(raw)
    return tuple(str(x).strip() for x in items if str(x).strip())


@dataclass(frozen=True)
class _Parsed:
    pass


def parse_egress_config(cfg: Mapping | dict | None) -> EgressConfig:
    """Parse the ``egress`` config section into an :class:`EgressConfig`.

    ``cfg`` is the raw ``egress`` mapping (e.g. from ``get_config('egress')``). Secure,
    default-deny values are the defaults: missing/empty config -> ``enabled=False`` and no
    endpoints, so nothing is reachable.
    """
    cfg = cfg or {}
    enabled = _as_bool(cfg.get("enabled"), False)
    verify_tls = _as_bool(cfg.get("verify_tls"), True)

    d_timeout = _as_float(cfg.get("default_timeout_seconds"), 10.0)
    d_rate = _as_int(cfg.get("default_rate_limit_per_minute"), 60)
    d_req = _as_int(cfg.get("default_max_request_bytes"), 1_048_576)
    d_resp = _as_int(cfg.get("default_max_response_bytes"), 4_194_304)

    endpoints: dict[str, ServiceEndpoint] = {}
    raw_services = cfg.get("services")
    # Accept: a list of {id: ...}; an index-keyed mapping ({"0": {...}}); or an id-keyed
    # mapping ({"index-retriever": {...}}).
    if isinstance(raw_services, Mapping) and not _is_index_mapping(raw_services):
        service_items = [{"id": k, **dict(v or {})} for k, v in raw_services.items()]
    else:
        service_items = _as_list(raw_services)
    for entry in service_items:
        if not isinstance(entry, Mapping):
            continue
        sid = str(entry.get("id") or entry.get("service_id") or "").strip()
        if not sid:
            continue
        endpoints[sid] = ServiceEndpoint(
            service_id=sid,
            base_url=str(entry.get("base_url", "") or "").strip(),
            methods=_upper_methods(entry.get("methods"), ("GET",)),
            path_patterns=_str_tuple(entry.get("path_patterns")),
            auth_mode=str(entry.get("auth_mode", "none") or "none").strip().lower(),
            auth_config_key=str(entry.get("auth_config_key", "") or "").strip(),
            auth_header=str(entry.get("auth_header", "X-API-Key") or "X-API-Key").strip(),
            max_request_bytes=_as_int(entry.get("max_request_bytes"), d_req),
            max_response_bytes=_as_int(entry.get("max_response_bytes"), d_resp),
            timeout_seconds=_as_float(entry.get("timeout_seconds"), d_timeout),
            rate_limit_per_minute=_as_int(entry.get("rate_limit_per_minute"), d_rate),
            allow_redirects=_as_bool(entry.get("allow_redirects"), False),
        )

    profiles: dict[str, EgressProfile] = {}
    raw_profiles = cfg.get("profiles")
    if isinstance(raw_profiles, Mapping):
        for name, pdef in raw_profiles.items():
            pdef = pdef or {}
            services = pdef.get("services") if isinstance(pdef, Mapping) else {}
            norm: dict[str, dict] = {}
            if isinstance(services, Mapping) and not _is_index_mapping(services):
                for sid, sdef in services.items():
                    sdef = sdef or {}
                    narrowed: dict = {}
                    if isinstance(sdef, Mapping) and sdef.get("methods") is not None:
                        narrowed["methods"] = _upper_methods(sdef.get("methods"))
                    if isinstance(sdef, Mapping) and sdef.get("path_patterns") is not None:
                        narrowed["path_patterns"] = _str_tuple(sdef.get("path_patterns"))
                    norm[str(sid).strip()] = narrowed
            else:
                # a bare list (or index-keyed mapping) of service ids selects them
                for sid in _as_list(services):
                    norm[str(sid).strip()] = {}
            profiles[str(name).strip()] = EgressProfile(
                name=str(name).strip(),
                services=norm,
                require_permission=_as_bool(pdef.get("require_permission") if isinstance(pdef, Mapping) else False, False),
            )

    return EgressConfig(enabled=enabled, verify_tls=verify_tls, endpoints=endpoints, profiles=profiles)


def load_egress_config() -> EgressConfig:
    """Load the egress config via ``cloud_dog_config`` (deploy env / Vault / defaults).

    Never reads ``os.environ`` directly (RULES §1.4.1). Falls back to default-deny if the
    config package is unavailable or the section is absent.
    """
    try:
        from cloud_dog_config import get_config
        raw = get_config("egress")
    except Exception:  # noqa: BLE001 — absent config -> default-deny, never crash startup
        raw = None
    return parse_egress_config(raw if isinstance(raw, Mapping) else None)
