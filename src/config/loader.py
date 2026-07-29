"""Typed runtime configuration authority for code-runner-mcp-server."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from cloud_dog_config import GlobalConfig, get_config, load_config
from cloud_dog_config.errors import ConfigError
from pydantic import BaseModel, ConfigDict, Field


class _ConfigModel(BaseModel):
    model_config = ConfigDict(extra="forbid")


class ServiceRuntimeConfig(_ConfigModel):
    name: str
    application: str
    version: str
    source_revision: str


class ApiServerRuntimeConfig(_ConfigModel):
    host: str
    port: int
    apikey: str
    user_apikey: str
    readonly_apikey: str
    restricted_apikey: str = ""


class ListenerRuntimeConfig(_ConfigModel):
    host: str
    port: int


class WebRuntimeConfig(ListenerRuntimeConfig):
    base_path: str
    proxy_timeout_seconds: float
    username: str
    password: str
    user_username: str
    user_password: str
    readonly_username: str
    readonly_password: str
    session_ttl_seconds: int


class SandboxRuntimeConfig(_ConfigModel):
    provider: str
    docker_host: str
    cpu_limit: int
    memory_limit: str
    disk_limit: str
    timeout_seconds: float
    max_timeout_seconds: float
    max_concurrent: int
    max_output_bytes: int
    network_access: bool
    python_image: str
    node_image: str
    whisper_model_host_path: str
    api_allowlist: list[str]
    seccomp_profile: str
    no_new_privileges: bool
    apparmor_profile: str
    pids_limit: int
    ulimit_nofile: int
    ulimit_nproc: int
    cap_drop_all: bool
    ipc_private: bool
    network_default_none: bool
    egress_proxy_url: str
    egress_network: str
    egress_no_proxy: str
    output_secret_scan: bool
    redact_internal_hosts: bool
    verify_image_signature: bool
    cosign_public_key: str
    cosign_identity: str
    cosign_oidc_issuer: str
    cosign_bin: str
    pre_exec_gate: bool
    pre_exec_block_patterns: bool
    max_code_bytes: int


class GenerationRuntimeConfig(_ConfigModel):
    default_language: str
    max_code_length: int
    temperature: float


class LlmRuntimeConfig(_ConfigModel):
    provider: str
    base_url: str
    fallback_base_url: str
    model: str
    api_key: str
    timeout_seconds: float
    allow_fake_generator: bool


class CodeRunnerRuntimeConfig(_ConfigModel):
    ui_dist: str
    public_origin: str
    # This is the typed source used while cloud_dog_config expands the hardened
    # sandbox image templates in ``sandbox.python_image`` and ``node_image``.
    # It remains in the validated snapshot so a configured interpolation input
    # cannot be rejected as an unowned extra setting.
    sandbox_registry: str = ""


class EgressRuntimeConfig(_ConfigModel):
    enabled: bool
    verify_tls: bool
    max_concurrent: int
    default_timeout_seconds: float
    default_rate_limit_per_minute: int
    default_max_request_bytes: int
    default_max_response_bytes: int
    services: list[dict[str, Any]]
    profiles: dict[str, Any]


class JobsRuntimeConfig(_ConfigModel):
    enabled: bool
    queue_name: str
    database_url: str
    payload_max_bytes: int


class CacheRuntimeConfig(_ConfigModel):
    enabled: bool
    backend: str
    ttl_seconds: int
    max_entries: int


class LoggingRuntimeConfig(_ConfigModel):
    level: str
    mask_keys: list[str]


class DatabaseRuntimeConfig(_ConfigModel):
    dialect: str
    database: str
    url: str | None = None


class RuntimeConfig(_ConfigModel):
    environment: str = Field(validation_alias="CLOUD_DOG_ENV")
    service: ServiceRuntimeConfig
    api_server: ApiServerRuntimeConfig
    web_server: WebRuntimeConfig
    mcp_server: ListenerRuntimeConfig
    a2a_server: ListenerRuntimeConfig
    sandbox: SandboxRuntimeConfig
    generation: GenerationRuntimeConfig
    llm: LlmRuntimeConfig
    code_runner: CodeRunnerRuntimeConfig
    egress: EgressRuntimeConfig
    jobs: JobsRuntimeConfig
    cache: CacheRuntimeConfig
    logging: LoggingRuntimeConfig
    log: dict[str, Any]
    database: DatabaseRuntimeConfig


def _plain(value: object) -> object:
    """Convert immutable platform-config containers to ordinary containers."""
    if isinstance(value, Mapping):
        return {str(key): _plain(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_plain(item) for item in value]
    return value


def _normalise_runtime_source(source: Mapping[str, object]) -> dict[str, object]:
    """Adapt the Vault/environment merge shape to the strict service schema.

    ``cloud_dog_config`` retains indexed environment overlays as mappings and
    includes its Vault transport section in a global snapshot.  The Code
    Runner runtime deliberately validates only its owned configuration, so
    normalise those transport representations before Pydantic validates them.
    """
    normalised = _plain(source)
    if not isinstance(normalised, dict):  # defensive: ``_plain`` preserves mappings
        raise RuntimeError("cloud_dog_config did not provide a dictionary snapshot")

    code_runner = normalised.get("code_runner")
    if isinstance(code_runner, dict):
        # Older deployment overlays nested listener settings below
        # ``code_runner``.  Lift them to the canonical strict-schema sections.
        for listener in ("api_server", "web_server", "mcp_server", "a2a_server"):
            listener_config = code_runner.pop(listener, None)
            if listener_config is not None and listener not in normalised:
                normalised[listener] = listener_config

    egress = normalised.get("egress")
    if isinstance(egress, dict) and isinstance(egress.get("services"), dict):
        indexed_services = egress["services"]
        if all(str(index).isdigit() for index in indexed_services):
            egress["services"] = [
                indexed_services[index]
                for index in sorted(indexed_services, key=lambda index: int(str(index)))
            ]

    # The Vault client transport settings are not service runtime settings.
    # Keep strict validation meaningful by passing only RuntimeConfig-owned keys.
    allowed = set(RuntimeConfig.model_fields) | {"CLOUD_DOG_ENV"}
    return {key: value for key, value in normalised.items() if key in allowed}


def load_runtime_config() -> RuntimeConfig:
    """Return the single validated runtime snapshot for this service."""
    try:
        snapshot = get_config()
    except ConfigError:
        snapshot = load_config()
    if isinstance(snapshot, GlobalConfig):
        source: object = snapshot.data
    else:
        source = snapshot
    if not isinstance(source, Mapping):
        raise RuntimeError("cloud_dog_config did not provide a mapping snapshot")
    return RuntimeConfig.model_validate(_normalise_runtime_source(source))


def get_platform_logging_config() -> dict[str, Any]:
    """Return a logging bridge over the same validated runtime snapshot."""
    runtime = load_runtime_config()
    return {
        "service_name": runtime.service.name,
        "service_instance": runtime.service.name,
        "environment": runtime.environment,
        "log": runtime.log,
    }


def get_service_config(*, mask: bool = True) -> dict[str, Any]:
    """Return the authoritative runtime snapshot, masked for API/Web exposure."""
    sections = (
        "service", "api_server", "web_server", "mcp_server", "a2a_server",
        "sandbox", "generation", "llm", "code_runner", "egress", "jobs",
        "cache", "database", "logging", "log",
    )
    raw = {section: _plain(get_config(section)) for section in sections}
    if not mask:
        return raw
    mask_keys = get_config("logging.mask_keys")
    if not isinstance(mask_keys, (list, tuple)):
        raise RuntimeError("logging.mask_keys must be configured by cloud_dog_config")
    return _mask(raw, [str(key) for key in mask_keys])


def _mask(obj: object, mask_keys: list[str]) -> object:
    """Recursively mask sensitive configuration fields."""
    expanded_mask_keys = set(mask_keys) | {"apikey", "api-key", "api key"}
    if isinstance(obj, Mapping):
        masked = {}
        for key, value in obj.items():
            text = str(key)
            if any(marker in text.lower() for marker in expanded_mask_keys):
                masked[text] = "***MASKED***"
            else:
                masked[text] = _mask(value, list(expanded_mask_keys))
        return masked
    if isinstance(obj, (list, tuple, set, frozenset)):
        return [_mask(value, list(expanded_mask_keys)) for value in obj]
    if obj is None or isinstance(obj, (str, int, float, bool)):
        return obj
    return str(obj)
