"""Config loader for code-runner-mcp-server."""

from collections.abc import Mapping

from cloud_dog_config import get_config


def _plain(value: object) -> object:
    """Convert an immutable platform-config subtree to plain containers."""
    if isinstance(value, Mapping):
        return {str(key): _plain(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_plain(item) for item in value]
    return value


def get_platform_logging_config() -> dict:
    """Return the loaded platform logging section in its documented dict form.

    ``GlobalConfig`` deep-freezes mappings, while cloud_dog_logging 0.4.1's
    documented ``setup_logging(dict)`` entry point consumes ordinary mappings.
    This is a representation bridge over the same platform snapshot, not a
    second configuration source.
    """
    service_name = str(get_config("service.name") or get_config("service.application") or "unknown")
    return {
        "service_name": service_name,
        "service_instance": str(get_config("service.instance") or service_name),
        "environment": str(get_config("CLOUD_DOG_ENV") or get_config("service.environment") or "unknown"),
        "log": _plain(get_config("log") or {}),
    }


def get_service_config(*, mask: bool = True) -> dict:
    """Return runtime config, masked by default for API/Web exposure."""
    mask_keys = get_config("logging.mask_keys") or ["api_key", "password", "secret", "token", "authorization"]
    raw = {
        "service": get_config("service") or {},
        "api_server": {
            "port": get_config("api_server.port") or 8090,
            "apikey": get_config("api_server.apikey") or "",
        },
        "web_server": {"port": get_config("web_server.port") or 8091},
        "mcp_server": {"port": get_config("mcp_server.port") or 8092},
        "a2a_server": {"port": get_config("a2a_server.port") or 8093},
        "sandbox": {
            "provider": get_config("sandbox.provider") or "local_docker",
            "cpu_limit": get_config("sandbox.cpu_limit") or 1,
            "memory_limit": get_config("sandbox.memory_limit") or "512m",
            "timeout_seconds": get_config("sandbox.timeout_seconds") or 30,
            "max_concurrent": get_config("sandbox.max_concurrent") or 4,
            "network_access": get_config("sandbox.network_access") or False,
            "python_image": get_config("sandbox.python_image") or "",
            "node_image": get_config("sandbox.node_image") or "",
            "whisper_model_host_path": get_config("sandbox.whisper_model_host_path") or "",
        },
        "generation": {
            "default_language": get_config("generation.default_language") or "python",
        },
    }
    if not mask:
        return raw
    return _mask(raw, list(mask_keys) + ["whisper_model_host_path"])


def _mask(obj: object, mask_keys: list[str]) -> object:
    """Recursively mask sensitive keys."""
    expanded_mask_keys = set(mask_keys) | {"apikey", "api-key", "api key"}
    if isinstance(obj, Mapping):
        masked = {}
        for k, v in obj.items():
            key = str(k)
            if any(m in key.lower() for m in expanded_mask_keys):
                masked[key] = "***MASKED***"
            else:
                masked[key] = _mask(v, list(expanded_mask_keys))
        return masked
    if isinstance(obj, (list, tuple, set, frozenset)):
        return [_mask(v, list(expanded_mask_keys)) for v in obj]
    if obj is None or isinstance(obj, (str, int, float, bool)):
        return obj
    return str(obj)
