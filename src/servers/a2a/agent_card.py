"""A2A agent-card metadata for code-runner-mcp-server."""

from copy import deepcopy


AGENT_CARD = {
    "name": "code-runner",
    "description": "Code generation and sandboxed execution service",
    "version": "1.0.0",
    "capabilities": {"streaming": True, "pushNotifications": False},
    "skills": [
        {"id": "generate_code", "name": "Generate Code", "description": "Generate Python/Node code from description"},
        {"id": "execute_code", "name": "Execute Code", "description": "Run code in sandboxed container"},
        {"id": "code.execute", "name": "Execute Code", "description": "Run code in sandboxed container (cross-service)"},
        {"id": "generate_and_run", "name": "Generate and Run", "description": "Generate then execute code"},
        {"id": "list_generation_profiles", "name": "List Generation Profiles", "description": "List LLM generation profiles"},
        {"id": "create_generation_profile", "name": "Create Generation Profile", "description": "Create a generation profile (code.admin)"},
        {"id": "delete_generation_profile", "name": "Delete Generation Profile", "description": "Delete a generation profile (code.admin)"},
        {"id": "execute_service_egress", "name": "Execute Service Egress", "description": "Allowlisted programme-service egress by service_id (code:egress:execute)"},
        {"id": "get_service_egress_status", "name": "Service Egress Status", "description": "Caller's effective service-egress allowlist (redacted)"},
        {"id": "get_service_egress_allowlist", "name": "Service Egress Allowlist", "description": "Full service-level egress allowlist (code:egress:admin)"},
    ],
    "defaultInputModes": ["text/plain"],
    "defaultOutputModes": ["application/json"],
}


def build_agent_card(public_origin: str) -> dict:
    """Return a request-safe card with the typed-config public origin attached."""
    card = deepcopy(AGENT_CARD)
    card["url"] = public_origin.rstrip("/")
    return card
