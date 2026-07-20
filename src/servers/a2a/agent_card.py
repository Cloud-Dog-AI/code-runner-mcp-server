"""A2A agent card for code-runner-mcp-server."""

import os

# The advertised base URL is config-driven: the operator supplies the public
# code-runner host at runtime via A2A_BASE_URL. The default is a non-routable
# example placeholder — never an internal host. (Web-facing consumers receive a
# request-derived origin from ui_spa.runtime_config.)
_A2A_BASE_URL = os.getenv("A2A_BASE_URL", "") or "https://code-runner-host.example.com"

AGENT_CARD = {
    "name": "code-runner",
    "description": "Code generation and sandboxed execution service",
    "version": "1.0.0",
    "url": _A2A_BASE_URL,
    "capabilities": {"streaming": True, "pushNotifications": False},
    "skills": [
        {"id": "generate_code", "name": "Generate Code", "description": "Generate Python/Node code from description"},
        {"id": "execute_code", "name": "Execute Code", "description": "Run code in sandboxed container"},
        # W28I-1218: canonical dotted skill id published for cross-service consumers
        # (chat-client / expert-agent / sql-agent). Alias of execute_code.
        {"id": "code.execute", "name": "Execute Code", "description": "Run code in sandboxed container (cross-service)"},
        {"id": "generate_and_run", "name": "Generate and Run", "description": "Generate then execute code"},
        # FR2.2 generation-profile management over A2A.
        {"id": "list_generation_profiles", "name": "List Generation Profiles", "description": "List LLM generation profiles"},
        {"id": "create_generation_profile", "name": "Create Generation Profile", "description": "Create a generation profile (code.admin)"},
        {"id": "delete_generation_profile", "name": "Delete Generation Profile", "description": "Delete a generation profile (code.admin)"},
        # W28I-1240 allowlisted programme-service egress over A2A.
        {"id": "execute_service_egress", "name": "Execute Service Egress", "description": "Allowlisted programme-service egress by service_id (code:egress:execute)"},
        {"id": "get_service_egress_status", "name": "Service Egress Status", "description": "Caller's effective service-egress allowlist (redacted)"},
        {"id": "get_service_egress_allowlist", "name": "Service Egress Allowlist", "description": "Full service-level egress allowlist (code:egress:admin)"},
    ],
    "defaultInputModes": ["text/plain"],
    "defaultOutputModes": ["application/json"],
}
