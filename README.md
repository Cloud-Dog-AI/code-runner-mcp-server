---
template-id: T-RME
template-version: 1.0
applies-to: README.md
project: code-runner-mcp-server
doc-last-updated: 2026-06-18T00:00:00Z
doc-git-commit: e43ef71e44e408afc43dce7d59fb972a90053c2c
doc-git-branch: main
doc-age-policy: 90d
doc-conformance-stamp: 2026-06-18T00:00:00Z
---

# code-runner-mcp-server

Sandboxed code generation and execution service for the Cloud-Dog AI platform.

## Surfaces

| Surface | Port | Description |
|---------|------|-------------|
| API     | 8090 | REST API for code generation, execution, and health |
| Web     | 8091 | Web UI (placeholder) |
| MCP     | 8092 | MCP tool surface: generate_code, execute_code, generate_and_run |
| A2A     | 8093 | Agent-to-Agent task interface |

## Architecture

See `cloud-dog-ai-platform-standards/docs/architecture/code-runner-mcp-server.md`.

## Local Development

```bash
# Create the required project-local Python 3.13 environment
python3.13 -m venv .venv
PYTHON_BIN=python3.13 ./scripts/setup_venv.sh
. .venv/bin/activate
make runtime-preflight

# Run API server
set -a; source tests/env-UT; set +a
./server_control.sh start api

# Lint and run the complete project suite through the pinned interpreter
make lint
make test
```

## Status

W28B-311-R2: Scaffold only. No code execution is implemented. All tool/API endpoints return `not_implemented` placeholders. Implementation begins in W28B-312.
