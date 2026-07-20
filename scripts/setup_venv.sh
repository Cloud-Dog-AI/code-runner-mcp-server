#!/usr/bin/env bash
# Reproducible Python 3.13 project venv setup and local test collection.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${ROOT}"

# Keep build/install scratch data inside the project boundary; the service overlay
# forbids relying on host-global /tmp for lane work.
export TMPDIR="${ROOT}/.cache/tmp"
mkdir -p "${TMPDIR}"

PYTHON_BIN="${PYTHON_BIN:-python3.13}"

"${PYTHON_BIN}" - <<'PY'
import sys

if sys.version_info[:2] != (3, 13):
    raise SystemExit(
        f"ERROR: code-runner-mcp-server requires Python 3.13; got {sys.version.split()[0]}"
    )
PY

"${PYTHON_BIN}" -m venv .venv
. .venv/bin/activate
python -m pip install --upgrade pip setuptools wheel
python -m pip install -e '.[dev]'

python - <<'PY'
import importlib
import sys

if sys.version_info[:2] != (3, 13):
    raise SystemExit(f"unexpected venv interpreter: {sys.version}")
for name in (
    "cloud_dog_api_kit",
    "cloud_dog_cache",
    "cloud_dog_config",
    "cloud_dog_db",
    "cloud_dog_idam",
    "cloud_dog_jobs",
    "cloud_dog_llm",
    "cloud_dog_logging",
    "cloud_dog_storage",
):
    importlib.import_module(name)
print("CODE_RUNNER_VENV_READY")
PY
