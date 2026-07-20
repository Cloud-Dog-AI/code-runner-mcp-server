#!/usr/bin/env bash
# server_control.sh — start/stop code-runner-mcp-server surfaces
# Usage: ./server_control.sh start|stop [api|web|mcp|a2a|all]
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PID_DIR="${SCRIPT_DIR}/.pids"
mkdir -p "${PID_DIR}"
PYTHON_BIN="${PYTHON_BIN:-${SCRIPT_DIR}/.venv/bin/python}"

if [[ ! -x "${PYTHON_BIN}" ]]; then
    echo "ERROR: project-local Python 3.13 environment is missing; run scripts/setup_venv.sh" >&2
    exit 2
fi
"${PYTHON_BIN}" "${SCRIPT_DIR}/scripts/runtime_preflight.py"

API_PORT="${CLOUD_DOG__CODE_RUNNER__API_SERVER__PORT:-8090}"
WEB_PORT="${CLOUD_DOG__CODE_RUNNER__WEB_SERVER__PORT:-8091}"
MCP_PORT="${CLOUD_DOG__CODE_RUNNER__MCP_SERVER__PORT:-8092}"
A2A_PORT="${CLOUD_DOG__CODE_RUNNER__A2A_SERVER__PORT:-8093}"

GREEN='\033[0;32m'
RED='\033[0;31m'
NC='\033[0m'

check_port() {
    local port=$1
    if command -v ss &>/dev/null; then
        ss -tlnp 2>/dev/null | grep -q ":${port} " && return 0
    elif command -v netstat &>/dev/null; then
        netstat -tlnp 2>/dev/null | grep -q ":${port} " && return 0
    elif command -v lsof &>/dev/null; then
        lsof -i ":${port}" &>/dev/null && return 0
    else
        "${PYTHON_BIN}" -c "import socket; s=socket.socket(); s.settimeout(1); s.connect(('127.0.0.1',${port})); s.close()" 2>/dev/null && return 0
    fi
    return 1
}

start_server() {
    local name=$1 module=$2 port=$3
    if check_port "${port}"; then
        echo -e "${RED}[ERROR]${NC} Port ${port} already in use for ${name}"
        return 1
    fi
    echo -e "${GREEN}[INFO]${NC} Starting ${name} (port: ${port})..."
    cd "${SCRIPT_DIR}"
    "${PYTHON_BIN}" -m uvicorn "${module}" --factory --host 0.0.0.0 --port "${port}" &
    local pid=$!
    echo "${pid}" > "${PID_DIR}/${name}.pid"
    sleep 2
    if kill -0 "${pid}" 2>/dev/null; then
        echo -e "${GREEN}[SUCCESS]${NC} ${name} started (PID: ${pid}, Port: ${port})"
    else
        echo -e "${RED}[ERROR]${NC} ${name} failed to start"
        return 1
    fi
}

stop_server() {
    local name=$1
    local pidfile="${PID_DIR}/${name}.pid"
    if [[ -f "${pidfile}" ]]; then
        local pid
        pid=$(cat "${pidfile}")
        if kill -0 "${pid}" 2>/dev/null; then
            echo -e "${GREEN}[INFO]${NC} Stopping ${name} (PID: ${pid})..."
            kill -SIGTERM "${pid}" 2>/dev/null || true
            sleep 1
            kill -0 "${pid}" 2>/dev/null && kill -9 "${pid}" 2>/dev/null || true
            echo -e "${GREEN}[SUCCESS]${NC} ${name} stopped"
        fi
        rm -f "${pidfile}"
    fi
}

ACTION="${1:-help}"
TARGET="${2:-all}"

case "${ACTION}" in
    start)
        case "${TARGET}" in
            api|all)  start_server "API Server" "src.servers.api.app:create_api_app" "${API_PORT}" ;;
        esac
        if [[ "${TARGET}" == "all" ]]; then
            echo -e "${GREEN}[INFO]${NC} Web/MCP/A2A servers are scaffold placeholders — not started."
        fi
        ;;
    stop)
        stop_server "API Server"
        stop_server "Web Server"
        stop_server "MCP Server"
        stop_server "A2A Server"
        ;;
    *)
        echo "Usage: $0 start|stop [api|web|mcp|a2a|all]"
        exit 1
        ;;
esac
