#!/usr/bin/env sh
# code-runner-mcp-server — container health probe (W28A-SEC-R18 hardening).
#
# Uses python3 (always present in the runtime image) instead of curl, so the
# curl / libcurl packages can be purged from the final image to remove their
# CVEs. Probes the API liveness endpoint; exits non-zero on any failure.
port="${CLOUD_DOG__CODE_RUNNER__API_SERVER__PORT:-8090}"
exec python3 -c "import sys,urllib.request; urllib.request.urlopen('http://127.0.0.1:'+sys.argv[1]+'/api/ping', timeout=4)" "$port"
