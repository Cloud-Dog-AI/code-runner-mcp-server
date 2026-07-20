#!/usr/bin/env bash
# W28I-1217: sync the built apps/code-runner SPA into the service ui/dist.
set -euo pipefail
[ $# -eq 1 ] || { echo "Usage: $0 <source-dist-dir>" >&2; exit 2; }
SRC="$1"
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DST="${ROOT}/ui/dist"
[ -d "$SRC" ] || { echo "UI dist source not found: $SRC" >&2; exit 2; }
[ -f "$SRC/index.html" ] || { echo "No index.html in $SRC" >&2; exit 2; }
rm -rf "$DST"; mkdir -p "$DST"; cp -r "$SRC"/. "$DST"/
echo "synced $(find "$DST" -type f | wc -l) files -> $DST"
