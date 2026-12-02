#!/usr/bin/env bash
# MCP stdio entry: compact 7-tool facade over `mashbox-looper serve`.
set -euo pipefail
B="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
export PYTHONIOENCODING=utf-8
if [[ -z "${MASHBOX_LOOPER_BIN:-}" ]]; then
    if [[ -x "$HOME/.local/bin/mashbox-looper" ]]; then
        export MASHBOX_LOOPER_BIN="$HOME/.local/bin/mashbox-looper"
    fi
fi
exec python3 -uI "$B/server.py" "$@"
