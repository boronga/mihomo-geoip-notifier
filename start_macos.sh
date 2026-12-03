#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PY_EXE="$SCRIPT_DIR/.venv/bin/python"
if [ ! -x "$PY_EXE" ]; then
    PY_EXE="python3"
fi

"$PY_EXE" "$SCRIPT_DIR/google_ip_notifier.py" --stop >/dev/null 2>&1 || true
nohup "$PY_EXE" "$SCRIPT_DIR/google_ip_notifier.py" "$@" >/dev/null 2>&1 &
echo "Started google_ip_notifier (pid $!)"
