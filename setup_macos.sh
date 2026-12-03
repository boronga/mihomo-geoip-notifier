#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

PYTHON_BIN="${PYTHON_BIN:-python3}"
if ! command -v "$PYTHON_BIN" >/dev/null 2>&1; then
    echo "[ERROR] python3 not found. Please install Python 3.9+ first." >&2
    exit 1
fi

if ! "$PYTHON_BIN" -c "import sys; raise SystemExit(0 if sys.version_info >= (3, 9) else 1)"; then
    echo "[ERROR] Python 3.9+ is required." >&2
    exit 1
fi

if [ ! -x "$SCRIPT_DIR/.venv/bin/python" ]; then
    echo "Creating virtual environment in .venv ..."
    "$PYTHON_BIN" -m venv "$SCRIPT_DIR/.venv"
fi

echo "Installing macOS dependencies ..."
"$SCRIPT_DIR/.venv/bin/python" -m pip install --upgrade pip >/dev/null
"$SCRIPT_DIR/.venv/bin/python" -m pip install -r "$SCRIPT_DIR/requirements-macos.txt"

PLIST_DIR="$HOME/Library/LaunchAgents"
PLIST_PATH="$PLIST_DIR/com.clashverge.google-ip-notifier.plist"
mkdir -p "$PLIST_DIR"

cat > "$PLIST_PATH" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>com.clashverge.google-ip-notifier</string>
    <key>ProgramArguments</key>
    <array>
        <string>$SCRIPT_DIR/.venv/bin/python</string>
        <string>$SCRIPT_DIR/google_ip_notifier.py</string>
        <string>--silent</string>
    </array>
    <key>WorkingDirectory</key>
    <string>$SCRIPT_DIR</string>
    <key>RunAtLoad</key>
    <true/>
    <key>KeepAlive</key>
    <false/>
    <key>StandardOutPath</key>
    <string>$SCRIPT_DIR/launchd.out.log</string>
    <key>StandardErrorPath</key>
    <string>$SCRIPT_DIR/launchd.err.log</string>
</dict>
</plist>
EOF

launchctl unload "$PLIST_PATH" >/dev/null 2>&1 || true
launchctl load "$PLIST_PATH"
"$SCRIPT_DIR/start_macos.sh" --silent

echo "macOS setup complete. Check the menu bar near the clock."
