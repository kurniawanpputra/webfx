#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
VENV_DIR="/opt/webfx-venv"
BIN_LINK="/usr/local/bin/webfx"

for script in "$SCRIPT_DIR/install.sh" "$SCRIPT_DIR/uninstall.sh"; do
  if [ -f "$script" ]; then
    sed -i 's/\r$//' "$script" 2>/dev/null || true
    chmod +x "$script" 2>/dev/null || true
  fi
done

if [ -L "$BIN_LINK" ] || [ -e "$BIN_LINK" ]; then
  sudo rm -f "$BIN_LINK"
  echo "Removed $BIN_LINK"
fi

if [ -d "$VENV_DIR" ]; then
  sudo rm -rf "$VENV_DIR"
  echo "Removed $VENV_DIR"
fi

echo "webfx uninstall complete."
