#!/usr/bin/env bash
set -euo pipefail

VENV_DIR="/opt/webfx-venv"
BIN_LINK="/usr/local/bin/webfx"

if [ -L "$BIN_LINK" ] || [ -e "$BIN_LINK" ]; then
  sudo rm -f "$BIN_LINK"
  echo "Removed $BIN_LINK"
fi

if [ -d "$VENV_DIR" ]; then
  sudo rm -rf "$VENV_DIR"
  echo "Removed $VENV_DIR"
fi

echo "webfx uninstall complete."
