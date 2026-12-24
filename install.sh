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

if ! command -v python3 >/dev/null 2>&1; then
  echo "Error: python3 is required." >&2
  exit 1
fi

if [ ! -f "$SCRIPT_DIR/pyproject.toml" ] && [ ! -f "$SCRIPT_DIR/setup.py" ]; then
  echo "Error: run from a webfx directory containing pyproject.toml or setup.py." >&2
  exit 1
fi

sudo python3 -m venv --system-site-packages "$VENV_DIR"

if [ -x "$VENV_DIR/bin/pip" ]; then
  sudo "$VENV_DIR/bin/pip" install --no-build-isolation --no-deps "$SCRIPT_DIR"
else
  sudo "$VENV_DIR/bin/python" -m pip install --no-build-isolation --no-deps "$SCRIPT_DIR"
fi

sudo ln -sf "$VENV_DIR/bin/webfx" "$BIN_LINK"
echo "Installed webfx -> $BIN_LINK"
webfx -v || true
