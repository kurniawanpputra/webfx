#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
VENV_DIR="/opt/webfx-venv"
BIN_LINK="/usr/local/bin/webfx"

if ! command -v python3 >/dev/null 2>&1; then
  echo "Error: python3 is required." >&2
  exit 1
fi
if ! python3 -c 'import sys; sys.exit(sys.version_info < (3, 9))'; then
  echo "Error: Python 3.9 or later is required. Found $(python3 -V 2>&1)." >&2
  exit 1
fi
if [ ! -f "$SCRIPT_DIR/pyproject.toml" ]; then
  echo "Error: pyproject.toml not found next to install.sh." >&2
  exit 1
fi

# Build from a clean copy. This keeps root-owned files out of the checkout and
# keeps modules that were deleted since the last install out of the new one.
BUILD_DIR="$(mktemp -d)"
trap 'sudo rm -rf "$BUILD_DIR"' EXIT
mkdir "$BUILD_DIR/src"
cp "$SCRIPT_DIR/pyproject.toml" "$SCRIPT_DIR/README.md" "$SCRIPT_DIR/LICENSE.md" "$BUILD_DIR/"
cp -R "$SCRIPT_DIR/src/webfx" "$BUILD_DIR/src/"

sudo python3 -m venv --system-site-packages "$VENV_DIR"
install_webfx() {
  sudo "$VENV_DIR/bin/python" -m pip install --disable-pip-version-check --no-deps --force-reinstall "$@" "$BUILD_DIR"
}

# The first try works offline with the distribution's own setuptools. That fails when
# python3 is not the distribution's Python, so the second try downloads setuptools.
if ! install_webfx --no-build-isolation >"$BUILD_DIR/log" 2>&1; then
  echo "The installed setuptools cannot build for $(python3 -V). Downloading a current version instead."
  if ! install_webfx; then
    echo "Error: webfx was not installed. The first attempt ended with:" >&2
    tail -n 5 "$BUILD_DIR/log" >&2
    exit 1
  fi
fi

sudo ln -sfn "$VENV_DIR/bin/webfx" "$BIN_LINK"
"$BIN_LINK" -v
echo "Installed webfx -> $BIN_LINK"
