#!/bin/sh
# One-line installer entry point for Linux and macOS.
# From a clone this runs scripts/install.sh. When piped from GitHub it downloads
# that same verified installer.
set -eu

ROOT=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
if [ -f "$ROOT/scripts/install.sh" ]; then
    exec sh "$ROOT/scripts/install.sh" "$@"
fi

REF="${NREA_INSTALL_REF:-main}"
URL="https://raw.githubusercontent.com/dolev159/Nrea/${REF}/scripts/install.sh"
TMP=$(mktemp "${TMPDIR:-/tmp}/nrea-install.XXXXXX")
cleanup() { rm -f "$TMP"; }
trap cleanup EXIT
if command -v curl >/dev/null 2>&1; then
    curl -q -fsSL --proto =https --retry 3 -o "$TMP" "$URL"
elif command -v wget >/dev/null 2>&1; then
    wget -q --tries=3 -O "$TMP" "$URL"
else
    echo "error: curl or wget is required to download the NREA installer" >&2
    exit 1
fi
sh "$TMP" "$@"
