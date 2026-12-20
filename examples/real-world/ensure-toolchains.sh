#!/usr/bin/env bash
# Fetch optional lab toolchains that are free to download and not committed.
# Heavy engines are used only when already installed or when this helper can
# fetch a pinned public build. Missing tools stay documented in manifests.
set -euo pipefail
HERE="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=_common.sh
source "$HERE/_common.sh"
rw_prepare_env

TOOLS="$(rw_tools_dir)"
mkdir -p "$TOOLS"

if [ -z "${GODOT:-}" ] || [ ! -x "${GODOT:-}" ]; then
  if [ ! -x "$TOOLS/godot" ]; then
    echo "fetching Godot 4.3 stable Linux editor..."
    tmp="$(mktemp -d)"
    curl -fsSL -o "$tmp/godot.zip" \
      "https://github.com/godotengine/godot/releases/download/4.3-stable/Godot_v4.3-stable_linux.x86_64.zip"
    unzip -qo "$tmp/godot.zip" -d "$tmp"
    mv "$tmp/Godot_v4.3-stable_linux.x86_64" "$TOOLS/godot"
    chmod +x "$TOOLS/godot"
    rm -rf "$tmp"
  fi
  GODOT="$TOOLS/godot"
  export GODOT
fi

if ! command -v wat2wasm >/dev/null 2>&1; then
  echo "wat2wasm is not installed; WASM sample build will fail unless wabt is added" >&2
fi

if ! command -v dotnet >/dev/null 2>&1; then
  echo "dotnet is not installed; .NET sample will record toolchain unavailability" >&2
fi

echo "toolchains:"
echo "  godot: ${GODOT:-missing} $("${GODOT:-false}" --version 2>/dev/null || true)"
echo "  rustc: $(rustc --version 2>/dev/null || echo missing)"
echo "  gcc: $(gcc --version 2>/dev/null | head -1 || echo missing)"
echo "  node: $(node --version 2>/dev/null || echo missing)"
echo "  java: $(java -version 2>&1 | head -1 || echo missing)"
echo "  javac: $(javac -version 2>&1 || echo missing)"
echo "  dotnet: $(dotnet --version 2>/dev/null || echo missing)"
echo "  wat2wasm: $(wat2wasm --version 2>/dev/null || echo missing)"
echo "  aapt: $(command -v aapt || echo missing)"
echo "  dx: $(command -v dx || ls /usr/lib/android-sdk/build-tools/29.0.3/dx 2>/dev/null || echo missing)"
