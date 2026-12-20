#!/usr/bin/env bash
set -euo pipefail
HERE="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=../_common.sh
source "$HERE/../_common.sh"
rw_prepare_env

if ! command -v dotnet >/dev/null 2>&1; then
  echo "dotnet SDK is required to compile 08-dotnet-desktop-app" >&2
  exit 1
fi

export DOTNET_CLI_TELEMETRY_OPTOUT=1
export DOTNET_NOLOGO=1
cd "$HERE"
dotnet publish -c Release -o "$HERE/dist/publish" --nologo

DIST="$HERE/dist"
RELEASE="$DIST/release"
rm -rf "$RELEASE"
mkdir -p "$RELEASE/src" "$RELEASE/logic"
cp -a "$HERE/dist/publish/." "$RELEASE/"
cp "$HERE/Program.cs" "$RELEASE/src/Program.cs"
cp "$HERE/appsettings.Development.json" "$RELEASE/appsettings.Development.json"
cp "$HERE/logic/quote.nrea" "$RELEASE/logic/quote.nrea"
rw_copy_leaks "$RELEASE"

dotnet "$RELEASE/QuoteDesk.dll" --self-test >/dev/null

export RW_MANIFEST_JSON
RW_MANIFEST_JSON="$(python3 - "$(dotnet --version)" <<'PY'
import json, sys
dotnet = sys.argv[1]
print(json.dumps({
    "id": "08-dotnet-desktop-app",
    "name": "Quote Desk",
    "license": "MIT",
    "provenance": "Original first-party C# desktop-style quote application written for the NREA real-world lab.",
    "artifact_type": "real_compiled_build",
    "genuine_engine_export": False,
    "toolchain": {"dotnet": dotnet, "target": "net8.0", "build": "dotnet publish -c Release"},
    "notes": "Cloud smoke uses the published QuoteDesk.dll with --self-test. WinForms/WPF UI is not required for the functional check.",
    "smoke": "dotnet QuoteDesk.dll --self-test",
}, indent=2))
PY
)"
rw_write_manifest "$HERE/manifest.json"
echo "built $RELEASE (real_compiled_build)"
