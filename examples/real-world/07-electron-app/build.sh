#!/usr/bin/env bash
set -euo pipefail
HERE="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=../_common.sh
source "$HERE/../_common.sh"
rw_prepare_env

cd "$HERE"
npm install --no-fund --no-audit
npx tsc -p tsconfig.json

DIST="$HERE/dist"
RELEASE="$DIST/release"
APP="$RELEASE/resources/app"
rm -rf "$RELEASE"
mkdir -p "$APP/src" "$RELEASE/logic"
cp "$HERE/package.json" "$APP/package.json"
cp "$DIST/js/main.js" "$APP/main.js"
cp "$DIST/js/notes.js" "$APP/notes.js"
cp "$DIST/js/main.js.map" "$APP/main.js.map"
cp "$DIST/js/notes.js.map" "$APP/notes.js.map"
cp "$HERE/index.html" "$APP/index.html"
cp "$HERE/src/main.ts" "$APP/src/main.ts"
cp "$HERE/src/notes.ts" "$APP/src/notes.ts"
cp "$HERE/logic/notes.nrea" "$RELEASE/logic/notes.nrea"
rw_copy_leaks "$RELEASE"

ELECTRON_VERSION="unavailable"
ARTIFACT="real_compiled_build"
NOTES="Packaged unpacked Electron layout resources/app with compiled JS and source maps. Chromium runtime is installed at build time and is not copied into the scan tree because it is a large third-party binary."
if [ -x "$HERE/node_modules/.bin/electron" ]; then
  ELECTRON_VERSION="$("$HERE/node_modules/.bin/electron" --version)"
  printf '%s\n' "$ELECTRON_VERSION" > "$DIST/electron-version.txt"
fi

node "$APP/main.js" >/dev/null

export RW_MANIFEST_JSON
RW_MANIFEST_JSON="$(python3 - "$ELECTRON_VERSION" "$(node --version)" "$(npx tsc --version)" "$ARTIFACT" "$NOTES" <<'PY'
import json, sys
electron, node, tsc, artifact, notes = sys.argv[1:6]
print(json.dumps({
    "id": "07-electron-app",
    "name": "Harbor Notes",
    "license": "MIT",
    "provenance": "Original first-party Electron application. Electron is MIT-licensed public open source and is installed at build time, not committed.",
    "third_party": [{"name": "electron", "version": electron, "license": "MIT", "url": "https://github.com/electron/electron"}],
    "artifact_type": artifact,
    "genuine_engine_export": False,
    "toolchain": {"node": node, "typescript": tsc, "electron": electron},
    "notes": notes,
    "smoke": "node resources/app/main.js",
}, indent=2))
PY
)"
rw_write_manifest "$HERE/manifest.json"
echo "built $RELEASE ($ARTIFACT)"
