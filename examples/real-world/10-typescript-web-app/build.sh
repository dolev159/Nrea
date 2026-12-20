#!/usr/bin/env bash
set -euo pipefail
HERE="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=../_common.sh
source "$HERE/../_common.sh"
rw_prepare_env

cd "$HERE"
npm install --no-fund --no-audit --ignore-scripts
npx tsc -p tsconfig.json

DIST="$HERE/dist"
RELEASE="$DIST/release"
rm -rf "$RELEASE"
mkdir -p "$RELEASE/js" "$RELEASE/src" "$RELEASE/logic"
cp "$HERE/index.html" "$RELEASE/index.html"
cp "$DIST/js/"*.js "$RELEASE/js/"
cp "$DIST/js/"*.map "$RELEASE/js/"
cp "$HERE/src/app.ts" "$RELEASE/src/app.ts"
cp "$HERE/src/board.ts" "$RELEASE/src/board.ts"
cp "$HERE/logic/lane.nrea" "$RELEASE/logic/lane.nrea"
rw_copy_leaks "$RELEASE"

node "$RELEASE/js/app.js" >/dev/null

export RW_MANIFEST_JSON
RW_MANIFEST_JSON="$(python3 - "$(node --version)" "$(npx tsc --version)" <<'PY'
import json, sys
node, tsc = sys.argv[1:3]
print(json.dumps({
    "id": "10-typescript-web-app",
    "name": "Atlas Board",
    "license": "MIT",
    "provenance": "Original first-party TypeScript web application written for the NREA real-world lab.",
    "artifact_type": "real_compiled_build",
    "genuine_engine_export": False,
    "toolchain": {"node": node, "typescript": tsc},
    "notes": "TypeScript compiled with source maps. The leaky release ships .ts sources and .map files.",
    "smoke": "node js/app.js",
}, indent=2))
PY
)"
rw_write_manifest "$HERE/manifest.json"
echo "built $RELEASE (real_compiled_build)"
