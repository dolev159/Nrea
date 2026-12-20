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
mkdir -p "$RELEASE/js" "$RELEASE/vendor" "$RELEASE/src" "$RELEASE/logic"
cp "$HERE/index.html" "$RELEASE/index.html"
cp "$DIST/js/"*.js "$RELEASE/js/"
cp "$DIST/js/"*.map "$RELEASE/js/"
cp "$HERE/node_modules/phaser/dist/phaser.min.js" "$RELEASE/vendor/phaser.min.js"
cp "$HERE/src/rules.ts" "$RELEASE/src/rules.ts"
cp "$HERE/src/game.ts" "$RELEASE/src/game.ts"
cp "$HERE/logic/gate.nrea" "$RELEASE/logic/gate.nrea"
rw_copy_leaks "$RELEASE"

PHASER_VERSION="$(node -p "require('./node_modules/phaser/package.json').version")"
TS_VERSION="$(npx tsc --version)"
export RW_MANIFEST_JSON
RW_MANIFEST_JSON="$(python3 - "$PHASER_VERSION" "$TS_VERSION" "$(node --version)" <<'PY'
import json, sys
phaser, tsc, node = sys.argv[1:4]
print(json.dumps({
    "id": "03-phaser-browser-game",
    "name": "Orbit Garden",
    "license": "MIT",
    "provenance": "Original first-party Phaser game. Phaser 3.80.1 is MIT-licensed public open source and is installed at build time, not committed.",
    "third_party": [{"name": "phaser", "version": phaser, "license": "MIT", "url": "https://github.com/phaserjs/phaser"}],
    "artifact_type": "real_compiled_build",
    "genuine_engine_export": False,
    "toolchain": {"node": node, "typescript": tsc, "phaser": phaser},
    "notes": "TypeScript compiled with source maps. Phaser runtime is copied into the generated release tree.",
    "smoke": "node smoke.js dist/release",
}, indent=2))
PY
)"
rw_write_manifest "$HERE/manifest.json"
echo "built $RELEASE (real_compiled_build)"
