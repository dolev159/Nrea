#!/usr/bin/env bash
set -euo pipefail
HERE="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=../_common.sh
source "$HERE/../_common.sh"
rw_prepare_env

if ! command -v javac >/dev/null 2>&1 || ! command -v jar >/dev/null 2>&1; then
  echo "javac and jar are required to compile 12-java-app" >&2
  exit 1
fi

DIST="$HERE/dist"
RELEASE="$DIST/release"
CLASSES="$DIST/classes"
rm -rf "$DIST"
mkdir -p "$CLASSES" "$RELEASE/src/ledger" "$RELEASE/logic"

javac -encoding UTF-8 -g -d "$CLASSES" "$HERE/src/ledger/LedgerBee.java"
jar --create --file "$RELEASE/ledger-bee.jar" --main-class ledger.LedgerBee -C "$CLASSES" .
# Also pack the original source into a leaky sidecar jar so NREA JAR auditing has a baseline.
jar --create --file "$RELEASE/ledger-bee-sources.jar" -C "$HERE/src" .

cp "$HERE/src/ledger/LedgerBee.java" "$RELEASE/src/ledger/LedgerBee.java"
cp "$HERE/logic/balance.nrea" "$RELEASE/logic/balance.nrea"
rw_copy_leaks "$RELEASE"

java -jar "$RELEASE/ledger-bee.jar" --self-test >/dev/null

export RW_MANIFEST_JSON
RW_MANIFEST_JSON="$(python3 - "$(javac -version 2>&1)" "$(java -version 2>&1 | head -1)" <<'PY'
import json, sys
javac, java = sys.argv[1:3]
print(json.dumps({
    "id": "12-java-app",
    "name": "Ledger Bee",
    "license": "MIT",
    "provenance": "Original first-party Java application written for the NREA real-world lab.",
    "artifact_type": "real_compiled_build",
    "genuine_engine_export": False,
    "toolchain": {"javac": javac, "java": java, "build": "javac -g && jar"},
    "notes": "Genuine javac/jar build. Classes keep debug attributes; a sources JAR is staged as a leaky sidecar.",
    "smoke": "java -jar ledger-bee.jar --self-test",
}, indent=2))
PY
)"
rw_write_manifest "$HERE/manifest.json"
echo "built $RELEASE (real_compiled_build)"
