#!/usr/bin/env bash
set -euo pipefail
HERE="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=../_common.sh
source "$HERE/../_common.sh"
rw_prepare_env

if ! command -v wat2wasm >/dev/null 2>&1; then
  echo "wat2wasm is required to compile 06-wasm-app" >&2
  exit 1
fi

DIST="$HERE/dist"
RELEASE="$DIST/release"
rm -rf "$DIST"
mkdir -p "$RELEASE/src" "$RELEASE/logic"
wat2wasm --debug-names "$HERE/src/prism.wat" -o "$RELEASE/prism.wasm"
cp "$HERE/loader.js" "$RELEASE/loader.js"
cp "$HERE/index.html" "$RELEASE/index.html"
cp "$HERE/src/prism.wat" "$RELEASE/src/prism.wat"
rw_copy_leaks "$RELEASE"
# Keep a source map-like sidecar for scanner coverage of JS maps.
cat > "$RELEASE/loader.js.map" <<'EOF'
{
  "version": 3,
  "file": "loader.js",
  "sources": ["src/prism.wat"],
  "sourcesContent": ["(module)"],
  "names": [],
  "mappings": "AAAA"
}
EOF

node "$HERE/loader.js" "$RELEASE" >/dev/null

export RW_MANIFEST_JSON
RW_MANIFEST_JSON="$(python3 - "$(wat2wasm --version)" "$(node --version)" <<'PY'
import json, sys
wat2wasm, node = sys.argv[1:3]
print(json.dumps({
    "id": "06-wasm-app",
    "name": "Prism Gate",
    "license": "MIT",
    "provenance": "Original first-party WAT module compiled to real WebAssembly for the NREA real-world lab.",
    "artifact_type": "real_compiled_build",
    "genuine_engine_export": False,
    "toolchain": {"wat2wasm": wat2wasm, "node": node},
    "notes": "prism.wasm is a real WASM binary in the NREA i32 subset so protect --vm can virtualize it. After protection the smoke test runs the signed .nreavm module.",
    "smoke_before": "node loader.js dist/release",
    "smoke_after": "nrea vm run prism.wasm.nreavm --func mix --arg 4 --arg 5",
}, indent=2))
PY
)"
rw_write_manifest "$HERE/manifest.json"
echo "built $RELEASE (real_compiled_build)"
