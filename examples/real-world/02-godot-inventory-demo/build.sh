#!/usr/bin/env bash
set -euo pipefail
HERE="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=../_common.sh
source "$HERE/../_common.sh"
rw_prepare_env

DIST="$HERE/dist"
RELEASE="$DIST/release"
rm -rf "$DIST"
mkdir -p "$RELEASE"

if [ -z "${GODOT:-}" ] || [ ! -x "$GODOT" ]; then
  echo "Godot is required for a genuine export of 02-godot-inventory-demo" >&2
  exit 1
fi

GODOT_VERSION="$("$GODOT" --version | head -1)"
"$GODOT" --headless --path "$HERE/project" --export-pack "Linux" "$RELEASE/packwright.pck"

rw_copy_leaks "$RELEASE"
mkdir -p "$RELEASE/scripts" "$RELEASE/logic"
cp "$HERE/project/inventory.gd" "$RELEASE/scripts/inventory.gd"
cp "$HERE/project/project.godot" "$RELEASE/project.godot"
cp "$HERE/project/export_presets.cfg" "$RELEASE/export_presets.cfg"
cp "$HERE/logic/stack.nrea" "$RELEASE/logic/stack.nrea"

export RW_MANIFEST_JSON
RW_MANIFEST_JSON="$(python3 - "$GODOT_VERSION" <<'PY'
import json, sys
godot = sys.argv[1]
print(json.dumps({
    "id": "02-godot-inventory-demo",
    "name": "Packwright",
    "license": "MIT",
    "provenance": "Original first-party Godot 4 inventory project written for the NREA real-world lab. No third-party game assets.",
    "artifact_type": "real_compiled_build",
    "genuine_engine_export": True,
    "genuine_engine_export_kind": "godot-export-pack-pck",
    "toolchain": {
        "godot": godot,
        "required": ["Godot 4.3+ editor binary for --export-pack and headless smoke"],
    },
    "notes": "Genuine Godot 4.3 --export-pack produced packwright.pck. Smoke runs the exported pack with the Godot editor binary.",
    "smoke": "godot --headless --main-pack packwright.pck",
}, indent=2))
PY
)"
rw_write_manifest "$HERE/manifest.json"
echo "built $RELEASE (real_compiled_build)"
