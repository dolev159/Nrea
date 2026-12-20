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

ARTIFACT_TYPE="synthetic_layout_toolchain_unavailable"
GENUINE=false
GODOT_VERSION="unavailable"
NOTES="Godot editor was not available. Export layout was not produced by a genuine engine export."

if [ -n "${GODOT:-}" ] && [ -x "$GODOT" ]; then
  GODOT_VERSION="$("$GODOT" --version | head -1)"
  "$GODOT" --headless --path "$HERE/project" --export-pack "Linux" "$RELEASE/ridge-courier.pck"
  ARTIFACT_TYPE="real_compiled_build"
  GENUINE=true
  NOTES="Genuine Godot 4.3 --export-pack produced ridge-courier.pck. Standalone Linux export templates were not required for this lab; smoke runs the exported pack with the Godot editor binary."
else
  echo "Godot is required for a genuine export of 01-godot-2d-platformer" >&2
  exit 1
fi

rw_copy_leaks "$RELEASE"
mkdir -p "$RELEASE/scripts" "$RELEASE/logic"
cp "$HERE/project/courier.gd" "$RELEASE/scripts/courier.gd"
cp "$HERE/project/project.godot" "$RELEASE/project.godot"
cp "$HERE/project/export_presets.cfg" "$RELEASE/export_presets.cfg"
cp "$HERE/logic/jump.nrea" "$RELEASE/logic/jump.nrea"

export RW_MANIFEST_JSON
RW_MANIFEST_JSON="$(python3 - "$ARTIFACT_TYPE" "$GENUINE" "$GODOT_VERSION" "$NOTES" <<'PY'
import json, sys
artifact, genuine, godot, notes = sys.argv[1:5]
print(json.dumps({
    "id": "01-godot-2d-platformer",
    "name": "Ridge Courier",
    "license": "MIT",
    "provenance": "Original first-party Godot 4 project written for the NREA real-world lab. No third-party game assets.",
    "artifact_type": artifact,
    "genuine_engine_export": genuine == "true",
    "genuine_engine_export_kind": "godot-export-pack-pck",
    "toolchain": {
        "godot": godot,
        "required": ["Godot 4.3+ editor binary for --export-pack and headless smoke"],
    },
    "notes": notes,
    "smoke": "godot --headless --main-pack ridge-courier.pck",
}, indent=2))
PY
)"
rw_write_manifest "$HERE/manifest.json"
echo "built $RELEASE ($ARTIFACT_TYPE)"
