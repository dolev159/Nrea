#!/usr/bin/env bash
set -euo pipefail
HERE="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=../_common.sh
source "$HERE/../_common.sh"
rw_prepare_env

DIST="$HERE/dist"
RELEASE="$DIST/release"
rm -rf "$DIST"
mkdir -p "$RELEASE/src" "$RELEASE/logic" "$RELEASE/debug"

g++ -g -O0 -o "$RELEASE/cask-meter.elf" "$HERE/src/cask_meter.cpp"
objcopy --only-keep-debug "$RELEASE/cask-meter.elf" "$RELEASE/debug/cask-meter.debug"
objcopy --add-gnu-debuglink="$RELEASE/debug/cask-meter.debug" "$RELEASE/cask-meter.elf"
cp "$HERE/src/cask_meter.cpp" "$RELEASE/src/cask_meter.cpp"
cp "$HERE/logic/fill.nrea" "$RELEASE/logic/fill.nrea"
rw_copy_leaks "$RELEASE"

"$RELEASE/cask-meter.elf" --self-test >/dev/null

export RW_MANIFEST_JSON
RW_MANIFEST_JSON="$(python3 - "$(g++ --version | head -1)" "$(gcc --version | head -1)" <<'PY'
import json, sys
gxx, gcc = sys.argv[1:3]
print(json.dumps({
    "id": "11-cpp-desktop-utility",
    "name": "Cask Meter",
    "license": "MIT",
    "provenance": "Original first-party C++ desktop utility written for the NREA real-world lab.",
    "artifact_type": "real_compiled_build",
    "genuine_engine_export": False,
    "toolchain": {"g++": gxx, "gcc": gcc, "build": "g++ -g -O0"},
    "notes": "Leaky release ships an unstripped -g ELF plus a split debug file. nrea protect --vm strips and seals the binary; smoke re-runs --self-test afterwards.",
    "smoke": "cask-meter.elf --self-test",
}, indent=2))
PY
)"
rw_write_manifest "$HERE/manifest.json"
echo "built $RELEASE (real_compiled_build)"
