#!/usr/bin/env bash
set -euo pipefail
HERE="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=../_common.sh
source "$HERE/../_common.sh"
rw_prepare_env

cd "$HERE"
cargo build --release
BIN="$HERE/target/release/tideclock"
"$BIN" --self-test >/dev/null

DIST="$HERE/dist"
RELEASE="$DIST/release"
rm -rf "$DIST"
mkdir -p "$RELEASE/src" "$RELEASE/logic" "$RELEASE/debug"
cp "$BIN" "$RELEASE/tideclock.elf"
objcopy --only-keep-debug "$RELEASE/tideclock.elf" "$RELEASE/debug/tideclock.debug" || true
cp "$HERE/src/main.rs" "$RELEASE/src/main.rs"
cp "$HERE/logic/dock.nrea" "$RELEASE/logic/dock.nrea"
rw_copy_leaks "$RELEASE"

export RW_MANIFEST_JSON
RW_MANIFEST_JSON="$(python3 - "$(rustc --version)" "$(cargo --version)" <<'PY'
import json, sys
rustc, cargo = sys.argv[1:3]
print(json.dumps({
    "id": "04-rust-game",
    "name": "Tideclock",
    "license": "MIT",
    "provenance": "Original first-party Rust game loop. No Bevy crate is vendored; the sample is a CLI-verifiable Bevy-style simulation.",
    "artifact_type": "real_compiled_build",
    "genuine_engine_export": False,
    "toolchain": {"rustc": rustc, "cargo": cargo, "build": "cargo build --release"},
    "notes": "Release binary kept unstripped with debug info so nrea protect --vm can strip and seal it.",
    "smoke": "tideclock.elf --self-test",
}, indent=2))
PY
)"
rw_write_manifest "$HERE/manifest.json"
echo "built $RELEASE (real_compiled_build)"
