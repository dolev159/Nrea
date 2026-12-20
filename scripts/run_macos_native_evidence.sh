#!/usr/bin/env bash
# Reproducible native macOS evidence runner for NREA.
# Records exact command output under a work directory. Does not write secrets
# into the repository. Uses synthetic Mach-O / .app fixtures only.
#
# Usage (from the repository root, on macOS):
#   bash scripts/run_macos_native_evidence.sh
#   bash scripts/run_macos_native_evidence.sh --skip-install
set -euo pipefail

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

SKIP_INSTALL=0
if [ "${1:-}" = "--skip-install" ]; then
  SKIP_INSTALL=1
elif [ "${1:-}" = "-h" ] || [ "${1:-}" = "--help" ]; then
  cat <<'EOF'
Usage: bash scripts/run_macos_native_evidence.sh [--skip-install]

Runs native macOS inventory, cargo test/build, synthetic Mach-O .app/.dSYM
codesign e2e, runtime/anti-debug probes, demo/quickstart, and optionally the
live v2.0.0 install.sh smoke test. Writes logs under a canonical temporary
directory and prints that path.
EOF
  exit 0
fi

if [ "$(uname -s)" != "Darwin" ]; then
  echo "error: this runner is for native macOS only" >&2
  exit 2
fi

# NREA rejects key/temp paths whose ancestors are symlinks. macOS TMPDIR is
# typically /var/folders/..., and /var is a symlink to /private/var.
CANON_TMP="$(python3 -c 'import os, tempfile; print(os.path.realpath(tempfile.gettempdir()))')"
export TMPDIR="$CANON_TMP"
WORK="$(python3 -c 'import os, tempfile; print(os.path.realpath(tempfile.mkdtemp(prefix="nrea-macos-evidence-")))')"
LOG="$WORK/logs"
mkdir -p "$LOG"
echo "work: $WORK"
echo "TMPDIR: $TMPDIR"

run() {
  local name="$1"
  shift
  echo "COMMAND: $*"
  set +e
  "$@" >"$LOG/${name}.stdout" 2>"$LOG/${name}.stderr"
  local rc=$?
  set -e
  echo "$rc" >"$LOG/${name}.exit"
  echo "EXIT: $rc"
  return 0
}

{
  echo "=== sw_vers ==="
  sw_vers
  echo "=== uname -a ==="
  uname -a
  echo "=== sysctl -n machdep.cpu.brand_string ==="
  sysctl -n machdep.cpu.brand_string
  echo "=== rustc --version ==="
  rustc --version
  echo "=== cargo --version ==="
  cargo --version
  echo "=== clang --version ==="
  clang --version
  echo "=== xcodebuild -version ==="
  xcodebuild -version
} | tee "$LOG/inventory.txt"

echo "=== default TMPDIR cargo test --workspace (records platform symlink behavior) ==="
# Capture the process-default temp dir before canonicalization for the honesty run.
ORIG_TMPDIR="$(python3 -c 'import tempfile; print(tempfile.gettempdir())')"
set +e
TMPDIR="$ORIG_TMPDIR" cargo test --workspace >"$LOG/cargo-test-default.stdout" 2>"$LOG/cargo-test-default.stderr"
echo "$?" >"$LOG/cargo-test-default.exit"
set -e

export TMPDIR="$CANON_TMP"
run cargo_test_canonical cargo test --workspace
run cargo_build_release cargo build --release
NREA="$ROOT/target/release/nrea"
run nrea_version "$NREA" --version
run nrea_doctor "$NREA" doctor

# Synthetic Mach-O .app with debug symbols, .dSYM, Info.plist, config, ad-hoc sign.
SRC="$WORK/src"
REL="$WORK/release"
APP="$REL/SyntheticGame.app"
PROT="$WORK/protected"
KEYS="$WORK/keys"
mkdir -p "$SRC" "$APP/Contents/MacOS" "$APP/Contents/Resources" "$REL/config" "$KEYS"

cat >"$SRC/synthetic_game.c" <<'EOF'
/* First-party synthetic Mach-O used only for NREA native macOS evidence. */
#include <stdio.h>
int synthetic_score(int x) { return x * 3 + 7; }
int main(void) {
    printf("synthetic-game %d\n", synthetic_score(11));
    return 0;
}
EOF

cat >"$APP/Contents/Info.plist" <<'EOF'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleDevelopmentRegion</key>
  <string>en</string>
  <key>CFBundleExecutable</key>
  <string>SyntheticGame</string>
  <key>CFBundleIdentifier</key>
  <string>dev.nrea.synthetic.game</string>
  <key>CFBundleInfoDictionaryVersion</key>
  <string>6.0</string>
  <key>CFBundleName</key>
  <string>SyntheticGame</string>
  <key>CFBundlePackageType</key>
  <string>APPL</string>
  <key>CFBundleShortVersionString</key>
  <string>0.0.1</string>
  <key>CFBundleVersion</key>
  <string>1</string>
  <key>LSMinimumSystemVersion</key>
  <string>13.0</string>
</dict>
</plist>
EOF

cat >"$APP/Contents/Resources/synthetic-config.json" <<'EOF'
{
  "app": "SyntheticGame",
  "mode": "development",
  "note": "synthetic test config for NREA native macOS evidence; no credentials"
}
EOF

cat >"$REL/config/settings.Development.json" <<'EOF'
{
  "environment": "Development",
  "synthetic": true
}
EOF

run clang_compile clang -g -O0 "$SRC/synthetic_game.c" -o "$APP/Contents/MacOS/SyntheticGame"
run dsymutil dsymutil "$APP/Contents/MacOS/SyntheticGame" -o "$REL/SyntheticGame.app.dSYM"
run codesign_sign codesign --force --sign - "$APP"
run codesign_verify codesign --verify --verbose=2 "$APP"
run run_signed "$APP/Contents/MacOS/SyntheticGame"
run scan_before "$NREA" --no-config scan "$REL" --json "$LOG/scan-before.json"
run keygen "$NREA" --no-config keygen --out "$KEYS/private.json" --public-out "$KEYS/public.json"
run protect "$NREA" --no-config protect "$REL" --output "$PROT" --private-dir "$WORK/private" --sign-key "$KEYS/private.json" --json "$LOG/protect.json"
run scan_after "$NREA" --no-config scan "$PROT" --json "$LOG/scan-after.json"
run verify_signed "$NREA" --no-config verify "$PROT" --public-key "$KEYS/public.json" --require-signature --json "$LOG/verify.json"
run compare "$NREA" --no-config compare "$REL" "$PROT" --json "$LOG/compare.json"
run protected_codesign codesign --verify --verbose=2 "$PROT/SyntheticGame.app"

python3 - "$PROT/SyntheticGame.app/Contents/MacOS/SyntheticGame" <<'PY'
from pathlib import Path
import sys
path = Path(sys.argv[1])
data = bytearray(path.read_bytes())
data[0] ^= 0x01
path.write_bytes(data)
PY
run verify_tamper "$NREA" --no-config verify "$PROT" --public-key "$KEYS/public.json" --require-signature --json "$LOG/verify-tamper.json"

run cargo_vm_resistance cargo test -p nrea-vm --test resistance --locked
run cargo_native_audit_macos cargo test -p nrea-cli --test native_audit --locked macos
run cargo_cli_vm cargo test -p nrea-cli --test vm --locked

RUNTIME="$WORK/runtime"
mkdir -p "$RUNTIME"
run runtime_keygen "$NREA" --no-config keygen --out "$RUNTIME/private.json" --public-out "$RUNTIME/public.json"
run protect_vm "$NREA" --no-config protect fixtures/sample-game --output "$RUNTIME/protected" --private-dir "$RUNTIME/private" --vm --sign-key "$RUNTIME/private.json"
run vm_run "$NREA" --no-config vm run "$RUNTIME/protected/logic/license.nrea.nreavm" --func check_license --arg 424242 --public-key "$RUNTIME/public.json"
run vm_run_strict "$NREA" --no-config vm run "$RUNTIME/protected/logic/license.nrea.nreavm" --func check_license --arg 424242 --public-key "$RUNTIME/public.json" --strict-runtime

if command -v lldb >/dev/null 2>&1; then
  set +e
  lldb -b -o "run" -o "quit" -- "$NREA" --no-config vm run "$RUNTIME/protected/logic/license.nrea.nreavm" --func check_license --arg 424242 --public-key "$RUNTIME/public.json" --strict-runtime \
    >"$LOG/lldb-strict.stdout" 2>"$LOG/lldb-strict.stderr"
  echo "$?" >"$LOG/lldb-strict.exit"
  set -e
fi

run demo_60s bash scripts/demo_60s.sh "$NREA"
run quickstart bash scripts/quickstart.sh "$NREA"

if [ "$SKIP_INSTALL" -eq 0 ]; then
  INSTALL_DIR="$WORK/install"
  mkdir -p "$INSTALL_DIR"
  run install_live bash install.sh --version v2.0.0 --install-dir "$INSTALL_DIR"
  run installed_version "$INSTALL_DIR/nrea" --version
  shasum -a 256 "$INSTALL_DIR/nrea" | tee "$LOG/installed-sha256.txt"
fi

echo
echo "logs: $LOG"
echo "Reproduce complete. Inspect exit files under $LOG."
