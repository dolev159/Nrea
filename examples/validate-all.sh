#!/usr/bin/env bash
# Run every original example release-validation script against the real nrea CLI.
set -euo pipefail

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
EXAMPLES="$ROOT/examples"

if [ ! -x "$ROOT/target/release/nrea" ] && [ -z "${NREA:-}" ]; then
  echo "building nrea CLI..."
  (cd "$ROOT" && cargo build --release -p nrea-cli)
fi

python3 "$EXAMPLES/build_artifacts.py"

failed=0
for script in \
  unity/validate.sh \
  unreal/validate.sh \
  godot/validate.sh \
  electron/validate.sh \
  wasm/validate.sh \
  rust/validate.sh \
  dotnet/validate.sh \
  javascript/validate.sh \
  android/validate.sh \
  native-linux/validate.sh \
  native-windows/validate.sh \
  native-macos/validate.sh
do
  echo
  echo "----- $script -----"
  if ! bash "$EXAMPLES/$script"; then
    echo "FAILED: $script" >&2
    failed=1
  fi
done

echo
echo "----- check_extras.sh -----"
if ! bash "$EXAMPLES/check_extras.sh"; then
  echo "FAILED: check_extras.sh" >&2
  failed=1
fi

if [ "$failed" -ne 0 ]; then
  echo "example validation failed" >&2
  exit 1
fi
echo
echo "ALL EXAMPLES: PASS"
