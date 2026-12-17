#!/usr/bin/env bash
# Linux / WSL standalone end-to-end and clean-environment check.
# Usage: bash scripts/linux-e2e.sh
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

echo "== toolchain =="
rustc --version
cargo --version
uname -a

echo "== build release binary =="
cargo build --release -p nrea-cli

WORK="$(mktemp -d /tmp/nrea-linux-XXXXXX)"
cp target/release/nrea "$WORK/nrea"
cp -r fixtures/generic-release "$WORK/release"
cd "$WORK"

echo "== clean PATH standalone run =="
env -i PATH= ./nrea --version
env -i PATH= ./nrea doctor | head -n 6

set +e
env -i PATH= ./nrea scan ./release --json scan.json
SCAN_CODE=$?
set -e
echo "scan exit=$SCAN_CODE (expected 1: high findings gate)"
test "$SCAN_CODE" -eq 1

env -i PATH= ./nrea protect ./release --output ./protected --json protect.json
env -i PATH= ./nrea keygen --out k.json --public-out p.json >/dev/null
env -i PATH= ./nrea attest ./protected --sign-key k.json >/dev/null
env -i PATH= ./nrea verify ./protected --provenance --public-key p.json
env -i PATH= ./nrea compare ./release ./protected
env -i PATH= ./nrea ai benchmark ./release --protected ./protected \
  --tasks "$ROOT/benchmarks/tasks/generic-release.json" | tail -n 3

set +e
env -i PATH= ./nrea verify ./release --json verify-missing.json >/dev/null 2>&1
MISSING_CODE=$?
set -e
echo "verify unsigned baseline exit=$MISSING_CODE (expected 1: no manifest)"
test "$MISSING_CODE" -eq 1

echo "linux clean-PATH e2e OK; workspace=$WORK"
