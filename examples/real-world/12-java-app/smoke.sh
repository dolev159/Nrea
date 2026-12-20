#!/usr/bin/env bash
set -euo pipefail
RELEASE="${1:?release dir}"
JAR="$RELEASE/ledger-bee.jar"
if [ ! -f "$JAR" ]; then
  echo "missing $JAR" >&2
  exit 1
fi
out="$(java -jar "$JAR" --self-test)"
printf '%s\n' "$out"
printf '%s\n' "$out" | grep -q "LEDGER_BEE_PASS"
