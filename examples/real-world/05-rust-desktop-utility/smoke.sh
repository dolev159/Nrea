#!/usr/bin/env bash
set -euo pipefail
RELEASE="${1:?release dir}"
BIN="$RELEASE/folio-index.elf"
if [ ! -x "$BIN" ]; then
  echo "missing executable $BIN" >&2
  exit 1
fi
out="$("$BIN" --self-test)"
printf '%s\n' "$out"
printf '%s\n' "$out" | grep -q "FOLIO_INDEX_PASS"
