#!/usr/bin/env bash
set -euo pipefail
RELEASE="${1:?release dir}"
MAIN="$RELEASE/resources/app/main.js"
if [ ! -f "$MAIN" ]; then
  echo "missing $MAIN" >&2
  exit 1
fi
out="$(node "$MAIN")"
printf '%s\n' "$out"
printf '%s\n' "$out" | grep -q "HARBOR_NOTES_PASS"
