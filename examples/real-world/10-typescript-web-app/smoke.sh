#!/usr/bin/env bash
set -euo pipefail
RELEASE="${1:?release dir}"
if [ ! -f "$RELEASE/js/app.js" ]; then
  echo "missing compiled app.js" >&2
  exit 1
fi
out="$(node "$RELEASE/js/app.js")"
printf '%s\n' "$out"
printf '%s\n' "$out" | grep -q "ATLAS_BOARD_PASS"
