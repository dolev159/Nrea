#!/usr/bin/env bash
set -euo pipefail
HERE="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=../_common.sh
source "$HERE/../_common.sh"
rw_prepare_env
RELEASE="${1:?release dir}"
PACK="$RELEASE/ridge-courier.pck"
if [ ! -f "$PACK" ]; then
  echo "missing exported pack: $PACK" >&2
  exit 1
fi
if [ -z "${GODOT:-}" ] || [ ! -x "$GODOT" ]; then
  echo "Godot binary required to smoke-run the exported pack" >&2
  exit 1
fi
out="$("$GODOT" --headless --main-pack "$PACK" --quit-after 3)"
printf '%s\n' "$out"
printf '%s\n' "$out" | grep -q "RIDGE_COURIER_PASS"
