#!/usr/bin/env bash
set -euo pipefail
HERE="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=../_common.sh
source "$HERE/../_common.sh"
rw_prepare_env
RELEASE="${1:?release dir}"
if [ ! -f "$RELEASE/QuoteDesk.dll" ]; then
  echo "missing QuoteDesk.dll" >&2
  exit 1
fi
out="$(dotnet "$RELEASE/QuoteDesk.dll" --self-test)"
printf '%s\n' "$out"
printf '%s\n' "$out" | grep -q "QUOTE_DESK_PASS"
