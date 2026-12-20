#!/usr/bin/env bash
set -euo pipefail
HERE="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=../_common.sh
source "$HERE/../_common.sh"
rw_prepare_env
RELEASE="${1:?release dir}"
APK="$RELEASE/pocket-grove.apk"
AAPT="${AAPT:-/usr/lib/android-sdk/build-tools/29.0.3/aapt}"
if [ ! -f "$APK" ]; then
  echo "missing $APK" >&2
  exit 1
fi
"$AAPT" dump badging "$APK" | grep -q "com.nrea.pocketgrove"
HOST="$HERE/dist/host"
if [ ! -d "$HOST" ]; then
  echo "missing host smoke classes; run build.sh first" >&2
  exit 1
fi
out="$(java -cp "$HOST" Smoke)"
printf '%s\n' "$out"
printf '%s\n' "$out" | grep -q "POCKET_GROVE_PASS"
