#!/usr/bin/env bash
# 60-second CLI demo on the bundled sample game: scan -> protect --vm -> verify -> tamper FAIL.
set -euo pipefail

NREA="${1:-}"
ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
if [ -z "$NREA" ]; then
  if [ -x "$ROOT/target/release/nrea" ]; then
    NREA="$ROOT/target/release/nrea"
  elif [ -x "$ROOT/target/debug/nrea" ]; then
    NREA="$ROOT/target/debug/nrea"
  elif command -v nrea >/dev/null 2>&1; then
    NREA="$(command -v nrea)"
  else
    echo "nrea binary not found. Build with: cargo build --release -p nrea-cli" >&2
    exit 2
  fi
fi

SAMPLE="$ROOT/fixtures/sample-game"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/nrea-quickstart.XXXXXX")"
# macOS TMPDIR is often /var/folders/..., and /var is a symlink to /private/var.
# NREA rejects key paths whose ancestors are symlinks, so resolve the real path.
WORK="$(cd -- "$WORK" && pwd -P)"
cleanup() { rm -rf "$WORK"; }
trap cleanup EXIT

echo "== nrea $("$NREA" --version | awk '{print $2}') quickstart on fixtures/sample-game =="
echo
echo "$ nrea scan fixtures/sample-game"
set +e
"$NREA" --no-config scan "$SAMPLE" --json "$WORK/scan.json"
scan_status=$?
set -e
if [ "$scan_status" -ne 1 ]; then
  echo "expected scan to report findings (exit 1), got $scan_status" >&2
  exit 1
fi
python3 - "$WORK/scan.json" <<'PY'
import json, sys
report = json.load(open(sys.argv[1], encoding="utf-8"))
print(f"findings: {report['summary']['total']}  complete: {report['completeness']['complete']}")
PY

echo
echo "$ nrea keygen --out private.json --public-out public.json"
"$NREA" --no-config keygen --out "$WORK/private.json" --public-out "$WORK/public.json" >/dev/null

echo
echo "$ nrea protect fixtures/sample-game --output protected --vm --sign-key private.json"
set +e
"$NREA" --no-config protect "$SAMPLE" --output "$WORK/protected" --vm --sign-key "$WORK/private.json"
protect_status=$?
set -e
if [ "$protect_status" -ne 0 ] && [ "$protect_status" -ne 1 ]; then
  echo "protect --vm failed with exit $protect_status" >&2
  exit 1
fi
test -f "$WORK/protected/logic/license.nrea.nreavm"
test ! -f "$WORK/protected/logic/license.nrea"

echo
echo "$ nrea vm run protected/logic/license.nrea.nreavm --func check_license --arg 424242 --public-key public.json"
result="$("$NREA" --no-config vm run "$WORK/protected/logic/license.nrea.nreavm" --func check_license --arg 424242 --public-key "$WORK/public.json")"
echo "check_license(424242) = $result"
test "$result" = "1"

echo
echo "$ nrea verify protected --public-key public.json --require-signature"
"$NREA" --no-config verify "$WORK/protected" --public-key "$WORK/public.json" --require-signature

echo
echo "$ python3 -c 'flip one byte in protected/game.dat'"
python3 - "$WORK/protected/game.dat" <<'PY'
from pathlib import Path
import sys
path = Path(sys.argv[1])
data = bytearray(path.read_bytes())
data[0] ^= 0x01
path.write_bytes(data)
PY

echo
echo "$ nrea verify protected --public-key public.json --require-signature"
set +e
"$NREA" --no-config verify "$WORK/protected" --public-key "$WORK/public.json" --require-signature
tamper_status=$?
set -e
if [ "$tamper_status" -eq 0 ]; then
  echo "tamper was not detected" >&2
  exit 1
fi
echo "tamper detected (exit $tamper_status)"
echo
echo "QUICKSTART: PASS"
