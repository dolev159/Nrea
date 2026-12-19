#!/usr/bin/env bash
# Clear before/after NREA demo. After the CLI is built, this script finishes in well under 60 seconds.
set -euo pipefail

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
NREA="${1:-}"
START="$(date +%s)"

if [ -z "$NREA" ]; then
  if [ -x "$ROOT/target/release/nrea" ]; then
    NREA="$ROOT/target/release/nrea"
  elif [ -x "$ROOT/target/debug/nrea" ]; then
    NREA="$ROOT/target/debug/nrea"
  elif command -v nrea >/dev/null 2>&1; then
    NREA="$(command -v nrea)"
  else
    echo "nrea binary not found. From a clone:" >&2
    echo "  cargo build --release -p nrea-cli" >&2
    echo "  bash scripts/demo_60s.sh ./target/release/nrea" >&2
    exit 2
  fi
fi

SAMPLE="$ROOT/fixtures/sample-game"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/nrea-demo-60s.XXXXXX")"
WORK="$(cd -- "$WORK" && pwd -P)"
cleanup() { rm -rf "$WORK"; }
trap cleanup EXIT

echo "NREA 60-second demo"
echo "binary: $("$NREA" --version)"
echo "sample: fixtures/sample-game"
echo

echo "BEFORE  nrea scan fixtures/sample-game"
set +e
"$NREA" --no-config scan "$SAMPLE" --json "$WORK/before.json" --fail-on high
before_status=$?
set -e
python3 - "$WORK/before.json" <<'PY'
import json, sys
report = json.load(open(sys.argv[1], encoding="utf-8"))
summary = report["summary"]
print(f"  findings: {summary['total']}  high={summary['high']}  complete={report['completeness']['complete']}")
for finding in report["findings"]:
    print(f"  - {finding['severity']:6} {finding['rule_id']:14} {finding['path']}")
PY
if [ "$before_status" -ne 1 ]; then
  echo "expected the leaky sample to fail the high gate" >&2
  exit 1
fi

echo
echo "PROTECT  nrea protect fixtures/sample-game --output protected --vm --sign-key private.json"
"$NREA" --no-config keygen --out "$WORK/private.json" --public-out "$WORK/public.json" >/dev/null
set +e
"$NREA" --no-config protect "$SAMPLE" --output "$WORK/protected" --private-dir "$WORK/private" --vm --sign-key "$WORK/private.json"
protect_status=$?
set -e
if [ "$protect_status" -ne 0 ] && [ "$protect_status" -ne 1 ]; then
  echo "protect --vm failed with exit $protect_status" >&2
  exit 1
fi

echo
echo "AFTER   nrea scan protected"
set +e
"$NREA" --no-config scan "$WORK/protected" --json "$WORK/after.json"
set -e
python3 - "$WORK/before.json" "$WORK/after.json" <<'PY'
import json, sys
before = json.load(open(sys.argv[1], encoding="utf-8"))
after = json.load(open(sys.argv[2], encoding="utf-8"))
print(f"  findings: {before['summary']['total']} -> {after['summary']['total']}")
print(f"  high:     {before['summary']['high']} -> {after['summary']['high']}")
if after["summary"]["total"] >= before["summary"]["total"]:
    raise SystemExit("protect did not reduce findings")
PY

echo
echo "RUN     nrea vm run protected/logic/license.nrea.nreavm --func check_license --arg 424242"
result="$("$NREA" --no-config vm run "$WORK/protected/logic/license.nrea.nreavm" --func check_license --arg 424242 --public-key "$WORK/public.json")"
echo "  check_license(424242) = $result"
test "$result" = "1"

echo
echo "VERIFY  nrea verify protected --public-key public.json --require-signature"
"$NREA" --no-config verify "$WORK/protected" --public-key "$WORK/public.json" --require-signature

echo
echo "TAMPER  flip one byte in protected/game.dat"
python3 - "$WORK/protected/game.dat" <<'PY'
from pathlib import Path
import sys
path = Path(sys.argv[1])
data = bytearray(path.read_bytes())
data[0] ^= 0x01
path.write_bytes(data)
PY
set +e
"$NREA" --no-config verify "$WORK/protected" --public-key "$WORK/public.json" --require-signature
tamper_status=$?
set -e
if [ "$tamper_status" -eq 0 ]; then
  echo "tamper was not detected" >&2
  exit 1
fi
echo "  tamper detected (exit $tamper_status)"

END="$(date +%s)"
ELAPSED="$((END - START))"
echo
echo "elapsed: ${ELAPSED}s"
if [ "$ELAPSED" -gt 60 ]; then
  echo "demo exceeded 60 seconds" >&2
  exit 1
fi
echo "DEMO_60S: PASS"
