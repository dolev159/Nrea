#!/bin/sh
# 60-second NREA CLI demo: scan -> protect --vm -> verify -> tamper FAIL.
# Works on Linux and macOS with a built `nrea` binary. No Node or PowerShell.
set -eu

ROOT=$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)
NREA=${NREA:-}
if [ -z "$NREA" ]; then
    if [ -x "$ROOT/target/release/nrea" ]; then
        NREA="$ROOT/target/release/nrea"
    elif [ -x "$ROOT/target/debug/nrea" ]; then
        NREA="$ROOT/target/debug/nrea"
    elif command -v nrea >/dev/null 2>&1; then
        NREA=$(command -v nrea)
    else
        echo "error: nrea binary not found. Build with: cargo build --release -p nrea-cli" >&2
        exit 2
    fi
fi

SAMPLE=${1:-"$ROOT/fixtures/quickstart"}
WORK=$(mktemp -d "${TMPDIR:-/tmp}/nrea-quickstart.XXXXXX")
# macOS maps /var to /private/var. The CLI refuses key paths with symlink components.
WORK=$(CDPATH= cd -- "$WORK" && pwd -P)
cleanup() { rm -rf "$WORK"; }
trap cleanup EXIT

echo "== scan =="
set +e
"$NREA" --no-config scan "$SAMPLE" --json "$WORK/scan.json"
scan_status=$?
set -e
if [ "$scan_status" -ne 0 ] && [ "$scan_status" -ne 1 ]; then
    echo "error: scan failed with exit $scan_status" >&2
    exit "$scan_status"
fi
if ! grep -Eq '"total":[[:space:]]*[1-9][0-9]*' "$WORK/scan.json"; then
    echo "error: expected at least one scan finding on the quickstart sample" >&2
    exit 1
fi
echo "scan findings: present"

echo "== keygen =="
"$NREA" keygen --out "$WORK/key.json" --public-out "$WORK/pub.json"

echo "== protect --vm =="
"$NREA" --no-config protect "$SAMPLE" --output "$WORK/protected" --vm --sign-key "$WORK/key.json"
test -f "$WORK/protected/license.nreavm"
test ! -f "$WORK/protected/license.nrea"
if grep -a -q "NREA-DEMO-LICENSE-KEY" "$WORK/protected/license.nreavm"; then
    echo "error: virtualized module still contains the plaintext license string" >&2
    exit 1
fi

echo "== vm exec =="
granted=$("$NREA" vm exec --module "$WORK/protected/license.nreavm" --entry license_ok --arg NREA-DEMO-LICENSE-KEY)
denied=$("$NREA" vm exec --module "$WORK/protected/license.nreavm" --entry license_ok --arg wrong)
test "$granted" = "true"
test "$denied" = "false"

echo "== verify =="
"$NREA" verify "$WORK/protected" --public-key "$WORK/pub.json" --require-signature

echo "== tamper =="
module="$WORK/protected/license.nreavm"
size=$(wc -c < "$module" | tr -d ' ')
mid=$((size / 2))
byte=$(dd if="$module" bs=1 skip="$mid" count=1 2>/dev/null | od -An -tu1 | tr -d ' ')
flipped=$((byte ^ 1))
tmp="$module.tamper"
dd if="$module" of="$tmp" bs=1 count="$mid" 2>/dev/null
if [ "$flipped" -eq 0 ]; then
    printf '\0' >> "$tmp"
else
    printf "\\$(printf '%03o' "$flipped")" >> "$tmp"
fi
dd if="$module" bs=1 skip=$((mid + 1)) >> "$tmp" 2>/dev/null
mv "$tmp" "$module"
set +e
"$NREA" verify "$WORK/protected" --public-key "$WORK/pub.json" --require-signature
tamper_status=$?
set -e
if [ "$tamper_status" -eq 0 ]; then
    echo "error: verify succeeded after a one-byte tamper" >&2
    exit 1
fi
echo "tamper verify: FAIL (expected)"
echo "quickstart: PASS"
