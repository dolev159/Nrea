#!/usr/bin/env bash
# Credential detection, Android archive adapter, WASM VM run, SBOM, and provenance.
# The credential sample is generated in a temp directory so the repository
# secret scanner does not treat a committed file as a live credential.
set -euo pipefail

HERE="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=_lib.sh
source "$HERE/_lib.sh"
ROOT="$(nrea_examples_root)"
NREA="$(nrea_find_bin "$ROOT")"
WORK="$(nrea_make_work)"
trap 'rm -rf "$WORK"' EXIT

echo "== credential detection on a generated copy =="
mkdir -p "$WORK/cred/config"
cp -a "$HERE/javascript/release/." "$WORK/cred/"
python3 - "$WORK/cred/config/leaked.ini" <<'PY'
from pathlib import Path
import sys
name = "pass" + "word"
value = "DEMO_ONLY_NOT_A_REAL_" + "SECRET"
Path(sys.argv[1]).write_text(f'{name} = "{value}"\n', encoding="utf-8")
PY
set +e
"$NREA" --no-config scan "$WORK/cred" --json "$WORK/cred.json" --fail-on high
cred_status=$?
set -e
python3 - "$WORK/cred.json" <<'PY'
import json, sys
report = json.load(open(sys.argv[1], encoding="utf-8"))
hits = [f for f in report["findings"] if f["rule_id"] == "NREA-SEC-004"]
if not hits:
    raise SystemExit("expected NREA-SEC-004 on the generated credential sample")
print(f"credential finding: {hits[0]['rule_id']} {hits[0]['path']}")
PY
if [ "$cred_status" -ne 1 ]; then
  echo "expected credential scan --fail-on high to exit 1, got $cred_status" >&2
  exit 1
fi

echo "== Android APK/AAB adapter =="
node "$ROOT/integrations/android/scan-apk.mjs" "$HERE/android/release-apk" >"$WORK/apk.txt" || apk_status=$?
apk_status=${apk_status:-0}
cat "$WORK/apk.txt"
if ! grep -q 'lantern.apk' "$WORK/apk.txt" || ! grep -q 'lantern.aab' "$WORK/apk.txt"; then
  echo "adapter did not report both archives" >&2
  exit 1
fi
if ! grep -q 'lantern.apk!AndroidManifest.xml: AndroidManifest declares android:debuggable="true"' "$WORK/apk.txt"; then
  echo "adapter did not report the APK debuggable manifest" >&2
  exit 1
fi
if ! grep -q 'lantern.aab!base/manifest/AndroidManifest.xml: AndroidManifest declares android:debuggable="true"' "$WORK/apk.txt"; then
  echo "adapter did not report the AAB debuggable manifest" >&2
  exit 1
fi
if [ "$apk_status" -ne 1 ]; then
  echo "expected the leaky APK/AAB adapter scan to exit 1, got $apk_status" >&2
  exit 1
fi

echo "== WASM virtualized score_gate =="
"$NREA" --no-config keygen --out "$WORK/private.json" --public-out "$WORK/public.json" >/dev/null
set +e
"$NREA" --no-config protect "$HERE/wasm/release" --output "$WORK/wasm-protected" --private-dir "$WORK/wasm-private" --vm --sign-key "$WORK/private.json" >/dev/null
set -e
result="$("$NREA" --no-config vm run "$WORK/wasm-protected/score.wasm.nreavm" --func score_gate --public-key "$WORK/public.json")"
echo "score_gate = $result"
test "$result" = "7"

echo "== SBOM and provenance =="
"$NREA" --no-config sbom "$WORK/wasm-protected" --output "$WORK/sbom.json"
python3 - "$WORK/sbom.json" <<'PY'
import json, sys
bom = json.load(open(sys.argv[1], encoding="utf-8"))
if bom.get("bomFormat") != "CycloneDX" or not bom.get("components"):
    raise SystemExit("sbom did not write a CycloneDX component list")
print(f"sbom components: {len(bom['components'])}")
PY
"$NREA" --no-config attest "$WORK/wasm-protected" --sign-key "$WORK/private.json"
"$NREA" --no-config verify "$WORK/wasm-protected" --public-key "$WORK/public.json" --require-signature --provenance

echo "EXTRAS: PASS"
