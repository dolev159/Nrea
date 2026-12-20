#!/usr/bin/env bash
set -euo pipefail
HERE="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=../_common.sh
source "$HERE/../_common.sh"
rw_prepare_env

SDK="${ANDROID_SDK_ROOT:-/usr/lib/android-sdk}"
BT="$SDK/build-tools/29.0.3"
AJ="$SDK/platforms/android-23/android.jar"
AAPT="${AAPT:-$BT/aapt}"
DX="${DX:-$BT/dx}"
ZIPALIGN="${ZIPALIGN:-$BT/zipalign}"

if [ ! -x "$AAPT" ] || [ ! -x "$DX" ] || [ ! -f "$AJ" ]; then
  echo "Android SDK build-tools, dx, and android.jar are required for a genuine APK" >&2
  exit 1
fi

DIST="$HERE/dist"
RELEASE="$DIST/release"
OBJ="$DIST/obj"
BIN="$DIST/bin"
rm -rf "$DIST"
mkdir -p "$RELEASE/src/com/nrea/pocketgrove" "$RELEASE/assets/www" "$RELEASE/logic" "$OBJ" "$BIN"

"$AAPT" package -f -m -J "$OBJ" -M "$HERE/AndroidManifest.xml" -S "$HERE/res" -I "$AJ"
javac -encoding UTF-8 --release 8 -classpath "$AJ" -d "$OBJ" \
  "$HERE/src/com/nrea/pocketgrove/MainActivity.java" \
  "$HERE/src/com/nrea/pocketgrove/GroveRules.java" \
  "$OBJ/com/nrea/pocketgrove/R.java"
"$DX" --dex --output="$BIN/classes.dex" "$OBJ"
"$AAPT" package -f -M "$HERE/AndroidManifest.xml" -S "$HERE/res" -I "$AJ" -F "$BIN/pocket-grove.unaligned.apk"
(
  cd "$BIN"
  "$AAPT" add pocket-grove.unaligned.apk classes.dex >/dev/null
)
"$ZIPALIGN" -f 4 "$BIN/pocket-grove.unaligned.apk" "$BIN/pocket-grove.apk"

# Host-side smoke classes for the same original rules.
mkdir -p "$DIST/host"
javac -encoding UTF-8 --release 8 -d "$DIST/host" \
  "$HERE/src/com/nrea/pocketgrove/GroveRules.java" \
  "$HERE/host/Smoke.java"
java -cp "$DIST/host" Smoke >/dev/null

cp "$BIN/pocket-grove.apk" "$RELEASE/pocket-grove.apk"
cp "$HERE/AndroidManifest.xml" "$RELEASE/AndroidManifest.xml"
cp "$HERE/src/com/nrea/pocketgrove/GroveRules.java" "$RELEASE/src/com/nrea/pocketgrove/GroveRules.java"
cp "$HERE/src/com/nrea/pocketgrove/MainActivity.java" "$RELEASE/src/com/nrea/pocketgrove/MainActivity.java"
cp "$HERE/logic/harvest.nrea" "$RELEASE/logic/harvest.nrea"
cat > "$RELEASE/assets/www/app.js" <<'EOF'
function harvest(plots, rain) { return plots * 4 + rain; }
EOF
cat > "$RELEASE/assets/www/app.js.map" <<'EOF'
{
  "version": 3,
  "file": "app.js",
  "sources": ["src/app.ts"],
  "sourcesContent": ["export function harvest(plots: number, rain: number) { return plots * 4 + rain; }\n"],
  "names": [],
  "mappings": "AAAA"
}
EOF
# Leaky debug manifest copy for scanner baseline; the genuine APK itself is not debuggable.
cat > "$RELEASE/AndroidManifest.debug.xml" <<'EOF'
<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.nrea.pocketgrove">
    <application android:debuggable="true" />
</manifest>
EOF
rw_copy_leaks "$RELEASE"

export RW_MANIFEST_JSON
RW_MANIFEST_JSON="$(python3 - "$("$AAPT" version)" "$(javac -version 2>&1)" "$(java -version 2>&1 | head -1)" <<'PY'
import json, sys
aapt, javac, java = sys.argv[1:4]
print(json.dumps({
    "id": "09-android-app",
    "name": "Pocket Grove",
    "license": "MIT",
    "provenance": "Original first-party Android application written for the NREA real-world lab. No third-party app assets.",
    "artifact_type": "real_compiled_build",
    "genuine_engine_export": True,
    "genuine_engine_export_kind": "aapt-javac-dx-apk",
    "toolchain": {
        "android_sdk": "/usr/lib/android-sdk",
        "platform": "android-23",
        "build_tools": "29.0.3",
        "aapt": aapt,
        "javac": javac,
        "java": java,
    },
    "notes": "Genuine APK built with aapt, javac, dx, and zipalign. No emulator is required; smoke checks APK badging and runs the same GroveRules on the desktop JVM.",
    "smoke": "aapt dump badging pocket-grove.apk && java Smoke",
}, indent=2))
PY
)"
rw_write_manifest "$HERE/manifest.json"
echo "built $RELEASE (real_compiled_build)"
