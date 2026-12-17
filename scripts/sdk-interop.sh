#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
export NREA_BIN="${NREA_BIN:-${CARGO_TARGET_DIR:-target}/release/nrea}"
if [[ ! -x "$NREA_BIN" ]]; then
  echo 'Build the release CLI or set NREA_BIN to an executable first.' >&2
  exit 2
fi
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
NREA_TEST_JAVA=1 python3 scripts/test_sdk_counts.py
node --test integrations/javascript/verify-manifest.test.mjs
python3 -m unittest integrations/python-verifier/test_verify_manifest.py
javac -d "$work" integrations/java/NreaManifestVerifier.java integrations/java/NreaVerifierSelfTest.java
java -Djava.io.tmpdir="$work" -Dnrea.verifier.source=integrations/java/NreaManifestVerifier.java -cp "$work" NreaVerifierSelfTest "$NREA_BIN"
if compgen -G "$work/nrea-java-verify-*" >/dev/null; then
  echo 'Java verifier did not clean up its fixture.' >&2
  exit 1
fi
