#!/usr/bin/env bash
set -euo pipefail
usage() {
  printf '%s\n' 'Usage: bash scripts/sdk-interop.sh [--portable]' \
    '  --portable   Signed inventory and archive checks with Node and Python only' \
    '  Default      Full SDK checks with the built nrea CLI and a JDK'
}

if (( $# > 1 )); then usage >&2; exit 2; fi
case "${1:-}" in
  --help|-h) usage; exit 0 ;;
  --portable|'') ;;
  *) usage >&2; exit 2 ;;
esac

require_tool() {
  if ! command -v "$1" >/dev/null 2>&1; then
    echo "SDK checks require $1 on PATH." >&2
    exit 2
  fi
}

cd "$(dirname "$0")/.."
require_tool node
require_tool python3
if ! python3 -c 'from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey; getattr(Ed25519PublicKey, "public_bytes_raw")' 2>/dev/null; then
  echo 'Install Python cryptography: python3 -m pip install -r integrations/python-verifier/requirements.txt' >&2
  exit 2
fi
if [[ "${1:-}" == --portable ]]; then
  NREA_TEST_JAVA=0 python3 scripts/test_sdk_counts.py
  python3 scripts/test_archive_contract.py
  exit 0
fi
require_tool javac
require_tool java
export NREA_BIN="${NREA_BIN:-${CARGO_TARGET_DIR:-target}/release/nrea}"
if [[ ! -f "$NREA_BIN" || ! -x "$NREA_BIN" ]]; then
  echo 'Build nrea with cargo build --locked --release -p nrea-cli or set NREA_BIN to an executable.' >&2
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
