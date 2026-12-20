#!/usr/bin/env bash
set -euo pipefail
HERE="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=../_common.sh
source "$HERE/../_common.sh"
RELEASE="${1:?release dir}"
MODE="${2:-before}"

if [ "$MODE" = "after" ]; then
  NREA_BIN="$(rw_find_nrea)"
  if [ ! -f "$RELEASE/prism.wasm.nreavm" ]; then
    echo "protected WASM module missing" >&2
    exit 1
  fi
  if [ -z "${NREA_PUBLIC_KEY:-}" ]; then
    echo "NREA_PUBLIC_KEY is required for the protected WASM smoke test" >&2
    exit 1
  fi
  mix="$("$NREA_BIN" --no-config vm run "$RELEASE/prism.wasm.nreavm" --func mix --arg 4 --arg 5 --public-key "$NREA_PUBLIC_KEY")"
  gate="$("$NREA_BIN" --no-config vm run "$RELEASE/prism.wasm.nreavm" --func gate --arg 7 --public-key "$NREA_PUBLIC_KEY")"
  echo "mix=$mix gate=$gate"
  test "$mix" = "23"
  test "$gate" = "1"
  echo "PRISM_GATE_PASS mix=$mix"
  exit 0
fi

node "$RELEASE/loader.js" "$RELEASE"
