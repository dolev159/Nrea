#!/usr/bin/env bash
# Build the baseline native fixture: optimized, with symbols and debug info.
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
OUT_DIR="${1:-$HERE/build-baseline}"
mkdir -p "$OUT_DIR"
gcc -O2 -g -o "$OUT_DIR/quote" "$HERE/src/quote.c"
echo "built baseline: $OUT_DIR/quote"
