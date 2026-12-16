#!/usr/bin/env bash
# Build the hardened native fixture: stripped, hidden visibility, stack protector,
# FORTIFY_SOURCE, LTO, full RELRO, immediate binding, and no unneeded libraries.
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
OUT_DIR="${1:-$HERE/build-hardened}"
mkdir -p "$OUT_DIR"
gcc -O2 -s -fvisibility=hidden -fstack-protector-strong -D_FORTIFY_SOURCE=2 -flto \
  -Wl,-z,relro,-z,now -Wl,--as-needed \
  -o "$OUT_DIR/quote" "$HERE/src/quote.c"
echo "built hardened: $OUT_DIR/quote"
