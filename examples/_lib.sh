#!/usr/bin/env bash
# Shared helpers for NREA example release-validation scripts.
set -euo pipefail

nrea_examples_root() {
  cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd
}

nrea_find_bin() {
  local root="$1"
  if [ -n "${NREA:-}" ] && [ -x "$NREA" ]; then
    printf '%s\n' "$NREA"
    return 0
  fi
  if [ -x "$root/target/release/nrea" ]; then
    printf '%s\n' "$root/target/release/nrea"
    return 0
  fi
  if [ -x "$root/target/debug/nrea" ]; then
    printf '%s\n' "$root/target/debug/nrea"
    return 0
  fi
  if command -v nrea >/dev/null 2>&1; then
    command -v nrea
    return 0
  fi
  echo "nrea binary not found. Build with: cargo build --release -p nrea-cli" >&2
  return 2
}

nrea_make_work() {
  local work
  work="$(mktemp -d "${TMPDIR:-/tmp}/nrea-example.XXXXXX")"
  # Resolve symlink ancestors; NREA rejects key paths under symlink prefixes.
  (cd -- "$work" && pwd -P)
}

nrea_json_total() {
  python3 - "$1" <<'PY'
import json, sys
report = json.load(open(sys.argv[1], encoding="utf-8"))
print(report["summary"]["total"])
PY
}

nrea_validate_release() {
  local name="$1"
  local release="$2"
  local runtime_file="$3"
  local root nrea work before after scan_status protect_status tamper_status
  root="$(nrea_examples_root)"
  nrea="$(nrea_find_bin "$root")"
  work="$(nrea_make_work)"
  trap 'rm -rf "$work"' RETURN

  echo "== $name: scan leaky release =="
  set +e
  "$nrea" --no-config scan "$release" --json "$work/before.json" --fail-on high
  scan_status=$?
  set -e
  before="$(nrea_json_total "$work/before.json")"
  echo "before findings: $before (scan exit $scan_status)"
  if [ "$before" -lt 1 ]; then
    echo "expected the leaky $name release to produce findings" >&2
    return 1
  fi
  if [ "$scan_status" -ne 1 ]; then
    echo "expected scan --fail-on high to exit 1, got $scan_status" >&2
    return 1
  fi

  echo "== $name: protect --vm + signed manifest =="
  "$nrea" --no-config keygen --out "$work/private.json" --public-out "$work/public.json" >/dev/null
  set +e
  "$nrea" --no-config protect "$release" --output "$work/protected" --private-dir "$work/private" --vm --sign-key "$work/private.json"
  protect_status=$?
  set -e
  if [ "$protect_status" -ne 0 ] && [ "$protect_status" -ne 1 ]; then
    echo "protect --vm failed with exit $protect_status" >&2
    return 1
  fi

  set +e
  "$nrea" --no-config scan "$work/protected" --json "$work/after.json" --fail-on high
  set -e
  after="$(nrea_json_total "$work/after.json")"
  echo "after findings: $after"
  if [ "$after" -ge "$before" ]; then
    echo "expected protect to reduce findings ($before -> $after)" >&2
    return 1
  fi

  echo "== $name: verify signed copy =="
  "$nrea" --no-config verify "$work/protected" --public-key "$work/public.json" --require-signature

  echo "== $name: tamper one runtime byte =="
  python3 - "$work/protected/$runtime_file" <<'PY'
from pathlib import Path
import sys
path = Path(sys.argv[1])
data = bytearray(path.read_bytes())
if not data:
    raise SystemExit(f"runtime file is empty: {path}")
data[0] ^= 0x01
path.write_bytes(data)
PY
  set +e
  "$nrea" --no-config verify "$work/protected" --public-key "$work/public.json" --require-signature
  tamper_status=$?
  set -e
  if [ "$tamper_status" -eq 0 ]; then
    echo "tamper was not detected" >&2
    return 1
  fi
  echo "$name: PASS (findings $before -> $after, tamper exit $tamper_status)"
}
