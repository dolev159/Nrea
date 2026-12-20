#!/usr/bin/env bash
# Shared helpers for the NREA real-world public application test lab.
set -euo pipefail

rw_root() {
  cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd
}

rw_repo_root() {
  cd -- "$(rw_root)/../.." && pwd
}

rw_tools_dir() {
  printf '%s\n' "$(rw_root)/.tools"
}

rw_prepend_path() {
  local dir="$1"
  if [ -d "$dir" ]; then
    PATH="$dir:$PATH"
    export PATH
  fi
}

rw_prepare_env() {
  rw_prepend_path "$(rw_tools_dir)"
  rw_prepend_path "$HOME/.dotnet"
  rw_prepend_path "/usr/lib/android-sdk/build-tools/29.0.3"
  rw_prepend_path "/usr/lib/android-sdk/platform-tools"
  if [ -n "${GODOT:-}" ] && [ -x "$GODOT" ]; then
    :
  elif command -v godot >/dev/null 2>&1; then
    GODOT="$(command -v godot)"
    export GODOT
  elif [ -x "$(rw_tools_dir)/godot" ]; then
    GODOT="$(rw_tools_dir)/godot"
    export GODOT
  fi
}

rw_find_nrea() {
  local root
  root="$(rw_repo_root)"
  if [ -n "${NREA:-}" ] && [ -x "$NREA" ]; then
    printf '%s\n' "$NREA"
    return 0
  fi
  if [ -x "$root/target/release/nrea" ]; then
    printf '%s\n' "$root/target/release/nrea"
    return 0
  fi
  if command -v nrea >/dev/null 2>&1; then
    command -v nrea
    return 0
  fi
  echo "nrea binary not found. Build with: cargo build --release --bin nrea" >&2
  return 2
}

rw_make_work() {
  local work
  work="$(mktemp -d "${TMPDIR:-/tmp}/nrea-real-world.XXXXXX")"
  (cd -- "$work" && pwd -P)
}

rw_json_total() {
  python3 - "$1" <<'PY'
import json, sys
report = json.load(open(sys.argv[1], encoding="utf-8"))
print(report["summary"]["total"])
PY
}

rw_dir_bytes() {
  python3 - "$1" <<'PY'
from pathlib import Path
import sys
root = Path(sys.argv[1])
total = 0
if root.is_dir():
    for path in root.rglob("*"):
        if path.is_file() and not path.is_symlink():
            total += path.stat().st_size
print(total)
PY
}

rw_now_ms() {
  python3 - <<'PY'
import time
print(int(time.perf_counter() * 1000))
PY
}

rw_write_manifest() {
  local dest="$1"
  python3 - "$dest" <<'PY'
import json, os, sys
path = sys.argv[1]
payload = json.loads(os.environ["RW_MANIFEST_JSON"])
with open(path, "w", encoding="utf-8") as fh:
    json.dump(payload, fh, indent=2, sort_keys=True)
    fh.write("\n")
PY
}

rw_copy_leaks() {
  local release="$1"
  mkdir -p "$release/docs" "$release/config" "$release/logic"
  cat > "$release/docs/design-notes.md" <<'EOF'
Internal design notes for the real-world lab sample.
These notes describe client-side scoring rules and must not ship.
EOF
  cat > "$release/config/dev.json" <<'EOF'
{
  "environment": "development",
  "log_level": "debug",
  "feature_preview": true
}
EOF
}
