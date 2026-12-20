#!/usr/bin/env bash
# Reproducible master runner for the NREA real-world public application test lab.
set -euo pipefail

HERE="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=_common.sh
source "$HERE/_common.sh"
rw_prepare_env

ROOT="$(rw_repo_root)"
NREA="$(rw_find_nrea)"
RESULTS_JSON="$HERE/results.json"
WORK="$(rw_make_work)"
trap 'rm -rf "$WORK"' EXIT

bash "$HERE/ensure-toolchains.sh"
rw_prepare_env

PROJECTS=(
  "01-godot-2d-platformer|ridge-courier.pck|before"
  "02-godot-inventory-demo|packwright.pck|before"
  "03-phaser-browser-game|index.html|before"
  "04-rust-game|tideclock.elf|before"
  "05-rust-desktop-utility|folio-index.elf|before"
  "06-wasm-app|loader.js|after"
  "07-electron-app|resources/app/main.js|before"
  "08-dotnet-desktop-app|QuoteDesk.dll|before"
  "09-android-app|pocket-grove.apk|before"
  "10-typescript-web-app|js/app.js|before"
  "11-cpp-desktop-utility|cask-meter.elf|before"
  "12-java-app|ledger-bee.jar|before"
)

python3 - "$WORK/projects.jsonl" <<'PY'
from pathlib import Path
import sys
Path(sys.argv[1]).write_text("", encoding="utf-8")
PY

failed=0
for spec in "${PROJECTS[@]}"; do
  IFS='|' read -r project tamper_rel after_mode <<<"$spec"
  proj_dir="$HERE/$project"
  release="$proj_dir/dist/release"
  echo
  echo "========== $project =========="

  if ! bash "$proj_dir/build.sh"; then
    echo "BUILD FAILED: $project" >&2
    failed=1
    continue
  fi

  before_smoke_start="$(rw_now_ms)"
  if ! bash "$proj_dir/smoke.sh" "$release" before; then
    echo "SMOKE BEFORE FAILED: $project" >&2
    failed=1
    continue
  fi
  before_smoke_ms=$(( $(rw_now_ms) - before_smoke_start ))

  scan_before_json="$WORK/${project}-before.json"
  set +e
  "$NREA" --no-config scan "$release" --json "$scan_before_json"
  scan_before_status=$?
  set -e
  findings_before="$(rw_json_total "$scan_before_json")"
  size_before="$(rw_dir_bytes "$release")"

  key_dir="$WORK/${project}-keys"
  mkdir -p "$key_dir"
  "$NREA" --no-config keygen --out "$key_dir/private.json" --public-out "$key_dir/public.json" >/dev/null

  protected="$WORK/${project}-protected"
  private_dir="$WORK/${project}-private"
  protect_json="$WORK/${project}-protect.json"
  set +e
  "$NREA" --no-config protect "$release" --output "$protected" --private-dir "$private_dir" --vm --sign-key "$key_dir/private.json" --json "$protect_json"
  protect_status=$?
  set -e
  if [ "$protect_status" -ne 0 ] && [ "$protect_status" -ne 1 ]; then
    echo "PROTECT FAILED: $project exit $protect_status" >&2
    failed=1
    continue
  fi

  scan_after_json="$WORK/${project}-after.json"
  set +e
  "$NREA" --no-config scan "$protected" --json "$scan_after_json"
  set -e
  findings_after="$(rw_json_total "$scan_after_json")"
  size_after="$(rw_dir_bytes "$protected")"

  verify_json="$WORK/${project}-verify.json"
  if ! "$NREA" --no-config verify "$protected" --public-key "$key_dir/public.json" --require-signature --json "$verify_json"; then
    echo "VERIFY FAILED: $project" >&2
    failed=1
    continue
  fi

  tamper_dir="$WORK/${project}-tamper"
  rm -rf "$tamper_dir"
  cp -a "$protected" "$tamper_dir"
  python3 - "$tamper_dir/$tamper_rel" <<'PY'
from pathlib import Path
import sys
path = Path(sys.argv[1])
data = bytearray(path.read_bytes())
if not data:
    raise SystemExit(f"tamper target empty: {path}")
data[0] ^= 0x01
path.write_bytes(data)
PY
  set +e
  "$NREA" --no-config verify "$tamper_dir" --public-key "$key_dir/public.json" --require-signature >/dev/null
  tamper_status=$?
  set -e
  if [ "$tamper_status" -eq 0 ]; then
    echo "TAMPER NOT DETECTED: $project" >&2
    failed=1
    continue
  fi

  after_smoke_start="$(rw_now_ms)"
  export NREA_PUBLIC_KEY="$key_dir/public.json"
  if ! bash "$proj_dir/smoke.sh" "$protected" "$after_mode"; then
    echo "SMOKE AFTER FAILED: $project" >&2
    failed=1
    continue
  fi
  after_smoke_ms=$(( $(rw_now_ms) - after_smoke_start ))

  python3 - "$WORK/projects.jsonl" "$proj_dir/manifest.json" "$project" \
    "$findings_before" "$findings_after" "$scan_before_status" "$protect_status" \
    "$tamper_status" "$size_before" "$size_after" "$before_smoke_ms" "$after_smoke_ms" \
    "$tamper_rel" <<'PY'
import json, sys
from pathlib import Path
out, manifest_path, project = sys.argv[1:4]
manifest = json.loads(Path(manifest_path).read_text(encoding="utf-8"))
row = {
    "id": project,
    "name": manifest.get("name"),
    "license": manifest.get("license"),
    "artifact_type": manifest.get("artifact_type"),
    "genuine_engine_export": manifest.get("genuine_engine_export"),
    "toolchain": manifest.get("toolchain"),
    "findings_before": int(sys.argv[4]),
    "findings_after": int(sys.argv[5]),
    "findings_delta": int(sys.argv[5]) - int(sys.argv[4]),
    "scan_before_exit": int(sys.argv[6]),
    "protect_exit": int(sys.argv[7]),
    "verify_ok": True,
    "tamper_exit": int(sys.argv[8]),
    "tamper_detected": int(sys.argv[8]) != 0,
    "size_before_bytes": int(sys.argv[9]),
    "size_after_bytes": int(sys.argv[10]),
    "smoke_before_ms": int(sys.argv[11]),
    "smoke_after_ms": int(sys.argv[12]),
    "smoke_before": "PASS",
    "smoke_after": "PASS",
    "tamper_target": sys.argv[13],
    "notes": manifest.get("notes"),
}
with open(out, "a", encoding="utf-8") as fh:
    fh.write(json.dumps(row) + "\n")
print(f"{project}: findings {row['findings_before']} -> {row['findings_after']}, smoke PASS, tamper exit {row['tamper_exit']}")
PY
done

python3 - "$WORK/projects.jsonl" "$RESULTS_JSON" "$NREA" "$failed" <<'PY'
import json, os, platform, subprocess, sys
from datetime import datetime, timezone
from pathlib import Path

rows = []
text = Path(sys.argv[1]).read_text(encoding="utf-8").strip()
if text:
    rows = [json.loads(line) for line in text.splitlines() if line.strip()]
nrea = sys.argv[3]
failed = int(sys.argv[4])
nrea_version = subprocess.check_output([nrea, "--version"], text=True).strip()
payload = {
    "schema": "nrea-real-world-lab-results/v1",
    "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    "nrea_version": nrea_version,
    "host": {
        "system": platform.system(),
        "machine": platform.machine(),
        "python": platform.python_version(),
    },
    "project_count": len(rows),
    "passed": failed == 0 and len(rows) == 12,
    "projects": rows,
}
Path(sys.argv[2]).write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
print(f"wrote {sys.argv[2]} ({len(rows)} projects)")
PY

if [ "$failed" -ne 0 ]; then
  echo "REAL-WORLD LAB: FAIL" >&2
  exit 1
fi
echo
echo "REAL-WORLD LAB: PASS"
