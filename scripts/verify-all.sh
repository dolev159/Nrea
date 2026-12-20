#!/usr/bin/env bash
# NREA verification harness for Linux / macOS / WSL bash.
#
# Equivalent core steps to scripts/verify-all.ps1: Rust fmt/clippy/tests/release
# build, secret scan, schema validation, docs link check, Python tests, Node
# adapter/fixture tests, and opt-in end-to-end suites. Cargo and Python are required.
# Node is optional; --run-e2e requires pwsh. Any executed
# step that fails makes the script exit 1; all steps run and a summary is printed.
#
# Usage (from the repository root):
#   bash scripts/verify-all.sh
#   bash scripts/verify-all.sh --skip-build
#   bash scripts/verify-all.sh --run-e2e
set -u

SKIP_BUILD=0
RUN_E2E=0

usage() {
  cat <<'EOF'
Usage: bash scripts/verify-all.sh [--skip-build] [--run-e2e]

  --skip-build   Skip `cargo build --release -p nrea-cli`
  --run-e2e      Also run the PowerShell e2e scripts sequentially (requires pwsh;
                 they write evidence under benchmarks/raw and benchmarks/results)
  -h, --help     Show this help
EOF
}

while [ $# -gt 0 ]; do
  case "$1" in
    --skip-build) SKIP_BUILD=1 ;;
    --run-e2e) RUN_E2E=1 ;;
    -h|--help) usage; exit 0 ;;
    *)
      echo "Unknown option: $1" >&2
      usage >&2
      exit 2
      ;;
  esac
  shift
done

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
cd "$ROOT" || exit 2

TMP_BASE="${TMPDIR:-/tmp}"
TMP_BASE="${TMP_BASE%/}"
WORK_DIR="$(mktemp -d "$TMP_BASE/nrea-verify-all.XXXXXX")" || {
  echo "Failed to create temporary directory under $TMP_BASE" >&2
  exit 2
}
cleanup() {
  rm -rf "$WORK_DIR"
}
trap cleanup EXIT

STEP_COUNTER=0
NAMES=()
STATUSES=()
SECONDS_LIST=()
NOTES=()
TOTAL_START=$SECONDS

record_skip() {
  local name="$1" reason="$2"
  STEP_COUNTER=$((STEP_COUNTER + 1))
  local idx=$STEP_COUNTER
  echo
  echo "[$idx] $name"
  echo "    SKIP: $reason"
  NAMES+=("$name")
  STATUSES+=("SKIP")
  SECONDS_LIST+=("0")
  NOTES+=("$reason")
}

record_fail() {
  local name="$1" reason="$2"
  STEP_COUNTER=$((STEP_COUNTER + 1))
  local idx=$STEP_COUNTER
  echo
  echo "[$idx] $name"
  echo "    FAIL: $reason"
  NAMES+=("$name")
  STATUSES+=("FAIL")
  SECONDS_LIST+=("0")
  NOTES+=("$reason")
}

run_step() {
  local name="$1"
  shift
  local display="$*"
  STEP_COUNTER=$((STEP_COUNTER + 1))
  local idx=$STEP_COUNTER
  local log="$WORK_DIR/$(printf '%02d' "$idx").log"
  echo
  echo "[$idx] $name"
  echo "    \$ $display"
  local start=$SECONDS
  "$@" >"$log" 2>&1
  local rc=$?
  local elapsed=$((SECONDS - start))
  if [ "$rc" -eq 0 ]; then
    echo "    PASS (${elapsed}s)"
    NAMES+=("$name")
    STATUSES+=("PASS")
    SECONDS_LIST+=("$elapsed")
    NOTES+=("")
  else
    echo "    FAIL (exit code $rc, ${elapsed}s)"
    if [ -s "$log" ]; then
      local lines
      lines=$(wc -l <"$log" | tr -d ' ')
      if [ "$lines" -gt 40 ]; then
        echo "    --- last 40 of $lines lines ---"
        tail -n 40 "$log" | sed 's/^/    | /'
      else
        echo "    --- output ($lines lines) ---"
        sed 's/^/    | /' "$log"
      fi
    else
      echo "    (no output captured)"
    fi
    NAMES+=("$name")
    STATUSES+=("FAIL")
    SECONDS_LIST+=("$elapsed")
    NOTES+=("exit code $rc")
  fi
}

HAVE_CARGO=0
if command -v cargo >/dev/null 2>&1; then HAVE_CARGO=1; fi
PYTHON_CMD=""
if command -v python3 >/dev/null 2>&1; then
  PYTHON_CMD="python3"
elif command -v python >/dev/null 2>&1; then
  PYTHON_CMD="python"
fi
HAVE_NODE=0
if command -v node >/dev/null 2>&1; then HAVE_NODE=1; fi
HAVE_PWSH=0
if command -v pwsh >/dev/null 2>&1; then HAVE_PWSH=1; fi

# ------------------------------------------------------------------
# 1-4) Rust quality gates and release build
# ------------------------------------------------------------------
echo
echo "=== Core quality gates (mandatory) ==="
if [ "$HAVE_CARGO" -ne 1 ]; then
  record_fail "cargo fmt --all -- --check" "cargo not found on PATH"
  record_fail "cargo clippy --workspace --all-targets -- -D warnings" "cargo not found on PATH"
  record_fail "cargo test --workspace" "cargo not found on PATH"
  if [ "$SKIP_BUILD" -eq 1 ]; then
    record_skip "cargo build --release -p nrea-cli" "skipped by --skip-build"
  else
    record_fail "cargo build --release -p nrea-cli" "cargo not found on PATH"
  fi
else
  run_step "cargo fmt --all -- --check" cargo fmt --all -- --check
  run_step "cargo clippy --workspace --all-targets -- -D warnings" cargo clippy --workspace --all-targets -- -D warnings
  run_step "cargo test --workspace" cargo test --workspace
  if [ "$SKIP_BUILD" -eq 1 ]; then
    record_skip "cargo build --release -p nrea-cli" "skipped by --skip-build"
  else
    run_step "cargo build --release -p nrea-cli" cargo build --release -p nrea-cli
  fi
fi

# ------------------------------------------------------------------
# 5-6) Secret scan and schema validation
# ------------------------------------------------------------------
echo
echo "=== Repository hygiene, schema validation and docs links (mandatory) ==="
if [ -z "$PYTHON_CMD" ]; then
  record_fail "secret scan (tools/secret_scan.py --worktree)" "python not found on PATH"
  record_fail "schema validation (scripts/validate-schemas.py)" "python not found on PATH"
  record_fail "docs link check (scripts/check-docs-links.py)" "python not found on PATH"
else
  if [ -f tools/secret_scan.py ]; then
    run_step "secret scan (tools/secret_scan.py --worktree)" "$PYTHON_CMD" tools/secret_scan.py --worktree
    run_step "secret scan (tools/secret_scan.py --rev HEAD)" "$PYTHON_CMD" tools/secret_scan.py --rev HEAD
  else
    record_fail "secret scan (tools/secret_scan.py --worktree)" "missing tools/secret_scan.py"
  fi
  if [ -f scripts/validate-schemas.py ]; then
    run_step "schema validation (scripts/validate-schemas.py)" "$PYTHON_CMD" scripts/validate-schemas.py
  else
    record_fail "schema validation (scripts/validate-schemas.py)" "missing scripts/validate-schemas.py"
  fi
  if [ -f scripts/check-docs-links.py ]; then
    run_step "docs link check (scripts/check-docs-links.py)" "$PYTHON_CMD" scripts/check-docs-links.py
  else
    record_fail "docs link check (scripts/check-docs-links.py)" "missing scripts/check-docs-links.py"
  fi
fi

# ------------------------------------------------------------------
# 7) Python test suites
# ------------------------------------------------------------------
echo
echo "=== Python test suites ==="
run_python_file() {
  local name="$1" script="$2" optional="$3"
  shift 3
  if [ ! -f "$script" ]; then
    if [ "$optional" = "1" ]; then
      record_skip "$name" "missing $script (optional)"
    else
      record_fail "$name" "missing $script"
    fi
    return
  fi
  if [ -z "$PYTHON_CMD" ]; then
    if [ "$optional" = "1" ]; then
      record_skip "$name" "python not found on PATH"
    else
      record_fail "$name" "python not found on PATH"
    fi
    return
  fi
  run_step "$name" "$PYTHON_CMD" "$script" "$@"
}

run_python_file "python test: integrations/electron/test_verify_asar.py" "integrations/electron/test_verify_asar.py" 0
run_python_file "Bash verifier prerequisites" "scripts/test_verify_all.py" 0
run_python_file "release verifier: offline Bash checks" "scripts/test_verify_release.py" 0
run_python_file "version consistency guard" "scripts/check-version-consistency.py" 0
run_python_file "python test: scripts/test_version_consistency.py" "scripts/test_version_consistency.py" 0
run_python_file "python test: scripts/test_installer_lifecycle.py" "scripts/test_installer_lifecycle.py" 0
run_python_file "workflow hardening" "scripts/check-workflow-hardening.py" 0
run_python_file "license compatibility" "scripts/check-license-compat.py" 0
run_python_file "python test: scripts/test_run_ai_benchmark.py" "scripts/test_run_ai_benchmark.py" 0
run_python_file "python test: scripts/test_summarize_ai_runs.py" "scripts/test_summarize_ai_runs.py" 1
run_python_file "python test: scripts/test_offline_eval.py" "scripts/test_offline_eval.py" 1
run_python_file "python test: scripts/test_detection_metrics.py" "scripts/test_detection_metrics.py" 1
run_python_file "python test: scripts/test_release_metadata.py" "scripts/test_release_metadata.py" 0
run_python_file "python test: scripts/test_release_ledger.py" "scripts/test_release_ledger.py" 0
run_python_file "python test: scripts/test_release_workflow.py" "scripts/test_release_workflow.py" 0
run_python_file "python test: scripts/test_native_checkout.py" "scripts/test_native_checkout.py" 0
run_python_file "python test: scripts/test_signed_desktop.py" "scripts/test_signed_desktop.py" 0
run_python_file "python test: scripts/test_install_signed.py" "scripts/test_install_signed.py" 0
run_python_file "python test: scripts/test_release_provenance.py" "scripts/test_release_provenance.py" 0
run_python_file "README evidence card check" "scripts/render-readme-card.py" 1 --check
run_python_file "python test: integrations/react-native/test_check_hermes.py" "integrations/react-native/test_check_hermes.py" 0
run_python_file "python test: scripts/test_check_docs_links.py" "scripts/test_check_docs_links.py" 1
run_python_file "python test: scripts/test_dotnet_reconstruct_prep.py" "scripts/test_dotnet_reconstruct_prep.py" 0
run_python_file "python test: scripts/test_java_reconstruct_prep.py" "scripts/test_java_reconstruct_prep.py" 1
run_python_file "python test: integrations/python/test_verify_wheel.py" "integrations/python/test_verify_wheel.py" 0
run_python_file "python test: integrations/python/test_verify_zipapp.py" "integrations/python/test_verify_zipapp.py" 0
run_python_file "python test: benchmarks/human/test_human_harness.py" "benchmarks/human/test_human_harness.py" 0
run_python_file "python test: integrations/npm/test_check_pack.py" "integrations/npm/test_check_pack.py" 0
run_python_file "python test: scripts/human-benchmark.py --self-test" "scripts/human-benchmark.py" 0 --self-test

# ------------------------------------------------------------------
# 8) Node adapter/fixture tests
# ------------------------------------------------------------------
echo
echo "=== Node adapter and fixture tests (optional toolchain) ==="
if [ "$HAVE_NODE" -ne 1 ]; then
  record_skip "node test suites" "node not found on PATH (optional; skipped)"
else
  run_node_test() {
    local name="$1" script="$2"
    if [ ! -f "$script" ]; then
      record_skip "$name" "missing $script (optional)"
      return
    fi
    run_step "$name" node --test "$script"
  }

  run_node_test "node test: integrations/electron/scan-asar.test.mjs" "integrations/electron/scan-asar.test.mjs"
  run_node_test "node test: integrations/electron/scan-fuses.test.mjs" "integrations/electron/scan-fuses.test.mjs"
  run_node_test "node test: fixtures/electron-demo/test-fixture.mjs" "fixtures/electron-demo/test-fixture.mjs"
  run_node_test "node test: fixtures/server-isolation-demo/test.mjs" "fixtures/server-isolation-demo/test.mjs"
  run_node_test "node test: integrations/unreal/scan-unreal.test.mjs" "integrations/unreal/scan-unreal.test.mjs"
  run_node_test "node test: fixtures/unreal-demo/test-fixture.mjs" "fixtures/unreal-demo/test-fixture.mjs"
  run_node_test "node test: integrations/android/scan-apk.test.mjs" "integrations/android/scan-apk.test.mjs"
  run_node_test "node test: integrations/android/scan-dex.test.mjs" "integrations/android/scan-dex.test.mjs"
  run_node_test "node test: fixtures/android-demo/test-fixture.mjs" "fixtures/android-demo/test-fixture.mjs"
  run_node_test "node test: integrations/python/scan-python.test.mjs" "integrations/python/scan-python.test.mjs"
  run_node_test "node test: integrations/ios/scan-ipa.test.mjs" "integrations/ios/scan-ipa.test.mjs"
  run_node_test "node test: fixtures/ios-demo/test-fixture.mjs" "fixtures/ios-demo/test-fixture.mjs"
  run_node_test "node test: integrations/web/scan-web.test.mjs" "integrations/web/scan-web.test.mjs"
  run_node_test "node test: integrations/unity/scan-unityfs.test.mjs" "integrations/unity/scan-unityfs.test.mjs"
  run_node_test "node test: integrations/unity/scan-il2cpp.test.mjs" "integrations/unity/scan-il2cpp.test.mjs"
  run_node_test "node test: integrations/unity/scan-addressables.test.mjs" "integrations/unity/scan-addressables.test.mjs"
  run_node_test "node test: integrations/tauri/scan-tauri.test.mjs" "integrations/tauri/scan-tauri.test.mjs"
  for self_test in fixtures/unity-demo/assetbundles/test-fixture.mjs fixtures/unity-demo/il2cpp/test-fixture.mjs fixtures/tauri-demo/test-fixture.mjs; do
    if [ -f "$self_test" ]; then
      run_step "node test: $self_test" node "$self_test"
    else
      record_skip "node test: $self_test" "missing $self_test (optional)"
    fi
  done
  run_node_test "node test: integrations/architecture/scan-architecture.test.mjs" "integrations/architecture/scan-architecture.test.mjs"
  run_node_test "node test: integrations/javascript/verify-manifest.test.mjs" "integrations/javascript/verify-manifest.test.mjs"
  run_node_test "node test: integrations/mcp/nrea-mcp.test.mjs" "integrations/mcp/nrea-mcp.test.mjs"
  run_node_test "node test: integrations/pq/nrea-pq.test.mjs" "integrations/pq/nrea-pq.test.mjs"
  run_node_test "node test: integrations/pq-envelope/nrea-pq-envelope.test.mjs" "integrations/pq-envelope/nrea-pq-envelope.test.mjs"

  for self_test in fixtures/web-demo/fixture-self-test.mjs fixtures/architecture-demo/fixture-self-test.mjs; do
    if [ -f "$self_test" ]; then
      run_step "node test: $self_test" node "$self_test"
    else
      record_skip "node test: $self_test" "missing $self_test (optional)"
    fi
  done

  for variant in release baseline; do
    if [ ! -f fixtures/js-protect-demo-wasm/test.js ] || [ ! -f "fixtures/js-protect-demo-wasm/$variant/loader.js" ]; then
      record_skip "node test: fixtures/js-protect-demo-wasm/test.js $variant" "missing fixtures/js-protect-demo-wasm $variant fixture (optional)"
    else
      run_step "node test: fixtures/js-protect-demo-wasm/test.js $variant" node fixtures/js-protect-demo-wasm/test.js "fixtures/js-protect-demo-wasm/$variant"
    fi
  done

  if [ -f fixtures/godot-demo/self-test.mjs ]; then
    run_step "node test: fixtures/godot-demo/self-test.mjs" node fixtures/godot-demo/self-test.mjs
  else
    record_skip "node test: fixtures/godot-demo/self-test.mjs" "missing fixtures/godot-demo/self-test.mjs (optional)"
  fi

  if [ -f fixtures/native-audit-demo/self-test.sh ]; then
    run_step "fixture self-test: native-audit-demo (ELF)" bash fixtures/native-audit-demo/self-test.sh
  else
    record_skip "fixture self-test: native-audit-demo (ELF)" "missing fixtures/native-audit-demo/self-test.sh (optional)"
  fi
  if [ -f fixtures/native-exports-demo/self-test.py ]; then
    if [ -n "$PYTHON_CMD" ]; then
      run_step "fixture self-test: native-exports-demo" "$PYTHON_CMD" fixtures/native-exports-demo/self-test.py
    else
      record_skip "fixture self-test: native-exports-demo" "python not found on PATH"
    fi
  else
    record_skip "fixture self-test: native-exports-demo" "missing fixtures/native-exports-demo/self-test.py (optional)"
  fi
fi

# ------------------------------------------------------------------
# 9) Optional end-to-end suites
# ------------------------------------------------------------------
echo
echo "=== End-to-end suites (optional, opt-in) ==="
E2E_SCRIPTS="scripts/electron-e2e.ps1 scripts/unreal-e2e.ps1 scripts/android-e2e.ps1 scripts/python-e2e.ps1 scripts/godot-e2e.ps1 scripts/server-isolation-e2e.ps1 scripts/ios-e2e.ps1 scripts/web-e2e.ps1 scripts/architecture-e2e.ps1 scripts/native-audit-e2e.ps1 scripts/macho-audit-e2e.ps1 scripts/native-exports-e2e.ps1 scripts/unity-assetbundle-e2e.ps1 scripts/unity-il2cpp-audit-e2e.ps1 scripts/tauri-e2e.ps1 scripts/verifier-sdk-tests.ps1"
if [ "$RUN_E2E" -ne 1 ]; then
  record_skip "e2e suites" "not run by default; pass --run-e2e to run sequentially: $E2E_SCRIPTS"
elif [ "$HAVE_PWSH" -ne 1 ]; then
  record_fail "e2e suites" "pwsh not found on PATH (required by --run-e2e)"
else
  for rel in $E2E_SCRIPTS; do
    if [ ! -f "$rel" ]; then
      record_skip "e2e: $rel" "script not present (optional)"
      continue
    fi
    run_step "e2e: $rel" pwsh -NoProfile -File "$rel"
  done
fi

# ------------------------------------------------------------------
# Summary
# ------------------------------------------------------------------
TOTAL_SECONDS=$((SECONDS - TOTAL_START))
TOTAL=${#NAMES[@]}
PASSED=0
FAILED=0
SKIPPED=0
i=0
while [ "$i" -lt "$TOTAL" ]; do
  case "${STATUSES[$i]}" in
    PASS) PASSED=$((PASSED + 1)) ;;
    FAIL) FAILED=$((FAILED + 1)) ;;
    SKIP) SKIPPED=$((SKIPPED + 1)) ;;
  esac
  i=$((i + 1))
done

echo
echo "================ SUMMARY ================"
printf '%-3s %-58s %-6s %8s  %s\n' '#' 'Step' 'Status' 'Time(s)' 'Note'
printf '%s\n' '-----------------------------------------------------------------------------------------------'
i=0
while [ "$i" -lt "$TOTAL" ]; do
  name="${NAMES[$i]}"
  if [ "${#name}" -gt 58 ]; then name="${name:0:55}..."; fi
  note="${NOTES[$i]}"
  if [ "${#note}" -gt 80 ]; then note="${note:0:77}..."; fi
  printf '%-3s %-58s %-6s %8s  %s\n' "$((i + 1))" "$name" "${STATUSES[$i]}" "${SECONDS_LIST[$i]}" "$note"
  i=$((i + 1))
done
printf '%s\n' '-----------------------------------------------------------------------------------------------'
printf 'TOTAL: %s steps, %s passed, %s failed, %s skipped in %ss\n' "$TOTAL" "$PASSED" "$FAILED" "$SKIPPED" "$TOTAL_SECONDS"
if [ "$FAILED" -gt 0 ]; then
  printf 'VERIFY-ALL: FAIL (%s failed)\n' "$FAILED"
  exit 1
fi
printf 'VERIFY-ALL: PASS\n'
exit 0
