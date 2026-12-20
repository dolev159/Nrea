# Testing and verification

NREA has a one-command verification harness that runs the mandatory quality gates and the
deterministic Python/Node adapter and fixture tests, then prints a pass/fail/skip summary table.
No step calls a paid API: the optional LLM harness (`scripts/run-ai-benchmark.py`) is not run by
the verification harness and requires `--confirm-spend` when used manually.

- **Windows (primary):** `scripts/verify-all.ps1` (Windows PowerShell 5.1+ or PowerShell 7)
- **Linux / macOS / WSL:** `scripts/verify-all.sh` (bash)

Both harnesses run all independent checks instead of stopping at the first failure, report each
step's elapsed time, capture output to a temporary log, show only a tail on failure, and exit `1`
if any executed step failed. Temporary logs are created under `$env:TEMP` (PowerShell) or
`${TMPDIR:-/tmp}` (bash) and removed when the script exits.

## Signed parser compatibility

Run `cargo test -p nrea-integrity --test signed_parser` or the workspace suite. The input is the
[archive inventory](../fixtures/archive-contract/nrea-manifest.json), signed as committed (including
the final LF) using Python cryptography with a disposable Ed25519 key. Only the public
[verification vector](../crates/nrea-integrity/tests/data/archive-signature.json) is retained.
This pin is a fixture, **not** a release authority. Do not regenerate it for routine test runs.

The suite checks every strict prefix of each compact document, invalid UTF-8 at each byte,
escaped duplicate names, allowed trailing whitespace versus extra JSON, per-record size changes
and every hex position in the pin, digest and signature. A valid signature is the positive control;
the changed hex fields must parse before verification rejects them. This is bounded deterministic
coverage, not a fuzzing campaign or a claim about arbitrary inputs.

## Quick start

Run from the repository root.

For the Linux fixture suite, use an x86-64 Linux checkout with executable bits preserved, a full JDK (including `javap`), Node and Python with `jsonschema`. Run `npm ci --prefix tools/electron-asar --ignore-scripts` for the ASAR tests. Check `bash fixtures/native-audit-demo/self-test.sh` before the full harness. A missing tool or skipped step is not release evidence. See the [offline fixture comparisons](archive/EVIDENCE-INDEX.md).

Windows PowerShell:

```powershell
powershell -ExecutionPolicy Bypass -File scripts\verify-all.ps1
powershell -ExecutionPolicy Bypass -File scripts\verify-all.ps1 -SkipBuild
powershell -ExecutionPolicy Bypass -File scripts\verify-all.ps1 -RunE2E
```

Linux / macOS / WSL bash:

```bash
bash scripts/verify-all.sh
bash scripts/verify-all.sh --skip-build
bash scripts/verify-all.sh --run-e2e
```

The bash script is marked executable in Unix checkouts (`chmod +x scripts/verify-all.sh`). If the
mode bit was lost on a Windows checkout, running it through `bash` still works; when committing a
mode change use `git update-index --chmod=+x scripts/verify-all.sh` rather than committing a
Windows mode reset.

Before comparing benchmark hashes, run the [two-mode checkout regression](checkout-replay.md).
To test the existing secret gates directly from the repository root, run `.githooks/pre-commit`
(staged files) and `.githooks/pre-push` (history). These require `python` on PATH.

### Fast vs full runs

| Mode | Command | What runs |
|---|---|---|
| Default | `verify-all.ps1` / `verify-all.sh` | Mandatory Rust gates, release build, secret scan, schema validation, docs link check, Python tests, Node adapter/fixture tests. E2E is skipped with a note. |
| Fast iteration | `-SkipBuild` / `--skip-build` | Same as default without `cargo build --release -p nrea-cli`. |
| Full qualification | `-RunE2E` / `--run-e2e` | Default steps plus the PowerShell end-to-end scripts present in the tree, run sequentially. |

`-RunE2E` / `--run-e2e` is intentionally opt-in: the e2e scripts rewrite evidence under
`benchmarks/raw/` and `benchmarks/results/`, may rebuild fixtures, and the Electron e2e script may
run `npm ci` under `tools/electron-asar/` when its dependency is missing. Review `git status`
afterward and commit regenerated evidence only when it is the intended update.

## What the harness runs

### 1. Core gates (mandatory)

| Step | Command |
|---|---|
| Format | `cargo fmt --all -- --check` |
| Lint | `cargo clippy --workspace --all-targets -- -D warnings` |
| Tests | `cargo test --workspace` |
| Release build | `cargo build --release -p nrea-cli` (skipped by `-SkipBuild` / `--skip-build`) |
| Secret scan | `python tools/secret_scan.py --worktree`, `--rev HEAD`, and `--range origin/main..HEAD` (CI scope). `--all` still reports a historical demo-license assignment on a closed remote branch. |
| Schema validation | `python scripts/validate-schemas.py` |
| Docs link check | `python scripts/check-docs-links.py` (local Markdown links and heading/HTML anchors across README/CONTRIBUTING/SECURITY/`docs/**/*.md`; external URLs skipped) |

Both harnesses **fail** if Cargo, Python or a mandatory script is missing. On Bash, `--skip-build`
waives only the release build, not formatting, linting or workspace tests. Independent checks
continue after a missing prerequisite; review the summary for all failures.

### 2. Python tests

| Test | Command |
|---|---|
| Bash prerequisites (Bash harness only) | `python scripts/test_verify_all.py` |
| AI benchmark harness | `python scripts/test_run_ai_benchmark.py` |
| AI run summary (optional path) | `python scripts/test_summarize_ai_runs.py` |
| AI Shield offline evaluation (optional path) | `python scripts/test_offline_eval.py` |
| Docs link checker (optional path) | `python scripts/test_check_docs_links.py` |
| .NET reconstruction prep | `python scripts/test_dotnet_reconstruct_prep.py` |
| Java reconstruction prep and artifact hygiene (optional path) | `python scripts/test_java_reconstruct_prep.py` |
| Human benchmark harness | `python benchmarks/human/test_human_harness.py` |
| Human benchmark self-test | `python scripts/human-benchmark.py --self-test` |

`scripts/test_summarize_ai_runs.py`, `scripts/test_offline_eval.py`,
`scripts/test_check_docs_links.py` and `scripts/test_java_reconstruct_prep.py` are
skipped if not present. The other files are mandatory (`FAIL` if missing); their
tests use the Python standard library only and make no network calls.
`scripts/test_java_reconstruct_prep.py` also runs committed-evidence artifact hygiene
regressions (expected artifact files only, no provenance/metrics inside `source/` or
`javap/`, sizes/hashes matching `metrics.json` and `docs/java-reconstruction.md`, no
personal/temp paths or secret literals, documented self-test literal `48804` overlap
asserted present and disclosed, and a temporary deterministic prep re-run).

### Signed release checks in Bash

`bash scripts/verify-all.sh` also requires the release verifier, metadata, ledger, workflow,
desktop, Linux installer and native checkout **test files**. Missing files fail the harness.
Each suite runs separately, so a failing ledger check does not suppress later results. These
suites use local fixtures. They do not install a release or exercise production signing keys.

On Linux x86-64 activate a CPython 3.12 virtual environment and install `jsonschema` and
`python -m pip install --only-binary=:all: --require-hashes -r scripts/signed-linux-requirements.txt`.
Child CLIs use isolated mode and may not see user-site packages. Reproduce only the release group:

```sh
(cd scripts && python -m unittest test_verify_release test_release_metadata test_release_ledger \
  test_release_workflow test_native_checkout test_signed_desktop test_install_signed)
```

Inspect unittest skips separately. A passing step does not imply every platform-specific case ran.
The native checkout suite uses test doubles; it is not evidence of Windows or Intel Mac execution.

### 3. Node adapter and fixture tests (optional toolchain)

Skipped with one `SKIP` row when `node` is not on `PATH`. If `node` exists, each test/fixture path
that is present is run; absent optional paths are skipped with a note, and a failing test fails the
run.

| Suite | Command |
|---|---|
| Electron/ASAR adapter | `node --test integrations/electron/scan-asar.test.mjs` |
| Electron fuse scanner | `node --test integrations/electron/scan-fuses.test.mjs` |
| Electron fixture | `node --test fixtures/electron-demo/test-fixture.mjs` |
| Server-isolation demo | `node --test fixtures/server-isolation-demo/test.mjs` |
| Unreal adapter | `node --test integrations/unreal/scan-unreal.test.mjs` |
| Unreal fixture | `node --test fixtures/unreal-demo/test-fixture.mjs` |
| Android adapter | `node --test integrations/android/scan-apk.test.mjs` |
| Android DEX parser | `node --test integrations/android/scan-dex.test.mjs` |
| Android fixture | `node --test fixtures/android-demo/test-fixture.mjs` |
| Python adapter | `node --test integrations/python/scan-python.test.mjs` |
| iOS adapter (if present) | `node --test integrations/ios/scan-ipa.test.mjs` |
| Web adapter (if present) | `node --test integrations/web/scan-web.test.mjs` |
| Secure Architecture adapter | `node --test integrations/architecture/scan-architecture.test.mjs` |
| Web / architecture fixture self-tests | `node fixtures/web-demo/fixture-self-test.mjs`, `node fixtures/architecture-demo/fixture-self-test.mjs` |
| Unity AssetBundle adapter (if present) | `node --test integrations/unity/scan-unityfs.test.mjs` |
| Unity AssetBundle fixture (if present) | `node fixtures/unity-demo/assetbundles/test-fixture.mjs` |
| Unity IL2CPP metadata adapter (if present) | `node --test integrations/unity/scan-il2cpp.test.mjs` |
| Unity IL2CPP metadata fixture (if present) | `node fixtures/unity-demo/il2cpp/test-fixture.mjs` |
| Tauri v2 adapter (if present) | `node --test integrations/tauri/scan-tauri.test.mjs` |
| Tauri v2 fixture (if present) | `node fixtures/tauri-demo/test-fixture.mjs` |
| Native audit fixture self-test | `powershell fixtures/native-audit-demo/self-test.ps1` (Windows) or `bash fixtures/native-audit-demo/self-test.sh` (Linux/WSL); ELF checks |
| Native exports fixture self-test | `python fixtures/native-exports-demo/self-test.py` |
| WASM release fixture | `node fixtures/js-protect-demo-wasm/test.js fixtures/js-protect-demo-wasm/release` |
| WASM baseline fixture | `node fixtures/js-protect-demo-wasm/test.js fixtures/js-protect-demo-wasm/baseline` |
| Godot fixture self-test | `node fixtures/godot-demo/self-test.mjs` |

### 4. End-to-end suites (opt-in)

Without `-RunE2E` / `--run-e2e` the harness adds one `SKIP` row for the e2e suites. With the flag it
runs each script below that exists in the tree, sequentially, in this order:

1. `scripts/electron-e2e.ps1`
2. `scripts/unreal-e2e.ps1`
3. `scripts/android-e2e.ps1`
4. `scripts/python-e2e.ps1`
5. `scripts/godot-e2e.ps1`
6. `scripts/server-isolation-e2e.ps1`
7. `scripts/ios-e2e.ps1` (if present)
8. `scripts/web-e2e.ps1` (if present)
9. `scripts/architecture-e2e.ps1` (if present)
10. `scripts/native-audit-e2e.ps1` (if present)
11. `scripts/macho-audit-e2e.ps1` (if present)
12. `scripts/native-exports-e2e.ps1` (if present)
13. `scripts/unity-assetbundle-e2e.ps1` (if present)
14. `scripts/unity-il2cpp-audit-e2e.ps1` (if present)
15. `scripts/tauri-e2e.ps1` (if present)
16. `scripts/verifier-sdk-tests.ps1` (if present)

Missing scripts are skipped with a note. The e2e scripts are PowerShell scripts written for Windows
(`target\release\nrea.exe`); requesting `--run-e2e` without `pwsh` fails the Bash harness
with a single prerequisite error. For full e2e coverage run `scripts\verify-all.ps1 -RunE2E` on Windows.

## Platform notes

- **Windows PowerShell 5+:** the primary harness. It launches native tools through
  `System.Diagnostics.Process` and treats the process exit code as authoritative, so cargo/clippy
  output on stderr is captured to the log and never turns a successful command into a false
  failure. `$ErrorActionPreference` stays `Continue` around commands. PowerShell 7 (`pwsh`) works
  the same way.
- **Linux / macOS / WSL bash:** `scripts/verify-all.sh` uses `python3` when available, otherwise
  `python`. Missing `node` is reported as `SKIP`; `pwsh` is required only for `--run-e2e`.
  Any check that runs must pass. The script is plain bash (no bash 4-only features) and cleans its temp
  directory on exit via `trap`.
- **Evidence:** e2e scripts write raw JSON/text under `benchmarks/raw/<name>/` and dashboards under
  `benchmarks/results/`. `docs/evidence/*` is generated by `python tools/evidence.py` and must not
  be edited by hand.

## Portable SDK checks

For a checkout without a built CLI or JDK, use Bash, Node and Python 3.10 or later.
Install the verifier dependency in an isolated environment before going offline:

```bash
python3 -m pip install -r integrations/python-verifier/requirements.txt
bash scripts/sdk-interop.sh --portable
```

This runs the signed Unicode inventory and archive contract suites. It never builds or
runs an application, and does not require a private signing key. Missing prerequisites
or invalid options exit with status `2`; test failures propagate. Use `--help` for modes.
Omit `--portable` for the existing full interop suite with a JDK and release CLI.
`python3 scripts/test_sdk_interop.py` tests the harness using isolated tool stubs.

## Offline release summary

Development checkout on Linux x86-64: use a Python 3.12 virtual environment with the
[hash-pinned dependencies](../scripts/signed-linux-requirements.txt) and `jsonschema`.
Run `python scripts/test_offline_release_evidence.py` to check the reporting logic, then
`python scripts/offline_release_evidence.py > release.json`. Keep stderr for diagnostics.
The latter includes the signed release CI suites plus release provenance and the native
checkout **harness tests**. It also exercises [offline intake](receipt-intake.md) from
modeled run, job and artifact exports through isolated CLI staging of synthetic ZIPs. It does not fetch releases, run Windows or Intel Mac binaries
or produce native receipts.

Require zero exit and `complete: true`. Otherwise inspect `incomplete_suites` in execution
order and each corresponding `suites` row. A platform skip is a missing observation, not a
pass; a missing module, empty suite, unexpected success or expected failure also prevents
completion. Top-level `skipped`, `failures` and `errors` sum their respective row counters;
they are not mutually exclusive test outcomes. Do not subtract them from `ran` to infer a
pass count. Resolve missing prerequisites or run on the required native host separately.

## Running individual suites

```sh
# Rust
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo test -p nrea-cli
cargo test -p nrea-scan
cargo build --release -p nrea-cli

# Python tooling tests (stdlib only)
python scripts/test_run_ai_benchmark.py
python scripts/test_summarize_ai_runs.py
python scripts/test_offline_eval.py
python scripts/test_check_docs_links.py
python scripts/check-docs-links.py
python scripts/test_dotnet_reconstruct_prep.py
python scripts/test_java_reconstruct_prep.py
python benchmarks/human/test_human_harness.py
python scripts/human-benchmark.py --self-test

# Offline wheel integrity controls; also in both verify-all scripts
python integrations/python/test_verify_wheel.py

# Hygiene and schemas (schema validation needs: python -m pip install jsonschema)
python tools/secret_scan.py --worktree
python tools/secret_scan.py --rev HEAD
python scripts/validate-schemas.py

# Node adapter and fixture tests (Node.js 20+; CI dogfood uses Node 20)
node --test integrations/electron/scan-asar.test.mjs
node --test fixtures/electron-demo/test-fixture.mjs
node --test fixtures/server-isolation-demo/test.mjs
node --test integrations/unreal/scan-unreal.test.mjs
node --test fixtures/unreal-demo/test-fixture.mjs
node --test integrations/android/scan-apk.test.mjs
node --test fixtures/android-demo/test-fixture.mjs
node --test integrations/python/scan-python.test.mjs
node --test integrations/ios/scan-ipa.test.mjs
node --test integrations/web/scan-web.test.mjs
node --test integrations/javascript/verify-manifest.test.mjs
node fixtures/js-protect-demo-wasm/test.js fixtures/js-protect-demo-wasm/release
node fixtures/js-protect-demo-wasm/test.js fixtures/js-protect-demo-wasm/baseline
node fixtures/godot-demo/self-test.mjs

# Native fixture self-tests (Windows PowerShell / Linux-WSL bash / Python)
powershell -ExecutionPolicy Bypass -File fixtures/native-audit-demo/self-test.ps1
bash fixtures/native-audit-demo/self-test.sh
python fixtures/native-exports-demo/self-test.py

# End-to-end (from repo root, Windows PowerShell)
powershell -ExecutionPolicy Bypass -File scripts\electron-e2e.ps1
powershell -ExecutionPolicy Bypass -File scripts\unreal-e2e.ps1
powershell -ExecutionPolicy Bypass -File scripts\android-e2e.ps1
powershell -ExecutionPolicy Bypass -File scripts\python-e2e.ps1
powershell -ExecutionPolicy Bypass -File scripts\godot-e2e.ps1
powershell -ExecutionPolicy Bypass -File scripts\server-isolation-e2e.ps1
powershell -ExecutionPolicy Bypass -File scripts\wasm-e2e.ps1
```

`scripts/wasm-e2e.ps1`, `scripts/demo.ps1`, and the Unity/Java/.NET hardening e2e scripts are not
part of `verify-all.ps1 -RunE2E`; run them directly when changing those areas.

## Test layout

| Location | Purpose |
|---|---|
| `crates/*/src/**` `#[cfg(test)]` modules | Rust unit tests, run by `cargo test --workspace`. |
| `crates/nrea-cli/tests/*.rs` | CLI integration and security tests (`integration.rs`, `provenance.rs`, `security_extra.rs`, `fuzz_like.rs`, `godot_audit.rs`, `java_audit.rs`, `jar_security.rs`, `native_audit.rs`, `plan.rs`, `harden.rs`, `harden_security.rs`, `report_llm.rs`, `assets.rs`, `baseline.rs`, `config.rs`, `completions.rs`, `presets.rs`). |
| `scripts/test_*.py`, `benchmarks/human/test_human_harness.py` | Stdlib `unittest` suites for the Python tooling scripts. |
| `integrations/*/*.test.mjs` | Node adapter tests and the JS manifest verifier test. |
| `fixtures/*/test*`, `fixtures/*/self-test.mjs`, `fixtures/js-protect-demo-wasm/test.js` | Deterministic first-party synthetic fixture self-tests (no real Electron/Unreal/Godot/Android runtime required). |
| `scripts/*-e2e.ps1`, `scripts/linux-e2e.sh` | End-to-end fixture pipelines that produce raw evidence and dashboards. |
| `schemas/*.json` | Versioned JSON schemas checked by `scripts/validate-schemas.py` (report, policy, manifest, provenance, provenance-verify, release-metadata, release-keyring, release-provenance, AI benchmark, plan, config, assets, harden, protect). |
| `benchmarks/raw/`, `benchmarks/results/`, `docs/evidence/` | Committed evidence and generated dashboards/session records. |

## Troubleshooting

- **Tool not on `PATH`:** check `cargo --version`, `python --version` (or `python3 --version`),
  `node --version`, and `pwsh --version`. On Windows the harness fails mandatory steps when
  `cargo`/`python` are missing; missing `node` is a `SKIP` for the Node suites. On bash, missing
  tools are skipped with a note. A `SKIP` is not a pass for release qualification: install the tool
  and rerun before qualifying a release.
- **`jsonschema package is required`:** install it with `python -m pip install jsonschema` (CI
  installs it before running `scripts/validate-schemas.py`). Until then schema validation fails.
- **Schema validation prints `SKIP ... not JSON`:** `scripts/validate-schemas.py` reads files as
  plain UTF-8 without stripping a byte-order mark. A JSON file saved with a UTF-8 BOM fails to
  parse and is reported as `SKIP <path>: not JSON (...)` without failing the script, so it was
  **not** validated. Save JSON without a BOM (for example in PowerShell:
  `[System.IO.File]::WriteAllText($path, $text, (New-Object System.Text.UTF8Encoding($false)))`)
  and confirm the output ends with `schema validation: checked=N failed=0` with no unexpected
  `SKIP` lines.
- **Execution policy blocks scripts on Windows:** invoke with
  `powershell -ExecutionPolicy Bypass -File scripts\verify-all.ps1` (or use `pwsh`). The harness
  itself checks exit codes directly and does not rely on PowerShell's error stream for native tools.
- **E2E failures after running `-RunE2E`:** check the tail printed for the failing script, confirm
  `node`/`npm` and the release binary are available, and inspect `git status` for regenerated
  evidence. The Electron/Unreal/Android/Python/Godot e2e scripts do not need the real platform
  runtime, but the Electron e2e script needs `@electron/asar` under `tools/electron-asar/`.
- **Concurrent edits:** the harness tests the working tree, so failures can come from in-progress
  changes by other contributors/agents. The printed log tail identifies the failing command; rerun
  that single suite from "Running individual suites" to isolate it.

## CI mapping

| Workflow | Job / step | Local equivalent |
|---|---|---|
| `.github/workflows/ci.yml` | `rust`: Format, Clippy, Tests, Build release | `verify-all.ps1` steps 1-4 (`verify-all.sh` core steps) |
| `.github/workflows/ci.yml` | `macos-smoke`: full `cargo test --workspace` (canonical `TMPDIR`), release build, x86_64 cross-build architecture assertion (`lipo -archs == x86_64`), and CLI smoke test (doctor, scan, keygen, protect, signed verify) on `macos-latest` (arm64) | not in local harness; see `docs/macos-verification.md` |
| `.github/workflows/ci.yml` | `rust`: CLI smoke test (`nrea --version`, `nrea doctor`, `nrea scan fixtures/generic-release`) and incremental baseline smoke test (`scan --baseline` and `ai scan --baseline` suppress known findings; marker exposure recommendation checked) | not in the harness; run the release binary directly |
| `.github/workflows/ci.yml` | `schemas-and-secrets`: Docs link check + checker unit tests, Secret scan (`--worktree`, `--rev HEAD`, `origin/main..HEAD`), Install jsonschema, Validate committed raw reports | `verify-all.ps1` steps 5-7 (`python tools/secret_scan.py --worktree` and `--rev HEAD`, `python scripts/validate-schemas.py`, `python scripts/check-docs-links.py`) plus the optional Python test suite step (`python scripts/test_check_docs_links.py`, step 11 in the default run; also `verify-all.sh` Python tests) |
| `.github/workflows/secret-scan.yml` | `scan`: working tree + `HEAD` history + `origin/main..HEAD` on push/PR | secret scan step |
| `.github/workflows/dogfood.yml` | Builds release binary and runs scan/protect/verify/compare/benchmark/report on `fixtures/generic-release` and `fixtures/javascript-demo` (Node 20) | not in the harness; related Python/Node/fixture tests are in steps 8-43 |
| `.github/workflows/release.yml` | `preflight`: requires a completed green `ci.yml` run for the tagged commit before `build`/`publish`; `build` uses `--locked`; `publish` (in `environment: release-signing`) verifies the explicit allowlist via `scripts/prepare_release_assets.py`, optionally signs metadata and local release provenance via `scripts/release_workflow_sign.py` (skips unsigned when owner key absent), and uploads without `--clobber` | release qualification checklist below; `python scripts/test_release_workflow.py` |

The Python and Node suites in `verify-all` are local additions beyond `ci.yml`; they cover the
benchmark tooling, human harness, adapters, and synthetic fixtures without network access or paid
calls.

## Release qualification checklist

- [ ] Exact candidate commit has green `ci` and `secret-scan` GitHub Actions runs (and `dogfood`
      when its path filters trigger).
- [ ] `scripts/verify-all.ps1` (or `scripts/verify-all.sh`) exits `0` on the candidate tree; every
      `SKIP` is reviewed and either resolved (install tool / check out full tree) or explicitly
      justified for the release line. Signed-release workflow tests (`scripts/test_release_workflow.py`,
      `scripts/test_release_metadata.py`) are run; a release with signing secrets configured is
      verified against the pinned public key before publication.
- [ ] `scripts/verify-all.ps1 -RunE2E` passes when release evidence or adapters changed; updated
      `benchmarks/raw/` and `benchmarks/results/` are reviewed and committed, `python tools/evidence.py`
      is run after code changes, and `docs/NEXUS-LOG.md` records the task.
- [ ] Schema validation reports `failed=0` with no unexpected `SKIP` lines; secret scan reports
      `secret scan ok (--all)`; no secrets or private paths are staged or committed.
- [ ] Security review is current: `docs/security-review-round52.md` is the latest round, findings
      are fixed with regression tests where applicable, and the work stays defensive-only
      (`docs/threat-model.md`).
- [ ] No gate in `RELEASE-GATES.md` is marked PASS without evidence; `docs/release-candidate.md`,
      `CHANGELOG.md`, and version metadata agree with the candidate.
- [ ] Release workflow (`release.yml`) `preflight` gate is green for the exact tag commit before
      publishing; never tag or publish from a commit whose `ci` workflow is not green, and obtain
      owner authorization before merging to `main`, tagging, or publishing a release.
