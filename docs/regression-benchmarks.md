# Regression benchmarks: functional, performance, and memory

`scripts/regression-benchmarks.ps1` is a reproducible regression measurement suite for
NREA's first-party fixtures and cycle-8/cycle-10/cycle-13/cycle-20 surfaces. It measures each fixture
**before** protection (`nrea scan` + functional self-test + `nrea benchmark`), **after**
NREA protection (`nrea protect` into a temp copy, then scan/verify/compare/benchmark),
and after NREA hardening (`nrea harden` with `js-terser` / `js-obfuscator` where
applicable). It also measures fixture-provided hardened/stripped variants when present,
and adds measured scenarios for the optional Electron fuse, Android APK/DEX, Unreal
IoStore, Tauri v2 (cycle-10), Unity IL2CPP metadata (cycle-10), Unity AssetBundle
(UnityFS, cycle-20), Web Shield release-bundle and Secure Architecture (cycle-13)
adapters, the Asset Vault streaming/keyring/rotation workflow, and the deterministic AI
statistics summarizer.

The suite makes **no paid LLM calls and no network calls**. It never modifies repository
fixtures: protected/hardened copies, synthetic control inputs, asset-vault keys/assets,
the Python release build, and fixture self-test temp copies are staged under a unique
temp directory that is removed and checked at the end of every run.

## Scenarios

Scenarios always run in this deterministic order (unless filtered with `-Scenario`):

| Scenario | Kind | Fixture / input (source) | Variants (in order) | Functional checks | Toolchain requirement |
| --- | --- | --- | --- | --- | --- |
| `js-small` | `fixture-protection` | `fixtures/js-protect-demo/release` | `baseline`, `protected`, `terser`, `obfuscated` | `fixtures/js-protect-demo/test.js` — 11 checks | Node.js; `tools/js-hardening/node_modules` for `terser`/`obfuscated` |
| `js-large` | `fixture-protection` | `fixtures/js-protect-demo-large/release` | `baseline`, `protected`, `terser` | `fixtures/js-protect-demo-large/test.js` — 23 checks | Node.js; `tools/js-hardening/node_modules` for `terser` |
| `wasm` | `fixture-protection` | `fixtures/js-protect-demo-wasm` | `js-baseline` (comparison), `wasm` (release, reference), `wasm-protected` | `fixtures/js-protect-demo-wasm/test.js` — 19 checks | Node.js |
| `dotnet` | `fixture-protection` | `fixtures/dotnet-demo/artifacts/release` (gitignored build output) | `baseline`, `protected`, `hardened-singlefile` (optional fixture artifact) | `Nrea.Demo.exe --self-test` — 24 checks | .NET SDK/runtime 10; built fixture artifacts |
| `native-audit` | `fixture-protection` | `fixtures/native-audit-demo/release` | `baseline-win`, `protected-baseline-win`, `stripped-win` | `native-audit-*.exe --self-test` — 5/5 checks | Windows (PE only; ELF/WSL out of scope) |
| `python` | `fixture-protection` | `fixtures/python-demo` (built into temp via `build_fixture.py --out <temp>`) | `baseline`, `protected` | `python app.py --self-test` — 10/10 checks | Python 3.7+ |
| `electron-fuses` | `adapter-scan` | `fixtures/electron-demo/resources` (`electron.exe`, `electron-hardened.exe`) | `default-insecure`, `hardened` | fixture self-test 7/7; adapter gate exit/findings/rules — 6 checks/variant | Node.js; `tools/electron-asar/node_modules` only for the optional fixture self-test |
| `android-dex` | `adapter-scan` | `fixtures/android-demo/release/nrea-android-demo.apk` | `fixture-apk`, `stripped-control` (clean synthetic control built in temp) | fixture self-test 8/8; adapter gate exit/findings/rules — 6 checks/variant | Node.js |
| `unreal-iostore` | `adapter-scan` | `fixtures/unreal-demo/release/Game/Content/Paks/Game-Windows.utoc` | `fixture-unencrypted`, `encrypted-control`, `corrupt-control` (synthetic controls built in temp) | fixture self-test 7/7; adapter gate exit/findings/rules — 6 checks/variant | Node.js |
| `tauri-v2` | `adapter-scan` | `fixtures/tauri-demo` (`insecure/`, `hardened/`) | `insecure`, `hardened` | fixture self-test 6/6; adapter gate exit/findings/rules — 6 checks/variant | Node.js |
| `unity-il2cpp` | `adapter-scan` | `fixtures/unity-demo/il2cpp` (`clean/`, `leaky/`) | `clean`, `leaky`, `corrupt-control` (corrupt-magic metadata generated in temp) | fixture self-test 5/5; adapter gate exit/findings/rules — 6 checks/variant | Node.js |
| `unity-assetbundle` | `adapter-scan` | `fixtures/unity-demo/assetbundles` (6 deterministic bundles) | `fixture-release`, `single-uncompressed`, `single-lz4-placeholder` | fixture self-test 7/7; adapter gate exit/findings/rules — 6 checks/variant | Node.js |
| `web-shield` | `adapter-scan` | `fixtures/web-demo/release` (+ temp clean control release, single minified bundle) | `fixture-release`, `clean-control`, `single-bundle` | fixture self-test 12/12; adapter gate exit/findings/rules — 6 checks/variant | Node.js |
| `secure-architecture` | `adapter-scan` | `fixtures/architecture-demo` (`insecure/`, `secure/`) | `insecure`, `secure` | fixture self-test 9/9; adapter gate exit/findings/rules — 6 checks/variant | Node.js |
| `asset-vault` | `asset-crypto` | synthetic 3,145,851-byte asset + throwaway keys generated in temp | `encrypt`, `decrypt-keyfile`, `decrypt-keyring`, `rotate`, `decrypt-rotated` | 4 setup checks; 5/5 operation checks/variant; 5/5 fail-closed negative checks | release `nrea` with `nrea assets` subcommand |
| `ai-statistics` | `ai-statistics` | `benchmarks/raw/js-protect-demo-large` (existing local raw JSON only) | `js-protect-demo-large` | 9/9 expected-count/CI/determinism checks | Python 3.7+ |

Roles in `summary.json`:

- `baseline`: the fixture's reference artifact for that scenario (for `wasm`, the WASM
  release is the reference; `js-baseline` is a `comparison-baseline`; for
  `electron-fuses`, `android-dex`, `unreal-iostore`, `tauri-v2`, `unity-il2cpp`,
  `unity-assetbundle`, `web-shield`, `secure-architecture`, `asset-vault` and
  `ai-statistics` the reference variant is the first variant listed above).
- `protected`: output of `nrea protect <reference> --output <temp>/<name>-protected`.
- `hardened`: output of `nrea harden <reference> --output <temp>/<name>-<variant> --adapter
  js-terser|js-obfuscator --target app.js --tool-dir tools/js-hardening`.
- `hardened-fixture`: a variant shipped/prepared by the fixture build itself
  (`dotnet` `hardened-singlefile`, `native-audit` `stripped-win`, `electron-fuses`
  `hardened`, `tauri-v2` `hardened`).
- `exposure-fixture`: a fixture-provided variant with deliberate exposure placeholders
  (`unity-il2cpp` `leaky`).
- `single-bundle`: a fixture-provided single-file bundle variant scanned alone
  (`web-shield` `single-bundle`, the fixture minified JavaScript bundle;
  `unity-assetbundle` `single-uncompressed` and `single-lz4-placeholder`, one
  AssetBundle file each).
- `secure-fixture`: a fixture-provided secure control tree (`secure-architecture`
  `secure`, thin client plus server authority).
- `clean-control` / `encrypted-control` / `corrupt-control`: synthetic controls generated
  in the temp work directory from the fixture builders, never committed to fixtures
  (`unity-il2cpp` `corrupt-control` is generated with `build-fixtures.mjs --emit-case
  corrupt-magic`; `web-shield` `clean-control` is generated with `make-controls.mjs
  web-clean`).
- `operation`: an Asset Vault CLI operation (`decrypt-keyfile`, `decrypt-keyring`,
  `rotate`, `decrypt-rotated`).

### Adapter and cycle-8/cycle-10/cycle-13/cycle-20 scenario methodology

- **`electron-fuses`**: copies `resources/electron.exe` (default-insecure fuse wire) and
  `resources/electron-hardened.exe` (hardened fuse wire) into temp directories and runs
  `integrations/electron/scan-fuses.mjs` with `--fail-on high` for the gate check and
  `--fail-on none` as the `nrea benchmark --command` workload (so functional runs exit
  `0`). Expected findings are asserted by total and by exact rule counts
  (`NREA-EFUSE-001..008` on the insecure binary; `0` on hardened), both from the gate
  report and from the report written during benchmark runs.
- **`android-dex`**: scans the fixture APK (`classes.dex` with debug/source/path metadata
  and `classes2.dex` stripped, plus fixture packaging exposures) and a clean synthetic
  control APK generated in temp from `fixtures/android-demo/build-apk.mjs` exports
  (`buildZipBuffer` + `buildStrippedDex` + a clean plain-XML manifest with no risky
  flags). The fixture APK must report exactly `19` findings with the expected APK/DEX
  rule counts (including the low advisory `NREA-DEX-005` Kotlin metadata marker in
  `classes.dex`) and gate exit `1`; the stripped control must report `0` findings and
  gate exit `0`.
- **`unreal-iostore`**: scans the fixture unencrypted `.utoc` (with its paired `.ucas`
  staged next to it), a synthetic encrypted v10 IoStore pair generated in temp via
  `buildIostorePair({ version: 10, encrypted: true, encryptionMethod: 1 })`, and a
  corrupt control (32 zero bytes). Expected findings: `NREA-IOSTORE-001` medium (exit
  `0` at `--fail-on high`), `NREA-IOSTORE-002` info (exit `0`), and `NREA-IOSTORE-003`
  high fail-closed (exit `1`). The adapter only reads the bounded `.utoc` header; no
  `.ucas` chunk data is decrypted or extracted.
- **`tauri-v2`** (cycle-10): copies the synthetic `fixtures/tauri-demo/insecure` and
  `fixtures/tauri-demo/hardened` trees into temp directories and runs
  `integrations/tauri/scan-tauri.mjs` with `--fail-on high` for the gate check and
  `--fail-on none` as the `nrea benchmark --command` workload. The insecure tree must
  report exactly `35` findings (critical 1, high 16, medium 8, low 6, info 4) with the
  expected `NREA-TAURI-*` rule counts and gate exit `1`; the hardened tree must report
  `0` findings and gate exit `0`. The fixture self-test runs `node --test
  fixtures/tauri-demo/test-fixture.mjs` directly (6/6).
- **`unity-il2cpp`** (cycle-10): copies the synthetic `fixtures/unity-demo/il2cpp/clean`
  and `leaky` release trees into temp directories, generates a corrupt-magic metadata
  control in temp with `node fixtures/unity-demo/il2cpp/build-fixtures.mjs --emit-case
  corrupt-magic`, and runs `integrations/unity/scan-il2cpp.mjs` with `--fail-on high`
  for the gate check and `--fail-on none` for benchmark runs. Expected findings: clean
  `3` (`NREA-IL2CPP-001/002/003`, gate exit `0` at high), leaky `5` (adds
  `NREA-IL2CPP-005/006`, gate exit `1`), and corrupt control `1` (`NREA-IL2CPP-004`,
  high fail-closed, gate exit `1`). The fixture self-test runs in a temp copy of the
  small `il2cpp` subtree (plus `integrations/unity`) with text files LF-normalized and
  the binary `global-metadata.dat` untouched (5/5). These are metadata/static heuristic
  adapter scans only; no real Tauri build/runtime or Unity runtime/IL2CPP build/native
  binary is tested.
- **`unity-assetbundle`** (cycle-20): stages a temp copy of the synthetic
  `fixtures/unity-demo/assetbundles` fixture directory (the 6 deterministic bundles plus
  the fixture builder/test files), a single-bundle directory containing only
  `pricing-uncompressed.bundle`, and a single-bundle directory containing only
  `lz4-compressed-info.bundle`, then runs `integrations/unity/scan-unityfs.mjs` with
  `--fail-on high` for the gate check and `--fail-on none` for benchmark runs. Expected
  findings: (1) `fixture-release` (the 6-bundle directory) must report exactly `7`
  findings (critical 0, high 0, medium 3, low 0, info 4) with rule counts
  `NREA-UNITYFS-001`:2 (`pricing-uncompressed.bundle`, `catalog-atend-v8.bundle`),
  `NREA-UNITYFS-002`:4 (`lz4-compressed-info.bundle` -> `blocks-info-decompression-failed`,
  `lzma-compressed-info.bundle` -> `blocks-info-compressed`, `encrypted-flag.bundle` ->
  `bundle-encrypted`, `lz4-ratio-suspicious.bundle` -> `blocks-info-decompression-failed`),
  and `NREA-UNITYFS-004`:1 (medium, `lz4-ratio-suspicious.bundle`) and gate exit `0` at
  `--fail-on high`; (2) `single-uncompressed` (`pricing-uncompressed.bundle` alone) must
  report `1` finding `NREA-UNITYFS-001` (medium) and gate exit `0`; (3)
  `single-lz4-placeholder` (`lz4-compressed-info.bundle` alone) must report `1` info
  finding `NREA-UNITYFS-002` (partial/uninspected; the fixture placeholder is not a real
  LZ4 stream) and gate exit `0`. The fixture self-test runs `node --test
  fixtures/unity-demo/assetbundles/test-fixture.mjs` in a temp copy of only
  `fixtures/unity-demo/assetbundles` and `integrations/unity`, LF-normalizing only `.mjs`
  text files and keeping the committed `.bundle` binaries byte-exact (7/7). The adapter
  performs bounded metadata parsing only, including pure-JS LZ4/LZ4HC blocks-info
  decompression in memory; data blocks are never read, decompressed or decrypted and
  fixtures are never rewritten. The LZ4/LZMA placeholder fixtures are synthetic header
  variants, not real compressed streams. Findings/gate exits are deterministic; timings
  are noisy single-machine samples.
- **`web-shield`** (cycle-13): stages a temp copy of `fixtures/web-demo` (so the
  gitignored `.env` placeholder can be generated in temp via `build-fixture.mjs` without
  touching repository fixtures), then runs `integrations/web/scan-web.mjs` with
  `--fail-on high` for the gate check and `--fail-on none` as the `nrea benchmark
  --command` workload on three targets: (1) `fixture-release`, the staged fixture release
  tree (`13` files, `4135` bytes), must report exactly `21` findings (critical 0, high 5,
  medium 7, low 6, info 3) with the expected `NREA-WEB-*` rule counts
  (`NREA-WEB-001`:1, `NREA-WEB-002`:2, `NREA-WEB-003`:2, `NREA-WEB-004`:3,
  `NREA-WEB-005..015`:1 each, `NREA-WEB-ARCH-001`:2) and gate exit `1`; (2)
  `clean-control`, a clean release generated in temp by `make-controls.mjs web-clean`
  (strict CSP meta, external script with SRI + crossorigin, clean API-delegating bundle),
  must report `0` findings and gate exit `0`; (3) `single-bundle`, the fixture minified
  `assets/app.3f9a2c7b.js` staged alone, must report exactly `4` findings
  (`NREA-WEB-002`:1 medium, `NREA-WEB-012`:1 info, `NREA-WEB-013`:1 low,
  `NREA-WEB-ARCH-001`:1 low) and gate exit `0` at `--fail-on high`. The fixture
  self-test runs `node fixtures/web-demo/fixture-self-test.mjs` in a temp copy with
  LF-normalized text fixtures (12/12). Scans are bounded in-memory text inspection only;
  no code is executed and no network is used.
- **`secure-architecture`** (cycle-13): copies the synthetic
  `fixtures/architecture-demo/insecure` and `fixtures/architecture-demo/secure` trees into
  temp directories and runs `integrations/architecture/scan-architecture.mjs` with
  `--fail-on high` for the gate check and `--fail-on none` for benchmark runs. The
  insecure tree must report exactly `4` findings, all high (`NREA-ARCHA-001..004` each 1),
  and gate exit `1`; the secure tree must report exactly `1` info finding
  (`NREA-ARCHA-006`, positive server-authority evidence) and gate exit `0`. The fixture
  self-test runs `node fixtures/architecture-demo/fixture-self-test.mjs` in a temp copy
  with LF-normalized text fixtures (9/9). This is static heuristic inspection only (no
  code execution, not semantic proof).
- **`asset-vault`**: generates two throwaway AES-256-GCM keys with `nrea assets keygen`
  in temp, verifies the public `key_id` derivation (`sha256(key)[0..8]` hex) and that
  key IDs differ, builds a deterministic 3,145,851-byte asset (3 MiB + 123 bytes, 4
  streaming chunks of 1 MiB with a 123-byte final chunk), copies both keys into a
  2-entry keyring directory, and times each CLI subprocess with
  `System.Diagnostics.Stopwatch` (wall-clock ms including process startup): encrypt,
  decrypt with `--key-file`, decrypt with `--keyring`, rotate to the new key, and
  decrypt the rotated stream with the new key. Every operation checks the CLI report
  fields, stream header magic, chunk count, plaintext SHA-256, envelope byte size, and
  byte-identical decrypted output SHA-256. Negative fail-closed checks (not timed) assert
  exit `1` and no output file for wrong key, keyring missing the matching key, wrong
  AAD, old key on a rotated stream, and a tampered final ciphertext byte. Memory is
  `NOT MEASURED` (no `nrea benchmark --command` wrapper is used; only wall-clock timing
  is measured). Raw evidence contains only public `key_id` values, sizes and SHA-256
  digests, never key material or key paths; the script also asserts the raw key hex does
  not appear in any raw evidence or dashboard file.
- **`ai-statistics`**: runs `python scripts/summarize-ai-runs.py --input
  benchmarks/raw/js-protect-demo-large --json <temp> --markdown <temp>` repeatedly in
  temp output paths (no provider or network calls; the summarizer is read-only over
  existing raw JSON). It asserts the exact output counts and Clopper-Pearson intervals
  (see measured table below), checks that the JSON and Markdown SHA-256 digests are
  identical across every timed run, and saves the first run's JSON/Markdown as scrubbed
  raw evidence. Timing is wall-clock via `Stopwatch` around each Python subprocess;
  memory is `NOT MEASURED`.

### Skips (clean, non-failing)

A scenario or variant that needs a missing optional toolchain/artifact is recorded as
`SKIP` with a reason in `summary.json`, `skip.txt` (scenario-level skip) or
`skipped_variants` (variant-level skip), and does not fail the suite:

- `node` missing → `js-small`, `js-large`, `wasm`, `electron-fuses`, `android-dex`,
  `unreal-iostore`, `tauri-v2`, `unity-il2cpp`, `unity-assetbundle`, `web-shield`,
  `secure-architecture` skipped.
- `tools/js-hardening/node_modules/terser` or `javascript-obfuscator` missing → only
  that hardened variant is skipped; baseline/protected still run.
- `fixtures/dotnet-demo/artifacts/release` missing (gitignored; build with
  `fixtures/dotnet-demo/build.ps1`) or `dotnet` missing → `dotnet` skipped.
  `hardened-singlefile` is optional even when `release` exists.
- Non-Windows host or missing PE binary → `native-audit` skipped.
- `python` missing → `python` and `ai-statistics` skipped.
- `electron-fuses` fixture binaries, fixture test, or `integrations/electron/scan-fuses.mjs`
  missing → skipped. If `tools/electron-asar/node_modules/@electron/asar` is missing,
  only the fixture self-test is recorded as skipped; the fuse adapter variants still run.
- `android-dex` fixture APK/builder/test or `integrations/android/scan-apk.mjs` missing →
  skipped. `unreal-iostore` IoStore files/builder/test or
  `integrations/unreal/scan-unreal.mjs` missing → skipped.
- `tauri-v2` insecure/hardened fixture trees/test or `integrations/tauri/scan-tauri.mjs`
  missing → skipped. `unity-il2cpp` clean/leaky fixture trees/builder/test or
  `integrations/unity/scan-il2cpp.mjs` missing → skipped. `unity-assetbundle` fixture
  bundles/builder/test or `integrations/unity/scan-unityfs.mjs` missing → skipped.
- `web-shield` fixture release/minified bundle/builder/self-test or
  `integrations/web/scan-web.mjs` missing → skipped. `secure-architecture`
  insecure/secure fixture trees/self-test or `integrations/architecture/scan-architecture.mjs`
  missing → skipped.
- `nrea assets` subcommand unavailable → `asset-vault` skipped.
- `benchmarks/raw/js-protect-demo-large` or `scripts/summarize-ai-runs.py` missing →
  `ai-statistics` skipped.

If a toolchain/artifact is present and a functional self-test, adapter gate/expected
findings check, `nrea verify`, asset-vault check/negative check, AI expected-value or
determinism check, or benchmark run fails, the variant/scenario is marked `FAIL` and the
script exits `1`. A missing optional toolchain never fails the suite by itself.

### Fixture self-test note (Windows line endings)

On a Windows worktree with `core.autocrlf=true`, git can materialize text fixtures with
CRLF while the fixture builders produce canonical LF bytes (`fixtures/electron-demo/
resources/electron.exe`, `electron-hardened.exe`, and `fixtures/unreal-demo/release/
Game/Content/Paks/Game-Windows.ucas` are tracked as LF text). The suite runs the
`electron-demo` and `unreal-demo` fixture `node --test` self-tests in a temp copy of the
fixture with those text fixture files normalized to LF (plus the needed repo modules
copied into the temp root), so the self-test checks the canonical fixture bytes without
modifying repository fixtures. `android-dex` and `tauri-v2` run their fixture
self-tests directly (the APK is a binary ZIP; the Tauri fixture test is line-ending
tolerant). `unity-il2cpp` runs its fixture self-test in a temp copy of only
`fixtures/unity-demo/il2cpp` (the full `unity-demo` tree contains large local
`Library/`/`Builds/` output) plus `integrations/unity`, with text fixture files
normalized to LF and the binary `global-metadata.dat` left untouched, because the
fixture test byte-compares committed files with the deterministic builder output.
`unity-assetbundle` runs its `node --test` fixture self-test in a temp copy of only
`fixtures/unity-demo/assetbundles` plus `integrations/unity`, LF-normalizing only `.mjs`
text files and keeping the committed `.bundle` binaries byte-exact (7/7), because the
fixture test byte-compares committed bundles with the deterministic builder output.
`web-shield` and `secure-architecture` run their standalone fixture self-test scripts
(`fixture-self-test.mjs`, not `node --test`) in temp copies of `fixtures/web-demo` and
`fixtures/architecture-demo` with all copied text fixture files normalized to LF; the
`web-demo` temp copy generates `.env` via `build-fixture.mjs` if it is absent, and
`fixtures/architecture-demo` compares files byte-for-byte with the deterministic
builder. The raw `fixture-test.txt` records the test output.

## Exact commands

Full suite (from the repository root):

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/regression-benchmarks.ps1
```

Options:

```powershell
# fewer runs, skip cargo rebuild (uses existing target/release/nrea.exe)
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/regression-benchmarks.ps1 -Runs 5 -SkipBuild

# one or more scenarios (comma-separated or repeated)
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/regression-benchmarks.ps1 -Scenario js-small,wasm

# cycle-8 scenarios only
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/regression-benchmarks.ps1 -Scenario electron-fuses,android-dex,unreal-iostore,asset-vault,ai-statistics

# cycle-10 adapter scenarios only
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/regression-benchmarks.ps1 -Scenario tauri-v2,unity-il2cpp

# cycle-13 adapter scenarios only
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/regression-benchmarks.ps1 -Scenario web-shield,secure-architecture

# Unity AssetBundle adapter scenario only
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/regression-benchmarks.ps1 -Scenario unity-assetbundle
```

Flags: `-Runs <1..50>` (default `10`), `-SkipBuild` (use existing release binary even
if sources are newer; fails if the binary is missing), `-Scenario <name[,name...]>`
(deterministic order is preserved regardless of argument order).

Full vs partial runs: a run **without** `-Scenario` is a full run — it regenerates all
scenario raw directories under `benchmarks/raw/regression-benchmarks/`, rewrites
`summary.json`, and rewrites `benchmarks/results/regression-benchmarks-dashboard.html`.
Any run **with** `-Scenario` is a partial run and is non-destructive: only the selected
scenario raw directories are replaced, other scenarios' raw evidence is left untouched,
`summary.json` and the dashboard are **not** modified, and the partial results are
written to `benchmarks/raw/regression-benchmarks/summary.partial.json` (with
`partial_run: true` and `dashboard: null`). The next full run removes the partial
summary and regenerates everything.

Run-count overrides (recorded in `summary.json` as `run_overrides`):

- `asset-vault`: `min(max(-Runs, 1), 5)` timed runs per operation (default `5`), because
  each run encrypts/decrypts/rotates a ~3 MiB file.
- `ai-statistics`: `min(max(-Runs, 2), 10)` timed runs (default `10`, minimum `2` so
  deterministic output hashes are always compared across at least two runs).
- All other scenarios use `-Runs` directly.

Build behavior: if `target/release/nrea.exe` is missing or older than `Cargo.toml`,
`Cargo.lock`, or any `crates/**/*.rs`, the script runs
`cargo build --release -p nrea-cli` with up to 6 attempts (5 s backoff) to tolerate a
concurrent build/lock, then uses `target/release/nrea.exe` (existing `target/` directory;
no new target directory is created).

Per-scenario commands are recorded verbatim (with `<WORK>` / `<artifact>` placeholders
instead of absolute temp paths) in
`benchmarks/raw/regression-benchmarks/<scenario>/commands.txt`. The exact command
shapes are:

```text
# js-small (same shape for js-large with its own fixture/test paths)
nrea scan fixtures/js-protect-demo/release --json scan-baseline.json
node fixtures/js-protect-demo/test.js fixtures/js-protect-demo/release/app.js
nrea benchmark fixtures/js-protect-demo/release --command "node fixtures/js-protect-demo/test.js <artifact>/app.js" --runs 10 --json benchmark-baseline.json
nrea protect fixtures/js-protect-demo/release --output <WORK>/js-small-protected --json protect.json
nrea verify <WORK>/js-small-protected --json verify-protected.json
nrea compare fixtures/js-protect-demo/release <WORK>/js-small-protected --json compare-protected.json
nrea harden fixtures/js-protect-demo/release --output <WORK>/js-small-terser --adapter js-terser --target app.js --tool-dir tools/js-hardening --json harden-terser.json
nrea harden fixtures/js-protect-demo/release --output <WORK>/js-small-obfuscated --adapter js-obfuscator --target app.js --tool-dir tools/js-hardening --json harden-obfuscated.json

# wasm
node fixtures/js-protect-demo-wasm/test.js fixtures/js-protect-demo-wasm/baseline
node fixtures/js-protect-demo-wasm/test.js fixtures/js-protect-demo-wasm/release
nrea protect fixtures/js-protect-demo-wasm/release --output <WORK>/wasm-protected --json protect.json

# dotnet
fixtures/dotnet-demo/artifacts/release/Nrea.Demo.exe --self-test
nrea benchmark fixtures/dotnet-demo/artifacts/release --command "<artifact>/Nrea.Demo.exe --self-test" --runs 10 --json benchmark-baseline.json
nrea protect fixtures/dotnet-demo/artifacts/release --output <WORK>/dotnet-protected --json protect.json

# native-audit
fixtures/native-audit-demo/release/baseline/win/native-audit-debug.exe --self-test
nrea benchmark fixtures/native-audit-demo/release/baseline/win --command "<artifact>/native-audit-debug.exe --self-test" --runs 10 --json benchmark-baseline-win.json
nrea protect fixtures/native-audit-demo/release/baseline/win --output <WORK>/native-protected-baseline-win --json protect.json
fixtures/native-audit-demo/release/stripped/win/native-audit-stripped.exe --self-test

# python
python fixtures/python-demo/build_fixture.py --out <WORK>/python-release
python <WORK>/python-release/app.py --self-test
nrea protect <WORK>/python-release --output <WORK>/python-protected --json protect.json
# protected python tree has no app.py: benchmark runs without --command
nrea benchmark <WORK>/python-protected --runs 10 --json benchmark-protected.json

# electron-fuses
node --test fixtures/electron-demo/test-fixture.mjs  # run in temp copy with LF-normalized text fixtures
node integrations/electron/scan-fuses.mjs <WORK>/electron-insecure/electron.exe --json adapter-default-insecure.json --fail-on high
nrea benchmark <WORK>/electron-insecure --command "node integrations/electron/scan-fuses.mjs <WORK>/electron-insecure/electron.exe --json <WORK>/bench-report.json --fail-on none" --runs 10 --json benchmark-default-insecure.json
node integrations/electron/scan-fuses.mjs <WORK>/electron-hardened/electron-hardened.exe --json adapter-hardened.json --fail-on high
nrea benchmark <WORK>/electron-hardened --command "node integrations/electron/scan-fuses.mjs <WORK>/electron-hardened/electron-hardened.exe --json <WORK>/bench-report.json --fail-on none" --runs 10 --json benchmark-hardened.json

# android-dex
node --test fixtures/android-demo/test-fixture.mjs
node <WORK>/make-controls.mjs android-clean fixtures/android-demo/build-apk.mjs <WORK>/android-control/clean-control.apk
node integrations/android/scan-apk.mjs <WORK>/android-fixture/input/nrea-android-demo.apk --json adapter-fixture-apk.json --fail-on high
nrea benchmark <WORK>/android-fixture --command "node integrations/android/scan-apk.mjs <WORK>/android-fixture/input/nrea-android-demo.apk --json <WORK>/bench-report.json --fail-on none" --runs 10 --json benchmark-fixture-apk.json
node integrations/android/scan-apk.mjs <WORK>/android-control/clean-control.apk --json adapter-stripped-control.json --fail-on high
nrea benchmark <WORK>/android-control --command "node integrations/android/scan-apk.mjs <WORK>/android-control/clean-control.apk --json <WORK>/bench-report.json --fail-on none" --runs 10 --json benchmark-stripped-control.json

# unreal-iostore
node --test fixtures/unreal-demo/test-fixture.mjs  # run in temp copy with LF-normalized text fixtures
node <WORK>/make-controls.mjs unreal-encrypted fixtures/unreal-demo/build-pak.mjs <WORK>/unreal-encrypted/encrypted-control.utoc
node <WORK>/make-controls.mjs unreal-corrupt fixtures/unreal-demo/build-pak.mjs <WORK>/unreal-corrupt/corrupt.utoc
node integrations/unreal/scan-unreal.mjs <WORK>/unreal-fixture/Game-Windows.utoc --json adapter-fixture-unencrypted.json --fail-on high
nrea benchmark <WORK>/unreal-fixture --command "node integrations/unreal/scan-unreal.mjs <WORK>/unreal-fixture/Game-Windows.utoc --json <WORK>/bench-report.json --fail-on none" --runs 10 --json benchmark-fixture-unencrypted.json
node integrations/unreal/scan-unreal.mjs <WORK>/unreal-encrypted/encrypted-control.utoc --json adapter-encrypted-control.json --fail-on high
nrea benchmark <WORK>/unreal-encrypted --command "node integrations/unreal/scan-unreal.mjs <WORK>/unreal-encrypted/encrypted-control.utoc --json <WORK>/bench-report.json --fail-on none" --runs 10 --json benchmark-encrypted-control.json
node integrations/unreal/scan-unreal.mjs <WORK>/unreal-corrupt/corrupt.utoc --json adapter-corrupt-control.json --fail-on high
nrea benchmark <WORK>/unreal-corrupt --command "node integrations/unreal/scan-unreal.mjs <WORK>/unreal-corrupt/corrupt.utoc --json <WORK>/bench-report.json --fail-on none" --runs 10 --json benchmark-corrupt-control.json

# tauri-v2
node --test fixtures/tauri-demo/test-fixture.mjs
node integrations/tauri/scan-tauri.mjs <WORK>/tauri-insecure --json adapter-insecure.json --fail-on high
nrea benchmark <WORK>/tauri-insecure --command "node integrations/tauri/scan-tauri.mjs <WORK>/tauri-insecure --json <WORK>/bench-report.json --fail-on none" --runs 10 --json benchmark-insecure.json
node integrations/tauri/scan-tauri.mjs <WORK>/tauri-hardened --json adapter-hardened.json --fail-on high
nrea benchmark <WORK>/tauri-hardened --command "node integrations/tauri/scan-tauri.mjs <WORK>/tauri-hardened --json <WORK>/bench-report.json --fail-on none" --runs 10 --json benchmark-hardened.json

# unity-il2cpp
node --test fixtures/unity-demo/il2cpp/test-fixture.mjs  # run in temp copy with LF-normalized text fixtures and integrations/unity
node integrations/unity/scan-il2cpp.mjs <WORK>/unity-il2cpp-clean --json adapter-clean.json --fail-on high
nrea benchmark <WORK>/unity-il2cpp-clean --command "node integrations/unity/scan-il2cpp.mjs <WORK>/unity-il2cpp-clean --json <WORK>/bench-report.json --fail-on none" --runs 10 --json benchmark-clean.json
node integrations/unity/scan-il2cpp.mjs <WORK>/unity-il2cpp-leaky --json adapter-leaky.json --fail-on high
nrea benchmark <WORK>/unity-il2cpp-leaky --command "node integrations/unity/scan-il2cpp.mjs <WORK>/unity-il2cpp-leaky --json <WORK>/bench-report.json --fail-on none" --runs 10 --json benchmark-leaky.json
node fixtures/unity-demo/il2cpp/build-fixtures.mjs --emit-case corrupt-magic <WORK>/unity-il2cpp-corrupt/corrupt-magic.dat
node integrations/unity/scan-il2cpp.mjs <WORK>/unity-il2cpp-corrupt/corrupt-magic.dat --json adapter-corrupt-control.json --fail-on high
nrea benchmark <WORK>/unity-il2cpp-corrupt --command "node integrations/unity/scan-il2cpp.mjs <WORK>/unity-il2cpp-corrupt/corrupt-magic.dat --json <WORK>/bench-report.json --fail-on none" --runs 10 --json benchmark-corrupt-control.json

# unity-assetbundle
node --test fixtures/unity-demo/assetbundles/test-fixture.mjs  # run in temp copy with LF-normalized .mjs files (bundles byte-exact)
node integrations/unity/scan-unityfs.mjs <WORK>/unity-assetbundle-fixture --json adapter-fixture-release.json --fail-on high
nrea benchmark <WORK>/unity-assetbundle-fixture --command "node integrations/unity/scan-unityfs.mjs <WORK>/unity-assetbundle-fixture --json <WORK>/bench-report.json --fail-on none" --runs 10 --json benchmark-fixture-release.json
node integrations/unity/scan-unityfs.mjs <WORK>/unity-assetbundle-single-uncompressed/pricing-uncompressed.bundle --json adapter-single-uncompressed.json --fail-on high
nrea benchmark <WORK>/unity-assetbundle-single-uncompressed --command "node integrations/unity/scan-unityfs.mjs <WORK>/unity-assetbundle-single-uncompressed/pricing-uncompressed.bundle --json <WORK>/bench-report.json --fail-on none" --runs 10 --json benchmark-single-uncompressed.json
node integrations/unity/scan-unityfs.mjs <WORK>/unity-assetbundle-single-lz4-placeholder/lz4-compressed-info.bundle --json adapter-single-lz4-placeholder.json --fail-on high
nrea benchmark <WORK>/unity-assetbundle-single-lz4-placeholder --command "node integrations/unity/scan-unityfs.mjs <WORK>/unity-assetbundle-single-lz4-placeholder/lz4-compressed-info.bundle --json <WORK>/bench-report.json --fail-on none" --runs 10 --json benchmark-single-lz4-placeholder.json

# web-shield
node fixtures/web-demo/fixture-self-test.mjs  # run in temp copy with LF-normalized text fixtures
node integrations/web/scan-web.mjs <WORK>/web-release-fixture --json adapter-fixture-release.json --fail-on high
nrea benchmark <WORK>/web-release-fixture --command "node integrations/web/scan-web.mjs <WORK>/web-release-fixture --json <WORK>/bench-report.json --fail-on none" --runs 10 --json benchmark-fixture-release.json
node <WORK>/make-controls.mjs web-clean fixtures/web-demo/build-fixture.mjs <WORK>/web-release-clean
node integrations/web/scan-web.mjs <WORK>/web-release-clean --json adapter-clean-control.json --fail-on high
nrea benchmark <WORK>/web-release-clean --command "node integrations/web/scan-web.mjs <WORK>/web-release-clean --json <WORK>/bench-report.json --fail-on none" --runs 10 --json benchmark-clean-control.json
node integrations/web/scan-web.mjs <WORK>/web-release-single/app.3f9a2c7b.js --json adapter-single-bundle.json --fail-on high
nrea benchmark <WORK>/web-release-single --command "node integrations/web/scan-web.mjs <WORK>/web-release-single/app.3f9a2c7b.js --json <WORK>/bench-report.json --fail-on none" --runs 10 --json benchmark-single-bundle.json

# secure-architecture
node fixtures/architecture-demo/fixture-self-test.mjs  # run in temp copy with LF-normalized text fixtures
node integrations/architecture/scan-architecture.mjs <WORK>/architecture-insecure --json adapter-insecure.json --fail-on high
nrea benchmark <WORK>/architecture-insecure --command "node integrations/architecture/scan-architecture.mjs <WORK>/architecture-insecure --json <WORK>/bench-report.json --fail-on none" --runs 10 --json benchmark-insecure.json
node integrations/architecture/scan-architecture.mjs <WORK>/architecture-secure --json adapter-secure.json --fail-on high
nrea benchmark <WORK>/architecture-secure --command "node integrations/architecture/scan-architecture.mjs <WORK>/architecture-secure --json <WORK>/bench-report.json --fail-on none" --runs 10 --json benchmark-secure.json

# asset-vault
nrea assets keygen --out <WORK>/asset-vault/keys/old.key
nrea assets keygen --out <WORK>/asset-vault/keys/new.key
nrea assets encrypt <WORK>/asset-vault/asset.dat --output <WORK>/asset-vault/encrypt-runs/enc-N.enc --key-file <WORK>/asset-vault/keys/old.key --aad assets/asset.dat:v1 --json <WORK>/asset-vault/encrypt-runs/enc-N.json
nrea assets decrypt <WORK>/asset-vault/encrypt-runs/enc-0.enc --output <WORK>/asset-vault/decrypt-keyfile-runs/dec-N.dat --key-file <WORK>/asset-vault/keys/old.key --aad assets/asset.dat:v1 --json <WORK>/asset-vault/decrypt-keyfile-runs/dec-N.json
nrea assets decrypt <WORK>/asset-vault/encrypt-runs/enc-0.enc --output <WORK>/asset-vault/decrypt-keyring-runs/dec-N.dat --keyring <WORK>/asset-vault/keys/keyring --aad assets/asset.dat:v1 --json <WORK>/asset-vault/decrypt-keyring-runs/dec-N.json
nrea assets rotate <WORK>/asset-vault/encrypt-runs/enc-0.enc --output <WORK>/asset-vault/rotate-runs/rot-N.enc --old-key-file <WORK>/asset-vault/keys/old.key --new-key-file <WORK>/asset-vault/keys/new.key --aad assets/asset.dat:v1 --json <WORK>/asset-vault/rotate-runs/rot-N.json
nrea assets decrypt <WORK>/asset-vault/rotate-runs/rot-0.enc --output <WORK>/asset-vault/decrypt-rotated-runs/dec-N.dat --key-file <WORK>/asset-vault/keys/new.key --aad assets/asset.dat:v1 --json <WORK>/asset-vault/decrypt-rotated-runs/dec-N.json

# ai-statistics
python scripts/summarize-ai-runs.py --input benchmarks/raw/js-protect-demo-large --json <WORK>/ai-summary-N.json --markdown <WORK>/ai-summary-N.md
```

For each `fixture-protection` variant, `nrea scan <artifact> --json scan-<variant>.json`
is also run (exit codes `0`/`1` are accepted because scan returns a policy gate exit code
`1` when findings at/above `high` exist). `nrea verify` is run for `protected` and
`hardened` variants (manifest present) and must return `ok: true`. `nrea compare` is run
for every non-reference variant against the reference artifact. `nrea benchmark` is run
with `--command ... --runs <Runs>` for every variant with a runnable entry point; for the
`python` protected variant no command is passed because `nrea protect` removes `app.py`
as a `.py` source exposure, so functional/runtime/memory are honestly `NOT MEASURED`
(while scan/verify/compare still run).

For adapter scenarios, `adapter-<variant>.json` is the adapter report written with
`--fail-on high` (gate exit code and findings are asserted), while the timed benchmark
command uses `--fail-on none` so functional runs exit `0`; the report written during the
benchmark is also parsed and checked against the expected findings. Adapter reports use
the `adapter-*.json` prefix (not `scan-*.json`) so they are not validated against the
core NREA scan report schema by `scripts/validate-schemas.py`. For `asset-vault` and
`ai-statistics`, `nrea benchmark` is not used; timings come from per-subprocess
`Stopwatch` wall-clock measurements and memory is explicitly `NOT MEASURED`.

## Raw evidence paths

All generated evidence is under `benchmarks/raw/regression-benchmarks/`:

```text
benchmarks/raw/regression-benchmarks/
  summary.json                         # machine-readable suite summary (schema 1.1, additive)
  js-small/
    commands.txt
    functional-<variant>.txt           # standalone self-test stdout/stderr (or NOT MEASURED note)
    scan-<variant>.json                # nrea scan report (findings before/after)
    benchmark-<variant>.json           # nrea benchmark report (runs, ms, memory, bytes)
    protect.json                       # nrea protect report (protected variant)
    harden-<variant>.json              # nrea harden report (terser/obfuscated)
    verify-<variant>.json              # nrea verify report (protected/hardened)
    compare-<variant>.json             # nrea compare report vs reference
  js-large/ ...                        # same layout (baseline/protected/terser)
  wasm/ ...                            # js-baseline/wasm/wasm-protected
  dotnet/ ...                          # baseline/protected/hardened-singlefile
  native-audit/ ...                    # baseline-win/protected-baseline-win/stripped-win
  python/
    build-python.txt                   # deterministic fixture build output
    ...                                # baseline/protected raw files
  electron-fuses/
    commands.txt
    fixture-test.txt                   # fixture node:test output (7/7)
    adapter-<variant>.json             # adapter gate report (--fail-on high; not core scan schema)
    adapter-output-<variant>.txt       # scrubbed adapter stdout/stderr
    benchmark-<variant>.json           # nrea benchmark report (--fail-on none command)
    functional-<variant>.txt           # 6 functional check details + run summary
  android-dex/ ...                     # fixture-apk + stripped-control (same layout, fixture-test 8/8)
  unreal-iostore/ ...                  # fixture-unencrypted + encrypted/corrupt controls (fixture-test 7/7)
  tauri-v2/ ...                        # insecure + hardened (same layout, fixture-test 6/6)
  unity-il2cpp/ ...                    # clean + leaky + corrupt-control (same layout, fixture-test 5/5)
  unity-assetbundle/ ...               # fixture-release + single-uncompressed + single-lz4-placeholder (same layout, fixture-test 7/7)
  web-shield/ ...                      # fixture-release + clean-control + single-bundle (same layout, fixture-test 12/12)
  secure-architecture/ ...             # insecure + secure (same layout, fixture-test 9/9)
  summary.partial.json                 # partial -Scenario run summary only (not written by full runs)
  asset-vault/
    commands.txt
    asset-setup.json                   # asset size/SHA, public key_ids, setup checks, negative checks
    negative-checks.json               # 5 fail-closed checks (exit code + no output file)
    report-<variant>.json              # first-run CLI JSON report (public metadata only)
    functional-<variant>.txt           # operation check summary
    timings-<variant>.json             # raw per-run ms, min/median/max, check names
  ai-statistics/
    commands.txt
    functional-js-protect-demo-large.txt
    summary-js-protect-demo-large.json # scrubbed summarizer output (first run)
    summary-js-protect-demo-large.md   # scrubbed summarizer Markdown (first run)
    timings-js-protect-demo-large.json # raw per-run ms, hashes, CIs, checks
```

`summary.json` schema `1.1` is backward compatible and additive over `1.0`: it contains
`generated_utc`, `command`, `runs_per_variant`, `run_overrides` (`asset-vault`,
`ai-statistics`), `nrea_build`, `temp_cleanup`, `toolchains` (only toolchains actually
used, plus PowerShell/OS; includes adapter versions and asset/AI labels when used),
`totals`, `notes`, additive `partial_run` (`false` in `summary.json`, `true` in
`summary.partial.json`), and `scenarios[]`. Each scenario has `name`, `kind` (`fixture-protection`,
`adapter-scan`, `asset-crypto`, `ai-statistics`), `fixture`, `reference_variant`,
`status`, `skip_reason`, `expected_checks`, `findings_before_total`, `fixture_self_test`
(additive; adapter scenarios), `details` (additive; asset/AI summaries), `variants[]`,
`skipped_variants[]`, `failure_messages[]`, `notes[]`. Each variant has `role`,
`status`, `artifact_files`, `artifact_bytes`, `functional` (`measurement`,
`self_test_checks`, `expected_checks`, `runs`, `passed_runs`, `failed_runs`,
`raw_run_ms`, `min_ms`, `median_ms`, `max_ms`, plus additive `timing_method`),
`memory_peak_kb`, `memory_measurement`, `scan` (exit code, severity/rule counts, findings
total; additive `target_kind`, `adapter_tool`, `adapter_version`, `gate_fail_on` for
adapter scans), `verify`, `compare`, `protect`, `harden`, `timing_method` (additive),
`details` (additive; adapter checks/expected findings, asset operation metadata, AI
statistics/CI/hashes), `evidence`, `failures`. Existing fields are unchanged in meaning.

All `.json`/`.txt` raw files and the dashboard are scrubbed and checked for absolute
drive paths, repo/user/temp paths, and secret-like values; the check fails the run if
any remain. JSON files are re-parsed after scrubbing. For `asset-vault`, the raw key
hex values are also added to a forbidden-value list and asserted absent from every raw
file and the dashboard. The temp work directory is removed and verified
(`temp_cleanup: "ok"`).

## Measured results — 2026-12-16 (UTC)

Run: `powershell -ExecutionPolicy Bypass -File scripts/regression-benchmarks.ps1`
with default `-Runs 10` (no `-SkipBuild`); `schema_version: 1.1`; `generated_utc:
2026-12-16T21:09:13Z`; `nrea_build: built` (the script ran
`cargo build --release -p nrea-cli` into the existing `target/` in 17.64 s because Cargo
sources were newer than the existing binary, producing `nrea 0.8.0`);
`temp_cleanup: ok`; all 16 scenarios executed, 0 skipped, 0 failed; 44 variants, 43
variants with measured functional runs and 1 variant (`python/protected`) functionally
`NOT MEASURED`; 405/405 measured functional runs passed. Raw evidence:
`benchmarks/raw/regression-benchmarks/summary.json` and per-scenario files above.
Dashboard: `benchmarks/results/regression-benchmarks-dashboard.html`.

Toolchains used (recorded in `summary.json`): nrea 0.8.0 (built from this repository into
the existing `target/`), Node v24.14.1, Python 3.12.10, .NET 10.0.300, terser 5.51.4,
javascript-obfuscator 5.12.0, electron fuse adapter 0.1.0, Android APK adapter 0.2.0,
Unreal pak/IoStore adapter 0.2.0, Tauri v2 adapter 0.1.0, Unity IL2CPP adapter 0.1.0,
Unity AssetBundle adapter 0.1.0, Web Shield adapter 0.1.0, Secure Architecture adapter 0.1.0,
`summarize-ai-runs` schema 1.0, `nrea assets` streaming AES-256-GCM (keyring + rotate),
PowerShell 5.1.19041.6456, Windows 10.0.19045.

### Functional compatibility, timing, memory, size, and scan findings (MEASURED unless noted)

`min / median / max ms` are wall-clock per functional run from `nrea benchmark` for the
fixture-protection and adapter scenarios (10 runs per variant; the tool reports the
upper-middle element for even run counts; raw per-run arrays are in
`benchmark-<variant>.json`), and
from `Stopwatch` per CLI subprocess for `asset-vault` (5 runs per operation) and
`ai-statistics` (10 runs). Peak memory is the maximum working set sampled every 5 ms by
`nrea benchmark` during the functional runs (KiB); it is `NOT MEASURED` for
`asset-vault`, `ai-statistics`, and `python/protected`. Artifact bytes are from
`nrea benchmark` (excludes NREA metadata files) for benchmarked scenarios; for
`asset-vault` it is the operation output size (envelope bytes for encrypt/rotate,
plaintext bytes for decrypt/decrypt-rotated); for `ai-statistics` it is the first-run
JSON + Markdown output size. `Findings ref → variant` is the scan/adapter findings total
of the scenario reference variant vs this variant (`n/a` where scan findings are not
applicable).

| Scenario | Variant | Role | Functional checks | Runs passed | min / median / max ms | Peak mem KiB | Artifact bytes | Findings ref → variant | Verify |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| js-small | baseline | baseline | 11/11 | 10/10 | 54 / 57 / 70 | 50928 | 2670 | 2 → 2 | n/a |
| js-small | protected | protected | 11/11 | 10/10 | 55 / 68 / 76 | 50868 | 2670 | 2 → 1 | ok |
| js-small | terser | hardened | 11/11 | 10/10 | 50 / 60 / 68 | 50944 | 1480 | 2 → 1 | ok |
| js-small | obfuscated | hardened | 11/11 | 10/10 | 56 / 66 / 74 | 51680 | 8598 | 2 → 1 | ok |
| js-large | baseline | baseline | 23/23 | 10/10 | 69 / 75 / 84 | 51164 | 8630 | 3 → 3 | n/a |
| js-large | protected | protected | 23/23 | 10/10 | 67 / 75 / 84 | 51332 | 8630 | 3 → 2 | ok |
| js-large | terser | hardened | 23/23 | 10/10 | 58 / 67 / 82 | 50716 | 4029 | 3 → 2 | ok |
| wasm | js-baseline | comparison-baseline | 19/19 | 10/10 | 51 / 64 / 67 | 51112 | 2499 | 2 → 2 | n/a |
| wasm | wasm | baseline | 19/19 | 10/10 | 58 / 65 / 81 | 50756 | 3104 | 2 → 2 | n/a |
| wasm | wasm-protected | protected | 19/19 | 10/10 | 63 / 72 / 80 | 50700 | 3104 | 2 → 1 | ok |
| dotnet | baseline | baseline | 24/24 | 10/10 | 52 / 54 / 112 | 16756 | 190204 | 9 → 9 | n/a |
| dotnet | protected | protected | 24/24 | 10/10 | 45 / 55 / 57 | 16748 | 175462 | 9 → 2 | ok |
| dotnet | hardened-singlefile | hardened-fixture | 24/24 | 10/10 | 49 / 55 / 77 | 16792 | 178201 | 9 → 7 | n/a |
| native-audit | baseline-win | baseline | 5/5 | 10/10 | 17 / 27 / 42 | 2820 | 495104 | 2 → 2 | n/a |
| native-audit | protected-baseline-win | protected | 5/5 | 10/10 | 24 / 33 / 43 | 3208 | 495104 | 2 → 1 | ok |
| native-audit | stripped-win | hardened-fixture | 5/5 | 10/10 | 23 / 26 / 41 | 3100 | 140800 | 2 → 1 | n/a |
| python | baseline | baseline | 10/10 | 10/10 | 63 / 69 / 80 | 10648 | 7676 | 9 → 9 | n/a |
| python | protected | protected | NOT MEASURED | NOT MEASURED | NOT MEASURED | NOT MEASURED | 3573 | 9 → 0 | ok |
| electron-fuses | default-insecure | baseline | 6/6 | 10/10 | 76 / 81 / 95 | 54276 | 330 | 8 → 8 | n/a |
| electron-fuses | hardened | hardened-fixture | 6/6 | 10/10 | 68 / 78 / 84 | 53768 | 322 | 8 → 0 | n/a |
| android-dex | fixture-apk | baseline | 6/6 | 10/10 | 83 / 102 / 111 | 56424 | 5830 | 19 → 19 | n/a |
| android-dex | stripped-control | clean-control | 6/6 | 10/10 | 75 / 78 / 81 | 55172 | 823 | 19 → 0 | n/a |
| unreal-iostore | fixture-unencrypted | baseline | 6/6 | 10/10 | 71 / 76 / 78 | 53736 | 636 | 1 → 1 | n/a |
| unreal-iostore | encrypted-control | encrypted-control | 6/6 | 10/10 | 74 / 77 / 93 | 54004 | 636 | 1 → 1 | n/a |
| unreal-iostore | corrupt-control | corrupt-control | 6/6 | 10/10 | 74 / 78 / 88 | 54084 | 32 | 1 → 1 | n/a |
| tauri-v2 | insecure | baseline | 6/6 | 10/10 | 85 / 90 / 324 | 54000 | 5988 | 35 → 35 | n/a |
| tauri-v2 | hardened | hardened-fixture | 6/6 | 10/10 | 78 / 82 / 111 | 53404 | 2614 | 35 → 0 | n/a |
| unity-il2cpp | clean | baseline | 6/6 | 10/10 | 75 / 85 / 88 | 55616 | 1089 | 3 → 3 | n/a |
| unity-il2cpp | leaky | exposure-fixture | 6/6 | 10/10 | 84 / 88 / 90 | 55596 | 1580 | 3 → 5 | n/a |
| unity-il2cpp | corrupt-control | corrupt-control | 6/6 | 10/10 | 64 / 76 / 92 | 53708 | 672 | 3 → 1 | n/a |
| unity-assetbundle | fixture-release | baseline | 6/6 | 10/10 | 84 / 86 / 92 | 55492 | 18506 | 7 → 7 | n/a |
| unity-assetbundle | single-uncompressed | single-bundle | 6/6 | 10/10 | 73 / 74 / 135 | 53800 | 373 | 7 → 1 | n/a |
| unity-assetbundle | single-lz4-placeholder | single-bundle | 6/6 | 10/10 | 75 / 76 / 83 | 53684 | 214 | 7 → 1 | n/a |
| web-shield | fixture-release | baseline | 6/6 | 10/10 | 82 / 88 / 90 | 55420 | 4135 | 21 → 21 | n/a |
| web-shield | clean-control | clean-control | 6/6 | 10/10 | 78 / 88 / 90 | 54360 | 707 | 21 → 0 | n/a |
| web-shield | single-bundle | single-bundle | 6/6 | 10/10 | 76 / 80 / 91 | 54360 | 751 | 21 → 4 | n/a |
| secure-architecture | insecure | baseline | 6/6 | 10/10 | 86 / 91 / 109 | 55220 | 2696 | 4 → 4 | n/a |
| secure-architecture | secure | secure-fixture | 6/6 | 10/10 | 81 / 84 / 87 | 54424 | 2148 | 4 → 1 | n/a |
| asset-vault | encrypt | baseline | 5/5 | 5/5 | 30 / 33 / 34 | NOT MEASURED | 3146298 | n/a | n/a |
| asset-vault | decrypt-keyfile | operation | 5/5 | 5/5 | 30 / 31 / 35 | NOT MEASURED | 3145851 | n/a | n/a |
| asset-vault | decrypt-keyring | operation | 5/5 | 5/5 | 30 / 32 / 36 | NOT MEASURED | 3145851 | n/a | n/a |
| asset-vault | rotate | operation | 5/5 | 5/5 | 35 / 35 / 40 | NOT MEASURED | 3146298 | n/a | n/a |
| asset-vault | decrypt-rotated | operation | 5/5 | 5/5 | 31 / 35 / 46 | NOT MEASURED | 3145851 | n/a | n/a |
| ai-statistics | js-protect-demo-large | baseline | 9/9 | 10/10 | 229 / 238 / 271 | NOT MEASURED | 201896 | n/a | n/a |

Notes on individual rows:

- `python/protected`: `nrea protect` removed 7 files including `app.py` (source
  exposure), so the staged tree has no runnable entry point; `functional-protected.txt`
  records the `NOT MEASURED` reason, `nrea benchmark` ran without `--command`, and
  `memory_measurement` is `NOT MEASURED`. Scan findings dropped 9 → 0, verify ok,
  compare resolved 8 findings with 0 remaining.
- `dotnet/protected`: `nrea protect` exited with policy-gate code `1` because 2
  high findings (`NREA-NATIVE-002` in the compiled binary) remain by design; verify
  succeeded (`ok: true`), 6 findings were resolved, 2 remain.
- `native-audit/protected-baseline-win`: `nrea protect` exited with policy-gate code
  `1` because 1 high native finding remains; verify succeeded; protected baseline scan
  still reports `NREA-NATIVE-002` (protect stages binaries byte-identically). The
  fixture-stripped binary reports only `NREA-INT-001` (low) and has 0 high findings.
- `electron-fuses`: the fixture self-test passed 7/7 in the LF-normalized temp copy;
  both adapter variants passed all 6 checks (gate exit, gate findings total, gate rule
  counts, benchmark runs, benchmark report findings total/rules). Gate exits at
  `--fail-on high`: default-insecure `1`, hardened `0`; findings totals `8` vs `0`.
- `android-dex`: fixture self-test passed 8/8; fixture APK gate exit `1` with 19
  findings (including the low advisory `NREA-DEX-005` Kotlin metadata marker in
  `classes.dex`); stripped control gate exit `0` with 0 findings; both variants passed
  6/6 checks. Staged under `<WORK>/android-fixture/input/` so the `nrea-` filename
  prefix is not treated as NREA root metadata by `nrea benchmark` (artifact bytes
  measured 5830).
- `unreal-iostore`: fixture self-test passed 7/7; unencrypted fixture and encrypted
  control gate exit `0` (medium/info finding only), corrupt control gate exit `1` with
  high fail-closed `NREA-IOSTORE-003`; all variants passed 6/6 checks.
- `tauri-v2`: fixture self-test passed 6/6; insecure tree gate exit `1` with 35
  findings (1 critical, 16 high, 8 medium, 6 low, 4 info); hardened tree gate exit `0`
  with 0 findings; both variants passed 6/6 checks (gate + benchmark report totals and
  exact rule counts).
- `unity-il2cpp`: fixture self-test passed 5/5 in the LF-normalized temp copy; clean
  tree gate exit `0` with 3 findings, leaky tree gate exit `1` with 5 findings, and the
  temp-generated corrupt-magic control gate exit `1` with 1 high fail-closed
  `NREA-IL2CPP-004` finding; all three variants passed 6/6 checks.
- `unity-assetbundle`: fixture self-test passed 7/7 in the temp copy with LF-normalized
  `.mjs` files and byte-exact `.bundle` binaries; the staged 6-bundle fixture directory
  (8 files / 18,506 bytes including the fixture builder/test files; the adapter scans
  only `.bundle` files) gate exit `0` with 7 findings (0 high, 3 medium, 4 info:
  `NREA-UNITYFS-001`:2, `NREA-UNITYFS-002`:4, `NREA-UNITYFS-004`:1); the single
  `pricing-uncompressed.bundle` (1 file / 373 bytes) gate exit `0` with 1 medium
  `NREA-UNITYFS-001`; the single `lz4-compressed-info.bundle` placeholder (1 file / 214
  bytes) gate exit `0` with 1 info `NREA-UNITYFS-002` (partial/uninspected); all three
  variants passed 6/6 checks.
- `web-shield`: fixture self-test passed 12/12 in the LF-normalized temp copy; fixture
  release (`13` files, `4135` bytes) gate exit `1` with 21 findings (5 high, 7 medium,
  6 low, 3 info), temp-generated clean control (`2` files, `707` bytes) gate exit `0`
  with 0 findings, and fixture minified single bundle (`1` file, `751` bytes) gate exit
  `0` with 4 findings (1 medium, 2 low, 1 info); all three variants passed 6/6 checks.
- `secure-architecture`: fixture self-test passed 9/9 in the LF-normalized temp copy;
  insecure tree (`4` files, `2696` bytes) gate exit `1` with 4 high findings
  (`NREA-ARCHA-001..004`), secure tree (`2` files, `2148` bytes) gate exit `0` with 1
  info finding (`NREA-ARCHA-006`); both variants passed 6/6 checks.
- `asset-vault`: setup 4/4 checks and all 5 negative fail-closed checks passed; every
  operation variant passed 5/5 checks with byte-identical decrypted SHA-256
  `c1dfec107e18567f102212e5cecae4a1675353d55bee9b9cedbc5025e9700162` (3,145,851 bytes,
  4 chunks, 3,146,298-byte envelope). See the dedicated table below.
- `ai-statistics`: 9/9 expected-value/determinism checks passed; JSON/Markdown hashes
  identical across all 10 runs. See the dedicated table below.

### Adapter scan details (MEASURED)

All adapter scenarios use `--fail-on high` for the gate check and assert the same 6
functional checks per variant: gate exit, gate findings total, gate findings by rule,
benchmark runs passed, benchmark report findings total, benchmark report findings by
rule. Findings counts and gate exits are deterministic on these synthetic fixtures.

| Scenario | Variant | Adapter (version) | Target kind | Gate exit (expected/actual) | Findings total (expected/actual) | Findings by rule | Fixture self-test |
| --- | --- | --- | --- | --- | --- | --- | --- |
| electron-fuses | default-insecure | nrea-electron-fuse-adapter 0.1.0 | binary | 1 / 1 | 8 / 8 | `NREA-EFUSE-001..008` each 1 | 7/7 pass |
| electron-fuses | hardened | nrea-electron-fuse-adapter 0.1.0 | binary | 0 / 0 | 0 / 0 | none | 7/7 pass |
| android-dex | fixture-apk | nrea-android-apk-adapter 0.2.0 | apk-archive | 1 / 1 | 19 / 19 | `NREA-APK-017`:1, `NREA-APK-008`:1, `NREA-APK-013`:1, `NREA-APK-014`:1, `NREA-APK-015`:1, `NREA-APK-005`:1, `NREA-APK-010`:3, `NREA-APK-004`:1, `NREA-APK-007`:1, `NREA-APK-006`:1, `NREA-APK-001`:1, `NREA-APK-002`:1, `NREA-DEX-001`:1, `NREA-DEX-002`:1, `NREA-DEX-003`:1, `NREA-DEX-005`:1 (low advisory), `NREA-APK-003`:1 | 8/8 pass |
| android-dex | stripped-control | nrea-android-apk-adapter 0.2.0 | apk-archive | 0 / 0 | 0 / 0 | none | 8/8 pass |
| unreal-iostore | fixture-unencrypted | nrea-unreal-pak-adapter 0.2.0 | iostore-container | 0 / 0 | 1 / 1 | `NREA-IOSTORE-001`:1 (medium) | 7/7 pass |
| unreal-iostore | encrypted-control | nrea-unreal-pak-adapter 0.2.0 | iostore-container | 0 / 0 | 1 / 1 | `NREA-IOSTORE-002`:1 (info) | 7/7 pass |
| unreal-iostore | corrupt-control | nrea-unreal-pak-adapter 0.2.0 | iostore-container | 1 / 1 | 1 / 1 | `NREA-IOSTORE-003`:1 (high, fail-closed) | 7/7 pass |
| tauri-v2 | insecure | nrea-tauri-adapter 0.1.0 | tauri-project | 1 / 1 | 35 / 35 | `NREA-TAURI-001`:1, `NREA-TAURI-002`:1, `NREA-TAURI-006`:1, `NREA-TAURI-007`:1, `NREA-TAURI-008`:1, `NREA-TAURI-009`:1, `NREA-TAURI-010`:1, `NREA-TAURI-011`:1, `NREA-TAURI-012`:1, `NREA-TAURI-013`:1, `NREA-TAURI-014`:1, `NREA-TAURI-015`:1, `NREA-TAURI-030`:1, `NREA-TAURI-031`:1, `NREA-TAURI-032`:1, `NREA-TAURI-033`:1, `NREA-TAURI-034`:1, `NREA-TAURI-035`:1, `NREA-TAURI-040`:1, `NREA-TAURI-041`:1, `NREA-TAURI-042`:2, `NREA-TAURI-043`:2, `NREA-TAURI-044`:1, `NREA-TAURI-045`:2, `NREA-TAURI-046`:1, `NREA-TAURI-047`:1, `NREA-TAURI-049`:1, `NREA-TAURI-050`:1, `NREA-TAURI-060`:4 | 6/6 pass |
| tauri-v2 | hardened | nrea-tauri-adapter 0.1.0 | tauri-project | 0 / 0 | 0 / 0 | none | 6/6 pass |
| unity-il2cpp | clean | nrea-unity-il2cpp-adapter 0.1.0 | release-directory | 0 / 0 | 3 / 3 | `NREA-IL2CPP-001`:1, `NREA-IL2CPP-002`:1, `NREA-IL2CPP-003`:1 | 5/5 pass |
| unity-il2cpp | leaky | nrea-unity-il2cpp-adapter 0.1.0 | release-directory | 1 / 1 | 5 / 5 | `NREA-IL2CPP-001`:1, `NREA-IL2CPP-002`:1, `NREA-IL2CPP-003`:1, `NREA-IL2CPP-005`:1, `NREA-IL2CPP-006`:1 | 5/5 pass |
| unity-il2cpp | corrupt-control | nrea-unity-il2cpp-adapter 0.1.0 | metadata-file | 1 / 1 | 1 / 1 | `NREA-IL2CPP-004`:1 (high, fail-closed) | 5/5 pass |
| unity-assetbundle | fixture-release | nrea-unity-assetbundle-adapter 0.1.0 | assetbundle-directory | 0 / 0 | 7 / 7 | `NREA-UNITYFS-001`:2, `NREA-UNITYFS-002`:4, `NREA-UNITYFS-004`:1 | 7/7 pass |
| unity-assetbundle | single-uncompressed | nrea-unity-assetbundle-adapter 0.1.0 | assetbundle-file | 0 / 0 | 1 / 1 | `NREA-UNITYFS-001`:1 (medium) | 7/7 pass |
| unity-assetbundle | single-lz4-placeholder | nrea-unity-assetbundle-adapter 0.1.0 | assetbundle-file | 0 / 0 | 1 / 1 | `NREA-UNITYFS-002`:1 (info, partial/uninspected placeholder not real LZ4) | 7/7 pass |
| web-shield | fixture-release | nrea-web-release-adapter 0.1.0 | release-directory | 1 / 1 | 21 / 21 | `NREA-WEB-001`:1, `NREA-WEB-002`:2, `NREA-WEB-003`:2, `NREA-WEB-004`:3, `NREA-WEB-005`:1, `NREA-WEB-006`:1, `NREA-WEB-007`:1, `NREA-WEB-008`:1, `NREA-WEB-009`:1, `NREA-WEB-010`:1, `NREA-WEB-011`:1, `NREA-WEB-012`:1, `NREA-WEB-013`:1, `NREA-WEB-014`:1, `NREA-WEB-015`:1, `NREA-WEB-ARCH-001`:2 | 12/12 pass |
| web-shield | clean-control | nrea-web-release-adapter 0.1.0 | release-directory | 0 / 0 | 0 / 0 | none | 12/12 pass |
| web-shield | single-bundle | nrea-web-release-adapter 0.1.0 | js-bundle | 0 / 0 | 4 / 4 | `NREA-WEB-002`:1 (medium), `NREA-WEB-012`:1 (info), `NREA-WEB-013`:1 (low), `NREA-WEB-ARCH-001`:1 (low) | 12/12 pass |
| secure-architecture | insecure | nrea-architecture-adapter 0.1.0 | source-directory | 1 / 1 | 4 / 4 | `NREA-ARCHA-001`:1, `NREA-ARCHA-002`:1, `NREA-ARCHA-003`:1, `NREA-ARCHA-004`:1 | 9/9 pass |
| secure-architecture | secure | nrea-architecture-adapter 0.1.0 | source-directory | 0 / 0 | 1 / 1 | `NREA-ARCHA-006`:1 (info, positive architecture signal) | 9/9 pass |

Adapter timing is dominated by Node.js process startup on these tiny synthetic files
(~64–135 ms per run in this run, with a 324 ms max outlier for `tauri-v2/insecure` and a
135 ms max for `unity-assetbundle/single-uncompressed`; timings varied with machine load).
The Android fixture APK contains a debug `classes.dex` (4 `NREA-DEX-*` findings,
including the low advisory `NREA-DEX-005` Kotlin metadata marker) and a stripped
`classes2.dex`; the clean control is generated in temp and is not a committed fixture.
The Tauri v2 fixtures are synthetic source/release trees (insecure vs hardened
config/capabilities/exposures), and the Unity IL2CPP fixtures are synthetic metadata
and text-placeholder trees (clean v29, leaky v31, plus a temp-generated corrupt-magic
metadata file). The Unity AssetBundle fixtures are 6 deterministic synthetic UnityFS
bundles (`pricing-uncompressed`, `catalog-atend-v8`, `lz4-compressed-info`,
`lzma-compressed-info`, `encrypted-flag`, `lz4-ratio-suspicious`); the LZ4/LZMA
placeholders are not real compressed streams. The adapter does bounded metadata parsing
only, including pure-JS LZ4/LZ4HC blocks-info decompression in memory; data blocks are
never read, decompressed or decrypted, and fixtures are never rewritten. The Web Shield
fixture is the synthetic 13-file release tree (including the gitignored generated `.env`
placeholder); its clean control is generated in temp and its single-bundle variant scans
the fixture minified bundle alone. The Secure Architecture fixtures are synthetic
insecure/secure JavaScript source trees (insecure client
pricing/licensing/feature-gating/placeholder-secret files vs a thin client plus server
authority file). The adapters are experimental and were not run against real Electron,
Android, Unreal, Tauri, Unity (IL2CPP or AssetBundle), Web or multi-language application
binaries/builds/codebases in this suite.

### Asset Vault details (MEASURED)

Setup: deterministic synthetic asset `asset.dat` of 3,145,851 bytes (3 MiB + 123 bytes,
4 streaming chunks: 1 MiB + 1 MiB + 1 MiB + 123 bytes), SHA-256
`c1dfec107e18567f102212e5cecae4a1675353d55bee9b9cedbc5025e9700162`, AAD
`assets/asset.dat:v1`, envelope 3,146,298 bytes (plaintext + 447 bytes overhead: magic/
header + 4 × 28-byte chunk nonce/tag records). Two throwaway keys generated in temp:
old `key_id` `30f295a90b23ef44`, new `key_id` `147f804b8f563a08` (key IDs differ; key ID
derivation check passed; keyring directory has 2 entries). Key material and key paths
never appear in raw evidence; only public `key_id` values, sizes and SHA-256 digests.

| Variant / operation | Runs | min / median / max ms | Checks | Key ID / source | Envelope bytes | Chunks | Decrypted SHA-256 identical |
| --- | --- | --- | --- | --- | --- | --- | --- |
| encrypt | 5/5 | 30 / 33 / 34 | 5/5 | old `30f295a90b23ef44` (key-file) | 3146298 | 4 | n/a (ciphertext; report plaintext hash matches) |
| decrypt-keyfile | 5/5 | 30 / 31 / 35 | 5/5 | old `30f295a90b23ef44` (key-file) | 3146298 | 4 | yes (3,145,851 bytes) |
| decrypt-keyring | 5/5 | 30 / 32 / 36 | 5/5 | old `30f295a90b23ef44` (2-entry keyring) | 3146298 | 4 | yes (3,145,851 bytes) |
| rotate | 5/5 | 35 / 35 / 40 | 5/5 | old `30f295a90b23ef44` → new `147f804b8f563a08` | 3146298 | 4 | n/a (fresh stream; report plaintext hash matches) |
| decrypt-rotated | 5/5 | 31 / 35 / 46 | 5/5 | new `147f804b8f563a08` (key-file) | 3146298 | 4 | yes (3,145,851 bytes) |

Setup checks (4/4 passed): keygen exit codes `0/0`; `key_id` derivation
(`sha256(key)` first 8 bytes); distinct key IDs; asset size 3,145,851 bytes. Negative
fail-closed checks (5/5 passed, not timed; all exit `1` and leave no output file):
`wrong_key_decrypt` (key ID mismatch), `keyring_missing_key` (no key in keyring matches
stream header), `wrong_aad_decrypt` (AAD digest mismatch), `old_key_on_rotated` (key ID
mismatch), `tampered_ciphertext` (flipped final ciphertext byte; AES-256-GCM tag
verification failure on chunk 3). Raw evidence: `asset-setup.json`,
`negative-checks.json`, `report-<variant>.json`, `functional-<variant>.txt`,
`timings-<variant>.json`. Timings are wall-clock `Stopwatch` measurements around each
`nrea assets` subprocess (process startup included); peak memory is `NOT MEASURED`
(no `nrea benchmark --command` direct-child sampler is used).

### AI statistics details (MEASURED)

Input: existing local `benchmarks/raw/js-protect-demo-large` (30 JSON files inspected:
12 benchmark runs included, 18 non-benchmark JSON ignored, 0 skipped/malformed).

| Metric | Value |
| --- | --- |
| Timed summarizer runs | 10/10 exit `0`; min / median / max 229 / 238 / 271 ms (Stopwatch wall-clock, Python startup included) |
| Summarizer runs aggregated | 12 |
| Task attempts (total tasks) | 48; passed 27, failed 21; task success rate 0.5625 |
| Task-level 95% Clopper-Pearson two-sided CI | [0.411808, 0.705199] |
| Task-level 95% one-sided bounds | lower 0.433983, upper 0.684996 |
| Recorded function_io cases | 112 / 192 passed (80 failed); case success rate 0.583333 |
| Case-level 95% Clopper-Pearson two-sided CI | [0.510157, 0.653895] |
| Case-level 95% one-sided bounds | lower 0.521539, upper 0.643182 |
| Required independent trials for zero-success upper bound | 29 (10%), 59 (5%), 299 (1%) |
| Failure classes (from existing raw runs) | `none`:27, `budget_exhausted`:17, `timeout`:1, `wrong_answer`:3, `parse_error`:0, `provider_error`:0, `other`:0 |
| Deterministic JSON output SHA-256 (all 10 runs) | `6a5415033573ab6e67f96e826edb7efc80ccce18e360079611f9e2f29167dbd7` |
| Deterministic Markdown output SHA-256 (all 10 runs) | `96f2af918f33cca82c2e4e1ed06cdcf92422b56529689de637cfc25ef5638c87` |
| Output size (first run JSON + Markdown) | 201,896 bytes (194,562 + 7,334) |
| Functional checks | 9/9 passed (exit/outputs, deterministic hashes, runs/tasks/inputs, passed/failed, cases, task two-sided CI, task one-sided CI, case two-sided CI, required trials) |

No provider or network calls are made; the summarizer is read-only over existing raw
JSON. `reported_cost_usd` (`0.67963923`) in the summary is metadata parsed from those
existing raw files, not a new paid call. Memory is `NOT MEASURED` (Stopwatch timing only).
Raw evidence: `functional-js-protect-demo-large.txt`,
`summary-js-protect-demo-large.json`, `summary-js-protect-demo-large.md`,
`timings-js-protect-demo-large.json`.

### Protect / harden / compare metadata (MEASURED)

| Scenario | Variant | Transform | Files copied / removed | Findings before → after (transform) | Bytes before → after | Compare resolved / remaining |
| --- | --- | --- | --- | --- | --- | --- |
| js-small | protected | `nrea protect` (exit 0) | 3 / 0 | 2 → 1 | 2670 → 2670 (runtime) | 0 / 1 |
| js-small | terser | `nrea harden` js-terser 5.51.4 | 3 files | — | 2670 → 1480 | 0 / 1 |
| js-small | obfuscated | `nrea harden` js-obfuscator 5.12.0 | 3 files | — | 2670 → 8598 | 0 / 1 |
| js-large | protected | `nrea protect` (exit 0) | 3 / 0 | 3 → 2 | 8630 → 8630 | 0 / 2 |
| js-large | terser | `nrea harden` js-terser 5.51.4 | 3 files | — | 8630 → 4029 | 0 / 2 |
| wasm | wasm-protected | `nrea protect` (exit 0) | 4 / 0 | 2 → 1 | 3104 → 3104 | 0 / 1 |
| dotnet | protected | `nrea protect` (exit 1, gate) | 4 / 2 | 9 → 2 | 190204 → 175462 | 6 / 2 |
| dotnet | hardened-singlefile | fixture publish variant | — | — | 190204 → 178201 | 2 / 7 |
| native-audit | protected-baseline-win | `nrea protect` (exit 1, gate) | 1 / 0 | 2 → 1 | 495104 → 495104 | 0 / 1 |
| native-audit | stripped-win | fixture stripped binary | — | — | 495104 → 140800 | 1 / 1 |
| python | protected | `nrea protect` (exit 0) | 5 / 7 | 9 → 0 | 7676 → 3573 | 8 / 0 |

`nrea scan` totals include NREA metadata files in staged/protected outputs (e.g.
`nrea-manifest.json`), whereas `artifact_bytes` from `nrea benchmark` excludes them; that
is why e.g. `js-small/protected` scans 5 files while its benchmark artifact is 3 files /
2670 bytes.

## Honest interpretation

- **Functional checks are deterministic** on these fixtures: all 405 measured benchmark
  runs across 43 measured variants exited `0` and matched the expected check counts
  (11, 23, 19, 24, 5, 10, 6, 6, 6, 6, 6, 6, 6, 6, 5, 9 per scenario family); all
  protected/hardened variants with manifests verified `ok: true`; the eight adapter
  fixture self-tests passed 7/7, 8/8, 7/7, 6/6, 5/5, 7/7, 12/12 and 9/9; adapter gate
  exits, findings totals and rule counts matched expected values on both the gate and
  benchmark runs; asset-vault setup (4/4), negative fail-closed (5/5) and operation
  checks (5/5 each) passed; AI statistics expected counts/CIs (9/9) and deterministic
  output hashes passed. This is a regression signal on synthetic fixtures, not a proof
  for arbitrary software.
- **Timing is single-machine, shared-load noise.** This run rebuilt `nrea 0.8.0` from
  this repository into the existing `target/` (no `-SkipBuild`). It shows load outliers
  such as `tauri-v2/insecure` max 324 ms (median 90 ms), `unity-assetbundle/
  single-uncompressed` max 135 ms (median 74 ms), `dotnet/baseline` max 112 ms (median
  54 ms), and `ai-statistics` max 271 ms (median 238 ms). Overlapping ranges (e.g.
  `js-small` baseline 54–70 ms median 57 ms vs protected 55–76 ms median 68 ms;
  `js-large` baseline 69–84 ms median 75 ms vs protected 67–84 ms median 75 ms) show
  this is load noise, not a claimed speedup or penalty. **Do not claim a speedup or a
  penalty from these medians** without a quiet, repeated run and a stable signal.
- **Startup dominates.** These fixtures are tiny synthetic pricing/entitlement apps and
  tiny synthetic archive/binary fixtures; Node.js, Python, .NET, and CLI process
  startup dominates wall-clock time (tens of milliseconds), so code-transform or
  crypto-workload differences are mostly invisible in the medians. `nrea protect` copies
  runtime files byte-identically (except removed files and added metadata), so no
  runtime overhead is expected from protection alone.
- **Adapter scans are synthetic-fixture measurements.** Electron, Android, Unreal,
  Tauri v2, Unity IL2CPP, Unity AssetBundle, Web Shield and Secure Architecture adapters
  are experimental optional Node tools; the suite runs them on the first-party synthetic
  fixtures and temp-generated controls only. Findings/exit codes are deterministic and
  useful as regression assertions; timings include Node startup and are not a performance
  claim for real applications. The corrupt IoStore control proves fail-closed behavior
  on truncated/too-small headers, and the corrupt-magic IL2CPP control proves fail-closed
  behavior on a missing metadata magic, not general parser robustness. The Unity
  AssetBundle adapter does bounded metadata parsing only, including pure-JS LZ4/LZ4HC
  blocks-info decompression in memory; data blocks are never read, decompressed or
  decrypted and fixtures are never rewritten. Its LZ4/LZMA placeholder fixtures are
  synthetic header variants, not real compressed streams; the single LZ4 placeholder
  scan is partial/uninspected, not clean. Tauri/Unity/Web/Architecture findings are
  static heuristic metadata/config/text checks only; no real Tauri app, updater
  signature, Unity runtime, IL2CPP native binary, real Unity AssetBundle build,
  production web release/browser runtime or real multi-language application codebase is
  inspected in this suite. The Web Shield clean control and Secure Architecture secure
  tree prove zero/positive expected findings on the synthetic fixtures, not completeness
  on arbitrary code.
- **Memory is MEASURED with a sampling caveat** for `nrea benchmark` scenarios (direct
  child working set sampled every 5 ms; short spikes may be missed). It is **NOT
  MEASURED** for `python/protected` (no command), `asset-vault` (Stopwatch timing only)
  and `ai-statistics` (Stopwatch timing only); the summary/dashboard show
  `NOT MEASURED` rather than inventing a number. Memory differences between Node
  variants are single-sample observations on a small fixture, not a general overhead
  claim.
- **Asset-vault timings are wall-clock process timings.** Each measurement includes
  `nrea.exe` process startup plus encrypt/decrypt/rotate of a 3,145,851-byte, 4-chunk
  stream; memory is NOT MEASURED. The 5-run medians (31–35 ms in this run) are
  single-machine samples and should not be extrapolated to throughput claims.
  Byte-identical SHA-256 checks, chunk/envelope-size checks, key-ID derivation, keyring
  lookup, rotation key-ID change, and five fail-closed negative checks are the
  deterministic signals. Keys are
  throwaway temp keys; key custody and encryption-at-rest limits are documented in
  `docs/asset-protection.md`.
- **AI statistics timings are summarizer runtime only.** They measure reading 30 local
  JSON files, computing exact Clopper-Pearson intervals, and writing JSON/Markdown;
  there are no provider/network calls and no new LLM benchmark runs. The 95% intervals
  are descriptive exact binomial intervals on repeated task attempts; repeated runs of
  the same task/artifact are not independent representative samples (see
  `docs/statistical-methods.md`). Failure classes such as `budget_exhausted` and
  `timeout` are not evidence of semantic resistance.
- **Scan findings reflect what NREA detects**, not a guarantee that residual runtime
  material is safe or that removed files are unrecoverable. Residual findings on
  protected/hardened artifacts (e.g. `NREA-ARCH-001`, `NREA-NATIVE-002`,
  `NREA-INT-001`) are reported honestly.
- **No live LLM reconstruction benchmark** is part of this suite; `ai-statistics`
  only summarizes existing local raw files and does not measure analyst/LLM success
  rates. It makes no paid or network calls.

## Dashboard

`benchmarks/results/regression-benchmarks-dashboard.html` is produced by `nrea report`
using the representative executed `fixture-protection` scenario (`js-small` in this run):
baseline scan as `--input`, plus `--protect`, `--compare`, `--verify`, and `--benchmark`
from the protected variant. Because `nrea report` renders one scan/benchmark at a time,
the script appends a clearly marked `<!-- regression-benchmarks-summary:start -->`
section built from `summary.json` with the multi-scenario overview, variant
measurements (including `NOT MEASURED` labels and skip reasons), and an
**Adapter / cycle-8 / cycle-10 / cycle-13 scenario details** table (adapter gate exits/
findings/rules, asset-vault key IDs/SHA/envelope/chunk checks, AI statistics counts/CIs/
determinism hashes). If only non-`fixture-protection` scenarios are selected, the
script writes a minimal summary-only HTML shell and appends the same generated summary
section instead of calling `nrea report`. Partial `-Scenario` runs do not touch the
dashboard or `summary.json` at all (they write `summary.partial.json`). The dashboard is
scrubbed and hygiene-checked like the raw evidence (including forbidden key-material
values) and is not hand-edited.

## How to run and verify

1. Prerequisites: Rust/cargo for the release build (or `-SkipBuild` with an existing
   `target/release/nrea.exe` containing `nrea assets`); Node.js for JS/WASM and adapter
   scenarios; Python for the Python and AI-statistics scenarios; optional .NET
   SDK/runtime plus `fixtures/dotnet-demo/build.ps1` (and optionally
   `build-hardening.ps1`) for the dotnet scenario; optional `npm ci` in
   `tools/js-hardening` for Terser/obfuscator variants; optional
   `tools/electron-asar/node_modules/@electron/asar` for the Electron fixture
   self-test. The AI-statistics scenario needs the existing
   `benchmarks/raw/js-protect-demo-large` directory.
2. Run `powershell -NoProfile -ExecutionPolicy Bypass -File scripts/regression-benchmarks.ps1`
   (optionally `-Runs 5 -SkipBuild -Scenario js-small,wasm`, or the scenario lists above
   including `unity-assetbundle`). Partial `-Scenario` runs replace only the selected
   scenario raw directories and write `summary.partial.json`; `summary.json` and the
   dashboard are left unchanged.
3. Inspect the console table, `benchmarks/raw/regression-benchmarks/summary.json`, and
   `benchmarks/results/regression-benchmarks-dashboard.html`.
4. For a lower-noise timing comparison, close other workloads, run with a higher
   `-Runs` (up to 50 for benchmarked scenarios) and compare raw per-run arrays/medians
   from the saved JSON; keep the previous evidence if you need a before/after record
   (a full run replaces `benchmarks/raw/regression-benchmarks/` and the dashboard).

Exit codes: `0` all executed scenarios passed; `1` any functional/adapter/asset/AI/
verify/benchmark failure, failed hygiene, or temp-cleanup failure; `2` usage error.

### CI / verification integration suggestion

Keep this suite **opt-in** rather than part of the default fast gate: it needs optional
toolchains (Node/Python/.NET and `tools/js-hardening/node_modules`), builds a release
binary when stale, and its wall-clock/memory numbers are machine-load sensitive.
Suggested integration (not applied here; `scripts/verify-all.ps1` is owned separately):

- Add an opt-in switch or separate CI job (e.g. `verify-all.ps1 -RunRegressionBenchmarks`
  or a scheduled/manual workflow step) that runs with `-Runs 5` or `10`, uploads
  `benchmarks/raw/regression-benchmarks/` and
  `benchmarks/results/regression-benchmarks-dashboard.html`, and treats exit code `1`
  as a regression gate.
- In CI, install `tools/js-hardening` dependencies (`npm ci`) and build the .NET
  fixture (`fixtures/dotnet-demo/build.ps1`) beforehand if those variants are wanted;
  otherwise the suite records clean `SKIP` notes for missing optional toolchains and
  still checks the available scenarios.
- Do not compare wall-clock numbers across different runners as a pass/fail threshold;
  gate on functional checks, adapter gate exits/expected findings, asset-vault SHA/
  negative checks, AI expected values/determinism, verify/compare outcomes, scan
  finding changes, and `MEASURED`/`NOT MEASURED` presence, and keep timing/memory as
  reported evidence.

## Limitations

- Only the sixteen scenarios above are covered; other demo fixtures (Godot, Unity
  runtime builds, Java, iOS, generic-release, etc.) are out of scope for this
  suite (covered by their own E2E scripts).
- The Electron/Android/Unreal/Tauri/Unity-IL2CPP/Unity-AssetBundle/Web-Shield/
  Secure-Architecture adapter scenarios scan synthetic first-party fixtures and
  temp-generated controls only; they do not test real Electron binaries/apps, real
  Gradle/Android SDK APKs/AABs, real Unreal Engine pak/IoStore files, real Tauri
  builds/updaters/runtimes, real Unity IL2CPP builds/native binaries, real Unity
  AssetBundle builds, real production web bundles/browser runtimes, or real
  multi-language application codebases. The adapters are experimental. The
  `unity-assetbundle` scenario covers only the synthetic UnityFS AssetBundle fixture
  directory and two single-bundle targets, including LZ4/LZMA placeholders that are not
  real compressed streams; real Unity AssetBundle build evidence is recorded separately
  in `docs/unity-assetbundle-auditing.md` and is not part of this suite.
  `secure-architecture` here scans only the synthetic JavaScript insecure/secure fixture
  trees (the adapter's Python/Java/Kotlin/C#/Swift heuristics are covered by its own
  tests, not by this suite).
- `native-audit` benchmarks only the Windows PE self-test; ELF binaries through WSL
  and the synthetic parser-only PE are not benchmarked here.
- The .NET fixture artifacts are gitignored; a fresh checkout skips the `dotnet`
  scenario until `fixtures/dotnet-demo/build.ps1` is run. The suite does not build it
  automatically (avoids touching fixture directories or requiring NuGet/network).
- Timing is single-machine and load-sensitive; medians from 10 runs on tiny fixtures
  are dominated by runtime startup. Memory sampling is every 5 ms on the direct child
  process, so very short peaks may be missed; asset-vault and AI-statistics memory is
  not measured at all.
- Python protection removes `.py` source files including the fixture entry point; the
  protected tree is scanned/verified but its runtime/memory is `NOT MEASURED`.
- `asset-vault` covers one synthetic ~3 MiB asset, one AAD, two throwaway keys, a
  2-entry keyring, and one rotation path; it is not a throughput benchmark or a
  cryptographic audit, and it does not test key custody/HSM/revocation.
- `ai-statistics` summarizes existing local raw JSON only; it makes no live model
  calls, does not validate provider-reported costs, and its confidence intervals are
  descriptive (see `docs/statistical-methods.md` for the statistical standard and
  caveats).
- Scrub/assert checks cover drive/user/temp/repo paths, a small set of secret-like
  patterns/placeholders, and (for asset-vault) the raw throwaway key hex values; they
  are not a substitute for the repository secret scan.
- No paid LLM calls, network calls, anti-debug/anti-VM, or concealment behavior are
  involved. NREA is defensive only; no absolute protection is claimed.
