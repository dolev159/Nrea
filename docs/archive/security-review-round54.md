# Security review round 54 - post-v0.9.0 integration batch (PRs #36-#49)

Date: 2026-12-17 (UTC)
Reviewer: independent read-only subagent review of merged `main` at commit `c9c653a`.
State reviewed: `main` at `c9c653a` (changes after v0.9.0 tag `ffe178a` through PRs #36-#49:
signed desktop install, Unity build receipts, Rust Wasm runtime replay, config guidance,
archive contract, Java runtime replay, Android D8 replay, built-in Unreal `.pak` parser,
benchmark timeout and WASM placeholders).
Status: review only; no production code changes. The only file written is
`docs/security-review-round54.md`.

Working-tree note: concurrent uncommitted edits appeared while this review was running
(including `scripts/test_signed_desktop.py`, later `crates/nrea-scan/src/lib.rs`,
`crates/nrea-scan/src/scan.rs` and docs) plus untracked files (`crates/nrea-scan/src/unreal_iostore.rs`,
`scripts/detection_metrics.py`, new Addressables/detection fixtures and scripts). Those were not
reviewed or modified; all findings, line numbers and code claims below were checked against
committed `c9c653a` blobs.

## Scope

- `crates/nrea-scan/src/unreal.rs` and `crates/nrea-scan/src/scan.rs`: built-in Unreal `.pak`
  footer/index/FDI parser, SHA-1 checks, bounds, path findings, completeness and capability output.
- `crates/nrea-benchmark/src/bench.rs`, `crates/nrea-benchmark/src/lib.rs` and
  `crates/nrea-cli/src/main.rs`: `--timeout-secs` wiring and clamping; `scripts/large-build-benchmark.ps1`
  timeout and WASM placeholder changes.
- `crates/nrea-cli/src/config.rs` and `docs/config-examples.md`: config hints, type checks,
  schema-choice messages and example test.
- `scripts/install_signed.py`, `scripts/release_checks.py`, `scripts/native_checkout.py`,
  `scripts/test_signed_desktop.py`, `scripts/test_install_signed.py` and
  `.github/workflows/ci.yml`: Windows/macOS signed install, PE/Mach-O header checks, quarantine /
  Zone.Identifier checks, Windows ACL and lock handling, floor record.
- `integrations/unity/scan-il2cpp.mjs` and tests: bounded header diagnostics for unsupported
  metadata versions; `fixtures/unity-demo/assetbundles/real-build-receipts.mjs`.
- `scripts/test_archive_contract.py`, `crates/nrea-cli/tests/archive_contract.rs`,
  `fixtures/archive-contract/`; `scripts/java_runtime_check.py`; `scripts/android-dex-check.py`;
  `scripts/android-manifest-check.py`; `scripts/rust-wasm-check.py`; `scripts/rust-abi-check.py`;
  `scripts/desktop_path_replay.py`; `docs/proposals/native-checkout.*`; Cargo lockfile/license note
  for the new `sha1` crate; relevant docs/evidence updates.

## New findings

| # | Severity | File:line | Issue | Impact / evidence | Fix |
|---|---|---|---|---|---|
| R54-1 | **Medium** | `crates/nrea-scan/src/unreal.rs:171-173`, `:737-753`; `crates/nrea-scan/src/scan.rs:607-621`, `:1117-1130`; `scripts/large-build-benchmark.ps1:418`, `:421-425`, `:496-498`, `:535-536`; `benchmarks/raw/large-build-benchmark/summary.json:4,19,21,122` | Built-in `.pak` auditing is dispatched by extension only and fails closed with High `NREA-PAK-009` plus `completeness.complete=false` for any `.pak` that is not a supported Unreal archive. The large-build generator still writes 16 `assets/packs/pack-*.pak` placeholders plus `assets/packs/misc-runtime.pak` as random `Write-BinaryFile` data (only kind 1 `.wasm` was fixed at `:421-425`), so on current main the script's completeness assertion at `:535-536` aborts. The committed refreshed benchmark evidence was produced by `nrea 0.9.0` at `379073e` before PR #49 (`summary.json:4,19,21`); its `scan-baseline.json` capability list has no `unreal-pak-auditing` entry and reports `complete=true` with no Unreal limitation. | Any non-Unreal `.pak` in a normal release (for example Chromium/Electron `resources.pak`/locale paks or Quake `.pak`) now produces false High findings and an incomplete scan under the default gate. Real Unreal paks over the fixed 256 MiB / 32 MiB / 50,000-entry caps also fail closed with High `NREA-PAK-009` and no override. The documented large-build benchmark cannot complete on current main, and its checked-in raw evidence does not reflect the built-in `.pak` parser. | Decide and test the intended generic-scan policy: detect Unreal pak magic/context before applying Unreal fail-closed semantics, or explicitly scope/document extension-only behavior and provide policy/config limits. Update the benchmark generator to emit valid minimal Unreal paks (or non-`.pak` placeholder names), rerun the benchmark and commit fresh evidence on current main. Add Rust tests for non-Unreal `.pak`, oversized `.pak` and valid layouts. |
| R54-2 | **Medium** | `crates/nrea-scan/src/unreal.rs:627-632`, `:657-659`, `:722-724` (compare `integrations/unreal/scan-unreal.mjs:698-788`) | In the v10/v11 index branch, `declared_count` is read but discarded (`_entries_total = declared_count.max(total_files + deleted_sentinels)`), `truncated` only compares `total_files > entries.len()`, and the path-hash index (`has_phi`) is skipped without bounds or SHA-1 validation. A malformed v10/v11 pak whose FDI has `dir_count=0` while `declared_count>0` (or whose entries are only reachable through the unvalidated path-hash index) returns `entries=[]`, `incomplete=false`, `truncated=false`; `scan.rs` then reports the archive audited and `complete=true`. | The new built-in parser does not fail closed on an inconsistent v10/v11 index and can report a clean, complete scan with zero entries for an archive whose metadata declares entries or contains an unvalidated path-hash index. The standalone Node adapter has the same parser behavior; actual Unreal runtime lookup behavior was not measured in this review. | Cross-check `declared_count` against parsed `total_files + deleted_sentinels` and return an error/incomplete state on mismatch. Validate path-hash-index offset/size bounds and SHA-1 (or reject/mark incomplete when a non-empty PHI cannot be enumerated). Add Rust v10/v11 tests including encoded entries, FDI/declared-count mismatch and PHI-present cases. |
| R54-3 | **Low** | `crates/nrea-scan/src/unreal.rs:826-885` | The new Rust parser has only three unit tests (v8 fixture findings, core scan fixture, malformed `bad.pak`). There are no Rust tests for v8A, v9, v10/v11, encrypted/frozen indexes, SHA-1 mismatch, index/FDI bounds, entry truncation, hostile entry names or declared-count mismatch; `integrations/unreal/scan-unreal.test.mjs` exercises only the Node adapter. | Regressions in the Rust parser's bounds, layout or fail-closed branches would not be caught by the Rust test suite. | Add targeted Rust tests mirroring the Node adapter's negative cases and a non-Unreal `.pak` scan test. |
| R54-4 | **Low** | `docs/unreal-auditing.md:40-41`, `:283-286` | The document still says the Rust core scanner treats `.pak`, `.utoc` and `.ucas` as opaque binaries and reports 5 core findings on `fixtures/unreal-demo/release/Game`, contradicting the new built-in `.pak` audit in `crates/nrea-scan/src/unreal.rs` and the updated notes at `docs/unreal-auditing.md:8-9,327-329`. | Readers may believe `.pak` entries are only checked by the Node adapter and misread current core scan findings/counts. | Update the core-scanner description and fixture core-scan evidence counts to include built-in `NREA-PAK-*` findings and the `unreal-pak-auditing` capability. |
| R54-5 | **Low** | `docs/SUBMISSION-CHECKLIST.md:187` | The v0.9.0 checklist line begins with a stray apostrophe: ``'- [x] **v0.9.0 tag / release verification**``. | The item renders as literal text instead of a checked Markdown task item. | Remove the leading apostrophe. |
| R54-6 | **Low** | `docs/benchmark-methodology.md:165-168`; `crates/nrea-cli/src/main.rs:241-243`; `crates/nrea-benchmark/src/bench.rs:382-383`; `docs/large-build-benchmark.md:49,124-130`; `benchmarks/raw/large-build-benchmark/summary.json:28` | After adding `--timeout-secs`, the methodology bullet still says "timeout 30 s" (`:168`), and the CLI accepts `0` or values above `3600` and silently clamps them in `bench.rs:383` despite help/docs stating range `1-3600`. `docs/large-build-benchmark.md:49` still reports generation time `1,950.553 ms` while current `summary.json:28` says `5585.783`, and `:124-130` still describes the prior-run median comparison (`2249.202 -> 1778.275`) beside a current row of `10723.839`. | Documentation/CLI contract is inconsistent; out-of-range timeout values are silently altered rather than rejected. No runtime security impact. | Fix the timeout wording, validate `1..=3600` at the CLI (or document clamping), and refresh the large-build generation/comparison text to match current evidence. |

No High or Critical defect was identified. Two Medium findings (R54-1 extension-only `.pak`
dispatch/benchmark regression, R54-2 v10/v11 index consistency fail-closed gap) and four Low
findings are reported.

## Verified-good controls

- **Signed desktop installer:** `scripts/install_signed.py` rejects reparse points/symlinks,
  non-regular files and multi-link destinations; stages bytes into a private temp directory before
  authentication; authenticates the staged hashes with Ed25519 and minimum-tag floor before
  header checks; checks PE32+ executable-not-DLL, thin x86-64 Mach-O executable and x86-64 ELF
  headers with bounds; enforces Windows owner/DACL allow-list (trusted user/System/Administrators
  only, rejects null/empty ACLs and deny/untrusted ACEs); checks macOS quarantine and Windows
  Zone.Identifier marks; uses an atomic lock directory on Windows and private-directory flock on
  POSIX; writes/fsyncs the version record before replacement; refuses untracked destinations,
  rollback and different releases at the same tag. No High/Medium defect found in the reviewed
  paths; real Windows ACL and macOS xattr behavior remain unmeasured on this host.
- **Config guidance:** `crates/nrea-cli/src/config.rs:52-133` rejects `fail-on`, missing
  `schema_version`, non-string fields, invalid/uppercase profile or fail_on and empty policy with
  schema-derived hints that omit rejected values; `docs/config-examples.md` example parses as
  written and schema-choice tests match `schemas/config.schema.json`. No defect found.
- **Archive contract:** `scripts/test_archive_contract.py` validates fixed bounded fixtures
  (<=8 KiB each, <=32 KiB total), tests canonical manifest ordering, valid signature on reordered
  manifests, and swapped-file detection requiring both `ok` and `signature_trusted`; Rust
  `crates/nrea-cli/tests/archive_contract.rs` checks canonical round-trip and JAR/PCK counts.
  No defect found.
- **Java / Android / Unity / Rust Wasm replays:** `scripts/java_runtime_check.py` hashes the JAR
  and task suite against committed metrics before starting JPype; `scripts/android-dex-check.py`
  uses trusted local JAR paths with list-form subprocess calls and bounded temp files;
  `integrations/unity/scan-il2cpp.mjs:386-417` reads at most 256 diagnostic bytes and 64 words
  for unsupported versions, keeps fail-closed `NREA-IL2CPP-004`, and its tests confirm private
  tail bytes are not echoed; `scripts/rust-wasm-check.py` pins `wasmtime==51.0.0` with a hash and
  checks exports, metadata counts and 13 fixture answers in both V8 and Wasmtime.
  `fixtures/unity-demo/assetbundles/real-build-receipts.mjs` cross-checks committed build/scan
  receipts with negative mutation tests. No High/Medium defect found.
- **Dependency/license note:** `crates/nrea-scan/Cargo.toml:15-16` adds `sha1 = "0.10.7"`
  (RustCrypto, Apache-2.0/MIT), with lockfile entry and checksum in `Cargo.lock`; it is used only
  for format index/FDI integrity checks, not as an authentication primitive. SHA-1 collisions are
  a residual limitation of the Unreal pak format checksum, not a publisher signature.

## Residual risks and limits

- The built-in Unreal parser has fixed limits (256 MiB archive, 32 MiB index/FDI, 50,000 entries,
  512-byte paths) with no CLI/config override; it does not extract or decrypt contents and does
  not cover `NREA-PAK-008/010` or IoStore metadata (still Node-adapter-only). Path rules remain
  heuristic and extension-based.
- R54-1 means generic `nrea scan` users with non-Unreal `.pak` files or large Unreal paks will see
  fail-closed High findings/incomplete scans until the dispatch/limit policy is addressed.
- R54-2 may allow a crafted/inconsistent v10/v11 pak to avoid path findings while reporting
  complete; the same limitation exists in the standalone Node adapter, and real Unreal engine
  runtime behavior was not measured.
- Windows ACL enforcement (`check_windows_acl`) and macOS quarantine `xattr` execution are covered
  by mocked/unit tests here, not by native Windows/Intel macOS runtime runs; the macOS Intel
  dependency pin gap is documented in `docs/proposals/native-checkout.md`.
- `test_desktop_path_replay.py` and `desktop_path_replay.py` were not run because `elftools` and
  the pinned Zig 0.14.1 environment are not installed on this host; their code was reviewed
  statically.
- Cargo `fmt`/`clippy`/`test`/build were not run to avoid a full rebuild (no `target/debug/deps`
  on this host; the existing `target/release/nrea.exe` is the pre-PR#49 0.9.0 binary and lacks
  `--timeout-secs`, so it was not used as evidence for current main). Native Linux-only tests and
  full `verify-all` were not run.

## Checks and test results

- `python tools/secret_scan.py --all` -> `secret scan ok (--all)`, exit 0.
- `python scripts/validate-schemas.py` -> `schema validation: checked=174 failed=0`, exit 0;
  `python scripts/validate-schemas.py fixtures/archive-contract/nrea-manifest.json` ->
  `checked=1 failed=0`.
- `python scripts/check-docs-links.py` -> `files=134 local_links=574 anchors=69 broken=0`, exit 0.
- `git diff --check ffe178a..c9c653a` -> exit 0; `git diff --stat` -> 88 files changed,
  3965 insertions(+), 268 deletions(-).
- `python scripts/test_signed_desktop.py -v` -> 21 tests OK (8 Mac POSIX-lock tests skipped on
  Windows host); `python scripts/test_install_signed.py -v` -> 9 Linux-only tests skipped.
- `python scripts/test_native_checkout.py -v` -> 8 tests OK (2 Linux-fixture tests skipped).
- `python scripts/test_archive_contract.py -v` -> 3 tests OK.
- `node --test integrations/unity/scan-il2cpp.test.mjs` -> 23 pass, 0 fail.
- `node --test fixtures/unity-demo/assetbundles/test-fixture.mjs` -> 13 pass, 0 fail
  (including the 6 new real-build receipt tests); `node --test fixtures/unity-demo/il2cpp/test-fixture.mjs`
  -> 5 pass, 0 fail.
- `node --test integrations/unreal/scan-unreal.test.mjs` -> 19 pass, 0 fail (Node adapter, not
  the Rust parser).
- `python scripts/test_desktop_path_replay.py` -> not run (`ModuleNotFoundError: elftools`).
- Not run: Cargo `fmt`/`clippy`/`test`/build, full `verify-all`, native Linux/Windows/macOS CI
  jobs, real Windows ACL/macOS xattr runs, `rust-wasm-check.py` (needs Linux x86-64, Rust wasm32
  target and Wasmtime), `java_runtime_check.py` (needs JPype/Java runtime), `android-dex-check.py`
  (needs Java/AAPT2/bundletool JARs), `desktop_path_replay.py` (needs Linux/elftools/Zig).

## Remediation (2026-12-17, post-review)

- R54-1 fixed: built-in `.pak` auditing now requires a recognized Unreal footer magic
  (`has_unreal_pak_magic`) before applying fail-closed Unreal semantics; generic `.pak` files stay
  opaque binaries. Added Rust tests for non-Unreal `.pak`, and refreshed the 64 MiB large-build
  benchmark evidence on current main (complete=true, no Unreal false positives).
- R54-2 fixed: v10/v11 parsing now validates the path-hash-index bounds/SHA-1 when present and
  rejects `declared_count` vs parsed directory-entry count mismatches fail-closed; added v10/v11
  mismatch test.
- R54-3 fixed: added Rust tests for encoded v10/v11 indexes, declared-count mismatch, SHA-1
  mismatch, encrypted and frozen indexes, non-Unreal `.pak`, plus IoStore core integration tests.
- R54-4 fixed: updated `docs/unreal-auditing.md` core-scanner scope and fixture findings counts
  (now 11 core findings including built-in `.pak` and `.utoc` audits).
- R54-5 fixed: removed the stray leading apostrophe in `docs/SUBMISSION-CHECKLIST.md`.
- R54-6 fixed: CLI now rejects `--timeout-secs` outside `1..=3600`; methodology and large-build
  benchmark docs updated to the refreshed 64 MiB evidence (`nrea 0.9.0`, current main).
- Also added built-in IoStore `.utoc` metadata auditing to core scan, bounded unencrypted/
  uncompressed `.pak` text content checks (`NREA-PAK-008/010`), experimental Unity Addressables
  scanner (synthetic fixture only), and the synthetic detection precision/recall benchmark
  script/tests.
