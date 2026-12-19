# Security review round 5 — round 4 fixes and new Java/WASM/assets/encryption work

Date: 2026-12-16 (UTC)
Reviewer: independent read-only subagent review of branch `feat/executable-protection`
State reviewed: HEAD `ac9dc7f` plus uncommitted working-tree changes that appeared during this
review from parallel work (observed 2026-12-16T15:36Z–15:44Z; a further small update to
`THIRD_PARTY_NOTICES.md`, `docs/benchmark-results.md` and `docs/support-matrix.md` was observed at
15:44:30Z and is included in the notes below). The tree was clean at `ac9dc7f` when the review
started and then changed while it was running (modified/untracked paths included
`crates/nrea-assets`, `crates/nrea-cli`, `crates/nrea-scan`, `fixtures/electron-demo`,
`fixtures/server-isolation-demo`, `integrations/electron`, `docs/asset-protection.md`,
`docs/java-auditing.md`, `docs/java-hardening.md`, `docs/wasm-protection.md`, Java/WASM
fixtures/scripts/tools, new raw evidence and new tests). Results for that work are a snapshot,
not a verdict on its final state.
Status: review only; no source edits, no commit, no push. The only file written by the reviewer is
this document.

## Scope

1. Verification of every round 4 finding (R4-1–R4-9 and round 3 residuals N12/N13 listed in
   `docs/security-review-round4.md`) in the current working tree:
   - `strip_root_prefix` normalization, JS profile `Object.hasOwn`, Electron e2e capture/hygiene,
     ASAR size/entry caps and label sanitization, server-isolation media type/claims/limiter cap,
     asset CLI key-loading order/stale signature/schema, dotnet prep scrubbing/generic path
     assertion, IL2CPP evidence scrub, benchmark sanitizer and `run_timed` kill/wait.
2. Review of new work present in the tree:
   - Java hardened build (`fixtures/java-demo/build-hardened.ps1`, `scripts/java-hardening-e2e.ps1`,
     `docs/java-hardening.md`, raw evidence), JAR hardening/tests (`crates/nrea-scan/src/jar.rs`,
     `scan.rs`, `crates/nrea-cli/tests/jar_security.rs`),
   - WASM fixture/tools/scripts (`fixtures/js-protect-demo-wasm`, `tools/wasm-hardening`,
     `scripts/wasm-e2e.ps1`, `benchmarks/tasks/js-protect-demo-wasm.json`,
     `docs/wasm-protection.md`, raw evidence),
   - asset encryption CLI/crate (`crates/nrea-assets`, `nrea assets keygen/encrypt/decrypt`,
     `docs/asset-protection.md`, raw evidence),
   - extra tests for Electron/server/dotnet prep (`integrations/electron/scan-asar.test.mjs`,
     `fixtures/server-isolation-demo/test.mjs`, `scripts/test_dotnet_reconstruct_prep.py`) and
     Electron fixture CRLF normalization.
3. Read-only checks (`cargo fmt`, `cargo clippy`, `cargo test`, Python/Node tests, schema
   validation, secret scan) and manual reproductions in temporary directories outside the repo.
4. Inspection of new raw evidence dirs for `C:\Users`, drive-letter/repo absolute paths and
   secrets.

Out of scope: third-party tool/library internals (`zip`, `@electron/asar`, `aes-gcm`, `assemblyscript`,
`wabt`, `javascript-obfuscator`, Terser, Obfuscar, gitleaks, syft, osv-scanner, Unity, MSVC/IL2CPP),
kernel/native binary protection, and release/launch approval.

## Methodology

- Static reading of the changed/new files, including path and label sanitization, archive bounds,
  process spawning, key handling, crypto usage, temp/cleanup guards, HTTP parsing and evidence
  scrubbing.
- Manual reproductions in temporary directories under the approved temp location: JS wrapper
  prototype profiles, server media type/claims with a throwaway key file, asset keygen/encrypt/
  decrypt/error paths with the debug CLI, PowerShell empty-regex behavior, JSON schema pattern
  checks, and raw-evidence text scans.
- Read-only quality gates and test suites; exact results in the checks section. The working tree
  was being edited concurrently by another session, so the snapshot time matters.

## Round 4 findings verification

| # | Round 4 finding | Status | Evidence / notes |
|---|---|---|---|
| R4-1 | Medium: Electron raw evidence leaked repo path via PowerShell stderr capture; hygiene missed drive paths | Fixed (privacy) / new regression R5-1 | `scripts/electron-e2e.ps1:40-50` now uses `ProcessStartInfo` with redirected stdout/stderr (no PowerShell `ErrorRecord` formatting); `:55-57` replaces repo/temp roots; `:183-196` rejects `C:\Users`, any `[A-Za-z]:[\\/]` path, temp root and repo root. Committed `benchmarks/raw/electron-demo/{fixture-test.txt,adapter-test.txt,adapter-scan-output.txt}` no longer contain the repo path or any drive/Users path. However, the same `:54-57` scrub corrupts the first three evidence files (empty `$tempRoot` regex, see R5-1). |
| R4-2 | Low: JS wrapper profile lookup allowed `__proto__`/`constructor`/`toString`; raw env echoed in error | Fixed | `tools/js-hardening/nrea-js-obfuscator.mjs:83` freezes profiles; `:101` uses `Object.hasOwn`; `:102-106` sanitizes/truncates the unknown name. Manual reproduction: `__proto__`, `constructor`, `toString` all exit 2 with the documented error; `strong1` exits 0 and reports `profile: strong1`. |
| R4-3 | Low: dotnet prep did not scrub `decompile_info.stderr`/metadata/metrics; assertion missed generic drive paths | Fixed | `scripts/dotnet-reconstruct-prep.py:214-234` adds `work_dir` and generic Windows drive/POSIX absolute-path rejection; `:456-460` scrubs stderr; `:515-525` scrubs all written variant files and metadata; `:735-736` scrubs and asserts metrics. New `scripts/test_dotnet_reconstruct_prep.py` (8 tests, including fake ilspycmd stderr) passes. Current `benchmarks/raw/dotnet-reconstruction/` has no absolute paths. Residual: an unknown absolute path outside repo/home/work now fails the prep run (fail-closed) instead of being replaced. |
| R4-4 | Low: server-isolation accepted `application/jsonp`; weak claims validation; unbounded limiter key map | Fixed | `fixtures/server-isolation-demo/server.mjs:256-260` parses media type strictly; `:113-128` bounds `sub`/`seats`/`ttlSeconds`; `:156-175` validates `v`, `sub` (length/control), `tier`, `seats` (1–100000), integer `iat`/`exp`, and TTL range ±86400; `:207-214` hard-caps limiter keys at ~5000. Manual reproduction: `application/jsonp` → 415; `application/json; charset=utf-8` → 200; signed malformed/out-of-range claims (missing/`v:2`/bad tier/float/zero seats/non-int iat/90k TTL/control/long sub/huge seats) → 401 `malformed_claims`; valid claims → 200; invalid `issueToken` inputs throw. Test suite grew from 11 to 14 tests and passes. Residual: limiter cleanup scans all keys when >1000 keys on every new key (CPU under a spoofed-IP flood if bound beyond localhost) and evicts the oldest active key; negative/zero TTLs remain intentionally accepted for expiry tests. |
| R4-5 | Low: ASAR adapter hashed archive before size cap; entry flood; unsanitized labels | Fixed | `integrations/electron/scan-asar.mjs:293-338` checks `maxArchiveBytes` before hashing (sha256 set only after size check); `:352-383` caps per-entry stat work at `max(maxEntries*4, 1000)`; `:110-118` sanitizes labels (drive prefix, control chars, `.`/`..`, colons). New tests at `integrations/electron/scan-asar.test.mjs:408-527` cover hostile names, archive size cap, and stat-cap flood; 12/12 tests pass. Residual: `listPackage` still enumerates/sorts the full header before the entry cap (indirectly bounded by the 64 MiB archive cap); `--max-archive-bytes` is not a CLI flag and is not listed in `docs/electron-auditing.md`. |
| R4-6 | Low: corrupt JAR did not mark scan incomplete; central directory parsed before cap | Fixed | `crates/nrea-scan/src/jar.rs:586-608` rejects empty/oversized archives before `ZipArchive::new`; `:321-341` checks duplicate names/header consistency; `:456-475` rejects high declared compression ratio; `:505-513`/encrypted/unsupported entries set `incomplete`; `crates/nrea-scan/src/scan.rs:407-426, 534-570` marks `completeness.complete=false` on truncation, incomplete entries, or `jar_failures`. New `jar_security.rs` (4 tests) and JAR unit tests pass; `docs/java-auditing.md` updated. Residual: budget accounting on lying ZIP headers (R5-4). |
| R4-7 | Low: assets key loaded after manifest write; stale signature; loose schema; canonical-signature semantics | Fixed (with residuals R5-5/R5-6) | `crates/nrea-cli/src/main.rs:655-690` loads/validates `--sign-key` before building/writing the manifest and removes a stale `nrea-assets.sig.json` on unsigned regeneration. Manual reproduction: missing key exits 2 and writes no manifest. Schema tightened for leading `/`, drive prefix, backslash and colon; canonical-signature semantics documented in `docs/asset-protection.md`. Residuals: schema still allows `..` path segments and `.`/`..` labels (R5-5); canonical bytes (not raw file bytes) remain the signed input, documented; `--require-signature` without `--public-key` still reports `signature_trusted: null` with a note. |
| R4-8 | Low: IL2CPP feasibility evidence contained absolute Unity install paths; hygiene only checked `C:\Users` | Fixed | `benchmarks/raw/unity-demo-il2cpp/feasibility.json` now has `<install-path>` for `unityExe`; `scripts/unity-il2cpp-e2e.ps1:54-65` scrubs temp project, user home and Program Files paths; `:1060-1071` rejects any `[A-Za-z]:[\\/]` path in raw JSON/dashboard. Scan of `benchmarks/raw/unity-demo-il2cpp/` found no drive-letter/Users paths. Residual: a custom `NREA_UNITY_PATH` outside Program Files/Users is not scrubbed but fails the hygiene check (fail-closed). |
| R4-9 | Low (pre-existing): tracked evidence contains local repo path | Not fixed (documented residual) | `benchmarks/raw/dotnet-demo/llm-baseline.json:186`, `llm-run2-baseline.json:186`, `llm-run3-baseline.json:186`, `benchmarks/results/dotnet-demo-dashboard.html:215`, `autopilot/MISSION.md:29,57` still contain `D:\Nrea` / `D:\\Nrea` (no usernames/secrets). `docs/security-review.md:93-96` explicitly leaves these as evidence-preserving residual. |
| N12 | Low: `strip_root_prefix` could emit `..` segments | Fixed | `crates/nrea-scan/src/external.rs:568-616` routes all three fallbacks through `normalize_relative_path`/`safe_rel`, rejecting absolute-like/empty/`unknown` results; unit test `relative_path_normalization_rejects_parent_traversal` (`:858-872`) passes. Residual: a legitimate file literally named `unknown` becomes `<redacted-path>`; a relative drive-like token (`C:foo`) could still survive `safe_basename` as `C:foo` (not absolute). |
| N13 | Low: benchmark sanitizer missed `\Users\...`/`C:foo`; `run_timed` did not kill/wait on `try_wait` error | Fixed (with residual R5-7) | `crates/nrea-benchmark/src/bench.rs:53-56` catches leading `\` and any `alpha:` token; `:285-295` kills and waits on `try_wait` error (timeout path also kills/waits direct child). Residual: flag-attached POSIX paths such as `-I/home/user/x` are still not recognized; descendants are still not killed; no new sanitizer unit tests. |

### Round 3 residuals noted in round 4

- N2 (Unix private archive permissions), N3/N11 (protect/harden cleanup edge cases), and N7
  (dry-run side effects/wording) were not changed by `ac9dc7f` or the new working-tree work:
  `crates/nrea-cli/src/main.rs:518` still prints `zero filesystem writes` for protect dry-run,
  dry-run still invokes external adapters/version probes, and private-dir/cleanup code is unchanged.
  Treat them as still open/partial as reported in round 4.

## New findings

| # | Severity | File:line | Issue | Impact / evidence | Fix |
|---|---|---|---|---|---|
| R5-1 | Medium (evidence integrity) | `scripts/electron-e2e.ps1:54-58`, `:80-96`; `benchmarks/raw/electron-demo/fixture-test.txt`, `adapter-test.txt`, `adapter-scan-output.txt` | `Invoke-Capture` scrubs with `-replace [regex]::Escape([string]$tempRoot), '<TEMP>'`, but `$tempRoot` is not assigned until `:96`, after the first three captures. `[regex]::Escape([string]$null)` is `""`; `-replace ""` inserts `<TEMP>` between every character. | The three committed raw evidence files are corrupted: `fixture-test.txt` and `adapter-test.txt` (claimed test logs) and `adapter-scan-output.txt` contain `<TEMP>` between every character (UTF-8 BOM + `<TEMP>e<TEMP>l...`). The hygiene check passes because there are no paths, and `docs/security-review.md:84` says "raw evidence regenerated clean" while `docs/electron-auditing.md:209-210` points readers to these corrupted logs as test evidence. Reproduced: `"hello" -replace '', '<TEMP>'` returns `<TEMP>h<TEMP>e...`. Every rerun reproduces the corruption. | Initialize `$tempRoot = $null` before `Invoke-Capture` (or move the temp-root assignment above the first capture) and guard the replacement with `if ($tempRoot) { ... }`; regenerate the Electron evidence and add a hygiene assertion that rejects repeated `<TEMP>`/garbled output. |
| R5-2 | Medium (claims/process) | `docs/wasm-protection.md:5,8,160,211`; `benchmarks/raw/js-protect-demo-wasm/llm-reconstruct-*.json` | Docs say the LLM benchmark is "prepared (but not yet run)", "No paid LLM calls were made to produce anything in this document or its evidence files", and "No LLM reconstruction numbers yet"; the raw evidence directory now contains six Fireworks run files (`llm-reconstruct-baseline.json`, `-run2`, `-run3`, `llm-reconstruct-wasm.json`, `-run2`, `-run3`) with `provider: fireworks`, model `auto`, and `reported_cost_usd` (~$0.0034 per baseline run). `docs/benchmark-results.md:260-277` (updated after the main snapshot) now records these runs (baseline 3/3 ×3, WAT 3/3, 3/3, 2/3), while `docs/wasm-protection.md` still says not run. | Public documentation directly contradicts the evidence files. The runs spent provider credit; AGENTS.md requires explicit owner approval for paid calls, which this reviewer cannot verify. No secrets, API keys or personal paths were found in the six files (text scan clean), and their expected/answer content is benchmark evidence rather than LLM-artifact input. | Update `docs/wasm-protection.md` to describe the runs actually present (or remove the files if they were not approved), list the `llm-reconstruct-*` evidence files, correct the output filename (`llm-reconstruct-wasm-wat.json` vs actual `llm-reconstruct-wasm*.json`), and confirm owner approval for the paid calls. |
| R5-3 | Low (documentation accuracy) | `docs/electron-auditing.md:161,209-210,91-101`; `docs/security-review.md:84,86`; `docs/benchmark-results.md:287,293-298`; `docs/support-matrix.md:32,36,39` | Stale/contradictory claims: `THIRD_PARTY_NOTICES.md` "was not edited" but it now has `@electron/asar` (and `aes-gcm`/AssemblyScript/wabt) entries; fixture tests are stated as 4 passed and adapter tests 9 passed (also in `docs/benchmark-results.md:287` and `docs/support-matrix.md:36`), but the current suites run 5 and 12 tests; server-isolation is stated as 11/11 tests, but the suite now runs 14; the ASAR bounds table/CLI list omits `maxArchiveBytes` 64 MiB; `docs/support-matrix.md:32` still lists "Electron release auditing | Planned | ... no Electron-specific adapter" alongside the new Experimental row; signed-asset counts in `docs/benchmark-results.md:293-298`/`docs/support-matrix.md:39` say 6 unit + 5 CLI while the suites now run 11 unit + 10 CLI (including encryption); "raw evidence regenerated clean" is contradicted by R5-1. | Readers and reviewers are misled about test coverage, evidence integrity, license notices and support status in the public repo. | Regenerate the Electron evidence after R5-1, update counts/limits/status rows and the root-notices sentence, and update the round-4 summary in `docs/security-review.md` (or mark it as the round-4 snapshot and point to this round-5 document). |
| R5-4 | Low | `crates/nrea-scan/src/jar.rs:458-475`, `:486-513` | Compression-ratio and budget checks use the ZIP-declared sizes. If a lying header declares a small size/ratio but actually expands past `cap` (up to 4 MiB), `take(cap+1)` reads the bytes, `data.len() > cap` marks truncation, and the code `continue`s **without subtracting from `budget`**. | A hostile archive under 64 MiB with up to 10,000 class entries can force repeated ~4 MiB decompression work (~40 GiB total CPU) without exhausting the 32 MiB inspection budget; each entry is bounded and the scan reports truncated/incomplete, so this is a local scan CPU DoS rather than memory corruption. | Subtract bytes actually read from `budget` on overflow/error paths too, stop inspecting after the first budget overflow (or bound total decompressed bytes including overflow reads), and add a test with a lying declared size. |
| R5-5 | Low | `schemas/assets.schema.json:43` (also `:21`) | The tightened `assetEntry.path` pattern rejects leading `/`, drive prefixes, backslashes and colons, but still accepts `..` traversal segments (`../x`, `a/../b` both match); `artifact_label` pattern accepts `.` and `..`. | Code (`validate_rel` / `verify_asset_manifest`) rejects these, so there is no runtime bypass, but schema validation alone (CI/third-party consumers) accepts paths/labels the manifest format forbids. | Reject `..` path segments and `.`/`..` artifact labels in the schema patterns (or document explicitly that schema validation is necessary but not sufficient). |
| R5-6 | Low | `crates/nrea-assets/src/lib.rs:696-709,721`; `crates/nrea-core/src/fsutil.rs:538,548-550`; `docs/asset-protection.md:269-270,311-320` | Key-handling residuals: `load_asset_key` validates `schema_version` only if present (missing `schema_version` is accepted); `save_asset_key` pre-checks with `symlink_metadata` then `write_atomic_private` renames over the destination (TOCTOU overwrite window; `write_atomic_private` is documented as "exclusive create" but uses rename, not `create_new` on the target); docs say keygen outputs "are created exclusively". Crypto itself is sound (AES-256-GCM, fresh random 96-bit nonce from OS CSPRNG via `aes-gcm` default `getrandom`, 128-bit tag, AAD authenticated and digest checked, 0600 on Unix). | Local attacker/race could overwrite a key path created between the check and rename; malformed key files without `schema_version` are accepted. No key material was found in output/evidence and manual wrong-AAD/wrong-key/overwrite tests fail closed. | Require `schema_version == "1.0"` in `load_asset_key`; either write key files with `create_new` on the final path (or re-check after temp creation and fail if target appeared) and correct the "exclusive create" docs; add tests for missing schema_version and key-race behavior. |
| R5-7 | Low | `crates/nrea-benchmark/src/bench.rs:53-56,71-83,248-294` | Residual path-token leak: `looks_like_path_token` only recognizes tokens starting with `/`/`\` or containing `:\`/`:/` or `alpha:`; a flag-attached POSIX path such as `-I/home/user/include` or `--sysroot=/home` is handled for `=` values but not for concatenated flags, so it can appear in `functional.command` reports. New sanitizer branches have no dedicated unit tests; descendants are still not killed on timeout/drain. | Benchmark reports could contain personal POSIX paths when a user passes concatenated compiler flags; local report privacy only. | Broaden token sanitization (e.g., split/scan embedded `/home|/Users|/root` segments or treat any token containing a path-like `/` segment after a flag prefix as a path), add sanitizer tests, and document descendant behavior. |
| R5-8 | Low | `scripts/java-hardening-e2e.ps1:115-123`; `scripts/wasm-e2e.ps1:62-82,300-330`; `scripts/server-isolation-e2e.ps1:64-71` | Evidence hygiene in these scripts checks only `C:\Users` patterns and known `$root`/`$env:USERPROFILE`/`$env:TEMP`/`$work` needles (and `wasm-e2e.ps1` scrubs only `.json`/`.txt` files, not `.md`/`.js`/`.wat`); unlike the Electron/Unity scripts they do not reject arbitrary drive-letter absolute paths. | Current new raw evidence (`asset-demo`, `java-hardening`, `js-protect-demo-wasm`, dashboards) was scanned clean, but a future run on another drive or a path outside those needles could leak into committed evidence. | Add the generic `(?i)(?<![A-Za-z0-9_])[A-Z]:[\\/]` check to all evidence files (including `.md`/`.js`/`.wat`) and scrub all text extensions. |
| R5-9 | Low | `fixtures/java-demo/build-hardened.ps1:42-51,103` | `-OutputDir` is recursively deleted if it exists; the forbidden list protects repo root, fixture root/subdirs, parent/grandparent and drive roots, but any other arbitrary existing directory passed by the user (for example `D:\Nrea\docs` or a personal folder) would be deleted. | Local destructive footgun for an operator who mistypes `-OutputDir`; not a remote/injection issue. | Refuse to delete a pre-existing output directory unless it is empty or under the default git-ignored `build/`/temp root, or require an explicit `-Force`/new directory. |

### Verified-good controls in new work (no regression found)

- **Asset encryption crypto/key hygiene**: AES-256-GCM via `aes-gcm 0.11.1` (default `getrandom`
  confirmed in registry metadata/lockfile); fresh random 96-bit nonce per encryption; 128-bit tag;
  AAD passed to GCM and checked against `aad_sha256`; malformed magic/schema/algorithm/nonce/tag
  rejected; decrypted/encrypted outputs use `create_new` and `0600` on Unix; key files are never
  printed; `keygen` refuses existing paths; manual roundtrip byte-identical, wrong AAD exits 1
  without output, missing key exits 2 without manifest, overwrite attempts exit 2, key not in
  envelope; `benchmarks/raw/asset-demo/encryption-demo.json`/`.enc` contain no key material.
- **JAR hardening/tests**: archive size cap enforced before ZIP open, duplicate/sanitized-name
  collisions/encrypted/unsupported-compression/header-consistency checks set incomplete, sanitized
  entry names (drive/`..`/control/colon/512-char cap), no extraction, bounded constant-pool parser
  with mutation/truncation tests, nested archives not recursed; 4 `jar_security` tests + 14 JAR unit
  tests pass; `docs/java-auditing.md` updated to match.
- **Java hardening evidence**: committed baseline JAR SHA-256 matches documented
  `6b4c79d4...`; docs numbers match raw evidence (`app.jar` 8192 → 7207, delta −985/−12.02%,
  raw findings 9 → 8, protected 4 → 3, `NREA-JAR-002` present/absent); raw JSON/text/dashboard
  contain no drive/Users/home paths or secrets; `build-hardened.ps1` self-test requires
  `PASS 17/17 checks`.
- **WASM fixture/tools/scripts**: `app.wasm` 393 bytes/SHA-256 `9334f230...`; `build.mjs --check`
  reproduces committed bytes and verifies zero imports; `test.js` passes 19/19 on baseline and
  release; `verify-tasks.mjs` reports `cases=17`, `all_match=true`, `leaks=0` (checks full JSON
  expected objects, `"expected":` fields, and `ANSWER <id>` scaffolding); loader has no path
  traversal/shell execution; `node_modules` is git-ignored; `llm-artifact-*` dirs contain no
  expected-answer leak (scalar constants like `2200`/`4900` legitimately appear in source/WAT).
- **New tests**: Electron fixture 5/5, ASAR adapter 12/12 (hostile names/size/stat cap), server
  14/14 (media type, signed claims/TTL bounds, limiter window), dotnet prep 8/8; no test weakening
  found. Electron CRLF normalization in `build-asar.ps1`/`test-fixture.mjs` is a legitimate
  cross-platform determinism fix (committed archive still matches).
- **New raw evidence privacy**: scan of `benchmarks/raw/{asset-demo,electron-demo,java-demo,
  java-hardening,js-protect-demo-wasm,unity-demo-il2cpp}` and new dashboards found no `C:\Users`,
  drive-letter absolute paths, `/home/`, `/Users/`, `D:\Nrea`, PEM headers, `AKIA` keys, or
  64-hex `"key"` values. `secret_scan.py --all` passes.

## Checks and test results

Snapshot: `feat/executable-protection`, HEAD `ac9dc7f` plus uncommitted working-tree work observed
2026-12-16T15:36Z–15:44Z; tree actively changing during review. Free RAM ~10.1 GiB / 32.5 GiB,
D: free ~191 GiB before the cargo checks.

- `cargo fmt --all -- --check` — **exit 0 (pass)**.
- `cargo clippy --workspace --all-targets -- -D warnings` — **exit 0 (pass)** (Finished dev profile;
  PowerShell wrapped cargo's stderr as a NativeCommandError display artifact, but exit code was 0).
- `cargo test --workspace` — **exit 0: 143 passed; 0 failed; 0 ignored** across test binaries:
  `nrea-assets` 11, `nrea-benchmark` 4, `nrea-cli` main 0, `assets` 10, `fuzz_like` 5, `harden` 3,
  `harden_security` 8, `integration` 13, `jar_security` 4, `java_audit` 2, `provenance` 4,
  `report_llm` 5, `security_extra` 16, `nrea-core` 17, `nrea-harden` 3, `nrea-integrity` 5,
  `nrea-protect` 0, `nrea-report` 5, `nrea-scan` 28; doc-tests 0. Live gitleaks adapter test ran
  and passed at the snapshot.
- Python tests:
  - `python scripts/test_run_ai_benchmark.py` — 22 tests, OK, exit 0.
  - `python benchmarks/human/test_human_harness.py` — 11 tests, OK, exit 0.
  - `python scripts/human-benchmark.py --self-test` — `self-test OK: 2/5 passed as expected
    (present/absent/skip/wrong/timeout verified); measurement=SELF-TEST (not human); (temp only;
    not saved to repository)`, exit 0.
  - `python scripts/test_dotnet_reconstruct_prep.py` (extra new test file) — 8 tests, OK, exit 0.
- Node tests:
  - `node --test fixtures/electron-demo/test-fixture.mjs` — 5 passed, 0 failed, exit 0.
  - `node --test integrations/electron/scan-asar.test.mjs` — 12 passed, 0 failed, exit 0.
  - `node --test fixtures/server-isolation-demo/test.mjs` — 14 passed, 0 failed, exit 0.
  - Extra: `node fixtures/js-protect-demo-wasm/test.js fixtures/js-protect-demo-wasm/baseline` and
    `.../release` — both `SELF-TEST PASS checks=19`, exit 0; `node tools/wasm-hardening/build.mjs
    --check` — `ok: true`, `wasm_sha256: 9334f230...`, exit 0; `node tools/wasm-hardening/
    verify-tasks.mjs` — `{"ok":true,"cases":17,"leaks":0}`, exit 0; `node tools/electron-asar/
    asar-cli.mjs version` — `@electron/asar 4.3.4 (MIT)`, exit 0.
- `python scripts/validate-schemas.py` — `checked=50 failed=0`, exit 0; skipped 2 UTF-8-BOM JSON
  files (`benchmarks/raw/electron-demo/summary.json`, `benchmarks/raw/js-hardening-research/sizes.json`).
- `python tools/secret_scan.py --all` — `secret scan ok (--all)`, exit 0.
- Manual reproductions (temporary directories, no repository edits):
  1. JS wrapper `NREA_JS_OBFUSCATOR_PROFILE=__proto__|constructor|toString` → exit 2 with
     `unknown NREA_JS_OBFUSCATOR_PROFILE ...`; `strong1` → exit 0.
  2. PowerShell empty-pattern replace (`$tempRoot = $null`) inserts `<TEMP>` between every
     character, matching the corrupted Electron evidence bytes.
  3. Server with throwaway key file: `application/jsonp` → 415; `application/json; charset=utf-8`
     → 200; signed malformed claims (`missing_v`, `v2`, `bad_tier`, `seats_float`, `seats_zero`,
     `iat_string`, `ttl_too_long`, `ttl_negative_big`, `sub_control`, `sub_long`, `seats_huge`) →
     401 `malformed_claims`; valid claims → 200; invalid `issueToken` sub/seats/ttl rejected.
  4. Asset CLI debug binary: keygen=0, encrypt=0, decrypt=0, roundtrip=True; wrong AAD=1 with no
     output; missing sign key=2 with no manifest; key not present in envelope; keygen overwrite=2.
  5. Raw evidence scan (new dirs + dashboards): no `C:\Users`, drive paths, `/home/`, `/Users/`,
     repo path, PEM/AKIA/key-hex secrets; historical R4-9 files still contain `D:\Nrea`.
  6. Java-hardening raw/dashboard scan clean; baseline JAR SHA-256 matches docs; raw scan counts
     match docs (9/8 raw, 4/3 protected).
  7. JSON schema pattern test: `../x` and `a/../b` match `assetEntry.path`; `.` and `..` match
     `artifact_label` (R5-5).

## Residual risks

- R4-9 historical tracked evidence still contains local repo paths (`benchmarks/raw/dotnet-demo/
  llm-*.json`, `benchmarks/results/dotnet-demo-dashboard.html`, `autopilot/MISSION.md`).
- Round 3 residuals N2/N3/N11/N7 remain partial/open (Unix private archive mode window, protect/
  harden cleanup edge leftovers, dry-run external-tool side effects and protect dry-run wording).
- Descendant processes are not killed on timeout/drain detach; detached readers can stay blocked on
  inherited pipes.
- `strip_root_prefix`/benchmark sanitizer residual edge cases (filename literally `unknown`,
  drive-relative `C:foo`, flag-attached POSIX paths); benchmark sanitizer changes lack dedicated
  tests.
- Asset verification/signing still uses canonical parsed-manifest bytes (documented), local
  lstat/open TOCTOU windows remain, and `--require-signature` without a pinned key is integrity-only
  with `signature_trusted: null`.
- Whole-file asset encryption holds plaintext + ciphertext + hex/JSON envelope in memory (docs
  acknowledge ~2x envelope; practical peak can approach ~1.5–2.5 GiB near the 256 MiB cap).
- Server-isolation demo is localhost-only HTTP with synthetic values; limiter cleanup is O(n) above
  1000 keys and evicts oldest active keys; `keyFile`/`--aad` are operator-controlled local inputs.
- JAR scanner relies on `zip` crate central-directory parsing and declared sizes for ratio/budget
  decisions (R5-4); direct `scan_jar_file` callers can pass a symlink path (walk excludes symlinks).
- Third-party tool behavior (`gitleaks`, syft/osv/trivy/cosign, Obfuscar, Terser,
  javascript-obfuscator, `@electron/asar`, `aes-gcm`, AssemblyScript, wabt, Unity, MSVC/IL2CPP)
  remains an accepted dependency risk.
- The working tree is actively changing (uncommitted Java hardening, WASM/LLM evidence, asset
  encryption, docs); rerun checks and re-verify R5-1/R5-2 after parallel work settles and before
  any merge/release.

## Post-review remediation (implementer, 2026-12-16)

All round-5 findings were addressed in the working tree after the review snapshot; the original
findings above are preserved verbatim.

| # | Status | Remediation |
|---|---|---|
| R5-1 | Fixed | `scripts/electron-e2e.ps1` now guards repo/temp replacements with non-empty checks and rejects garbled repeated `<TEMP>` scrubs in hygiene; `benchmarks/raw/electron-demo/` regenerated (logs clean, 8 evidence files pass hygiene). |
| R5-2 | Fixed | `docs/wasm-protection.md` now documents the six owner-authorized Nexus Auto runs (baseline 3/3, 3/3, 3/3; WAT 3/3, 3/3, 2/3; total reported cost $0.033805), correct filenames, and the honest limitation. |
| R5-3 | Fixed | `docs/electron-auditing.md` (5 fixture / 12 adapter tests, `--max-archive-bytes` flag + 64 MiB bounds row, notices), `docs/security-review.md` (14/14), `docs/benchmark-results.md` (12/12, 5/5, 14/14), `docs/support-matrix.md` (duplicate Planned Electron row removed, counts updated), `THIRD_PARTY_NOTICES.md` (aes-gcm, AssemblyScript, wabt, @electron/asar). |
| R5-4 | Fixed | `crates/nrea-scan/src/jar.rs` exhausts the remaining inspection budget on overflow reads (`budget = 0`, `incomplete = true`) so lying headers cannot repeat decompression work. |
| R5-5 | Fixed | `schemas/assets.schema.json` rejects `.`/`..` labels and any `..` path segment; verified with `jsonschema` Draft 2020-12 (valid normal paths, invalid `..`/`a/../b`). |
| R5-6 | Fixed (residual documented) | `load_asset_key` now requires `schema_version`; exclusive-create TOCTOU remains a documented local-operator residual (key file permissions 0600 on Unix). |
| R5-7 | Fixed | Benchmark sanitizer handles flag-attached absolute paths (`-I/home/...`); new unit test `sanitize_command_strips_absolute_paths_including_flag_attached`. |
| R5-8 | Fixed | Java and WASM e2e hygiene reject any generic drive-letter absolute path in evidence; Electron hygiene rejects garbled scrub output. |
| R5-9 | Fixed | `fixtures/java-demo/build-hardened.ps1` restricts `-OutputDir` to `fixtures/java-demo/build` or the OS temp directory. |

Final state re-verified after remediation: `cargo fmt --check`, `cargo clippy --workspace
--all-targets -- -D warnings`, `cargo test --workspace` (all green), Electron 12/12 + 5/5,
server isolation 14/14, dotnet prep 8/8, AI harness tests 22/22, WASM 19/19 both, schema validation
`checked=50 failed=0`, secret scan clean.

## Overall verdict

The round 4 fixes in `ac9dc7f` and the current working tree are substantially effective: **R4-1
(privacy leak), R4-2, R4-3, R4-4, R4-5, R4-6, R4-8, N12, N13 are fixed**, and **R4-7 is fixed with
low schema/key residuals** (R5-5/R5-6). **R4-9 is not fixed** (documented historical evidence
debt), and round 3 residuals N2/N3/N11/N7 remain open/partial. No High/Critical security defect was
found in the new Java hardening, WASM fixture/tools, asset encryption, or extra tests; all read-only
checks pass (`cargo fmt`, `clippy -D warnings`, 143 Rust tests, Python/Node suites, schema
validation, secret scan).

Two Medium issues block a clean merge/release claim: **R5-1** (committed Electron raw evidence is
corrupted by the e2e scrubber's empty `$tempRoot` regex, while docs claim it is clean) and **R5-2**
(WASM docs claim the paid LLM benchmark was not run/no paid calls, while six Fireworks run files
with reported costs now exist in raw evidence — owner should confirm approval). The remaining Low
items (R5-3–R5-9) are documentation, residual-hardening, or local-footgun issues. The tree is **not
yet ready to merge/release** until R5-1/R5-2 and the documentation mismatches are fixed, the
parallel working-tree work is finished, and the full checks are rerun on the final state. No
commit/push was performed by this reviewer.
