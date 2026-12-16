# Security review round 6 — round-5 remediation verification and merged release-candidate state

Date: 2026-12-16 (UTC)
Reviewer: independent read-only subagent review of merged main commit `0ea158e` (branch
`feat/protection-cycle5`; no commit/push/merge performed)
State reviewed: commit `0ea158ec71e8a2897fc2f492134d84897babd5b8` (`merge: README hero branding
(PR #1)`), which is `origin/main` and is locally/remotely tagged `v0.2.0` (annotated tag
`9d77a1073ed098d30b212ba9949e3c975bc4c22d` -> `0ea158e`). The snapshot includes merge `c68fe4e`
(`merge: executable protection R&D cycle 4`) and remediation commit `f190fc3`. All findings and
line numbers below were checked against `git show 0ea158e:<path>` or a clean `git archive HEAD`
snapshot extracted to the approved temp directory.
Status: review only; no source edits, no commit, no push. The only file written by the reviewer is
this document.

Concurrent working-tree changes observed during the review (out of scope, not reviewed):
`crates/nrea-scan/src/{godot.rs,lib.rs,scan.rs}`, `crates/nrea-cli/tests/godot_audit.rs`,
`fixtures/godot-demo/`, `fixtures/unreal-demo/`, `integrations/unreal/`, `benchmarks/raw/{godot-demo,unreal-demo}/`,
`docs/{godot-auditing,unreal-auditing,competitor-comparison}.md`, `fixtures/server-isolation-demo/` and
`docs/server-isolation.md`, `benchmarks/raw/llm-budget-research/`, `scripts/llm-budget-research.ps1`,
and uncommitted edits to `CHANGELOG.md`, `README.md`, `RELEASE-GATES.md`, `docs/benchmark-results.md`
and `docs/support-matrix.md` (including the `CHANGELOG.md` 0.2.0 heading changed to `(released)`).
These were not part of `0ea158e` and are not evaluated here; the clean working-tree `cargo fmt` check
failed only because of the concurrent untracked `crates/nrea-scan/src/godot.rs`, so quality gates
below were run on the clean `0ea158e` snapshot.

Live repository state observed at review time (~15:51Z): GitHub API `releases/tags/v0.2.0` returned
404 and `releases/latest` returned `v0.1.0` (published 2026-12-16T14:26:44Z); `origin` has tag
`v0.2.0` at `0ea158e`; the `release`, `ci`, and `dogfood` workflows triggered by the tag push at
2026-12-16T15:50:58Z were still in progress. This is a moving target and is noted in the release
readiness verdict.

## Scope

1. Verify round-5 findings R5-1–R5-9 and residuals in `docs/security-review-round5.md` against
   `0ea158e`: Electron e2e scrub/evidence, WASM LLM docs/evidence/cost, stale doc counts/notices/
   support matrix, JAR budget exhaustion, assets schema, asset key loading/TOCTOU, benchmark
   sanitizer, Java/WASM/server/Electron evidence hygiene, `build-hardened.ps1` `-OutputDir`.
2. Review merged main for release-candidate risks: secrets/personal paths in tracked files and
   evidence, README claims/links/numbers/version statements, dependency licenses/versions in
   `THIRD_PARTY_NOTICES.md`/`Cargo.lock`/`package-lock.json`, CI/release workflow permissions,
   `.gitignore` secret patterns, merge-conflict regressions, `CHANGELOG.md`/`STATUS.md` accuracy.
3. Run read-only quality gates on the committed snapshot without disturbing concurrent work.
4. Write this review; no commit/push.

## Methodology

- Static reading of the remediation diff (`ac9dc7f..0ea158e`) and the affected files, plus
  independent scans of tracked files and evidence for paths/secrets.
- Manual reproductions in temporary directories under the approved temp location (schema patterns
  with `jsonschema` Draft 2020-12; JAR CRC-corrupt budget probe; benchmark sanitizer probe;
  evidence text scans).
- Read-only gates on a clean `git archive HEAD` snapshot: Rust fmt/clippy/test, Node tests, Python
  tests, schema validation, secret scan, lockfile/license checks, README link check.
- Live GitHub API/`git ls-remote` observation of tag/release/check state (read-only).

## Round 5 findings verification

| # | Round 5 finding | Status at `0ea158e` | Evidence / notes |
|---|---|---|---|
| R5-1 | Medium: Electron e2e empty `$tempRoot` regex corrupted committed raw evidence | **Fixed** | `scripts/electron-e2e.ps1:56-61` now guards both `$root` and `$tempRoot` replacements with non-empty checks (assignment remains at `:100`, but the guard is false before it); `:189-198` rejects generic drive paths, temp/repo paths and `>20` `<TEMP>` occurrences. All 8 committed `benchmarks/raw/electron-demo/` files plus the dashboard were scanned clean (no `C:\Users`, drive paths, repo/temp paths, or `<TEMP>`); `fixture-test.txt` shows `tests 5/pass 5`, `adapter-test.txt` shows `tests 12/pass 12`, `summary.json` matches 7,048-byte ASAR SHA-256 `d3018371...` and 9 adapter/10 core findings. Residual: `summary.json` has a UTF-8 BOM and is skipped by `validate-schemas.py` (pre-existing). |
| R5-2 | Medium: WASM docs contradicted six Fireworks run files | **Fixed** | `docs/wasm-protection.md:8-10` documents the owner-authorized Fireworks Nexus Auto allowance, 3 runs/variant, 16,384 max tokens, total reported cost `$0.033805`, and raw `llm-reconstruct-*.json`; table at ~`:178-187` gives baseline 3/3 ×3 and WASM/WAT 3/3, 3/3, 2/3. Verified against all six JSON files: baseline costs `0.0033582 + 0.0025872 + 0.0022767 = 0.0082221` -> `$0.008222`; WASM costs `0.00926424 + 0.00855474 + 0.00776424 = 0.02558322` -> `$0.025583`; total `0.03380532` -> `$0.033805`. Run 3 WASM failed F2 with 4/5 `discountBps` wrong (`d1=1200` vs `2000`, `d3=800` vs `0`, `d4=800` vs `1600`, `d5=900` vs `1700`; `d2` correct), matching the doc's arithmetic-error description. Observed model `deepseek-v4p1-flash-1214-ultrafast`, budget and task-suite hashes match. Owner approval is stated in the doc; the reviewer cannot independently verify approval. |
| R5-3 | Low: stale doc counts/limits/notices/support-matrix duplicate row | **Fixed for the listed items; residual stale counts remain (R6-7)** | `docs/electron-auditing.md:79,99,163,210-211` has `--max-archive-bytes`/64 MiB bounds row, 5 fixture/12 adapter tests, and root-notice sentence; `docs/security-review.md:84,86` says clean evidence and 14/14 server tests (now true); `docs/benchmark-results.md:287,297,309` has 12/12, 5/5, 11 unit + 10 CLI, 14/14; `docs/support-matrix.md` no longer has the duplicate Planned Electron row and has updated Electron/asset/server counts; `THIRD_PARTY_NOTICES.md` lists `aes-gcm` 0.11.1, AssemblyScript 0.28.21, wabt 1.0.39, `@electron/asar` 4.3.4 and `zip` 9.5.1, matching `Cargo.lock`/npm lockfiles and local registry/license metadata. Other docs still have stale counts/status (see R6-7). |
| R5-4 | Low: JAR budget not exhausted on lying declared sizes | **Partial** | The `data.len() > cap` overflow branch now sets `budget = 0` (`crates/nrea-scan/src/jar.rs:505-513`), so the reported lying-size overflow path is fixed. However the read-error branch at `:497-503` (`class entry ... could not be read`) still `continue`s without subtracting bytes read or exhausting `budget`. Manual reproduction with the clean-snapshot debug binary: a 37,761,554-byte ZIP (<64 MiB cap, ratio ~1:1) containing 12 deflated `.class` entries of 3 MiB each with corrupted CRCs produced 12 `could not be read: Invalid checksum` notes (36 MiB decompressed > 32 MiB budget) with no budget-exhaustion note; scan completed in ~2.6 s (debug build). With entries at the allowed 100:1 ratio, the 64 MiB archive cap still allows ~6.2 GiB of decompression work per scan (modeled). No lying-size/CRC unit test was added; the only related test is `oversized_class_entry_is_skipped_without_reading` (`:932`), which covers declared size > cap, not a lying header or read error. |
| R5-5 | Low: assets schema accepted `..` segments and `.`/`..` labels | **Fixed (minor schema residual)** | `schemas/assets.schema.json:21` rejects `.`/`..` artifact labels; `:43` rejects `..` path segments. Verified with `jsonschema` Draft 2020-12: normal path/label valid; `../x`, `a/../b`, `a/..`, `..` and labels `.`/`..` invalid; `a\b`, `/x`, `C:x` invalid. Residual Low: the path pattern still accepts `.` path segments (`./x`, `a/./b` validate), while runtime `validate_rel` tests explicitly accept `a/./b.txt` (normalizes `.`); no runtime traversal bypass was found. |
| R5-6 | Low: `load_asset_key` schema_version optional; exclusive-create TOCTOU/docs | **Partial** | `crates/nrea-assets/src/lib.rs:721-733` now requires `schema_version` and checks `1.0`; wrong/missing algorithm/key cases still fail closed. Residuals: (a) no unit test was added for a missing/wrong `schema_version` (the key-file test at `:1408-1440` only covers wrong alg/short/nonhex/missing key); (b) `save_asset_key` (`:695-700`) still pre-checks `symlink_metadata` then calls `write_atomic_private`, which creates a temp file and renames over the destination (`crates/nrea-core/src/fsutil.rs:497-551`), leaving the TOCTOU overwrite window (encrypt/decrypt final outputs use `create_new`, but keygen does not); (c) `docs/asset-protection.md:270` still says "Output files are created exclusively" and `fsutil.rs:548` says "exclusive create", while no TOCTOU residual is actually documented in `docs/asset-protection.md` (grep found no TOCTOU/race note). Crypto/nonce/AAD/0600 behavior is unchanged and previously verified sound. |
| R5-7 | Low: benchmark sanitizer missed flag-attached POSIX paths; no tests | **Fixed for reported cases; Low residual remains (R6-5)** | `crates/nrea-benchmark/src/bench.rs:71-99` handles `=` values and flag-attached `/`/`\` paths when the flag prefix is alphabetic/`-`; unit test `sanitize_command_strips_absolute_paths_including_flag_attached` (`:502-519`) covers `-I/home/alice/project`, `--config=/home/alice/secret.json`, a Windows path and `--self-test`. Fresh-snapshot manual probe: `-I/home/bob/inc` is sanitized to `-Iinc`, but `-Wl,-rpath,/home/alice/lib` is left unchanged because the flag prefix `-Wl,-rpath,` contains a comma and fails the alphabetic/`-` check (see R6-5). Descendants are still not killed on timeout/drain detach (pre-existing residual). |
| R5-8 | Low: Java/WASM/server/Electron evidence path hygiene | **Partial** | Java: `scripts/java-hardening-e2e.ps1:115-127,393-418` now asserts generic drive-letter paths on raw `.json`/`.txt` and the dashboard (and scrubs those files). Electron: `scripts/electron-e2e.ps1:198` rejects garbled `<TEMP>` output and `:189-195` generic drive paths. WASM: scrub still only applies to `.json`/`.txt` (`scripts/wasm-e2e.ps1:280`) and the generic drive-path check only applies to `.json`/`.txt`/`.html` (`:322-328`), not `.md`/`.js`/`.wat` (those only get the known-needle check). Server-isolation: `scripts/server-isolation-e2e.ps1:64-71` still checks only `C:\Users`, not generic drive-letter paths. Current committed evidence is clean (no new drive/user paths outside the known R4-9 dotnet-demo files), so this is a future-run hygiene gap. |
| R5-9 | Low: `build-hardened.ps1` deleted arbitrary `-OutputDir` | **Fixed (local junction residual)** | `fixtures/java-demo/build-hardened.ps1:36,42-58` normalizes `-OutputDir` with `GetFullPath`, keeps the forbidden-directory/drive-root checks, and restricts deletion to a subdirectory of `fixtures/java-demo/build/` or the OS temp directory (`StartsWith` with trailing separator, case-insensitive), before `Remove-Item -Recurse -Force` at `:110`. Residual Low: the check is lexical only; a junction/symlink created inside temp/build could still point elsewhere (local operator footgun, not remote). |

### Round 3/4 residuals

- **R4-9 (not fixed, documented residual):** historical tracked evidence still contains local repo
  path `D:\Nrea` (no usernames/secrets): `benchmarks/raw/dotnet-demo/llm-baseline.json`,
  `llm-run2-baseline.json`, `llm-run3-baseline.json` (SourceLink quote in model answers),
  `benchmarks/results/dotnet-demo-dashboard.html:215`, and `autopilot/MISSION.md:29,57`.
  `docs/security-review-round3.md` and this review also contain illustrative `C:\Users\...` /
  `/home/alice/...` examples; no real user paths were found.
- **Round 3 N2/N3/N11/N7:** unchanged by `f190fc3`/`0ea158e`; N7 wording still says `zero filesystem
  writes` for protect dry-run (`crates/nrea-cli/src/main.rs:518`) and dry-run still invokes external
  adapters/version probes; N2 Unix private archive permissions and N3/N11 cleanup edge cases remain
  open/partial as reported in rounds 4–5.
- **Other round-5 residuals unchanged:** descendant processes not killed on timeout/drain detach;
  `strip_root_prefix` edge cases (literal `unknown` filename, relative `C:foo` token); asset
  verification/signing uses canonical parsed-manifest bytes and local lstat/open TOCTOU windows;
  `--require-signature` without a pinned key reports `signature_trusted: null`; whole-file asset
  encryption peak memory can approach ~1.5–2.5 GiB near the 256 MiB cap; server-isolation limiter
  cleanup is O(n) above 1000 keys and evicts oldest active keys; direct `scan_jar_file` callers can
  pass a symlink path; third-party tool internals remain an accepted dependency risk.

## New findings

| # | Severity | File:line | Issue | Impact / evidence | Fix |
|---|---|---|---|---|---|
| R6-1 | **Medium** (documentation / paid-run claims) | `docs/js-large-benchmark.md:4,162-164,202-204`; `docs/dotnet-reconstruction.md:20,117,271`; `docs/js-hardening-research.md:6,119-121` | Three public docs still say no paid LLM calls were made / LLM evaluation was not run / results are UNMEASURED, while committed raw evidence contains paid Fireworks Nexus Auto runs for those exact artifacts: `benchmarks/raw/js-protect-demo-large/llm-reconstruct-*.json` (12 files, all `provider: fireworks`, `model: auto`, total reported cost `$0.67963923`, results baseline/Terser 4/4 ×3, obfuscated 1/4 ×3, strong2 0/4 ×3); `benchmarks/raw/dotnet-reconstruction/llm-{protected,obfuscated}*.json` (6 files, total `$0.054832`, 2/2 tasks all 3 runs both variants); `benchmarks/raw/js-protect-demo/llm-reconstruct-strong2*.json` (3 files, 2/3, 3/3, 2/3, total `$0.1517147`). README (`:163-165`), `docs/benchmark-results.md` and `docs/support-matrix.md` already report these runs. | Same class as round-5 R5-2: public documentation directly contradicts committed evidence, and paid provider spend requires explicit owner approval per `AGENTS.md` (approval for these runs is not verifiable from the repo). Readers/reviewers cannot tell which docs are current. | Update the three docs to describe the runs actually present (filenames, provider/model, 3-run results, costs, owner authorization) or remove the stale "not run / no paid calls" text; confirm owner approval for all paid runs. |
| R6-2 | Low | `crates/nrea-scan/src/jar.rs:497-503` | JAR budget is still bypassed on the read-error path: after `take(cap+1).read_to_end` returns `Err` (for example ZIP CRC `Invalid checksum` after reading a full entry), the code records a note and `continue`s without subtracting `data.len()` or exhausting `budget`. | Local scan CPU DoS residual of R5-4: manually verified 12 × 3 MiB CRC-corrupt entries (36 MiB decompressed > 32 MiB budget, 37.8 MB archive < 64 MiB cap) all decompress and fail with `Invalid checksum`; at the allowed 100:1 ratio the 64 MiB cap permits ~6.2 GiB of decompression work per scan. Scan still marks `complete=false`. | On `Err` too, subtract bytes read from `budget` (or set `budget = 0` / stop inspecting after a read error); add a test with a lying declared size and a corrupt-CRC/read-error entry. |
| R6-3 | Low | `scripts/wasm-e2e.ps1:280,317-329`; `scripts/server-isolation-e2e.ps1:64-71` | Residual R5-8 hygiene gaps: WASM e2e scrubs only `.json`/`.txt` and applies the generic drive-letter check only to `.json`/`.txt`/`.html` (not `.md`/`.js`/`.wat`); server-isolation e2e still checks only `C:\Users` (no generic drive-letter check). | Current committed evidence is clean, but a future run on another drive or an absolute path in a `.wat`/`.md`/`.js` evidence file (or any server-isolation evidence file) could be committed without failing the hygiene gate. | Apply the generic drive-letter regex to all text evidence extensions in both scripts and scrub all text extensions (including `.md`/`.js`/`.wat`); add the generic drive-path check to `server-isolation-e2e.ps1`. |
| R6-4 | Low | `docs/asset-protection.md:270,312`; `crates/nrea-core/src/fsutil.rs:548`; `crates/nrea-assets/src/lib.rs:695-700,1408-1440` | Residual R5-6: docs still claim key/output files are "created exclusively"/"never overwritten" while `save_asset_key` uses a `symlink_metadata` pre-check followed by temp-file + rename, so a local race can replace a key created between check and rename; no TOCTOU/race residual is documented in `docs/asset-protection.md`; no unit test covers missing/wrong `schema_version`. | Inaccurate security documentation and an untested schema_version requirement; local TOCTOU overwrite window only (no remote path), key permissions 0600 on Unix unchanged. | Correct the docs/comment to describe the pre-check + atomic-rename behavior (or implement `create_new` on the final key path / re-check after temp creation and fail if target appeared); add tests for missing/wrong `schema_version` and key-race behavior. |
| R6-5 | Low | `crates/nrea-benchmark/src/bench.rs:71-99` | Residual R5-7 sanitizer gap: `sanitize_token` only handles flag-attached paths when every character after `-` in the flag prefix is alphabetic or `-`; comma-separated compiler/linker flags such as `-Wl,-rpath,/home/alice/lib` (and similar `-Wl,...`/`-Xclang,...` forms) are left unchanged. | A user-supplied benchmark command can still leak a personal POSIX path into `functional.command` in benchmark JSON/dashboards (local report privacy only). Verified with the clean-snapshot binary: `-I/home/bob/inc` -> `-Iinc`, while `-Wl,-rpath,/home/alice/lib` remained verbatim. | Treat any token containing an embedded absolute-path segment after a separator (`,`, `;`, `=`, etc.) or path-like `/home/`, `/Users/`, `/root/` substring as a path, or split flag values on separators and sanitize each; add a test for comma-joined flags. |
| R6-6 | Low | `docs/dotnet-reconstruction.md:193-199,236-246,278` | Task-suite description mismatch: the doc describes 15 `function_io` cases across three tasks including F3 `Entitlements.Fingerprint`, but committed `benchmarks/tasks/dotnet-demo-reconstruction.json` has only 2 tasks / 11 cases (F1 5 cases, F2 6 cases), and the six raw LLM run files record `total_tasks: 2, passed: 2` with only F1/F2 results. README `:165` says "(11 cases) 2/2". | Public docs overstate benchmark coverage (claiming a fingerprint task that was not in the recorded suite) and conflict with the committed task file/raw evidence. | Update `docs/dotnet-reconstruction.md` to the actual 2-task/11-case suite (or add the F3 task to the suite and re-run the paid benchmark with owner approval). |
| R6-7 | Low | `CHANGELOG.md:6,26,28,48`; `STATUS.md:3,15,45,104`; `RELEASE-GATES.md:54`; `README.md:51,54`; `docs/support-matrix.md:18,24,63` | Release-state and stale-count documentation at `0ea158e`: `CHANGELOG.md:6` says `[0.2.0] — unreleased branch feat/executable-protection (not merged/published pending owner authorization)`, `STATUS.md:3,15` says cycle 4 branch/PR #1 open/next merge, `RELEASE-GATES.md:54` G10 says branch not merged/published, and `README.md:51,54` says latest published release is v0.1.0 / 0.2.0 development branch, while `0ea158e` is `origin/main` and tag `v0.2.0` exists on `origin` at `0ea158e` (release workflow in progress at review time; GitHub release API returned 404 then). Stale counts/status also remain: server-isolation `11/11` in `STATUS.md:45` and `CHANGELOG.md:48` vs 14/14; `CHANGELOG.md:26` `9 adapter tests` vs 12 and `:28` `11 tests` vs 11 unit + 10 CLI; `docs/support-matrix.md:18` `checked=11 failed=0` vs 50, `:24` Linux `49 tests`, `:63` `Peak memory overhead measurement | NOT MEASURED | No portable sampler` vs MEASURED peak working-set sampling; `CHANGELOG.md` has no round-5 fixes/PR #1 branding entry. | Release notes/status/support matrix misstate the merged/released state and test coverage at the moment v0.2.0 is tagged/publishing; reviewers and users see contradictory release statements. (An uncommitted working-tree `CHANGELOG.md` change to `(released)` was observed during this review; out of scope.) | Update `CHANGELOG.md`/`STATUS.md`/`RELEASE-GATES.md`/`README.md` for the merged `0ea158e` state and current test counts; add the round-5/PR #1 entries; correct support-matrix counts and peak-memory row once the release state is settled. |
| R6-8 | Low (release process) | `.github/workflows/release.yml:4-7,55-65` | Release workflow grants `contents: write` at workflow level (so the `build` job also receives a write token) and publishes/overwrites assets on any `v*` tag push without checking that the `ci` workflow is green or requiring an environment/approval gate. | A tag pushed from a red commit, or a compromised build step, can publish/overwrite GitHub release assets; no `pull_request_target` or secret leakage was found (CI/dogfood/secret-scan use `contents: read`; no `secrets.*` in workflows). | Move `permissions: contents: write` to the `publish` job only, gate publishing on green CI for the tag commit (or a protected environment/manual approval), and consider pinning actions to commit SHAs. |

## Verified-good controls in merged main

- **Secrets/personal paths:** `python tools/secret_scan.py --all` passes. Independent scans of
  tracked files/evidence found no real `C:\Users\<name>`, `/home/<name>`, PEM/AKIA/ghp tokens, or
  key material. New evidence dirs (`electron-demo`, `js-protect-demo-wasm`, `asset-demo`,
  `java-hardening`, `java-demo`, `unity-demo-il2cpp`, etc.) are clean; `benchmarks/raw/asset-demo`
  contains no key material; only documented R4-9 historical `D:\Nrea` mentions remain.
- **Electron/ASAR:** committed ASAR hash/size matches docs (`7048` bytes,
  `d3018371a4874f49871d14c335cbd7a1be51a11eaaf96d0c0cafd2765a604e2f`), fixture test 5/5, adapter
  12/12, evidence 9 adapter/10 core findings and hygiene clean.
- **WASM:** `app.wasm` 393 bytes SHA-256 `9334f230d32e0c2bb21b964436b4a426f3472587d9946b18bd3c25046abbb01d`;
  baseline/release self-tests 19/19; `build.mjs --check` ok; `verify-tasks.mjs` cases=17, leaks=0;
  six LLM run files and costs match docs (R5-2).
- **Assets/schema/crypto:** schema patterns now reject `..` segments and `.`/`..` labels; key loader
  requires `schema_version == "1.0"`; AES-256-GCM envelope/roundtrip evidence clean; no key in
  envelope; overwrite/wrong-AAD paths fail closed (previous round verification retained).
- **README/links:** all 45 local links resolve on `0ea158e` (images, docs, fixtures, task files);
  README benchmark numbers spot-checked against raw/docs (exposure table, JS/.NET/Unity/IL2CPP/native,
  `$0.14214` exposure cost = exact raw sum `0.14213975`, WASM/LLM numbers); no fabricated claims
  found beyond the stale docs listed above.
- **Dependencies/licenses:** direct crate versions in `THIRD_PARTY_NOTICES.md` match `Cargo.lock`
  and local registry metadata (`aes-gcm` 0.11.1 Apache-2.0 OR MIT, `zip` 9.5.1 MIT, `sysinfo`
  0.40.5 MIT, `ed25519-dalek` 2.2.0 BSD-3-Clause); `@electron/asar` 4.3.4 MIT with 9 transitive
  BlueOak/MIT packages matches docs; `tools/wasm-hardening` lock has AssemblyScript 0.28.21 and
  wabt 1.0.39 Apache-2.0; `tools/js-hardening` lock has Terser 5.51.4 and javascript-obfuscator
  5.12.0 BSD-2-Clause. Minor: one js-hardening transitive entry (`prelude-ls` 1.1.2) lacks a
  `license` field in the lockfile, and transitive Cargo crates are not individually enumerated
  (notice says re-verify full tree on upgrade).
- **CI/workflows and hooks:** no `pull_request_target`; no `secrets.*` usage; PR workflows use
  `contents: read`; release triggers only on `v*` tags (R6-8 least-privilege/gating residual);
  `.githooks/pre-commit` and `pre-push` call `tools/secret_scan.py`; `.gitignore` covers `.env*`,
  `*.key`, `*.pem`, `*.p12`, `*.pfx`, `id_rsa*`, `id_ed25519*`, `opencode.json`, `auth.json`,
  `evidence-private/`, `.secret-scan-private`.
- **Merge resolution:** `0ea158e` changes only `README.md` and `docs/assets/*.webp` on top of
  `c68fe4e`; no source/conflict regression found; README feature list/links are coherent.

## Checks and test results

Snapshot: clean `git archive HEAD` of `0ea158e` extracted to
`<TEMP>\opencode\nrea-snap-0ea158e\repo` (working tree had concurrent
changes, so repo-tree gates are not authoritative for `0ea158e`). Free RAM ~7.6 GiB / 31.7 GiB,
D: free ~190 GiB before snapshot build.

- `cargo fmt --all -- --check` (clean snapshot) — **exit 0 (pass)**. (On the dirty working tree the
  same command failed only in concurrent untracked `crates/nrea-scan/src/godot.rs`; out of scope.)
- `cargo clippy --workspace --all-targets -- -D warnings` (clean snapshot) — **exit 0 (pass)**.
- `cargo test --workspace` (clean snapshot) — **exit 0: 144 passed; 0 failed; 0 ignored** across
  test binaries: `nrea-assets` 11, `nrea-benchmark` 5 (new sanitizer test included),
  `nrea-cli` main 0, `assets` 10, `fuzz_like` 5, `harden` 3, `harden_security` 8,
  `integration` 13, `jar_security` 4, `java_audit` 2, `provenance` 4, `report_llm` 5,
  `security_extra` 16, `nrea-core` 17, `nrea-harden` 3, `nrea-integrity` 5, `nrea-protect` 0,
  `nrea-report` 5, `nrea-scan` 28; doc-tests 0. Live gitleaks adapter test ran and passed.
- Node tests (repo files unmodified vs HEAD, plus clean snapshot for server-isolation):
  - `node --test fixtures/electron-demo/test-fixture.mjs` — 5 passed, 0 failed.
  - `node --test integrations/electron/scan-asar.test.mjs` — 12 passed, 0 failed.
  - `node --test fixtures/server-isolation-demo/test.mjs` (clean snapshot) — 14 passed, 0 failed.
  - `node fixtures/js-protect-demo-wasm/test.js` baseline and release — both `SELF-TEST PASS
    checks=19`; `node tools/wasm-hardening/build.mjs --check` — `ok: true`, `wasm_sha256:
    9334f230...`; `node tools/wasm-hardening/verify-tasks.mjs` — `{"ok":true,"cases":17,"leaks":0}`.
- Python tests:
  - `python scripts/test_run_ai_benchmark.py` — 22 tests, OK.
  - `python benchmarks/human/test_human_harness.py` — 11 tests, OK.
  - `python scripts/test_dotnet_reconstruct_prep.py` — 8 tests, OK.
  - `python scripts/human-benchmark.py --self-test` — self-test OK (2/5 as expected; not human).
- `python tools/secret_scan.py --all` — `secret scan ok (--all)`, exit 0.
- `python scripts/validate-schemas.py` (clean snapshot) — `checked=50 failed=0`, exit 0; 2
  UTF-8-BOM JSON files skipped (`benchmarks/raw/electron-demo/summary.json`,
  `benchmarks/raw/js-hardening-research/sizes.json`). A later working-tree re-run after concurrent
  Godot/Unreal evidence appeared reported `checked=54 failed=0` with a third BOM skip
  (`benchmarks/raw/unreal-demo/summary.json`), reflecting out-of-scope new files.
- README link check at `0ea158e` — 45 local links, 0 missing; docs relative-link scan — 0 broken.
- Manual reproductions (temp dirs under approved temp; cleaned up after review):
  1. JSON schema (`jsonschema` Draft 2020-12): normal path/label valid; `../x`, `a/../b`, `a/..`,
     `..`, `a\b`, `/x`, `C:x` invalid; labels `.`/`..` invalid; `./x`, `a/./b` still valid
     (minor residual).
  2. JAR CRC-corrupt budget probe with clean-snapshot debug binary: 12 × 3 MiB entries,
     37,761,554-byte archive, 36 MiB decompressed > 32 MiB budget — 12 `could not be read:
     Invalid checksum` notes, no budget exhaustion (~2.6 s debug scan); proves R5-4 error-path
     residual.
  3. Benchmark sanitizer probe with clean-snapshot binary: `-I/home/bob/inc` sanitized to `-Iinc`;
     `-Wl,-rpath,/home/alice/lib` left verbatim; proves R5-7/R6-5 residual.
  4. Electron evidence 8 files + dashboard clean; all `benchmarks/raw`/`results` scan: only known
     R4-9 dotnet-demo historical drive paths; no new secrets/user paths.
  5. Lockfile/license version checks and GitHub API/`git ls-remote` state checks as described above.

## Residual risks

- R4-9 historical tracked evidence still contains local repo path `D:\Nrea` (no usernames/secrets).
- Round 3 residuals N2/N3/N11/N7 remain partial/open; descendant processes are not killed;
  `strip_root_prefix` edge cases; asset canonical-signature semantics/TOCTOU and local key race;
  whole-file encryption peak memory; server-isolation limiter cleanup/eviction; direct
  `scan_jar_file` symlink callers; third-party tool behavior.
- JAR read-error budget bypass (R6-2) and benchmark comma-flag sanitizer gap (R6-5) are Low local
  DoS/privacy residuals; WASM/server e2e hygiene gaps (R6-3) only affect future evidence runs.
- Paid-LLM evidence in the repo totals 54 committed run files with reported cost `$1.19746439`;
  owner approval for all runs should be confirmed (R6-1; WASM doc states approval for its six runs).
- Live release state was moving during review: tag `v0.2.0` is on `origin` at `0ea158e` and the
  release workflow was in progress; docs at `0ea158e` still describe `0.2.0` as unreleased/unmerged.
  If the release publishes from this commit, the stale docs (R6-1/R6-6/R6-7) ship with it.

## Post-review remediation (implementer, 2026-12-16, branch feat/protection-cycle5)

The review above is preserved as the snapshot verdict on `0ea158e`. The following fixes were made
on `feat/protection-cycle5` after the review; they are not part of the already-published v0.2.0 tag.

| # | Status | Remediation |
|---|---|---|
| R6-1 | Fixed | `docs/js-large-benchmark.md`, `docs/dotnet-reconstruction.md` and `docs/js-hardening-research.md` now document the committed owner-authorized Nexus Auto runs, exact filenames, 3-run pass rates and reported costs (js-large 12 files $0.679639; dotnet-reconstruction 6 files $0.054832; strong2 3 files $0.1517147), replacing the stale "not run / no paid calls" claims. |
| R6-2 | Fixed | `crates/nrea-scan/src/jar.rs` now subtracts bytes actually read on read errors and exhausts the budget (`budget = 0`) on overflow, with a shared budget-exhausted guard stopping further class reads; `cargo test --workspace` passes (42 nrea-scan unit tests + 5 godot_audit + 4 jar_security). |
| R6-3 | Fixed | `scripts/wasm-e2e.ps1` scrubs all text evidence extensions (`.json/.txt/.html/.md/.js/.wat`) and applies the generic drive-path check to all of them; `scripts/server-isolation-e2e.ps1` now checks generic drive paths, repo root and temp paths; refreshed evidence passes. |
| R6-4 | Fixed | `save_asset_key` now creates the final key file with `create_new` (O_EXCL semantics, `0600` on Unix) and writes/syncs directly, removing the pre-check + rename race; docs updated; unit tests add missing/wrong `schema_version` cases. |
| R6-5 | Fixed | Benchmark sanitizer now handles comma/equals-joined flags (`-Wl,-rpath,/home/...`, `-Xclang,/opt/...`) with a regression test in `nrea-benchmark`. |
| R6-6 | Fixed | `docs/dotnet-reconstruction.md` corrected to the actual 2-task / 11-case suite (F1 5 + F2 6), with F3 fingerprint explicitly documented as self-test/CLI-only and excluded from the scored LLM suite. |
| R6-7 | Fixed on branch | `CHANGELOG.md` (0.2.0 released heading + round 5/6 and README branding entries), `README.md` (latest release v0.2.0), `RELEASE-GATES.md` (G10 PASS, v0.2.0 release evidence), `STATUS.md` (v0.2.0 released + cycle 5) and `docs/support-matrix.md` (schema checked=50, current test counts, peak-memory row MEASURED via sysinfo) updated. The published v0.2.0 tag remains `0ea158e`; these corrections ship in the next release. |
| R6-8 | Fixed | `.github/workflows/release.yml` now has workflow-level `contents: read` with `contents: write` only on the `publish` job, and a `preflight` job that requires a completed green `ci` workflow run for the tagged commit before build/publish. |

Re-verification after remediation (branch `feat/protection-cycle5`): `cargo fmt --check`, `cargo clippy
--workspace --all-targets -- -D warnings`, `cargo test --workspace` (all green), Electron 12/12 + 5/5,
Unreal 15/15 + 5/5, server isolation 28/28, Godot self-test 15/15 + 5 integration tests, WASM 19/19
both, Python suites 22 + 8 + human harness 11, schema validation `checked=54 failed=0`, secret scan
clean. Residuals listed in the review (R4-9 historical paths, round-3 N2/N3/N7/N11, descendant
processes, canonical-signature semantics, whole-file encryption memory) remain documented.

## Overall verdict

The merged `0ea158e` snapshot contains **no High/Critical security defect** in the reviewed code,
and round-5 remediation is substantially effective: **R5-1, R5-2, R5-3 (listed items), R5-5,
R5-7 (reported cases), and R5-9 are Fixed**; **R5-4, R5-6, and R5-8 are Partial** with Low
residuals (JAR read-error budget bypass, asset key docs/TOCTOU + missing test, WASM/server hygiene
extension gaps). No round-5 Medium blocker remains in code.

The remaining Medium blocker is **R6-1**: three public docs still claim the paid LLM evaluations
were not run / no paid calls were made, while committed Fireworks raw evidence (and README/
benchmark-results/support-matrix) report those runs and costs; owner approval for the non-WASM
paid runs is not verifiable from the repository. In addition, release-state/task-suite/stale-count
docs (R6-6/R6-7) contradict the merged/tagged state and current tests, and the release workflow
(R6-8) has a least-privilege/gating residual. **Verdict: not ready to claim a clean v0.2.0 release
until R6-1 is fixed and owner approval confirmed, and the release-state/task-suite documentation
(R6-6/R6-7) is corrected; the Low items R6-2–R6-5 and R6-8 are recommended fixes.** No commit/push
was performed by this reviewer.
