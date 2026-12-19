# Security review round 9 — cycle-9 merged code and round-8 remediation verification

Date: 2026-12-16 (UTC)
Reviewer: independent read-only subagent review of merged main commit `ebcb3e6` and release commit
`3448081` (branch `feat/protection-cycle10`; no commit/push/merge performed)
State reviewed: commit `ebcb3e6a519fb2a9441d5e621b67f03cc660e09f` (`merge: protection R&D cycle 9
(UnityFS, Java reconstruction, SDK verifiers, planner integration, regression expansion, security
round 8 fixes)`) and release commit `34480813ac27e62c503d6642940d74164d6ea6b0` (`chore: release
v0.6.0`), whose tree differs only in version bumps, docs and script defaults. All findings and line
numbers below were checked against clean `git -c core.autocrlf=false archive 3448081` LF snapshots
and a default `git archive` snapshot extracted to the approved temp directory; all snapshots, probe
fixtures and copied test-only `@electron/asar` modules were removed after the review.
Status: review only; no source/test/evidence/doc edits, no commit, no push. The only file written by
the reviewer is this document.

Snapshot note (line endings): the default Windows `git archive` extraction converted un-attributed
text files to CRLF (for example `javap.txt` 30,533 LF bytes became 31,426 CRLF bytes), while
`.gitattributes` now pins the Unreal `.ucas`/`.utoc`/`.pak`/`Game.pch` and Electron `.exe` fixtures
as `-text`; `.ucas` stayed 116 bytes and `Game.pch` was tracked in both snapshots. Authoritative
Node/Python/cargo checks below were run on the LF snapshot unless noted; committed-snapshot line
numbers are identical in both extractions.

Concurrent working-tree changes observed during the review (out of scope, not reviewed): modified
workflows, `CHANGELOG.md`, `README.md`, `docs/sdk-verifiers.md`, `docs/support-matrix.md`,
`docs/testing.md`, `docs/security-review-round8.md`, `benchmarks/raw/sdk-verifiers/*`,
`integrations/dotnet/*`, `scripts/verifier-sdk-tests.ps1`, `scripts/verify-all.*`; new dotnet
self-test, Tauri/Unity IL2CPP auditing, higher-budget sweep files, docs and fixtures. All findings
and gates below are against the committed `ebcb3e6`/`3448081` snapshots only. The shared existing
cargo target directory (`D:\Nrea\target`) was reused as instructed (no new target directory was
created); a debug `nrea 0.6.0` snapshot binary was built there for probes.

Live repository/release state observed during the review (read-only `gh` API / `git ls-remote`;
state moved during the review):
- Initial check (~18:50Z): no `v0.6.0` tag or GitHub release; `ci` run `49876702602` on `ebcb3e6`
  and `49876779470` on `3448081` were in progress; secret-scan/dogfood were green.
- Later checks (~18:52–18:57Z): annotated tag `v0.6.0` = `44fd6c5ef1c50a676f5ba4b8cb44fca28455f2b4`
  points to commit `3448081`; GitHub release `v0.6.0` exists, not draft/prerelease, published
  `2026-12-16T18:52:23Z`, but **`assets: []` (zero assets uploaded)**; release workflow run
  `49877182599` was created `18:52:21Z` and observed cancelled at `18:56:48Z` and then queued again
  (preflight job queued `18:56:57Z`, `updatedAt` `18:57:02Z`). `gh release view v0.5.0` still shows
  six assets with the hashes documented in `docs/release-verification.md`.
- `powershell scripts/verify-release.ps1 -Version v0.6.0` against the live release failed with
  `RESULT: FAIL - Release 'v0.6.0' has no published assets yet` (exit 1; work directory cleaned).
- Tag-branch checks observed green: `ci` `49877182568`, `secret-scan` `49877182620`, `dogfood`
  `49877182817` on `3448081`; `ci` `49876779470`, `secret-scan` `49876779484` on `main`
  `3448081`; `ci` `49876702602`, `secret-scan` `49876702721`, `dogfood` `49876702710` on
  `ebcb3e6`. The release workflow itself was not green at observation.

## Scope

1. Verify round-8 findings R8-1–R8-8 and residuals in `docs/security-review-round8.md` against
   `ebcb3e6`/`3448081`.
2. Review cycle-9 merged code:
   - UnityFS adapter `integrations/unity/scan-unityfs.mjs` + tests/fixtures.
   - Java reconstruction prep `scripts/java-reconstruct-prep.py` + tests/tasks/artifact dirs.
   - SDK verifiers `integrations/java/NreaManifestVerifier.java`,
     `integrations/python-verifier/verify_manifest.py`,
     `integrations/javascript/verify-manifest.mjs` + tests/scripts.
   - Planner cycle-8 integration `crates/nrea-plan`.
   - Regression suite expansion `scripts/regression-benchmarks.ps1` + evidence hygiene.
   - Docs/support matrix/release verification/SUBMISSION-CHECKLIST claims for v0.6.0.
3. Run read-only quality gates on clean snapshots and write this review.

## Methodology

- Static reading of the cycle-9 diff (`da58ca3..3448081`) and all in-scope files, plus targeted
  searches for execution/network/write patterns, path/secret leakage, integer bounds and panics.
- Manual reproductions in temporary directories under the approved temp location: mocked-`gh`
  `verify-release.ps1` API-digest mismatch probe; live `verify-release.ps1 -Version v0.6.0` check;
  crafted ELF `.dynsym` hostile timing probe; patched-DEX duplicate `class_data_item` and oversized
  string budget probes; AI harness malformed provider-response and `main()` probes; summarizer
  large-finite-cost probe; UnityFS fixture-to-planner probe; Java artifact expected-value search;
  live release/tag/workflow checks.
- Read-only gates on the clean LF `3448081` snapshot: Rust fmt/clippy/test reusing existing
  `D:\Nrea\target`, all Node adapter/fixture suites, all Python suites, Java/Python/JS SDK verifier
  tests and cross-language script (run in the temp snapshot only), schema validation, secret scan,
  shell/PowerShell syntax checks, README local-link check, independent changed-file path scan.
- No commit, push, merge or repository modification was performed by this reviewer.

## Round 8 findings verification

| # | Round 8 finding | Status at `ebcb3e6`/`3448081` | Evidence / notes |
|---|---|---|---|
| R8-1 | Low: PowerShell release verifier executes Windows binary despite GitHub API digest mismatch | **Fixed** | `scripts/verify-release.ps1:265-278` now sets `shaStatus = "FAIL (API digest mismatch)"` on mismatch, so `$verifiedBinaries` is false; smoke gate `:297-300` refuses. Mocked-`gh` probe with matching `.sha256`/size and deliberately wrong API digest: exit 1, `Windows smoke checks refused ... binary was not executed`, `smoke` directory absent. |
| R8-2 | Low: Unreal fixture `Game.pch` ignored on clean checkout and `.ucas` line endings unpinned | **Fixed** | `git ls-tree` confirms `fixtures/unreal-demo/release/Game/Intermediate/Build/Win64/Game.pch` (71 bytes) tracked; `.gitattributes:2-6` pins `.ucas`/`.utoc`/`.pak`/`Game.pch`/Electron `.exe` as `-text`; `.gitignore:30-32` un-ignores the PCH. Clean LF and default snapshots: `.ucas` 116 bytes; `node --test integrations/unreal/scan-unreal.test.mjs` = 19 pass / 0 fail; `fixtures/unreal-demo/test-fixture.mjs` = 7 pass / 0 fail. |
| R8-3 | Low: ELF `.dynsym` per-symbol name scan CPU amplification | **Fixed** | `crates/nrea-scan/src/native.rs:76-78,1463-1466` bounds each symbol-name scan to `MAX_ELF_DYNSYM_NAME_SCAN_BYTES = 4096`. Hostile ELF64 probes (2,000 and 20,000 defined global symbols pointing at one 4 MiB no-NUL `.dynstr`; 4.24 MB and 4.67 MB files) with debug `nrea 0.6.0`: 124 ms and 269 ms wall clock, exit 0, `NREA-NATIVE-007` Low, `complete=false` with unreadable-name note. Prior round-8 release probe took 37.8 s. Pre-existing section-name loop (`native.rs:1674-1688`) remains unbounded-NUL (residual). |
| R8-4 | Low: DEX duplicate `class_data_item` / cumulative fields / oversized-string budgets | **Fixed** | `integrations/android/scan-dex.mjs:343,372-376,391-394,420-422,464-470` skips duplicate `class_data_off`, enforces cumulative field and method caps, and charges oversized string scan windows to `maxDexTotalStringBytes`. Probe: fixture DEX with second class `class_data_off` patched to the first parsed in 1.42 ms with `complete:false` and limited reason `duplicate class_data_item offset skipped`; oversized probe (`maxDexStringBytes:4`) skipped 10 strings with `total_string_bytes_scanned=41`, `complete:false`. Android tests 20 APK + 15 DEX + 8 fixture pass. Note: no dedicated hostile duplicate/oversized regression test was added to the committed suite (manual probe only). |
| R8-5 | Low: malformed AI provider JSON shapes abort paid runs / uncaught exceptions | **Fixed** | `scripts/run-ai-benchmark.py:584-645` validates Anthropic/Google response shapes like OpenAI-compatible; `:707-717` catches `TypeError`/`ValueError`/`AttributeError` in the per-task loop. Direct probes: OpenAI `choices:"bad"` and `[null]` -> `ValueError`; Anthropic `content:null`, `[null,{text:3}]`, `usage:"bad"` -> safe empty text/usage; Google `candidates:[null]` -> `ValueError`, `content:null`/`usageMetadata:null`/bad parts -> safe empty text/usage. `main()` with a raising caller recorded `provider_error`, wrote `out.json` with `failure_summary.counts.provider_error=1` and `result.error_type=ValueError` instead of aborting. Harness tests 27 pass. |
| R8-6 | Low: inaccurate v0.5.0 release-verification hashes/run and stale release-state docs | **Partially fixed at `ebcb3e6`; re-broken at `3448081` (new R9-1)** | At `ebcb3e6` the v0.5.0 record was corrected to the live v0.5.0 hashes/run `49873825180`. At `3448081` `docs/release-verification.md:77-92` was relabeled **v0.6.0** while still listing the exact v0.5.0 sizes/hashes, the v0.5.0 workflow run `49873825180`, and smoke output `nrea 0.5.0`; the live v0.6.0 release has zero assets at observation and its workflow is queued. `docs/release-candidate.md`, `docs/launch-drafts.md`, `docs/SUBMISSION-CHECKLIST.md` remain stale. See R9-1. |
| R8-7 | Low: `verify-all` omitted fixture self-tests and docs coverage | **Partially fixed (new R9-6)** | `scripts/verify-all.ps1:443-455` now runs `fixtures/native-audit-demo/self-test.ps1`; both harnesses add Java prep and Unity tests, and e2e lists add Unity/SDK scripts. Still omitted: native-audit self-test in `scripts/verify-all.sh`; `fixtures/native-exports-demo/self-test.py` in both default harnesses; `docs/testing.md:100-112` lacks native-exports self-test and lists only PowerShell native-audit. See R9-6. |
| R8-8 | Low: summarizer accepts/emits non-standard `NaN`/`Infinity` | **Partially fixed (new R9-5)** | `scripts/summarize-ai-runs.py:313-324` rejects non-finite input values (`_number` returns `None`); tests 13 pass. However aggregate cost sums (`:498,:555`) of finite huge values can overflow and `json.dumps` (`:941`) still defaults to `allow_nan=True`: probe with two runs `reported_cost_usd: 1e308` produced `"reported_cost_usd": Infinity` in summary JSON and `Reported cost USD: inf` in Markdown. See R9-5. Markdown cell escaping residual unchanged. |

### Earlier residuals

- **R4-9 (unchanged, documented residual):** historical tracked evidence still contains local repo
  path `D:\Nrea` (no usernames/secrets) in old dotnet-demo evidence/dashboards and
  `autopilot/MISSION.md`. Independent scan of the 261 cycle-9 changed files found no `C:\Users`,
  `D:\Nrea`, or local username hits; only synthetic test paths (`/home/demo`, `/home/alice`,
  `/home/work`, `/home/carol`, `/home/someone`) in tests/docs. `python tools/secret_scan.py --all`
  passes on the clean snapshot.
- **Round 3 residuals N2/N3/N7/N11 and round-5 residuals:** unchanged (Unix private archive
  permissions, cleanup edge cases, dry-run wording, external adapter probes, descendant process
  cleanup, `strip_root_prefix` edge cases, canonical parsed-manifest verification/local lstat/open
  TOCTOU windows, `--require-signature` trust `null`, legacy whole-file encryption memory cap,
  server-isolation limiter eviction, direct `scan_jar_file` symlink callers, third-party tool
  behavior).
- **Round-7 residuals unchanged:** exported `readZipDirectory` helpers lack the cumulative
  inspected-byte budget that `scanArchive` enforces; iOS `parseBinaryPlist` throws `RangeError` on
  extreme finite dates (handled fail-closed by `scanArchive`); Node/Python stat-then-read local
  TOCTOU; release workflow actions are tag-pinned rather than commit-SHA pinned; paid-LLM approval
  provenance cannot be independently verified from the repository.
- **Round-8 residuals unchanged:** `scripts/validate-schemas.py` still reads strict UTF-8 rather
  than `utf-8-sig` (future BOM JSON would skip, not fail); legacy keyring try-all decrypt can
  repeatedly read/decode a bounded 256 MiB legacy envelope up to 64 times; release checksums still
  rely on GitHub release access control (no publisher signing); `scripts/verify-release.sh` does not
  cross-check the API `digest` field (documented limitation); Markdown table cells from raw
  variant/model/provider strings are not escaped.

## New findings

| # | Severity | File:line | Issue | Impact / evidence | Fix |
|---|---|---|---|---|---|
| R9-1 | **Low** (documentation / release verification accuracy; release-readiness blocker) | `docs/release-verification.md:77-92`; `README.md:51-54`; `CHANGELOG.md:6,10`; `STATUS.md:3-6`; `RELEASE-GATES.md:62`; `docs/installation.md:25`; `scripts/install.ps1:8`; `scripts/install.sh:5`; `scripts/verify-release.ps1:15`; `scripts/verify-release.sh:16`; `docs/release-candidate.md:5-18,75,138,141-149`; `docs/launch-drafts.md:5-6`; `docs/SUBMISSION-CHECKLIST.md:42,56-59,77` | The v0.6.0 verification record lists the **v0.5.0** asset sizes/hashes (`nrea-windows-x86_64.exe` 5,805,568 `f9f31cbc...`; Linux 7,400,000 `77a8fc5b...`; macOS 5,954,496 `ed0c946b...`), the v0.5.0 release workflow run `49873825180`, and v0.5.0 smoke output (`--version printed nrea 0.5.0`) under a `Verified release: v0.6.0` heading. Release-state docs also disagree with each other and with live state. | Live observation ~18:57Z: tag `v0.6.0` -> `3448081`, GitHub release `v0.6.0` published `18:52:23Z` with **0 assets** (`assets: []`), release workflow run `49877182599` queued (observed cancelled at `18:56:48Z`, then queued again), and `verify-release.ps1 -Version v0.6.0` exits 1 with `Release 'v0.6.0' has no published assets yet`. Meanwhile `README.md:51`, `CHANGELOG.md:6`, `STATUS.md:3-6`, `RELEASE-GATES.md:62`, `docs/installation.md:25` and the install/verify defaults claim v0.6.0 is published/verified with green release workflow; `docs/release-candidate.md:5-18,138,141-149` still says latest verified is v0.5.0, cycle 9 in progress/untagged, residual risks in round-6 doc; `docs/launch-drafts.md:5-6` says latest verified v0.5.0; `docs/SUBMISSION-CHECKLIST.md:42,56-59,77` lists 49 sessions/16:03 UTC (actual `docs/evidence/SESSIONS.md:5` = 84 sessions), omits `security-review-round7.md`/`round8.md` and v0.6.0. `CHANGELOG.md:10` also says UnityFS `001..004` while code emits `NREA-UNITYFS-005` (`docs/unity-assetbundle-auditing.md:124`). Users comparing the real v0.6.0 assets to the documented hashes will see false mismatches (or no assets at all), and default installers currently fail. | After the release workflow completes and uploads the six v0.6.0 assets, run `scripts/verify-release.ps1`/`.sh` against the actual v0.6.0 release and record the measured sizes/hashes/run ID/smoke output; refresh `release-candidate.md`, `launch-drafts.md`, `SUBMISSION-CHECKLIST.md` (session count, security rounds 7–8, v0.6.0), and keep release-state docs checked against the live tag/release; fix UnityFS rule range in CHANGELOG/release notes. |
| R9-2 | **Low** (planner mapping / docs claim) | `crates/nrea-plan/src/lib.rs:1363-1377,1858-1868`; `crates/nrea-plan/src/platform.rs:85-86`; `docs/support-matrix.md:63`; `CHANGELOG.md:16-17` | `NREA-UNITYFS-*` is recognized for platform detection (`platform.rs:85-86`) but has no `map_finding` branch; all UnityFS findings fall through to the generic `_` arm (`lib.rs:1858-1868`). Docs/support matrix and CHANGELOG claim planner cycle-8 mappings include `NREA-UNITYFS-*`. | Probe on the real UnityFS fixture report (`scan-unityfs.mjs` -> `nrea plan`): platform `unity`, 10 actions, but `NREA-UNITYFS-001`, `-002` and `-004` each produce `"Review finding for rule NREA-UNITYFS-00x"` with rationale `"No automated NREA action mapping exists for rule NREA-UNITYFS-001 (category bundle-exposure)..."`; no UnityFS-specific advisory or `scan-unityfs.mjs` command is generated (the Unity platform action only attaches all rule IDs to IL2CPP/stripping). `is_non_js_rule` (`lib.rs:2204-2223`) also omits `NREA-UNITYFS-`. Users get no actionable UnityFS guidance despite docs claiming the mapping exists. | Add `map_unityfs_finding` for `NREA-UNITYFS-001..005` with truthful advisory actions (uncompressed/unencrypted exposure, compressed/encrypted partial inspection, fail-closed re-audit, ratio/size heuristic, unsafe node path), no decompression/decryption claims, and a `node integrations/unity/scan-unityfs.mjs <release-dir> --json <unity-scan.json>` command; add `NREA-UNITYFS-` to `is_non_js_rule`; add unit/CLI tests asserting the mapping. |
| R9-3 | **Low** (SDK verifier bounds / symlink consistency / docs) | `integrations/javascript/verify-manifest.mjs:36-37,537-566,611-619,654-664,709-725`; `integrations/python-verifier/verify_manifest.py:38-45,195-208,347-401`; `integrations/java/NreaManifestVerifier.java:50-58,645-665,796-853`; `docs/sdk-verifiers.md:50,84`; `integrations/java/README.md:39`; `integrations/python-verifier/README.md:52` | The JS verifier lacks the manifest/signature size caps (16 MiB/1 MiB), file-count/depth/total-byte caps (20,000 files / 4 GiB), and issue cap that Rust/Java/Python enforce; it calls `readFileSync` on whole manifest, signature and artifact files, and its `walkFiles` includes symlinks that resolve to regular files while manifest/signature reads follow symlinks. Docs claim symlinks/reparse points are not followed for all verifiers and that entry `sha256` must be lowercase; Java/Python accept uppercase hex and their READMEs still say the JS verifier checks raw manifest bytes (JS now canonicalizes at `verify-manifest.mjs:386-428`). | Static evidence: JS constants are only `MAX_JSON_DEPTH=64`/`MAX_PATH_LENGTH=4096`; `walkFiles` explicitly accepts `entry.isSymbolicLink()` when `statSync` is a file; manifest/sig/file reads use `readFileSync` with no size cap. A hostile artifact directory can therefore force unbounded memory/file reads (or block on a special-file symlink on Unix) instead of the bounded fail-closed behavior of Java/Python; Java/Python README statements are factually stale. Canonicalization itself matches Rust (tests/cross-check pass). | Add manifest/signature size caps, file count/depth/total-byte/issue caps, and reject/skip symlinks for manifest, signature and walked files in JS (matching Rust/Java/Python); align sha256 case handling; update `docs/sdk-verifiers.md` and Java/Python READMEs to state JS canonicalization and bounds accurately; add negative tests for oversized manifest/signature/file and symlink entries. |
| R9-4 | **Low** (benchmark artifact hygiene / docs contradiction) | `benchmarks/raw/java-reconstruction/javap/javap.txt:400`; `benchmarks/raw/java-reconstruction/source/Main.java:28-29`; `docs/java-reconstruction.md:73-74` vs `:140-143`; `scripts/java-reconstruct-prep.py:860` | The Java preparation doc says the two analysis artifact directories contain `analysis text only; no provenance or expected values inside them`, but both artifacts include the fixture `demo.Main` self-test: `javap.txt` contains `ldc2_w #52 // long 48804l` (q1 expected answer) and `Main.java` contains the q1 assertion `computeQuoteCents(12, true, true) == 48804L` plus self-test boolean checks covering e1–e4. The same doc later caveats (`:140-143`) that q1/e1–e4 overlap self-test literals and self-test bytecode remains visible in `javap.txt`. | Search of the committed artifacts: `48804` appears in `javap.txt:400` and `Main.java:28-29`; `Main.java` self-test checks also encode expected booleans for e1/e2/e3/e4; `metrics.json` additionally records CLI cross-check values (not fed to the model). The benchmark result 10/14 cases on both variants could be partly shortcut on q1 and e1–e4; line 73–74's "no expected values" claim is false even though line 140–143 discloses the caveat. | Either exclude `demo.Main` from the `javap` artifact (disassemble only `PricingEngine`/`Entitlements`) and exclude `Main.java` from the source artifact, or remove/relocate self-test expected literals from the fixture before generating artifacts; at minimum correct the line 73–74 claim and add an artifact hygiene test asserting expected answer literals are absent from `source/` and `javap/`. |
| R9-5 | **Low** (R8-8 residual / malformed raw evidence robustness) | `scripts/summarize-ai-runs.py:313-324,498,555,941` | `_number` rejects non-finite input values, but aggregate costs are computed with unguarded Python float sums and `json.dumps` still uses the default `allow_nan=True`. | Probe with two valid raw runs each declaring `"reported_cost_usd": 1e308` (a finite JSON number): `summarize-ai-runs.py` accepted both and wrote summary JSON containing `"reported_cost_usd": Infinity` and Markdown containing `- Reported cost USD: inf`. Non-standard `Infinity` breaks strict JSON consumers/schema validators, the same class as R8-8. NaN/Infinity input values themselves are now handled (`_number` returns `None`; tests 13 pass). | Validate/clamp every aggregate sum with `_number` or reject non-finite totals (skip or warn), and serialize with `json.dumps(..., allow_nan=False)`; add tests for `1e308` sums and NaN/Infinity inputs/outputs. |
| R9-6 | **Low** (R8-7 partial / harness coverage) | `scripts/verify-all.ps1:443-455`; `scripts/verify-all.sh` (no native-audit/native-exports self-test); `scripts/verify-all.ps1:473`; `scripts/verify-all.sh:289`; `docs/testing.md:100-112` | The default `verify-all` PowerShell harness now runs `fixtures/native-audit-demo/self-test.ps1`, but the bash harness still has no native-audit self-test; neither harness runs `fixtures/native-exports-demo/self-test.py` by default (only the opt-in e2e lists include `native-exports-e2e.ps1`); `docs/testing.md` lists only the PowerShell native-audit self-test and omits native-exports self-test. | Regression in the native-exports self-test (13/13 checks when run manually) or the native-audit self-test on Linux/bash is not caught by default `verify-all`; docs do not match harness coverage. | Add `fixtures/native-audit-demo/self-test.ps1`/`.sh` (or bash equivalent) and `python fixtures/native-exports-demo/self-test.py` to both default harnesses with optional-file skips, and update `docs/testing.md` tables accordingly. |
| R9-7 | **Low** (UnityFS directory discovery bound) | `integrations/unity/scan-unityfs.mjs:906-935,973-975` | `discoverBundles` pushes every matching bundle file into `found` with no discovery cap; `maxBundles` is applied only after the full recursive walk and sort (`bundlesFound = bundleFiles.length; selected = bundleFiles.slice(0, maxBundles)`). | A hostile or pathological release directory containing a very large number of `*.bundle`/`*.ab`/... files causes the adapter to allocate and sort an unbounded candidate array (and walk all entries) before scanning only 16 bundles; memory/time DoS on a local scan, unlike the count-capped directory walk in the Electron fuse scanner. Existing tests cover small `maxBundles` cases only. | Stop discovery once `maxBundles + 1` candidates are found (or cap total visited entries/candidates and record truncation), report `bundles_found` as a capped/at-least count, and add a test with many candidate files proving bounded memory/time and honest truncation. |

## Verified-good controls

- **Secrets/personal paths:** `python tools/secret_scan.py --all` passes on the clean LF snapshot
  (`secret scan ok (--all)`, exit 0). Independent scan of the 261 cycle-9 changed files found no
  local user-profile/repo paths or usernames; only synthetic test paths. No keys/tokens were printed
  in probe outputs; asset raw evidence contains only public `key_id` values and hashes; SDK
  verifier evidence redacts long hex and paths. Historical R4-9 `D:\Nrea` evidence remains outside
  cycle-9 files.
- **UnityFS adapter (`integrations/unity/scan-unityfs.mjs`):** bounded header read
  (`2 * maxStringLength + 128`), checked cursor reads, `u16`/`u32`/safe-int `i64` validation,
  bounded `cstring`, header/bundle-size/alignment/offset/range validation, block/node table bounds
  and count caps (20k blocks/50k nodes/16 MiB blocks-info), safe-integer size sums, block/node range
  validation, path normalization and `NREA-UNITYFS-005` unsafe-path detection, honest
  partial/uninspected reporting for compressed/encrypted/unknown flags (`NREA-UNITYFS-002`), fail-closed
  corrupt/unsupported (`NREA-UNITYFS-003` high), ratio/size heuristic (`NREA-UNITYFS-004`), no
  decompression/decryption/extraction/execution/network/write, deterministic report (no
  NaN/Infinity), path labels sanitized, symlinks skipped, CLI exit codes 0/1/2; tests 17/17, fixture
  7/7, fixture 6 bundles/7 findings matches docs (`docs/unity-assetbundle-auditing.md:198-201`).
  Only R9-7 discovery bound and R9-2 planner mapping gap noted.
- **Java reconstruction prep (`scripts/java-reconstruct-prep.py`):** stdlib-only, no network/API
  calls, no fixture modification, list-arg subprocess calls (no shell), temp probe compiled in temp
  and deleted, deterministic outputs match committed docs/evidence byte-for-byte on LF snapshot
  (`javap.txt` 30,533 bytes SHA-256 `2b8a65a8...631b`; source hashes and tasks SHA-256
  `1dd2b163...7d51`; scrub counts 0; self-test `PASS 17/17 checks`), personal/absolute path scrubbing
  and post-assertions, source/javap artifact dirs contain only expected text files, metrics/tasks no
  personal paths; tests 12 pass. Caveat R9-4 self-test expected literals in artifacts.
- **SDK verifiers (canonicalization, path safety, signatures):** JS/Java/Python canonical manifest
  bytes match Rust `canonical_manifest_bytes` (UTF-8 byte path sort, recomputed `file_count`/
  `total_bytes`, fixed field order, 2-space pretty JSON, serde_json-compatible escapes, trailing
  newline); reformatted manifests verify, canonical field tampering fails; path validation rejects
  absolute/`..`/`.`/backslash/colon/control/trailing dot-space/Windows reserved names; duplicate
  manifest entries rejected; signature envelope algorithm/hex lengths/`manifest_sha256` checked;
  trusted key pinning enforced with `signature_trusted` null when unpinned; Java/Python reject
  symlink manifest/signature roots and bound reads/walk (Java 16 MiB/1 MiB/32 depth/20k files/4 GiB;
  Python same + 10k issues), Python missing `cryptography` fails closed with exit 2; no key leakage
  observed. Tests: JS 15/15, Java 19/19, Python 16/16, `.NET` demo 3/3, cross-language CLI matrix
  3/3 with `nrea 0.6.0` (and JS/Python/Java tests also pass with release `nrea 0.5.0`). JS gaps are
  R9-3.
- **Planner (`crates/nrea-plan`):** deterministic plan output/ordering (unit + CLI tests 17 + 7;
  schema validation 110/0); cycle-8 platform detection signals (`NREA-EFUSE-*`, `NREA-DEX-*`,
  `NREA-IOSTORE-*`, `NREA-NATIVE-006/007`, `NREA-ARCHA-*`, `NREA-UNITYFS-*`, Electron/Android/
  Unreal/Unity/iOS/Web/Native path markers) tested and probed; rule mappings for EFUSE/DEX/IOSTORE/
  NATIVE-006/007/ARCHA produce truthful non-automated actions with caveats (fuses not signing,
  DEX metadata stripping not decompilation protection, encrypted IoStore not inspected, exported
  symbols advisory, secrets rotation/server authority); command/snippet examples checked against
  CLI flags (`nrea assets keygen/encrypt/decrypt/rotate/manifest/verify`, `nrea protect/verify/
  harden/benchmark`); no commands executed by planner. Gap is R9-2 for UnityFS mappings.
- **Regression suite (`scripts/regression-benchmarks.ps1` + evidence):** 11 scenarios/31 variants/
  275 functional runs matches committed `summary.json` and `docs/regression-benchmarks.md` (1
  `NOT MEASURED` python/protected variant honestly reported; memory `NOT MEASURED` for asset/AI
  Stopwatch runs); temp work directory cleaned (`temp_cleanup: ok`); raw evidence and dashboard pass
  `Assert-Hygiene` (repo/work/temp/user paths, private key markers, placeholder secret marker, and
  throwaway asset key hex checked); asset raw evidence contains only public `key_id`/hashes/sizes;
  adapter evidence uses schema-clean `adapter-*`/`benchmark-*` names; AI scenario uses local raw
  JSON only (no network); no secrets/local paths found. Note raw evidence records toolchain
  `nrea 0.5.0` (honest existing binary), while `docs/regression-benchmarks.md:355` says "current
  with Cargo sources" — source version is 0.6.0 with cycle-9 planner changes; scenarios exercised
  are cycle-8 surfaces (adapters/assets/AI) unaffected by planner changes.
- **Docs/evidence spot checks (apart from R9-1/R9-2/R9-3/R9-4/R9-6):** README local links 29/29
  resolve; schema validation 110/0 with no BOM skips; support matrix test counts match actual
  (UnityFS 17+7, Java 19, Python 16, JS 15, planner 17+7, regression 11/31/275); Java reconstruction
  doc byte sizes/hashes match LF snapshot and caveat at `:140-143` honestly discloses self-test
  overlap; SDK verifier canonicalization section and JS/Java/Python cross-check evidence match code;
  UnityFS rule table includes `NREA-UNITYFS-005`.

## Checks and test results

Snapshots: clean `git -c core.autocrlf=false archive 3448081` extraction to
`<TEMP>\opencode\r9-snap-lf` (LF) and a default `git archive` extraction to `<TEMP>\opencode\r9-snap`
(CRLF for un-attributed text; Unreal fixture pinned `-text`). Existing target dir `D:\Nrea\target`
reused for cargo (debug `nrea 0.6.0` built there for probes); copied `@electron/asar` node_modules
into the temp LF snapshot only for Electron tests; all snapshots, probe dirs, copied modules and temp
logs removed after review. Free RAM ~17 GiB, D: free ~173 GiB before builds.

- `cargo fmt --all -- --check` (LF snapshot) — **exit 0 (pass)**.
- `cargo clippy --workspace --all-targets --offline -- -D warnings` (LF snapshot, existing
  `D:\Nrea\target`) — **exit 0 (pass)** (18.70 s).
- `cargo test --workspace --offline --no-fail-fast` (LF snapshot, existing `D:\Nrea\target`) —
  **exit 0: 238 passed; 0 failed; 0 ignored** across test binaries: `nrea-assets` 19,
  `nrea-benchmark` 5, `nrea-cli` main 0, `assets.rs` 14, `fuzz_like.rs` 5, `godot_audit.rs` 5,
  `harden.rs` 3, `harden_security.rs` 8, `integration.rs` 13, `jar_security.rs` 4, `java_audit.rs`
  2, `native_audit.rs` 12, `plan.rs` 7, `provenance.rs` 4, `report_llm.rs` 5, `security_extra.rs`
  16, `nrea-core` 17, `nrea-harden` 3, `nrea-integrity` 5, `nrea-plan` 17, `nrea-protect` 0,
  `nrea-report` 5, `nrea-scan` 69 (incl. 27 `native::tests`); doc-tests 0.
- Node tests (LF snapshot unless noted; `@electron/asar` copied from existing
  `D:\Nrea\tools\electron-asar\node_modules` into the temp snapshot only for Electron tests):
  - `node --test integrations/electron/scan-asar.test.mjs` — 12 passed, 0 failed.
  - `node --test integrations/electron/scan-fuses.test.mjs` — 12 passed, 0 failed.
  - `node --test fixtures/electron-demo/test-fixture.mjs` — 7 passed, 0 failed.
  - `node --test integrations/android/scan-apk.test.mjs` — 20 passed, 0 failed.
  - `node --test integrations/android/scan-dex.test.mjs` — 15 passed, 0 failed.
  - `node --test fixtures/android-demo/test-fixture.mjs` — 8 passed, 0 failed.
  - `node --test integrations/ios/scan-ipa.test.mjs` — 20 passed, 0 failed.
  - `node --test fixtures/ios-demo/test-fixture.mjs` — 6 passed, 0 failed.
  - `node --test integrations/python/scan-python.test.mjs` — 13 passed, 0 failed.
  - `node --test integrations/web/scan-web.test.mjs` — 15 passed, 0 failed;
    `fixtures/web-demo/fixture-self-test.mjs` — 12/12 checks passed.
  - `node --test integrations/architecture/scan-architecture.test.mjs` — 13 passed, 0 failed;
    `fixtures/architecture-demo/fixture-self-test.mjs` — 9/9 checks passed.
  - `node fixtures/godot-demo/self-test.mjs` — 15/15 checks passed.
  - `node --test fixtures/server-isolation-demo/test.mjs` — 28 passed, 0 failed.
  - `node --test integrations/unreal/scan-unreal.test.mjs` — 19 passed, 0 failed (clean LF and
    default snapshot); `fixtures/unreal-demo/test-fixture.mjs` — 7 passed, 0 failed.
  - `node --test integrations/unity/scan-unityfs.test.mjs` — 17 passed, 0 failed;
    `fixtures/unity-demo/assetbundles/test-fixture.mjs` — 7 passed, 0 failed.
  - `node --test integrations/javascript/verify-manifest.test.mjs` — 15 passed, 0 failed with
    `NREA_BIN=D:\Nrea\target\debug\nrea.exe` (0.6.0) and with `target\release\nrea.exe` (0.5.0).
  - `node fixtures/js-protect-demo-wasm/test.js fixtures/js-protect-demo-wasm/release` — 19/19
    checks passed.
- Python tests (LF snapshot):
  - `python scripts/test_run_ai_benchmark.py` — 27 tests, OK.
  - `python scripts/test_summarize_ai_runs.py` — 13 tests, OK.
  - `python scripts/test_java_reconstruct_prep.py` — 12 tests, OK.
  - `python scripts/test_dotnet_reconstruct_prep.py` — 8 tests, OK.
  - `python benchmarks/human/test_human_harness.py` — 11 tests, OK.
  - `python scripts/human-benchmark.py --self-test` — self-test OK (2/5 as expected).
  - `python fixtures/native-exports-demo/self-test.py` — 13/13 checks passed.
  - `python fixtures/python-demo/build_fixture.py` + `python fixtures/python-demo/release/app.py
    --self-test` — 10/10 checks passed.
  - `powershell fixtures/native-audit-demo/self-test.ps1` — 9/9 checks passed.
  - `python -m unittest integrations/python-verifier/test_verify_manifest.py` — 16 tests, OK
    (with `NREA_BIN` release 0.5.0 and debug 0.6.0).
- Java verifier: `powershell -File integrations/java/test-verifier.ps1` — 19 passed, 0 failed
  (`SUMMARY: 19 passed, 0 failed`), with release 0.5.0 and debug 0.6.0.
- SDK verifier end-to-end script: `powershell -File scripts/verifier-sdk-tests.ps1` run inside the
  temp LF snapshot with `NREA_BIN=debug nrea 0.6.0` — overall PASS (JS 15, .NET 3, Java 19,
  Python 16; cross-language matrix 3/3 valid exit 0/trusted true + tampered exit 1/ok false);
  evidence written only in the temp snapshot and removed.
- `python tools/secret_scan.py --all` — `secret scan ok (--all)`, exit 0.
- `python scripts/validate-schemas.py` — `schema validation: checked=110 failed=0`, exit 0, no BOM
  skips.
- Syntax checks (LF snapshot): `bash -n scripts/verify-all.sh`, `scripts/verify-release.sh`,
  `scripts/install.sh` — all exit 0; PowerShell parser on `verify-all.ps1`, `verify-release.ps1`,
  `install.ps1`, `regression-benchmarks.ps1`, `unity-assetbundle-e2e.ps1`,
  `verifier-sdk-tests.ps1` — 0 parse errors each.
- README local link check — 29 local links, 0 missing.
- Manual reproductions (all in temp dirs under approved temp, cleaned up after review):
  1. **R8-1 verify-release API digest probe:** mocked `gh.cmd` + six-asset fixture with matching
     `.sha256`/size and deliberately wrong API digest for Windows binary: exit 1, table
     `FAIL (API digest mismatch)`, `Windows smoke checks refused ... binary was not executed`,
     `smoke` directory absent.
  2. **R9-1 live release probe:** `verify-release.ps1 -Version v0.6.0` against live GitHub:
     exit 1, `Release 'v0.6.0' has no published assets yet`; work dir cleaned. `gh release view
     v0.6.0` assets `[]`; tag `v0.6.0` -> `3448081`; release workflow `49877182599` queued.
  3. **R8-3 ELF dynsym probe:** crafted ELF64 2,000/20,000 defined symbols x 4 MiB no-NUL
     `.dynstr` (4.24/4.67 MB): debug `nrea scan` 124 ms / 269 ms, exit 0, `NREA-NATIVE-007` Low,
     `complete=false` note; bounded vs prior 37.8 s release probe.
  4. **R8-4 DEX probes:** patched fixture DEX with duplicate `class_data_off` parsed in 1.42 ms,
     `complete:false`, limited reason `duplicate class_data_item offset skipped`; oversized-string
     probe (`maxDexStringBytes:4`) skipped 10 strings with `total_string_bytes_scanned=41`,
     `complete:false`.
  5. **R8-5 AI harness probes:** malformed OpenAI/Anthropic/Google responses returned safe
     empty/usage or `ValueError`; `main()` with raising caller recorded `failure_class
     provider_error`, wrote `out.json` with `failure_summary.counts.provider_error=1`.
  6. **R9-5 summarizer probe:** two raw runs with `reported_cost_usd: 1e308` produced summary JSON
     `"reported_cost_usd": Infinity` and Markdown `- Reported cost USD: inf`.
  7. **R9-2 planner probe:** real UnityFS fixture report -> `nrea plan` platform `unity`, 10
     actions; `NREA-UNITYFS-001/002/004` all used generic `No automated NREA action mapping
     exists...` fallback.
  8. **R9-4 Java artifact search:** `48804` found in `javap.txt:400` and `Main.java:28-29`;
     metrics/tasks hashes match docs; artifact dirs contain only expected files.
  9. **JS verifier symlink probe:** symlink creation failed with `EPERM` on this host (no privilege),
     so symlink behavior is by static inspection (`verify-manifest.mjs:548-554,616,725`); canonical
     tests 15/15 pass.
  10. **Live release checks:** see state above; v0.5.0 assets/digests still match
      `docs/release-verification.md` table; v0.6.0 release has no assets yet while the document
      claims v0.6.0 assets verified using the v0.5.0 hashes/run.

## Residual risks

- R4-9 historical tracked evidence still contains local repo path `D:\Nrea` (no usernames/secrets).
- Round 3 residuals N2/N3/N7/N11 and the round-5/7/8 residuals listed above remain open/documented.
- R9-1: v0.6.0 tag/release and release workflow state moved during review; at observation the
  release had zero assets and the workflow was queued after a cancelled attempt, while docs claim
  verified v0.6.0 assets using v0.5.0 hashes/run/smoke and default installers point at v0.6.0.
- R9-2/R9-3/R9-4/R9-7 are Low functional/documentation/robustness gaps: UnityFS planner mapping
  missing; JS verifier lacks read/walk caps and follows symlinks; Java artifacts contain self-test
  expected literals (partly disclosed); UnityFS discovery candidate list uncapped before
  `maxBundles`.
- R9-5/R9-6 are partial R8-8/R8-7 remediations: aggregate cost overflow still emits `Infinity`;
  native-audit bash and native-exports self-tests still absent from default harness/docs.
- `native.rs:1674-1688` ELF section-name NUL scan remains unbounded per section (pre-existing
  round-8 note), bounded by section count and string-table read cap.
- Java/Python SDK verifiers reject symlinks via `isSymbolicLink`/`lstat`, but Windows junction/
  reparse-point behavior was not exercised on this host; JS symlink behavior is R9-3.
- Java verifier `requireNonNegativeLong` constructs `BigInteger` from a raw JSON number token before
  range checking; bounded by the 16 MiB manifest cap, but CPU cost on a huge numeric token was not
  measured.
- Java reconstruction prep intentionally executes fixture classes (`demo.Main --self-test` and the
  temporary probe) and runs `javap`/`java`/`javac` on trusted inputs; `--jar`/`--javap`/`--java`
  and JAR class names are not hardened against a hostile JAR (prep tool for the first-party
  fixture).
- Regression evidence was produced with existing release `nrea 0.5.0` while source version is
  0.6.0 (planner changes not covered by that regression run); `docs/regression-benchmarks.md:355`
  wording "current with Cargo sources" is imprecise.
- DEX duplicate-offset/oversized-string fixes are verified by inspection and manual probes, but no
  dedicated hostile regression test was committed for those two cases.
- Legacy keyring try-all decrypt can repeatedly read/decode a bounded 256 MiB legacy envelope up to
  64 times; release workflow actions remain tag-pinned; checksums rely on GitHub release access
  control; paid-LLM approval provenance cannot be independently verified from the repository.

## Overall verdict

The merged `ebcb3e6`/`3448081` snapshot contains **no High, Critical or Medium code security defect**
in the reviewed cycle-9 code. Round-8 remediation is verified for R8-1 (API-digest execution gate),
R8-2 (Unreal fixture tracking/attributes; 19/19 + 7/7 clean), R8-3 (ELF `.dynsym` bound; 269 ms vs
37.8 s hostile probe), R8-4 (DEX duplicate/cumulative/oversized-string bounds; probe + tests), and
R8-5 (AI provider shape guards/catch; malformed-response probe + 27 tests). R8-6 was fixed at
`ebcb3e6` for v0.5.0 but re-broken at the v0.6.0 release commit (R9-1); R8-7 and R8-8 are only
partially fixed (R9-6/R9-5).

New cycle-9 controls are substantively sound: UnityFS parsing is bounded, honest about
partial/encrypted/compressed inspection, sanitizes node paths, and never decompresses/decrypts/
executes/writes; Java reconstruction prep is deterministic, path-scrubbed, and matches committed
hashes (with the self-test literal caveat R9-4); Java/Python/JS SDK verifiers canonicalize manifest
bytes correctly against Rust, enforce path safety/signature trust, and pass 15/16/19 tests plus the
3/3 cross-language matrix (with JS bounds/symlink gap R9-3); planner cycle-8 mappings/platform
detection are deterministic and truthful except the missing UnityFS rule mapping (R9-2); the
regression suite's 11 scenarios/31 variants/275 runs and evidence hygiene hold up (with toolchain
wording note); schema validation 110/0, secret scan clean, Rust 238 tests, Node/Python/Java suites
green on the clean snapshot.

Release readiness: **v0.6.0 is not ready to treat as verified at observation.** Tag `v0.6.0` exists
at `3448081`, but the GitHub release created `18:52:23Z` had **zero assets** and the release
workflow was queued after a cancelled attempt; `scripts/verify-release.ps1 -Version v0.6.0` fails
with "no published assets yet", while `docs/release-verification.md` claims v0.6.0 assets verified
using the v0.5.0 hashes, v0.5.0 run `49873825180`, and v0.5.0 smoke output. Default installers/
verification scripts point at v0.6.0 and will fail until assets are uploaded, and the documented
v0.6.0 hashes can never match the v0.6.0 binaries because they are v0.5.0's. Fix R9-1 (wait for/
complete the release workflow, verify the actual v0.6.0 assets, record real hashes/run/smoke, refresh
stale release-state/submission docs) before relying on release or submission claims; address R9-2/
R9-3/R9-4/R9-7 and the R9-5/R9-6 residuals next.

No commit, push, merge or source edit was performed by this reviewer.
