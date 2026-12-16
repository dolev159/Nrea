# Security review round 12 — cycle-13 additions and round-11 remediation verification

Date: 2026-12-16 (UTC)
Reviewer: independent read-only subagent review of merged branch `feat/protection-cycle14` at
commit `5c55f99` (merge `merge: protection R&D cycle 13 ... and v0.8.0 release docs`; based on
main commit `5c55f99`); no commit/push/merge performed
State reviewed: commit `5c55f99` (tree includes cycle-13 code/tests/docs/evidence and v0.8.0
release-state docs)
Status: review only; no source/test/evidence/doc edits other than this document. The only file
written by the reviewer is this document.

Working-tree note: concurrent out-of-scope working-tree changes by another session were observed
during the review (modifications to `autopilot/journal/core.md`, `docs/benchmark-results.md`,
`docs/tool-assisted-evaluation.md`, and untracked files under `benchmarks/raw/`,
`benchmarks/tasks/`, `integrations/unity/`, and `scripts/`). All findings and line numbers below
were checked against committed `5c55f99` blobs using `git show`/`git cat-file`, not the moving
working tree. No repository snapshot was copied; probes used temporary directories under the
approved temp location and were removed after the review. A gitignored synthetic `.env`
generated in `fixtures/web-demo/release/` by the web fixture test while probing was also removed.

## Scope

1. Verify round-11 findings R11-1–R11-5 in `docs/security-review-round11.md` (including its
   post-review remediation notes) against `5c55f99`.
2. Review cycle-13 additions:
   - CLI `nrea init --preset game|app|agent|strict` / `--list-presets` and policy presets
     (`crates/nrea-core/src/policy.rs`, `crates/nrea-cli/src/main.rs`,
     `crates/nrea-cli/tests/presets.rs`, `crates/nrea-cli/tests/completions.rs`,
     `docs/cli-reference.md`).
   - Regression benchmark new `web-shield` and `secure-architecture` scenarios, fixture
     self-test temp staging, and partial-`-Scenario` behavior (`scripts/regression-benchmarks.ps1`,
     raw evidence, `docs/regression-benchmarks.md`, dashboard).
   - Java reconstruction artifact-hygiene tests (`scripts/test_java_reconstruct_prep.py`,
     `docs/java-reconstruction.md`, `docs/testing.md`).
   - .NET verifier R11-1 unexpected/unreadable fail-closed fix
     (`integrations/dotnet/NreaVerifier.cs`, self-test `Program.cs`, `docs/sdk-verifiers.md`).
   - Offline evaluator R11-2 bounded no-link traversal (`scripts/evaluate-offline.py`,
     `scripts/test_offline_eval.py`, `docs/tool-assisted-evaluation.md`).
   - `.gitattributes` LF pin for `scripts/pre-commit-nrea.sh`.
   - Large-build benchmark memory-probe assertion (`scripts/large-build-benchmark.ps1`).
   - Planner Web rule mappings / `tauri` help text (`crates/nrea-plan/src/lib.rs`,
     `crates/nrea-cli/src/main.rs`, `docs/protection-planner.md`).
   - v0.8.0 release-state docs (`STATUS.md`, `TASKS.md`, `RELEASE-GATES.md`, `CHANGELOG.md`,
     `docs/NEXUS-LOG.md`, `docs/nexus-build-log.md`, `docs/release-candidate.md`,
     `docs/release-verification.md`, `docs/SUBMISSION*.md`, `docs/leaderboard.md`,
     `docs/support-matrix.md`, evidence counts).

## Methodology

- Static reading of the cycle-13 diff (`31ec4b2..5c55f99`) and all in-scope files, plus targeted
  searches for fail-open error handling, path/link traversal, unbounded enumeration, secret/path
  leakage, assertion gaps and release-doc contradictions.
- Read-only probes in temporary directories under the approved temp location: CLI preset
  creation/conflict/list probes with the existing `nrea 0.8.0` debug binary and JSON-schema
  validation of generated policies; synthetic Web plan probe for `NREA-WEB-017..020`;
  Web/Architecture adapter scans matching committed raw evidence; offline evaluator inner
  directory-junction and `max_entries` probes plus a root-junction probe; committed-blob vs
  working-tree EOL and `bash -n` probes; committed raw evidence/summary inspection.
- Read-only Node/Python test suites and existing repository binaries (`nrea 0.8.0` debug/release,
  existing .NET self-test binary). No cargo commands were run (per instruction), no temp
  repository copy was made, and no full `verify-all` was run.
- No commit, push, merge or source edit was performed by this reviewer.

## Round 11 findings verification

| # | Round 11 finding | Status at `5c55f99` | Evidence / notes |
|---|---|---|---|
| R11-1 | Medium: .NET verifier fail-open for unreadable/oversized unexpected files | **Partially fixed — new R12-1 (Medium) residual** | File-level case fixed: `integrations/dotnet/NreaVerifier.cs:255,275-278,314-324` records hash/read failures and adds `FilesUnexpected++` + `unexpected` issue for non-expected entries, forcing `ok=false`; regression test `TestUnreadableUnexpectedFileFailsClosed` at `integrations/dotnet/NreaVerifierSelfTest/Program.cs:638` added; existing self-test binary run: **20 passed, 0 failed, 1 skipped** (file-symlink privilege). However `WalkDir` still silently returns on directory enumeration failure (`NreaVerifier.cs:956-964`) without setting `state.Truncated`, so an unreadable subdirectory's unexpected files can still be omitted while `result.Ok` remains true (`:343-351`). The R11-1 suggestion to mark unreadable directories as truncated and test unreadable subdirectories was not implemented. |
| R11-2 | Low: offline evaluator artifact metadata traversal and pre-cap enumeration | **Partially fixed — new R12-2 (Low) residuals** | `scripts/evaluate-offline.py:186-305` now uses top-down `os.walk(..., followlinks=False)`, skips symlinks/junctions/reparse points inside the tree via `_is_link_like`, adds `MAX_ARTIFACT_ENTRIES=100_000` (`:42`), records file `read_error`, and sorts final paths; regression test `test_artifact_metadata_skips_links_and_bounds_entries` added; `python scripts/test_offline_eval.py` — **9 tests OK** (no skips on this host). However a linked **artifact root** is still followed (probe below), `os.walk` directory listing errors are silently ignored without `truncated`, and a single huge directory is fully materialized before the entry cap; docs table not updated (R12-4). |
| R11-3 | Low: pre-commit shell hook CRLF on default Windows checkout | **Fixed for fresh checkouts; upgrade-path residual noted** | `.gitattributes:1` adds `scripts/pre-commit-nrea.sh text eol=lf`; `git check-attr` confirms `text: set`, `eol: lf`; committed blob `5c55f99:scripts/pre-commit-nrea.sh` is **3,160 bytes, 0 CR / 105 LF** and passes `bash -n` (exit 0). The current Windows working tree still has the pre-existing CRLF copy (`git ls-files --eol`: `i/lf w/crlf attr/text eol=lf`; 3,265 bytes, 105 CR) and fails `bash -n` at line 21 because the script blob is unchanged between `31ec4b2` and `5c55f99`, so an existing clone that pulls the commit does not rewrite the file until re-checkout/renormalization. Fresh checkouts are expected LF (no temp clone made). |
| R11-4 | Low: large-build benchmark can pass with failed memory-probe child | **Fixed** (minor residual assertion branch) | `scripts/large-build-benchmark.ps1:243-255` throws when `functional.passed` is null or `<1` or `functional.failed != 0`; all three memory probes now require benchmark exit code `0` (`:526,536,546`). Existing raw evidence `benchmarks/raw/large-build-benchmark/summary.json`/`benchmark-*.json` shows exit `0` / 1 passed / 0 failed for scan, protect and verify, matching `docs/large-build-benchmark.md:96-100`; `path_hygiene.passed=true`, `temp_workspace_removed=true`. Minor residual: the functional assertion sits inside `if ($null -ne $b.functional)` (`:243`), so a malformed/regressed JSON with no `functional` object would not throw; see residual risks. |
| R11-5 | Low: planner/CLI drift for cycle-11 Web rules and `tauri` help | **Fixed** | `crates/nrea-plan/src/lib.rs:1828-1869` maps `html-integrity-advisory` with a `NREA-WEB-018` crossorigin/CORS-specific action, updates the general integrity action for links/stylesheets, and adds `bundle-size-advisory` (`NREA-WEB-020`); `html-csp-advisory` includes weak-token/header guidance; `crates/nrea-cli/src/main.rs:113` adds `tauri` to `plan --help`. Probe with existing `nrea 0.8.0` debug binary on synthetic Web report: `plan --help` lists `tauri`; `plan` selected/detected `web` and mapped all four rules (`WEB-017` stylesheet/link SRI, `WEB-018` crossorigin/CORS action, `WEB-019` CSP action, `WEB-020` bundle-size/obfuscation-cost action with no generic fallback). Unit test `web_advisory_rules_map_specific_actions` (`crates/nrea-plan/src/lib.rs:4152`) covers 018/020; 017/019 mapping verified by probe; docs test-count drift remains (R12-4). |

R9-4 is now addressed as a disclosed residual: Java reconstruction artifacts still contain
self-test literals (`48804` in `Main.java`/`javap.txt`), but the new `ArtifactHygieneTests`
explicitly asserts the overlap is present and `docs/java-reconstruction.md` discloses it rather
than claiming absence.

## New findings

| # | Severity | File:line | Issue | Impact / evidence | Fix |
|---|---|---|---|---|---|
| R12-1 | **Medium** (R11-1 residual: .NET verifier still fail-open on unreadable directory) | `integrations/dotnet/NreaVerifier.cs:952-964,343-351,5-6`; `integrations/dotnet/NreaVerifierSelfTest/Program.cs:638` | `WalkDir` catches directory enumeration failures and does `return;` without setting `state.Truncated` or recording an issue. The new R11-1 fix only covers files that appear in `walk.Files`; files under an unreadable/unlistable subdirectory are never added to `walk.Files`, so the unexpected-file loop and the new `unreadable` loop (`:314-324`) never see them. `result.Ok` (`:343-351`) therefore remains `true` when all listed files verify, despite the header contract "no unexpected files are present" (`:5-6`). The added self-test covers only a Windows locked file, not an unreadable directory. | Static evidence at committed lines; same fail-open class as R11-1. If an attacker can make a subdirectory unlistable (ACL/permission/transient error), unexpected files hidden there are omitted from `FilesUnexpected` and verification can report `ok=true`. Fix: in the `WalkDir` catch set `state.Truncated = true` and a truncation detail (e.g., `"cannot enumerate directory: ..."`), add a `verification_incomplete` issue/INCOMPLETE note via the existing `walk.Truncated` path, and add an unreadable-subdirectory self-test (skip only where permission setup is unavailable). |
| R12-2 | **Low** (offline evaluator traversal edges) | `scripts/evaluate-offline.py:186-195,205-211,213-244` | Three residual traversal issues in the R11-2 rewrite: (1) `collect_artifacts_metadata` checks `root.is_dir()` (follows links) and starts `os.walk(root)` without rejecting a symlink/junction/reparse **root**, contradicting the docstring "Symlinks and directory junctions/reparse points are never followed" (`:205-211`); (2) `os.walk(..., topdown=True, followlinks=False)` is called without `onerror`, so a directory that cannot be listed is silently ignored and `truncated` stays `false`; (3) `os.walk` materializes each directory's `dirnames`/`filenames` before the `visited > max_entries` check (`:226-244`), so one directory with very many entries is enumerated/sorted in memory before the 100,000-entry cap applies. | Temp probe: artifact root created as a Windows directory junction to an outside directory containing `outside-secret.txt` returned `root_link_files=['outside-secret.txt']`, `file_count=1` — an outside tree was hashed/recorded through a linked root. Inner-link probe (`linked` junction inside root) correctly returned only `['a.txt']`, `truncated=false`; `max_entries=1` returned `file_count=0`, `truncated=true`. Directory-listing-error and single-huge-directory behavior is static from the `os.walk` call at `:222`. Fix: `os.lstat(root)` and reject link/reparse roots (like the .NET verifier root check); pass an `onerror` handler that records a `listing_error`/sets `truncated=true`; use iterative `os.scandir(..., follow_symlinks=False)` with the entry cap checked before enumerating/sorting a directory; update `docs/tool-assisted-evaluation.md` (R12-4). |
| R12-3 | **Low** (v0.8.0 release-state docs misstate cycle-13 regression expansion; stale release task rows) | `STATUS.md:9-11`; `docs/release-candidate.md:16-18`; `TASKS.md:31,46`; compare `CHANGELOG.md:50-52`, `docs/NEXUS-LOG.md:22,25` | `STATUS.md` attributes "regression suite 15 scenarios/41 variants/375 runs" to **Cycles 11-12** (the v0.8.0 release section), and `docs/release-candidate.md` says "Cycles 11-12 released in v0.8.0: ... regression expansion to 15 scenarios". Committed cycle-11/12 evidence and changelog record **13 scenarios / 36 variants / 325 runs** for v0.8.0 (`CHANGELOG.md:50-52`, `docs/NEXUS-LOG.md:22`); the 15/41/375 expansion is cycle 13 on the unreleased development branch (`docs/NEXUS-LOG.md:25`, committed `summary.json` 15 scenarios/41 variants/375 runs, `CHANGELOG.md` Unreleased section). `TASKS.md:31` (T22) still says `v0.7.0 verified live` and links the v0.7.0 release as the release state, and `TASKS.md:46` (T38) still marks round 11 `IN_PROGRESS` although `docs/security-review-round11.md` and its remediation are present. | Documentation accuracy only; no runtime security impact, but release-state docs overstate what the tagged v0.8.0 artifact contained and leave stale task links. Fix: change `STATUS.md`/`release-candidate.md` to 13/36/325 for cycles 11-12/v0.8.0 and describe 15/41/375 as cycle-13 development-branch evidence; update T22 to v0.8.0 and T38 status/round-12 entry. |
| R12-4 | **Low** (docs test-count and bounds-table drift) | `docs/support-matrix.md:65,72`; `TASKS.md:34,37`; `docs/tool-assisted-evaluation.md:94-103`; compare `crates/nrea-plan/src/lib.rs:4152`, `scripts/test_offline_eval.py` (9 tests) | `docs/support-matrix.md:65` and `TASKS.md:34` still say planner **21 unit** + 9 CLI tests, but cycle 13 added `web_advisory_rules_map_specific_actions` so the planner source has **22** `#[test]` functions (source count; cargo tests not run per instruction). `docs/support-matrix.md:72` and `TASKS.md:37` still say offline evaluation **(8 tests)**, but `python scripts/test_offline_eval.py` runs **9 tests** (all OK), and `docs/NEXUS-LOG.md:25`/round-11 remediation already say 9. `docs/tool-assisted-evaluation.md:94-103` still says "All inputs are bounded..." and its artifact table lists only 500 files / 50 MB per file / 200 MB total, omitting the new `max_entries` 100,000 cap, link/junction skipping, and `read_error`/directory-listing behavior (and the table overclaims given R12-2). | Docs drift only; verified against committed blobs and test runs. Fix: update planner/offline-eval test counts to 22 and 9 in support-matrix/TASKS; update the tool-assisted evaluation bounds table with `max_entries`, symlink/junction/reparse skipping (including root rejection after R12-2), `read_error`, and honest per-directory enumeration caveat. |

No High or Critical code security defect was identified in the reviewed cycle-13 additions.

## Earlier residuals and residual risks

- **R4-9 (unchanged):** historical tracked evidence/security-review docs contain a local repo path
  (no usernames or secrets). No new personal paths/usernames/emails or secrets were introduced by
  cycle-13 code/fixtures; `python tools/secret_scan.py --all` passes. Review probes used synthetic
  placeholders only and no key values were printed.
- **Round 3/5/7/8/9/10 residuals:** unchanged (Unix private archive permissions, cleanup edge
  cases, dry-run wording, external adapter probes, descendant process cleanup,
  `strip_root_prefix` edge cases, canonical parsed-manifest verification/local lstat/open TOCTOU
  windows, `--require-signature` trust `null`, legacy whole-file encryption memory cap,
  server-isolation limiter eviction, direct `scan_jar_file` symlink callers, third-party tool
  behavior, exported `readZipDirectory` cumulative byte budget, iOS `parseBinaryPlist` extreme
  date `RangeError`, Node/Python stat-then-read TOCTOU, paid-LLM approval provenance).
- **R11-3 upgrade-path residual:** existing Windows clones that already materialized
  `scripts/pre-commit-nrea.sh` as CRLF retain CRLF after pulling `5c55f99` because the blob did
  not change; the working tree on this review host still fails `bash -n` at line 21 until
  re-checkout/renormalization. Fresh checkouts use the `.gitattributes` LF pin.
- **R11-4 assertion residual:** `Get-MemoryProbeResult` only asserts `functional.passed/failed`
  inside `if ($null -ne $b.functional)` (`scripts/large-build-benchmark.ps1:243-255`); a benchmark
  JSON missing `functional` would return null fields without throwing (all three probes still
  require benchmark exit 0). Real failing-child runs are rejected.
- **Preset residual:** `game` adds `**/MonoBleedingEdge/**` to `scan.ignore_globs`
  (`crates/nrea-core/src/policy.rs:385-392`), which suppresses **all** findings whose path matches
  that directory name (not only known Mono runtime false positives) and records a suppression
  note when triggered; it is a user-selected starter preset and disclosed in `docs/cli-reference.md`.
  `.pck/.utoc/.ucas` are added to `assets.internal_globs`, which changes asset-manifest
  sensitivity from `unknown` to `internal` (both map to authenticated distribution) without
  archiving those files; no new exposure path found.
- **Planner residual:** explicit unit tests cover `NREA-WEB-018` and `NREA-WEB-020`; `NREA-WEB-017`
  and `NREA-WEB-019` share existing category mappings and were verified by the read-only plan
  probe, but no dedicated unit assertions were added for them. Advisory only; no execution.
- **.NET verifier residuals:** no built-in Ed25519 (callback required; trusted key without
  callback fails closed); integer fields restricted to signed 64-bit values (Python accepts u64);
  no provenance verification; check-then-open TOCTOU remains for manifest/signature/files and
  linked ancestors of the root are not resolved; on Unix, non-regular special files
  (FIFO/device) are not explicitly rejected by `FileAttributes` checks; plus R12-1 unreadable
  directory fail-open.
- **Offline evaluator residuals:** raw output intentionally stores full precomputed answer text
  and artifact paths/hashes; `_read_json_file_bounded` still does stat-then-`read_bytes` (TOCTOU);
  manifest/tool/model/variant labels are bounded to 200 chars but control characters/markdown
  syntax are not stripped before the summarizer renders Markdown tables (local report only);
  plus R12-2 linked root/directory-error/per-directory enumeration residuals.
- **Java reconstruction residual:** self-test literals (`48804`, self-test entitlement booleans)
  remain in committed `source/Main.java` and `javap/javap.txt`; the new hygiene test asserts and
  the docs disclose this overlap rather than removing it. The prep re-run test skips its
  JDK-dependent reproduction check when `java`/`javac`/`javap` are absent; static hygiene checks
  still run. On this host the full 18-test suite including re-run passed.
- **Web/Architecture/other adapter residuals:** Web adapter remains regex-based HTML heuristics
  (no browser/CSP evaluation, no SRI hash validation, no HTTP header inspection); Architecture
  adapter is static heuristic inspection (not semantic proof); Tauri/IL2CPP/UnityFS/Android
  adapter residuals from round 11 remain unchanged.
- **Developer/CI packaging residuals (documented, not counted as a new finding):** composite
  action still references `actions/upload-artifact@v4` and
  `github/codeql-action/upload-sarif@v3` by mutable tag
  (`integrations/github-actions/action.yml:85,94`); Dockerfile uses mutable base/frontend tags;
  Docker build/run and GitHub SARIF upload remain untested locally as documented. Runtime
  downloads remain unpinned as recorded in round 10.
- **Benchmark/evidence residuals:** single-machine synthetic timings are noisy samples, not
  real-app performance; memory is sampled at 5 ms on a separate one-run child. Cycle-13 regression
  evidence was recorded with the existing `nrea 0.7.0` release binary (`-SkipBuild`) after
  concurrent source edits (`docs/regression-benchmarks.md:492-504`, `docs/leaderboard.md:176`),
  honestly labelled; new presets/planner are not exercised by that suite. The new regression
  scenarios are synthetic fixtures and static heuristic adapters, not real Web/Architecture
  runtimes. `scripts/regression-benchmarks.ps1` partial `-Scenario` runs intentionally leave
  `summary.json` and dashboard unchanged and write `summary.partial.json`; full runs delete and
  regenerate raw evidence. Large-build script accepts `-KeepTemp` and is Windows-first.
- **Release-state verification limitation:** live GitHub release/workflow/asset-hash claims in
  `docs/release-verification.md`, `RELEASE-GATES.md`, `STATUS.md`, and `docs/SUBMISSION*.md`
  were not independently verified live in this review (local-only, no web tools). The local
  annotated tag `v0.8.0` points to commit `31ec4b2` and matches the documented tag commit;
  committed evidence counts (`docs/evidence/SESSIONS.md`: 109 sessions, 24,352,012 input /
  7,006,945 output tokens; `docs/evidence/COMMITS.md`: 62 of 67 commits) match `docs/SUBMISSION.md`
  and `docs/SUBMISSION-CHECKLIST.md`.

## Verified-good controls

- **CLI presets (`crates/nrea-core/src/policy.rs:46-104,381-400`; `crates/nrea-cli/src/main.rs:1461-1539`):**
  `Preset::ALL` covers `game/app/agent/strict`; `for_preset` only mutates documented fields,
  validates, and serializes; default `init` behavior unchanged (`--profile` optional, defaults
  `standard`); `--preset` + `--profile` conflict and unknown preset exit `2` before creating the
  target directory; `--list-presets` prints and writes nothing; `--force` guard preserved.
  Probe with existing `nrea 0.8.0` debug binary: all four presets wrote `nrea.policy.json` (exit
  0) with expected name/profile/fail_on/sign/require_signature/globs; all four generated JSON
  files validated against `schemas/policy.schema.json`; conflict/unknown exit 2 with no
  directory; `--list-presets` exit 0 with no directory. Integration tests source adds 6 tests
  (`crates/nrea-cli/tests/presets.rs`) and core unit test covers all presets; completions test
  updated for `--preset`/`--list-presets`.
- **Planner Web rules/`tauri` help (`crates/nrea-plan/src/lib.rs:1828-1869`; `main.rs:113`):**
  Probe confirmed `plan --help` lists `tauri`, Web report selects/detects `web`, and
  `NREA-WEB-017..020` each map to truthful advisory actions (no generic fallback for 020; 018
  gets crossorigin/CORS guidance; 019 gets CSP weak-token/header guidance); mappings remain
  non-automated advisory.
- **Regression benchmark new scenarios/partial runs (`scripts/regression-benchmarks.ps1:67-72,1010-1075,2289-2425,3111-3130`):**
  Committed `summary.json` has 15 scenarios/41 variants/40 measured + 1 NOT MEASURED/375/375 runs
  with 0 failed/skipped; new scenario raw evidence matches docs: Web fixture 21 findings
  (`NREA-WEB-001`:1, 002:2, 003:2, 004:3, 005..015:1 each, `NREA-WEB-ARCH-001`:2; severity 0/5/7/6/3),
  clean control 0, single-bundle 4; Architecture insecure 4 high (`NREA-ARCHA-001..004`),
  secure 1 info (`NREA-ARCHA-006`); fixture self-tests recorded 12/12 and 9/9. Read-only probes
  reproduced Web 21 findings (temp fixture copy with generated synthetic `.env`) and
  Architecture insecure 4 findings. New `Invoke-ScriptFixtureSelfTest` copies fixtures to temp,
  LF-normalizes text copies, runs self-test, checks exit 0 and exact expected pass/total, and
  writes scrubbed output; partial runs preserve non-selected raw dirs/`summary.json`/dashboard
  and write `summary.partial.json` with `partial_run: true`, `dashboard: null`; full runs delete
  and regenerate raw root. Raw evidence has no personal paths/secrets (`secret_scan --all`
  passes); dashboard updated with new scenarios.
- **Java reconstruction hygiene (`scripts/test_java_reconstruct_prep.py:310-590`; `docs/java-reconstruction.md:101-129,274-288`):**
  `python scripts/test_java_reconstruct_prep.py` — **18 tests OK** on this host, including JDK
  prep re-run in temp with committed artifacts unchanged, expected artifact file layout,
  metrics/docs/hash/size matching, no personal paths/secret patterns, and self-test literal
  disclosure assertions. Docs describe the checks and the disclosed residual honestly.
- **.NET verifier R11-1 file fix and existing bounds/symlinks/canonicalization (`integrations/dotnet/NreaVerifier.cs`):**
  Existing self-test binary run with `nrea 0.8.0` release: **20 passed, 0 failed, 1 skipped**
  (file-symlink privilege unavailable on this Windows host; junction/reparse and
  `unreadable unexpected file fails closed` passed). File-level locked unexpected entry now
  increments `FilesUnexpected` and forces `ok=false`; existing manifest/signature bounds,
  depth/file/total/issue caps, no-follow link checks, strict JSON/canonical bytes and
  fail-closed signature callback controls remain. R12-1 identifies the remaining directory-level
  fail-open.
- **Offline evaluator R11-2 inner traversal (`scripts/evaluate-offline.py:186-305`):**
  `python scripts/test_offline_eval.py` — **9 tests OK**, including the Windows directory
  junction inside artifact root being skipped and `max_entries` truncation; temp probe confirmed
  inner `linked` junction omitted (`['a.txt']`, `truncated=false`) and `max_entries=1` yielded
  `file_count=0`, `truncated=true`; file `read_error` recorded; no network at import/test (test
  patches `urlopen`). R12-2 identifies root-link/directory-error/per-directory residuals.
- **EOL pin (`.gitattributes:1`):** committed blob LF (3,160 bytes, 0 CR, 105 LF), `git check-attr`
  `text: set`/`eol: lf`, `bash -n` on committed blob exit 0; existing-worktree CRLF residual
  noted above.
- **Large-build probe assertions (`scripts/large-build-benchmark.ps1:234-265,519-549`):**
  All three memory probes now require exit 0 and functional pass/zero-fail; committed raw
  evidence matches docs and path hygiene/cleanup checks pass. Minor missing-`functional` branch
  residual noted above.
- **Release-state/evidence docs:** local tag `v0.8.0` annotated object points to `31ec4b2`;
  `CHANGELOG.md` correctly separates cycle-13 changes under `[Unreleased]` from `[0.8.0]`;
  install/verify scripts default to `v0.8.0` matching docs; evidence session/commit counts match
  committed evidence; schema validation `checked=112 failed=0` and secret scan pass. Doc
  inaccuracies/stale rows are recorded as R12-3/R12-4.
- **Secrets/hygiene:** `python tools/secret_scan.py --all` — `secret scan ok (--all)`, exit 0;
  `python scripts/validate-schemas.py` — `checked=112 failed=0`, exit 0; cycle-13 tests/probes
  used synthetic placeholders only; temp probes removed.

## Checks and test results

Environment: Windows host, Node v24.14.1, Python 3.12.10, .NET SDK 10.0.300, WSL/Git Bash bash;
existing repository binaries `nrea 0.8.0` debug and release and existing .NET self-test binary
used for probes. Temp tests/probes directed to a temporary directory under the approved temp
location and removed after review. No cargo commands were run (per instruction), no temp
repository copy was made, no full `verify-all` was run, and no commit/push occurred.

- `node --test integrations/web/scan-web.test.mjs integrations/architecture/scan-architecture.test.mjs`
  — **31 passed, 0 failed** (18 Web + 13 Architecture).
- `python scripts/test_offline_eval.py` — **9 tests OK** (including link/entry-cap regression).
- `python scripts/test_java_reconstruct_prep.py` — **18 tests OK** (including temp JDK prep
  re-run; committed artifacts unchanged).
- Existing `.NET NreaVerifierSelfTest.exe` with `nrea 0.8.0` release — **20 passed, 0 failed,
  1 skipped** (file-symlink privilege).
- `python tools/secret_scan.py --all` — `secret scan ok (--all)`, exit 0.
- `python scripts/validate-schemas.py` — `checked=112 failed=0`, exit 0.
- Existing `nrea 0.8.0` debug probes (temp only, removed): `init --list-presets` exit 0/no
  writes; all four `--preset` init outputs exit 0 with documented fields and validate against
  `schemas/policy.schema.json`; `--preset game --profile standard` and `--preset nope` exit 2
  with no target directory; `plan --help` lists `tauri`; synthetic Web report plan maps
  `NREA-WEB-017..020` (WEB-018 crossorigin/CORS, WEB-020 bundle-size advisory, no fallback).
- Adapter probes (temp output, removed): Web fixture temp copy with generated synthetic `.env`
  — 21 findings (0/5/7/6/3), exit 1; Architecture insecure fixture — 4 high findings, exit 1;
  both match committed raw evidence.
- Offline evaluator probes (temp, removed): inner directory junction skipped; `max_entries=1`
  truncates before files; root directory junction returned `outside-secret.txt` (R12-2).
- EOL/bash probe: committed `5c55f99:scripts/pre-commit-nrea.sh` 3,160 bytes/0 CR/105 LF,
  `bash -n` exit 0; working-tree copy 3,265 bytes/105 CR, `bash -n` exit 2 at line 21 (existing
  checkout residual).
- Committed raw evidence checks: `benchmarks/raw/regression-benchmarks/summary.json` 15/41/375
  full run, `partial_run=false`; Web/Architecture raw counts match docs; large-build summary
  memory probes exit 0 / 1 passed / 0 failed and path hygiene/cleanup true; dashboard contains
  new scenarios.
- Not run: `cargo fmt/clippy/test/build` (instruction: no cargo against shared/temp target);
  full `scripts/regression-benchmarks.ps1` (would rewrite evidence; static/raw evidence
  checked); full `scripts/large-build-benchmark.ps1` (static/raw evidence checked); full
  `verify-all` (instruction); Docker build/run (unavailable/not requested); GitHub Actions/SARIF
  upload and live GitHub release/API verification (no web tools; local tag checked).

## Overall verdict

The merged `5c55f99` snapshot contains **no High or Critical code security defect** in the
reviewed cycle-13 additions. Round-11 remediation is verified as follows: R11-1 **partially
fixed** (file-level locked/unexpected fix and test verified, but R12-1 Medium unreadable-directory
fail-open remains), R11-2 **partially fixed** (inner link skip and entry cap verified, but R12-2
Low linked-root/directory-error/pre-cap residuals remain), R11-3 **fixed for fresh checkouts**
(LF pin and committed blob verified; existing Windows worktree CRLF upgrade residual noted),
R11-4 **fixed** (exit-0 + functional assertion verified; minor missing-`functional` branch
residual noted), R11-5 **fixed** (Web rules 017–020 and `tauri` help verified by probe).

Cycle-13 controls are substantively sound: CLI presets write valid documented starter policies
with conflict/unknown guards and no writes on `--list-presets`; regression new Web/Architecture
scenarios match committed evidence and partial runs remain non-destructive; Java artifact-hygiene
tests pass 18/18 and disclose the self-test literal overlap; .NET file-level unreadable unexpected
handling and self-test pass; offline evaluator inner traversal is bounded/no-link and 9/9 tests
pass; `.gitattributes` pins the hook LF; large-build probes assert success; planner Web mappings
and `tauri` help are truthful advisory output; secret scan and schema validation pass.

New findings: **one Medium** (R12-1 .NET verifier still silently skips unreadable directories and
can return `ok=true`) and **three Low** (R12-2 offline evaluator linked-root/directory-error/
per-directory enumeration residuals; R12-3 v0.8.0 release-state docs misattribute cycle-13
15-scenario regression expansion and stale release task rows; R12-4 planner/offline-eval test
counts and offline evaluator bounds-table docs drift). No commit, push, merge or source edit was
performed by this reviewer; the only file written is this document.

## Post-review remediation (cycle 14 development branch)

- **R12-1 fixed:** `integrations/dotnet/NreaVerifier.cs` `WalkDir` now sets `state.Truncated`
  and a `cannot enumerate directory <rel>: ...` detail when directory enumeration fails, so the
  existing `walk.Truncated` path emits a `verification_incomplete` issue, an `INCOMPLETE` note and
  forces `result.Ok = false`. New self-test `TestUnreadableSubdirectoryFailsClosed` denies
  directory listing via `icacls /deny *S-1-1-0:(RD)` on Windows or `chmod 000` on Unix (skips
  where permission setup is unavailable/root), asserts fail-closed output, restores permissions
  and verifies the restored walk finds the unexpected file. Self-test: **21 passed, 0 failed,
  1 skipped** (file-symlink privilege unavailable on Windows).
- **R12-2 fixed:** `scripts/evaluate-offline.py` now rejects linked/reparse artifact roots via
  `os.lstat` + `_is_link_like`, walks iteratively with `os.scandir` and checks the `max_entries`
  cap while enumerating (so a single huge directory is never fully materialized), increments
  `listing_errors` and sets `truncated: true` on directory-listing errors, and records
  `listing_errors` in artifact metadata. Regression test asserts linked-root rejection and
  `listing_errors == 0`; `python scripts/test_offline_eval.py` — **9 tests OK**.
- **R12-3 fixed:** `STATUS.md` and `docs/release-candidate.md` now attribute 13 scenarios /
  36 variants / 325 runs to cycles 11-12 / v0.8.0 and describe 15/41/375 as cycle-13
  development-branch evidence; `TASKS.md` T22 records v0.8.0 verified live, T38 is VERIFIED, and
  T40-T42 record round 12, the real Unity IL2CPP validation and the offline-eval demo.
- **R12-4 fixed:** `docs/support-matrix.md`, `TASKS.md` and `docs/protection-planner.md` updated
  to 22 planner unit + 9 CLI tests; offline evaluation documented as 9 tests; the
  `docs/tool-assisted-evaluation.md` bounds table now lists the 100,000-entry cap, bounded
  top-down `os.scandir`, link/junction/reparse skipping including root rejection, `read_error`,
  `listing_errors`/directory-listing behavior and the output `listing_errors` field.
- **R11-4 residual fixed:** `scripts/large-build-benchmark.ps1` now throws when a memory-probe
  JSON has no `functional` object (in addition to exit-0 and `passed >= 1`/`failed == 0`
  assertions).
- Real Unity `6000.6.11f1` IL2CPP build validation and the synthetic offline-eval demo are
  recorded in `docs/unity-il2cpp-auditing.md` / `benchmarks/raw/unity-il2cpp-real/` and
  `docs/tool-assisted-evaluation.md` / `benchmarks/raw/offline-eval-demo/` respectively.
