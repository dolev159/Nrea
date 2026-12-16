# Security review round 13 — cycle-14 additions and round-12 remediation verification

Date: 2026-12-16 (UTC)
Reviewer: independent read-only subagent review of merged snapshot `88300f5` (merge
`merge: protection R&D cycle 14 (real Unity IL2CPP validation, offline eval demo, security
round 12 fixes)`, branch `feat/protection-cycle15` working tree based on that commit); no
commit/push/merge performed
State reviewed: commit `88300f5` (tree includes cycle-14 code/tests/docs/evidence)
Status: review only; no source/test/evidence/doc edits other than this document. The only file
written by the reviewer is this document.

Working-tree note: concurrent out-of-scope working-tree changes by another session were
observed during the review (modifications to `autopilot/journal/core.md`,
`benchmarks/raw/large-build-benchmark/*`, `crates/nrea-scan/src/scan.rs`,
`docs/unity-assetbundle-auditing.md`, and untracked `benchmarks/raw/unity-assetbundle-real/`
and `scripts/unity-assetbundle-real-e2e.ps1`). All findings and line numbers below were checked
against committed `88300f5` blobs (`git show`/`git cat-file`) and committed-equivalent in-scope
files; none of the in-scope files were modified in the working tree. No repository snapshot was
copied; probes used temporary directories under the approved temp location and were removed
after the review.

## Scope

1. Verify round-12 findings R12-1–R12-4 in `docs/security-review-round12.md` and the R11-4
   assertion residual against `88300f5`.
2. Review cycle-14 additions and fixes:
   - .NET verifier unreadable-directory fail-closed change
     (`integrations/dotnet/NreaVerifier.cs`), new self-test
     `TestUnreadableSubdirectoryFailsClosed`
     (`integrations/dotnet/NreaVerifierSelfTest/Program.cs`), and `docs/sdk-verifiers.md`.
   - Offline evaluator artifact metadata traversal rewrite
     (`scripts/evaluate-offline.py`), tests (`scripts/test_offline_eval.py`), and
     `docs/tool-assisted-evaluation.md`.
   - Large-build benchmark missing-`functional` assertion
     (`scripts/large-build-benchmark.ps1`).
   - Real Unity IL2CPP e2e script (`scripts/unity-il2cpp-real-e2e.ps1`), raw evidence
     (`benchmarks/raw/unity-il2cpp-real/`), and `docs/unity-il2cpp-auditing.md`.
   - Offline-eval demo manifest (`benchmarks/tasks/offline-eval-demo-answers.json`), raw
     evidence (`benchmarks/raw/offline-eval-demo/`), and `docs/tool-assisted-evaluation.md` /
     `docs/benchmark-results.md`.
   - Release-state/count doc corrections (`STATUS.md`, `docs/release-candidate.md`,
     `TASKS.md`, `docs/support-matrix.md`, `docs/sdk-verifiers.md`,
     `docs/protection-planner.md`, `docs/NEXUS-LOG.md`, `docs/SUBMISSION*.md`,
     `docs/leaderboard.md`, `docs/evidence/*`).

## Methodology

- Static reading of the cycle-14 diff (`5c55f99..88300f5`) and all in-scope files, plus
  targeted searches for fail-open error handling, path/link traversal, unbounded enumeration,
  path/secret leakage, cleanup and quoting behavior, synthetic labelling, determinism and
  release-doc contradictions.
- Read-only probes in temporary directories under the approved temp location: existing .NET
  self-test binary with the existing `nrea 0.8.0` release binary; PowerShell .NET
  `DirectoryInfo.GetFileSystemInfos` ACL-denial probe (temp directory, permissions restored and
  removed); current `scripts/evaluate-offline.py` + `scripts/summarize-ai-runs.py` runs compared
  against committed demo raw/summary; PowerShell AST extraction of `Get-MemoryProbeResult` from
  `scripts/large-build-benchmark.ps1` with temp JSON fixtures; path-hygiene regex scans of
  committed demo and Unity-real evidence; committed-blob/evidence count checks.
- Read-only Python test suite and existing repository binaries. No cargo commands were run (per
  instruction), no temp repository copy was made, no full `verify-all` was run, and no
  commit/push occurred.
- No web tools or paid calls were used.

## Round 12 / R11-4 remediation verification

| # | Round 12 finding | Status at `88300f5` | Evidence / notes |
|---|---|---|---|
| R12-1 | Medium: .NET verifier silently skipped unreadable directories (`WalkDir` returned without `Truncated`) | **Fixed** (new Low residual R13-1) | `integrations/dotnet/NreaVerifier.cs:961-966` now catches directory enumeration exceptions, sets `state.Truncated = true` and `TruncationDetail = "cannot enumerate directory <rel>: " + ex.Message`; `VerifyManifest` (`:248-253`) adds a `verification_incomplete` issue, an `INCOMPLETE` note and forces `result.Ok = false` via `walkTruncated` (`:343-351`). New self-test `TestUnreadableSubdirectoryFailsClosed` (`integrations/dotnet/NreaVerifierSelfTest/Program.cs:659-729`) denies directory listing (`icacls /deny *S-1-1-0:(RD)` on Windows, `chmod 000`/`UnixFileMode.None` on Unix, root skipped), asserts fail-closed result, restores permissions and verifies the restored walk reports the unexpected file. Existing self-test binary run: **21 passed, 0 failed, 1 skipped** (file-symlink privilege unavailable on Windows); `unreadable subdirectory fails closed` PASS. Residual path leak in issue detail and cleanup/test details are R13-1. |
| R12-2 | Low: offline evaluator followed linked artifact roots, ignored directory-listing errors, materialized a directory before the entry cap | **Fixed** (new Low residuals R13-2/R13-3) | `scripts/evaluate-offline.py:213-219` uses `os.lstat(root)` + `_is_link_like` and rejects a link/reparse/non-directory root with `ValueError`; `:227-296` walks iteratively with `os.scandir`, checks `visited > max_entries` while enumerating (stops before fully materializing a huge directory), records `listing_errors` and sets `truncated=true` on `OSError` from `scandir`, sorts entries/subdirs for deterministic DFS, and sorts final file rows. Regression test (`scripts/test_offline_eval.py:479-521`) asserts linked-root rejection (`:517-518`), `listing_errors == 0` (`:516`), and `max_entries=1` truncation (`:519-521`). `python scripts/test_offline_eval.py` — **9 tests OK** (Windows junction test exercised). Residuals: committed demo raw lacks `listing_errors` and default metadata omits it (R13-2); per-entry `OSError` silently skips and no unlistable-dir test (R13-3). |
| R12-3 | Low: release-state docs misattributed cycle-13 regression expansion and had stale task rows | **Fixed** (minor residual R13-5) | `STATUS.md:11-12` and `docs/release-candidate.md:16-20` now attribute 13 scenarios/36 variants/325 runs to cycles 11-12/v0.8.0 and describe 15/41/375 as cycle-13 development-branch evidence; `TASKS.md:31` (T22) now says v0.8.0 verified live and links the v0.8.0 release; `TASKS.md:46` (T38) is VERIFIED with R11-1..R11-5 fixed; `TASKS.md:48-50` adds T40-T42. Residual: `STATUS.md:15-17` still lists cycle-14 Unity IL2CPP validation and offline-eval demo under cycle 13, and stale rows remain in other docs (R13-5). |
| R12-4 | Low: planner/offline-eval test counts and offline-evaluator bounds-table drift | **Fixed** (minor residual R13-2/R13-5) | `docs/support-matrix.md:65,72`, `TASKS.md:34,37`, `docs/protection-planner.md:414` now state **22 planner unit + 9 CLI tests** (source count verified: 22 `#[test]` in `crates/nrea-plan/src/lib.rs`, 9 in `crates/nrea-cli/tests/plan.rs`) and **9 offline-eval tests** (run: 9 OK). `docs/tool-assisted-evaluation.md:103,129` now documents the 100,000-entry cap checked during bounded top-down `os.scandir`, link/junction/reparse skipping including root rejection, `read_error`, `listing_errors`/directory-listing behavior, and the output `listing_errors` field. Residual: the output `listing_errors` field is absent from default metadata and the committed demo raw (R13-2); stale README/support-matrix Unity rows (R13-5). |
| R11-4 residual | Low: memory-probe assertion skipped if JSON had no `functional` object | **Fixed** | `scripts/large-build-benchmark.ps1:243-245` now throws when `$b.functional` is `$null` (missing or JSON `null`), before the existing exit-0 and `passed >= 1` / `failed == 0` assertions (`:246-258`). PowerShell AST probe of the extracted function with temp JSON: missing `functional` throws (`no functional object`), valid `passed=1/failed=0` returns values, failing `passed=0/failed=1` throws (`did not pass its functional check`). |

## New findings

| # | Severity | File:line | Issue | Impact / evidence | Fix |
|---|---|---|---|---|---|
| R13-1 | **Low** (R12-1 residual: local path leakage and test cleanup) | `integrations/dotnet/NreaVerifier.cs:961-966,251` (also `:212,229,268,322`); `integrations/dotnet/NreaVerifierSelfTest/Program.cs:688-729,731-756` | The new `WalkDir` catch appends raw `ex.Message` to `TruncationDetail`, which is placed verbatim in `result.Issues[].Detail` (`verification_incomplete`). On .NET, directory enumeration denial messages contain the absolute path, e.g. `Access to the path '<abs>\locked-dir' is denied.`, so the new fail-closed issue detail leaks the local absolute path (potentially including a username) to callers that log/display issues. The same pattern already exists for manifest/read/unexpected-file issues (`:212,229,268,322`). The new self-test only asserts `Detail.Contains("cannot enumerate directory")` (`Program.cs:690-693`) and does not assert the relative `locked-dir` path or absence of the absolute fixture path. Test cleanup: Windows restore return code is ignored (`Program.cs:702`), `restored = true` is set unconditionally in `finally` (`:719`) making `if (!restored)` (`:722`) effectively dead; if ACL restore fails, the fixture ACL-restricted temp directory may not be removable by the best-effort `Directory.Delete` in `Main` (`:74-85`). | Verified by probe: `[System.IO.DirectoryInfo]::new(<temp>\locked-dir).GetFileSystemInfos()` after `icacls /deny *S-1-1-0:(RD)` threw a message containing the absolute temp path (probe restored ACL and removed the temp directory). Issue is local output only; fail-closed behavior itself works (self-test 21 pass/0 fail/1 skip). | Prefer a path-sanitized detail (e.g., record exception type/generic message or strip the root prefix; at minimum use the relative path already available), and optionally sanitize pre-existing `ex.Message` details. Extend the self-test to assert `Detail` contains `locked-dir` and does not contain the absolute fixture root; check `RunIcacls` restore exit code and report restore failure explicitly; remove the dead `restored` flag. |
| R13-2 | **Low** (offline demo evidence not regenerated after R12-2; output-field docs mismatch) | `benchmarks/raw/offline-eval-demo/offline-demo.json:17-37`; `scripts/evaluate-offline.py:310,449-463`; `docs/tool-assisted-evaluation.md:129,187-193`; `benchmarks/raw/offline-eval-demo/validation.json:12` | Current `collect_artifacts_metadata` emits `"listing_errors": 0` (`evaluate-offline.py:310`), but the committed demo raw `precomputed_artifacts` block (`offline-demo.json:17-37`) has no `listing_errors` key, even though the code change and demo evidence landed in the same cycle-14 commit. The docs state the output `precomputed_artifacts` includes `listing_errors` (`tool-assisted-evaluation.md:129`) and that two runs matched after dropping volatile fields (`:192-193`, `validation.json:12`). Probe with current script: two fresh runs are equal after dropping `generated_utc`/`wall_clock_seconds`, but committed raw differs from a fresh normalized run only by the added `listing_errors: 0` field; summary JSON/Markdown are byte-identical when the input filename is the same. Also, when `--artifacts` is omitted, `evaluate()`'s default `artifacts_meta` (`evaluate-offline.py:449-463`) omits both `listing_errors` and `limits.max_entries`, so the field is not always present as docs imply. | Verified by read-only probe in temp dir (removed): fresh `evaluate-offline.py` output had `listing_errors: 0`; committed-vs-fresh normalized equality was false solely on that key; fresh-vs-fresh normalized equality true; summary equal with same filename. Evidence/docs accuracy issue only; no overclaim of real tool/LLM results. | Regenerate `benchmarks/raw/offline-eval-demo/` raw (and re-run validation/determinism check) with the current script, or explicitly label the demo as generated before the `listing_errors` addition. Add `listing_errors: 0` and `max_entries` to the default `artifacts_meta` in `evaluate()` (or qualify docs that `listing_errors` appears only when `--artifacts` is supplied). |
| R13-3 | **Low** (offline evaluator residual error handling; informational metadata only) | `scripts/evaluate-offline.py:186-195,251-263`; `scripts/test_offline_eval.py:479-521`; `docs/tool-assisted-evaluation.md:103` | In the new traversal, `_is_link_like` returns `True` on any `os.lstat` `OSError` (`:188-190`) and the per-entry block catches `OSError` from `is_symlink`/`is_dir`/`is_file`/`stat` and does `continue` (`:251-263`) without incrementing `listing_errors` or setting `truncated`. An entry whose metadata cannot be read is therefore silently omitted while `truncated=false` and `listing_errors=0`, and the docs' "read errors are recorded as `skipped_reason: \"read_error\"`" (`:103`) covers only file-open errors (`:285-286`), not stat/dir-entry errors. The regression test asserts only `listing_errors == 0` on a healthy tree (`test_offline_eval.py:516`); no test exercises an unlistable directory or verifies `listing_errors` increments/`truncated` on listing failure. Minor determinism nuance: when `max_entries` is hit, the cap is checked during unsorted `os.scandir` enumeration (`:233-239`) before sorting (`:246`), so the retained subset at the cap boundary depends on filesystem enumeration order (the final file list is sorted). | Static evidence; no probe attempted to create unreadable entries (avoiding platform ACL fragility). Artifact metadata is informational hashing (not a verification boundary) and files are never executed; `collect_artifacts_metadata` still rejects linked roots and skips links/junctions. | Count per-entry `OSError` skips in a separate counter or set `listing_errors`/`truncated` (or document the distinction between open errors and stat errors); add a regression test for an unlistable subdirectory (skip where ACL/chmod setup unavailable) asserting `listing_errors >= 1` and `truncated is true`; optionally note cap-boundary ordering in docs. |
| R13-4 | **Low** (Unity real e2e repo-side `.meta` side effects and cleanup/robustness) | `scripts/unity-il2cpp-real-e2e.ps1:205-208,471-502`; `docs/unity-il2cpp-auditing.md:125` | The script copies `fixtures/unity-demo` to a temp folder, but `Packages/manifest.json` points `com.nrea.shield` at the repo folder `integrations/unity` via `"file:$packagePath"` (`:205-208`). Unity imports that local package and can generate `.meta` files in the repo package directory for files lacking them (four package files — `scan-il2cpp.mjs`, `scan-il2cpp.test.mjs`, `scan-unityfs.mjs`, `scan-unityfs.test.mjs` — have no tracked `.meta`); the script never removes or checks repo-side generated `.meta` files, and its hygiene check (`:483-502`) only scans `benchmarks/raw/unity-il2cpp-real/` and temp leftovers. `docs/unity-il2cpp-auditing.md:125` nevertheless claims "untracked Unity-generated `integrations/unity/*.meta` files removed" as if part of the run; currently no such untracked files are present in the clean snapshot. Additional robustness: the leftover-temp check (`:499-502`) inspects every `nrea-il2cpp-real-*` directory in the system temp base (not only this run), so a prior `NREA_UNITY_KEEP_TEMP=1` or crashed run makes a later run fail; `Remove-Item` failure in `finally` (`:475`) aborts before the hygiene check; evidence files are written directly into `rawDir` without clearing/staging first, so a mid-run failure can leave mixed/stale evidence; `Invoke-Capture` builds a single Windows argument string with naive quote escaping (`:64-66`, safe for the current fixed arguments but not general), and its failure message (`:82`) prints unscrubbed arguments to console (not evidence). | Static evidence; committed `benchmarks/raw/unity-il2cpp-real/` (7 files) was independently scanned and contains no drive/user/temp/repo/UNC/email hits; script's fail-closed honesty is good (see verified-good controls). | Copy `integrations/unity` into the temp project (or use an immutable temp package copy) instead of referencing the repo path, or clean/verify `git status` for `integrations/unity/*.meta` in `finally` and describe manual cleanup accurately; scope the leftover-temp check to the temp root created by this run; stage evidence and write atomically/clear `rawDir` at start; consider UNC-path and username/email patterns in `Get-Scrubbed`/hygiene checks. |
| R13-5 | **Low** (remaining release-state/doc accuracy drift after R12-3/R12-4) | `STATUS.md:15-17`; `docs/support-matrix.md:75`; `README.md:232`; `TASKS.md:44,49`; `docs/SUBMISSION.md:228-230`; `docs/NEXUS-LOG.md:10-26` | (1) `STATUS.md:15-17` lists "real Unity 6000.6.11f1 IL2CPP fail-closed validation, offline-eval demo" under post-release **cycle 13**, but those artifacts were added in cycle 14 (`421be40`); commit `5c55f99` does not contain `scripts/unity-il2cpp-real-e2e.ps1` or `benchmarks/raw/offline-eval-demo/`, and `STATUS.md:18-21` correctly lists them under cycle 14. (2) `docs/support-matrix.md:75` still says "Supported on Unity 6000.7.0f1 Mono2x; IL2CPP Experimental/untested ... IL2CPP module not installed on build machine (not faked)", contradicting the same file's updated Unity IL2CPP rows (`:41,:49`) and the real Unity `6000.6.11f1` IL2CPP build validation; `README.md:232` still says "no real IL2CPP build inspected by this adapter" although the adapter has now inspected a real build and failed closed on metadata version 108. (3) `TASKS.md:44` (T36) remains `TODO (requires installed toolchains)` while `TASKS.md:49` (T41) marks real Unity IL2CPP build validation VERIFIED (T36 covers several adapters, so this is minor). (4) `docs/SUBMISSION.md:228-230` says `docs/NEXUS-LOG.md` has **13** per-task rows and lists 13 commit hashes, but the committed log has **17** task rows through the cycle-14 row (`docs/NEXUS-LOG.md:26`), including cycles 11-14 rows. | Static/committed-blob evidence (`git cat-file -e` confirmed cycle-13 tree lacks the Unity-real script and offline demo; NEXUS-LOG row count 17 vs SUBMISSION 13). Docs accuracy only; no runtime security impact. | Fix `STATUS.md` cycle-13 bullet to remove cycle-14 items (keep them only under cycle 14); update `docs/support-matrix.md:75` to reflect the verified real IL2CPP build / remove the stale "module not installed" wording; update `README.md:232` to say real build inspected and metadata version 108 failed closed; update T36 note if desired; update `docs/SUBMISSION.md` task-log count/hash list to 17 rows (or describe it without a fixed count). |

No Medium, High or Critical code security defect was identified in the reviewed cycle-14
additions.

## Earlier residuals and residual risks

- **R13-1 path-detail leakage:** beyond the new `WalkDir` detail, pre-existing
  `NreaVerifier.cs` issue details also append raw `ex.Message` for manifest/signature/file
  read failures (`:212,229,268,322`); consumers should treat `Issue.Detail` as potentially
  containing local absolute paths unless sanitized.
- **.NET verifier residuals (pre-existing/unchanged):** no built-in Ed25519 (callback required;
  trusted key without callback fails closed); integer fields restricted to signed 64-bit values;
  no provenance verification; check-then-open TOCTOU for manifest/signature/files and linked
  ancestors of the root not resolved; on Unix non-regular special files (FIFO/device) not
  explicitly rejected by `FileAttributes` checks; `IsReparseOrSymlink` catches attribute errors
  and skips the entry (`NreaVerifier.cs:1002-1023`) without marking the walk truncated, and root
  `.git` is always skipped (`:978`); both are pre-existing and not new cycle-14 regressions.
- **R12-1 self-test cross-platform residual:** the Unix path skips only when
  `Environment.UserName == "root"`; environments with equivalent capabilities or unusual root
  naming could fail instead of skip. Restore uses `0700` rather than the original mode (throwaway
  fixture). `RunIcacls` reads stdout then stderr sequentially before `WaitForExit` (safe for
  small `icacls` output).
- **Offline evaluator residuals (pre-existing/unchanged plus R13-2/R13-3):** raw output
  intentionally stores full precomputed answer text and artifact paths/hashes;
  `_read_json_file_bounded` still does stat-then-`read_bytes` TOCTOU; manifest/tool/model/variant
  labels are bounded to 200 chars but control characters/markdown syntax are not stripped before
  the summarizer renders Markdown tables (local report only); `_answers_from_dir` still checks
  `is_file()`/`is_symlink()` with a check-then-open window and does not reject linked answer
  directories (pre-existing; not changed in cycle 14); linked root lstat-to-scandir TOCTOU window
  remains; per-entry `OSError` silent skips and entry-cap ordering nuance (R13-3); default
  `artifacts_meta` lacks `listing_errors`/`max_entries` (R13-2).
- **Unity real e2e residuals:** Windows-only by design (Unity Hub path, MSVC `cl.exe`/`link.exe`,
  Windows Standalone IL2CPP module); script requires installed Unity + MSVC and was not re-run
  here (no Unity build performed; committed evidence and script inspected statically). Committed
  evidence is honestly labelled `MEASURED`, `status: real-build-validated-metadata-fail-closed`,
  `metadata_audited: false`, metadata version 108 unsupported, null metadata counts/samples, and
  layout 2 high findings; no overclaim found. The script's hygiene regex covers drive/user-home/
  temp/repo paths and checks `<TEMP>` garble, but not UNC paths or email addresses; console
  failure messages may include unscrubbed arguments; raw adapter JSON is written before the
  post-hoc hygiene check and is not removed if the check throws.
- **Offline-eval demo residuals:** synthetic inputs are clearly labelled in the manifest
  (`synthetic: true`, description), tool metadata (`mode: precomputed-synthetic`), variant
  (`synthetic-demo`), model (`synthetic-local-demo 0`), raw notes, docs and validation. The raw
  JSON itself does not carry a top-level `synthetic: true` field (manifest top-level fields are
  not propagated; labelling relies on tool/variant/model/notes), and the committed raw is stale
  by the `listing_errors` field (R13-2). Determinism claim holds for fresh runs (probe), and
  summary output is byte-identical when the input filename matches. No real LLM/provider/
  decompiler call was made; docs/benchmark-results include the honest limit.
- **Doc residual:** `docs/support-matrix.md:75`, `README.md:232`, `TASKS.md:44`,
  `docs/SUBMISSION.md:228-230`, `STATUS.md:15-17` (R13-5). All other updated release counts
  match committed evidence: `docs/evidence/SESSIONS.md` 112 sessions / 27,015,659 input /
  7,213,431 output (112 session rows), `docs/evidence/COMMITS.md` 65 of 70 commits,
  `benchmarks/raw/sdk-verifiers/summary.json` overall PASS with `dotnet-selftest` 21 passed /
  0 failed (log adds 1 skipped), schema validation 112/0.
- **Earlier residuals unchanged:** R4-9 (historical tracked docs contain a local repo path, no
  usernames/secrets), R11-3 existing Windows worktree CRLF upgrade path for
  `scripts/pre-commit-nrea.sh`, Unix private archive permissions, cleanup edge cases, dry-run
  wording, external adapter probes, descendant process cleanup, `strip_root_prefix` edge cases,
  canonical parsed-manifest verification/local lstat/open TOCTOU windows, `--require-signature`
  trust `null`, legacy whole-file encryption memory cap, server-isolation limiter eviction,
  direct `scan_jar_file` symlink callers, third-party tool behavior, exported
  `readZipDirectory` cumulative byte budget, iOS `parseBinaryPlist` extreme date `RangeError`,
  Node/Python stat-then-read TOCTOU, paid-LLM approval provenance, and developer/CI mutable
  action tags/Docker base tags as recorded in rounds 10-12.
- **Release-state verification limitation:** live GitHub release/workflow/asset-hash claims in
  `docs/release-verification.md`, `RELEASE-GATES.md`, `STATUS.md`, `docs/SUBMISSION*.md` were not
  independently verified live in this review (local-only, no web tools). Local evidence counts
  and committed SDK/self-test logs were checked; `verify-all` was not re-run per instruction.

## Verified-good controls

- **R12-1 unreadable-directory fail-closed (`integrations/dotnet/NreaVerifier.cs:961-966,248-253,343-351`; self-test `Program.cs:659-729`):** enumeration failure now sets `Truncated`/`TruncationDetail`, emits `verification_incomplete`, an `INCOMPLETE` note and `Ok=false`; test covers Windows ACL deny and Unix `chmod 000` with skip handling, restores permissions and asserts restored walk finds `locked-dir/hidden-extra.bin`. Existing self-test binary run: **21 passed, 0 failed, 1 skipped** (file symlink privilege unavailable); log matches `benchmarks/raw/sdk-verifiers/dotnet-selftest.log` and `summary.json` (`dotnet-selftest` PASS 21/0). `docs/sdk-verifiers.md` table accurately reflects 21 passed/0 failed/1 skipped.
- **R12-2 offline traversal rewrite (`scripts/evaluate-offline.py:186-317`; test `test_offline_eval.py:479-521`):** linked/junction root rejected via `os.lstat` + `_is_link_like` (`:213-219`); inner symlinks/junctions skipped (`:252-253`); iterative `os.scandir` with entry cap checked before appending and before descending (`:227-246`); listing `OSError` increments `listing_errors` and sets `truncated` (`:240-243`); files sorted (`:296`), aggregate SHA-256 computed over sorted rows; `max_files`/`max_file_bytes`/`max_total_bytes` limits and `skipped_reason` preserved; no network at import/test. `python scripts/test_offline_eval.py` — **9 tests OK** (including Windows directory-junction root rejection and `max_entries=1` truncation).
- **R11-4 residual large-build assertion (`scripts/large-build-benchmark.ps1:234-268`):** missing/null `functional` throws; valid passes; failing child throws; exit-code/functional assertions retained. Probe confirmed all three branches. (Working-tree changes to `benchmarks/raw/large-build-benchmark/*` by another session were not part of this review; reviewed against committed `88300f5`.)
- **Unity real IL2CPP e2e fail-closed honesty and path hygiene (`scripts/unity-il2cpp-real-e2e.ps1`; `benchmarks/raw/unity-il2cpp-real/`; `docs/unity-il2cpp-auditing.md`):** script copies fixture to a temp project, sets `NREA_UNITY_SCAN_ON_BUILD=0`, requires Unity exit 0 + `Build result: Succeeded` + output exe + zero `error CS` lines (`:233-249`), reads back hardening metadata and asserts IL2CPP/Release/High stripping/stripEngineCode/non-development (`:251-267`), verifies metadata SHA-256 matches adapter report and single-file scan (`:336-344`), requires high `NREA-IL2CPP-004` when metadata is not audited and emits explicit fail-closed status/note (`:345-361`), records adapter findings/gates (`:420-464`), scrubs temp/project/user/drive paths (`:37-53`), removes temp unless `NREA_UNITY_KEEP_TEMP=1` (`:471-478`), and scans evidence for absolute/temp/repo paths and leftover temp dirs (`:483-502`). Committed summary/build/hardening/adapter evidence matches docs: build exit 0, 237,554,295 bytes / 233 files, metadata 2,168,570 bytes SHA-256 `158ba486...`, version 108 unsupported, null metadata counts/samples, layout 244 entries/2 high findings (`NREA-IL2CPP-004`, `NREA-IL2CPP-005`), single-file scan 1 high finding, exit 1 for both scans; 7 committed evidence files independently scanned clean (no drive/user/temp/repo/UNC/email hits). Docs state no real metadata was parsed and no overclaim found. Residual side effects/robustness in R13-4.
- **Offline-eval demo synthetic labelling/determinism (`benchmarks/tasks/offline-eval-demo-answers.json`; `benchmarks/raw/offline-eval-demo/*`; docs):** manifest is clearly synthetic (`synthetic: true`, description, `precomputed-synthetic` tool mode, `synthetic-demo` variant), answers are hand-written (F1 correct, F2 `d4` deliberately wrong `1500` vs `1600`, F3 omitted), placeholder artifact notes file is explicit; result 1/3 tasks, 7/12 cases, failure classes `none=1`/`wrong_answer=1`/`parse_error=1`, provider `offline`, cost 0, `measurement: MEASURED` with honest limits in docs and raw notes; fresh current-script runs match each other after dropping `generated_utc`/`wall_clock_seconds`, summary JSON/Markdown match committed when input filename is the same; 6 demo files (manifest + 5 raw/notes) scanned clean for drive/user/temp/repo/UNC/email hits. Stale raw field noted in R13-2.
- **Release-state/count corrections (verified good):** `STATUS.md:11-12` 13/36/325 for cycles 11-12 and cycle-13 15/41/375; `docs/release-candidate.md:16-20` accurate split and untagged cycle-13/14 note; `TASKS.md:31` T22 v0.8.0, `:46` T38 VERIFIED, `:48-50` T40-T42; `docs/protection-planner.md:414` 22 planner unit + 9 CLI (source count 22/9); `docs/support-matrix.md:65,72` 22/9 and offline 9; `docs/tool-assisted-evaluation.md:103,129` bounds table/field description; `docs/evidence/SESSIONS.md` 112 sessions / tokens match `docs/SUBMISSION.md` and `docs/SUBMISSION-CHECKLIST.md`; `docs/evidence/COMMITS.md` 65/70 matches; `docs/leaderboard.md` updated; `docs/NEXUS-LOG.md:26` cycle-14 row matches commit `421be40`; `benchmarks/raw/sdk-verifiers/summary.json` overall PASS and logs match docs table. Remaining drift in R13-5.
- **Secrets/hygiene:** `python tools/secret_scan.py --all` — `secret scan ok (--all)`, exit 0; `python scripts/validate-schemas.py` — `checked=112 failed=0`, exit 0; cycle-14 evidence/probes used no keys/secrets; temp probes removed.

## Checks and test results

Environment: Windows host, Node v24.14.1, Python 3.12.10, .NET SDK 10.0.300; existing
repository binaries `nrea 0.8.0` release and existing .NET self-test binary used for probes.
Temp probes directed to a temporary directory under the approved temp location and removed after
review. No cargo commands were run (per instruction), no temp repository copy was made, no full
`verify-all` was run, and no commit/push occurred.

- `python scripts/test_offline_eval.py` — **9 tests OK** (including linked-root rejection and
  `max_entries=1` truncation; Windows junction path exercised).
- Existing `integrations/dotnet/NreaVerifierSelfTest` Release binary with `nrea 0.8.0` release —
  **21 passed, 0 failed, 1 skipped** (file-symlink privilege unavailable; `unreadable
  subdirectory fails closed` PASS; temp fixture cleaned).
- `python tools/secret_scan.py --all` — `secret scan ok (--all)`, exit 0.
- `python scripts/validate-schemas.py` — `checked=112 failed=0`, exit 0.
- Offline-eval demo probe (temp, removed): current `scripts/evaluate-offline.py` +
  `scripts/summarize-ai-runs.py` produced 1/3 tasks; two fresh raw runs equal after dropping
  `generated_utc`/`wall_clock_seconds`; committed raw differs from fresh only by missing
  `precomputed_artifacts.listing_errors` (`0`); summary JSON/Markdown equal committed when input
  filename is `offline-demo.json`.
- .NET ACL probe (temp, restored and removed): `DirectoryInfo.GetFileSystemInfos()` on a
  `icacls /deny *S-1-1-0:(RD)` directory threw a message containing the absolute temp path
  (supports R13-1).
- Large-build assertion probe (temp, removed; PowerShell AST-extracted `Get-MemoryProbeResult`):
  missing `functional` threw; valid `passed=1/failed=0` returned values; failing
  `passed=0/failed=1` threw.
- Path-hygiene regex scans of committed `benchmarks/raw/offline-eval-demo/` (6 files) and
  `benchmarks/raw/unity-il2cpp-real/` (7 files): 0 hits for drive-letter, user-home, repo-absolute,
  UNC, email or local-username patterns.
- Committed evidence checks: `benchmarks/raw/sdk-verifiers/summary.json` overall PASS
  (`dotnet-selftest` 21/0, log 21/0/1 skip); `docs/evidence/SESSIONS.md` 112 session rows and
  header tokens; `docs/evidence/COMMITS.md` 65 of 70; `docs/NEXUS-LOG.md` 17 task rows;
  `crates/nrea-plan/src/lib.rs` 22 `#[test]`, `crates/nrea-cli/tests/plan.rs` 9 `#[test]`;
  cycle-13 tree (`5c55f99`) lacks `scripts/unity-il2cpp-real-e2e.ps1` and
  `benchmarks/raw/offline-eval-demo/`.
- Not run: `cargo fmt/clippy/test/build` (instruction: no cargo against shared/temp target);
  full `scripts/unity-il2cpp-real-e2e.ps1` (requires Unity IL2CPP + MSVC; static and committed
  evidence checked); full `scripts/large-build-benchmark.ps1` (static/committed evidence plus
  function probe); full `verify-all` (instruction); Docker/GitHub Actions/live GitHub release
  verification (no web tools).

## Overall verdict

The merged `88300f5` snapshot contains **no High, Medium or Critical code security defect** in
the reviewed cycle-14 additions. Round-12 and R11-4 remediation is verified as follows: **R12-1
fixed** (unreadable-directory fail-closed and self-test verified by run: 21 pass/0 fail/1 skip;
new Low R13-1 path leakage in issue detail/cleanup noted), **R12-2 fixed** (linked-root
rejection, bounded iterative traversal, `listing_errors`/`truncated` handling and 9/9 tests
verified; new Low R13-2 committed demo raw missing `listing_errors`/default metadata field and
R13-3 per-entry `OSError`/test-coverage residuals noted), **R12-3 fixed** (13/36/325 vs
15/41/375 attribution, T22/T38/T40-T42 updated; minor R13-5 drift noted), **R12-4 fixed**
(planner 22+9 and offline-eval 9 counts verified; bounds table updated; residual R13-2/R13-5),
and **R11-4 residual fixed** (missing-`functional` throw verified by probe). Cycle-14 controls
are substantively sound: .NET verifier fails closed on unreadable directories; offline
evaluator rejects linked roots and bounds traversal; Unity real-build evidence is honestly
labelled fail-closed with clean path hygiene (no real metadata parsed; layout findings only);
offline-eval demo is clearly synthetic, deterministic for fresh runs and honestly limited;
secret scan and schema validation pass. New findings are **five Low** items: R13-1 (.NET issue
detail path leakage and test cleanup), R13-2 (offline demo raw stale by `listing_errors` and
default metadata field mismatch), R13-3 (offline evaluator silent per-entry `OSError` skips and
missing unlistable-dir test), R13-4 (Unity e2e repo-local package `.meta` side effects and
cleanup/robustness), and R13-5 (remaining release-state/doc drift). No commit, push, merge or
source edit was performed by this reviewer; the only file written is this document.

## Post-review remediation (cycle 15 development branch)

- **R13-1 fixed:** `integrations/dotnet/NreaVerifier.cs` adds `SafeExceptionMessage`, which
  redacts Windows drive, UNC and common POSIX absolute paths from exception text before it is
  placed in issue details (controlled messages such as size-limit text are preserved), and
  `WalkDir` now records only the relative directory path plus exception type
  (`cannot enumerate directory locked-dir: UnauthorizedAccessException`). The
  `TestUnreadableSubdirectoryFailsClosed` self-test asserts the detail contains `locked-dir` and
  leaks no absolute fixture/temp path, checks the Windows `icacls` restore exit code and Unix
  restore failure explicitly, and removes the dead `restored` flag. Re-run:
  `scripts/verifier-sdk-tests.ps1` PASS at 2026-12-16T20:25:30Z (self-test **21 passed, 0
  failed, 1 skipped**).
- **R13-2 fixed:** `benchmarks/raw/offline-eval-demo/offline-demo.json` and `summary.json` /
  `summary.md` were regenerated with the current evaluator (`listing_errors: 0`,
  `entry_errors: 0`, `limits.max_entries: 100000`); two fresh normalized runs matched
  (`validation.json` `files_checked: 5`, `hits: 0`, `tests_run: 10`). The default no-artifacts
  metadata in `evaluate()` now includes `listing_errors: 0`, `entry_errors: 0` and
  `limits.max_entries`; `docs/tool-assisted-evaluation.md` documents these fields.
- **R13-3 fixed:** `scripts/evaluate-offline.py` no longer swallows `os.lstat` errors in
  `_is_link_like` (root errors raise `ValueError`); per-entry metadata/stat `OSError`s now
  increment `entry_errors` and set `truncated: true`. New regression test
  `test_artifact_metadata_unlistable_directory` (Windows `icacls /deny`, Unix `chmod 000`,
  skipped where permission setup is unavailable/root, restores permissions) asserts
  `listing_errors >= 1` and `truncated is true`; `python scripts/test_offline_eval.py` — **10
  tests OK**. Docs now distinguish `listing_errors` (unlistable directory) from `entry_errors`
  (per-entry metadata/stat failure) and note the entry-cap boundary ordering caveat.
- **R13-4 fixed:** `scripts/unity-il2cpp-real-e2e.ps1` copies `integrations/unity` into the
  temporary project package (so Unity cannot write `.meta` files into the repository), clears
  its `rawDir` at start, catches temporary-folder removal failures and reports them after the
  hygiene checks, scopes the leftover-temp check to this run's temp root, scrubs UNC paths and
  checks UNC/email patterns in evidence, and scrubs failing-argument console messages. The
  AssetBundle real script received the same raw-dir clearing, cleanup/leftover-check and
  UNC/email hygiene hardening. Both scripts were re-run successfully (IL2CPP exit 0, 7 evidence
  files; AssetBundle exit 0, 10 evidence files; hygiene clean; no repo-side `.meta` files) and
  `docs/unity-il2cpp-auditing.md` was corrected to describe the temp package copy.
- **R13-5 fixed:** `STATUS.md` cycle-13 bullet no longer lists cycle-14 artifacts; `README.md`
  and `docs/support-matrix.md` reflect the real IL2CPP build inspection and version-108
  fail-closed result (and the Unity hardening row no longer says the IL2CPP module is
  uninstalled); `TASKS.md` T36 is PARTIAL with the real Unity validations referenced; and
  `docs/SUBMISSION.md` no longer hardcodes a stale NEXUS-LOG row count.
