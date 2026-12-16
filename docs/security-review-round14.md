# Security review round 14 — cycle-15 additions and round-13 remediation verification

Date: 2026-12-16 (UTC)
Reviewer: independent read-only subagent review of merged snapshot `f2bcb4e` (merge
`merge: protection R&D cycle 15 (parallel scanning, real Unity AssetBundle validation, security
round 13 fixes)`, branch `feat/protection-cycle16` working tree based on that commit); no
commit/push/merge performed
State reviewed: commit `f2bcb4e` (tree includes cycle-15 code/tests/docs/evidence)
Status: review only; no source/test/evidence/doc edits other than this document. The only file
written by the reviewer is this document.

Working-tree note: concurrent out-of-scope working-tree changes by another session were
observed during the review (among them `CHANGELOG.md`, `README.md`, `TASKS.md`,
`docs/SUBMISSION.md`, `docs/cli-reference.md`, `docs/release-candidate.md`,
`docs/support-matrix.md`, `scripts/validate-schemas.py`, and untracked
`crates/nrea-cli/src/config.rs`, `crates/nrea-cli/tests/config.rs`,
`schemas/config.schema.json` — cycle-16 CLI config work).
All in-scope cycle-15 files were verified unchanged against `f2bcb4e`
(`git diff --name-only f2bcb4e -- <in-scope paths>` was empty); findings and line numbers below
were checked against committed `f2bcb4e` blobs where concurrent edits touched a document. No
repository snapshot was copied; probes used temporary directories under the approved temp
location and were removed after the review.

## Scope

1. Verify round-13 findings R13-1–R13-5 in `docs/security-review-round13.md` against `f2bcb4e`.
2. Review cycle-15 additions and fixes:
   - `crates/nrea-scan/src/scan.rs`: bounded parallel per-file scanning
     (`std::thread::scope` pool max 8, atomic queue, index-addressed slots, deterministic folding,
     `catch_unwind`/panic behavior, shared read-only `ScanShared`, worker-count resolution,
     sequential fallback, preserved walk/skip/completeness/limits semantics, new unit tests,
     no caller/API changes).
   - `scripts/unity-assetbundle-real-e2e.ps1`, `benchmarks/raw/unity-assetbundle-real/` (10
     files), `docs/unity-assetbundle-auditing.md` (real Unity 6000.6.11f1 build validation;
     path hygiene, temp cleanup, no repo `.meta` side effects, honest header-facts-only
     partial/uninspected result, no overclaim).
   - `benchmarks/raw/large-build-benchmark/`, `docs/large-build-benchmark.md`,
     `docs/support-matrix.md`, `docs/leaderboard.md`, `CHANGELOG.md`/`TASKS.md` counts (final
     recorded numbers vs raw evidence, honest noise/memory caveats, worker count).
   - Cycle-15 remediation of R13-1–R13-5: `integrations/dotnet/NreaVerifier.cs`
     (`SafeExceptionMessage`, `WalkDir` detail) + self-test restore/path assertions;
     `scripts/evaluate-offline.py` (`_is_link_like`, `entry_errors`, `listing_errors`, default
     metadata) + `scripts/test_offline_eval.py` (10 tests) + regenerated
     `benchmarks/raw/offline-eval-demo/` + `docs/tool-assisted-evaluation.md`;
     `scripts/unity-il2cpp-real-e2e.ps1` (temp package copy, raw-dir clear, cleanup/leftover
     scope, UNC/email hygiene); release-state docs (`STATUS.md`, `README.md`,
     `docs/support-matrix.md`, `TASKS.md`, `docs/SUBMISSION.md`).

## Methodology

- Static reading of the cycle-15 diff (`88300f5..f2bcb4e`) and all in-scope files, plus
  targeted searches for concurrency/ordering/panic/error-masking issues, path/link traversal,
  unbounded memory/threads, path/secret leakage, cleanup and quoting behavior, synthetic
  labelling, determinism, and release-doc contradictions.
- Read-only probes in temporary directories under the approved temp location: existing .NET
  self-test binary with existing `nrea 0.8.0` release binary; `python scripts/test_offline_eval.py`;
  current `scripts/evaluate-offline.py` + `scripts/summarize-ai-runs.py` run compared against
  committed offline-demo raw/summary; Node adapter test suites; path-hygiene regex scans of
  committed evidence; PowerShell .NET-regex probe of `SafeExceptionMessage` patterns; committed
  evidence/count cross-checks.
- No cargo commands were run (per instruction: lead is building in the shared target), no temp
  repository copy was made, no full `verify-all` was run, no web tools or paid calls were used,
  and no commit/push occurred. Temp probes were cleaned up.

## Round 13 remediation verification

| # | Round 13 finding | Status at `f2bcb4e` | Evidence / notes |
|---|---|---|---|
| R13-1 | Low: .NET verifier issue detail path leakage and self-test cleanup | **Fixed** (residual Low R14-5) | `integrations/dotnet/NreaVerifier.cs:937-952` adds `SafeExceptionMessage`, applied at every exception-message site (`:181,212,229,268,277,388,413,497,523,552,575,767,804,817,904,1104,1150`); `WalkDir` (`:982-986`) now records only relative directory path + `ex.GetType().Name` (`cannot enumerate directory locked-dir: UnauthorizedAccessException`). Self-test `TestUnreadableSubdirectoryFailsClosed` (`integrations/dotnet/NreaVerifierSelfTest/Program.cs:659-736`) asserts `verification_incomplete` detail contains `locked-dir` and does not contain the absolute fixture/temp path (`:691-699`), checks Windows `icacls` restore exit code (`:708-710`) and Unix restore failure (`:718-725`), and throws on restore failure (`:729-730`); dead `restored` flag removed. Existing self-test binary run: **21 passed, 0 failed, 1 skipped** (file-symlink privilege unavailable on Windows); `unreadable subdirectory fails closed` PASS. Residual: `SafeExceptionMessage` POSIX prefixes are limited (R14-5). |
| R13-2 | Low: offline demo raw stale by `listing_errors`; default metadata omitted field | **Fixed** (residual doc mismatch R14-1) | `scripts/evaluate-offline.py:456-470` default `artifacts_meta` now includes `listing_errors: 0`, `entry_errors: 0` and `limits.max_entries`. Regenerated `benchmarks/raw/offline-eval-demo/offline-demo.json:25-33` records `total_bytes: 294`, `aggregate_sha256: cf5d9851...`, `listing_errors: 0`, `entry_errors: 0`, `limits.max_entries: 100000`; `validation.json` records 2 normalized runs equal, 5 hygiene files/0 hits, 10 tests. Probe with current script: normalized raw equal to committed; summary JSON/Markdown byte-identical to committed when input filename is `offline-demo.json`. Residual: `docs/tool-assisted-evaluation.md:188-189` still states 289 bytes / aggregate `76e80559...` (R14-1). |
| R13-3 | Low: offline evaluator swallowed lstat/per-entry errors; no unlistable-dir test | **Fixed** (test residual R14-6) | `scripts/evaluate-offline.py:186-192` `_is_link_like` no longer catches `OSError`; root calls wrap lstat/link checks into `ValueError` (`:211-220`); per-entry metadata/stat `OSError` increments `entry_errors` and sets `truncated: true` (`:253-267`); `listing_errors` still increments on unlistable directory (`:242-245`); both counters emitted (`:313-315`). New regression test `test_artifact_metadata_unlistable_directory` (`scripts/test_offline_eval.py:524-566`) uses Windows `icacls /deny` / Unix `chmod 000` (skips root/unavailable), asserts `listing_errors >= 1`, `truncated is true`, retained `ok.txt`. Run: **10 tests OK** (Windows ACL path exercised). Docs distinguish `listing_errors` vs `entry_errors` and document cap-boundary ordering (`docs/tool-assisted-evaluation.md:103,129`). Residual: restore callbacks ignore return code and `entry_errors` path is untested (R14-6). |
| R13-4 | Low: Unity real e2e repo `.meta` side effects and cleanup/robustness | **Fixed** (residual script robustness R14-3) | `scripts/unity-il2cpp-real-e2e.ps1:209-213` copies `integrations/unity` into `$tempRoot\unity-package` and points manifest at the temp package; no untracked `.meta` files in `integrations/unity` (tracked `.meta` set unchanged; working tree clean there). Script clears `rawDir` at start (`:26`), catches temp-removal failures and reports after hygiene checks (`:480-492,516-518`), scopes leftover check to this run's `$tempRoot` (`:519-521`), scrubs UNC paths (`:54`) and checks UNC/email patterns in evidence (`:498-510`), scrubs failing-argument console messages (`:83-85`). AssetBundle script received the same raw-dir clear/cleanup/leftover/UNC-email hardening (`scripts/unity-assetbundle-real-e2e.ps1:33,62,92-94,515-558`). `docs/unity-il2cpp-auditing.md:125` corrected to describe the temp package copy. Committed IL2CPP evidence (7 files) and AssetBundle evidence (10 files) scanned clean (see checks). Residual: evidence is cleared at start but still written directly, not staged/deleted if hygiene check throws; console cleanup failure message can include a temp path (not evidence); AssetBundle narrative/assertion weakness R14-3. |
| R13-5 | Low: remaining release-state/doc accuracy drift | **Partially fixed** (residual Low R14-2) | Specific items fixed: `STATUS.md:15-17` cycle-13 bullet no longer lists cycle-14 artifacts; `README.md:97,189-190,231-232` reflects real IL2CPP/AssetBundle validation; `docs/support-matrix.md:49,51,75` reflects real IL2CPP build/version-108 fail-closed and real AssetBundle header-fact validation (Unity hardening row no longer says IL2CPP module uninstalled); `TASKS.md:44` T36 is PARTIAL; `docs/SUBMISSION.md:227-229` no longer hardcodes a stale NEXUS-LOG row count. Residual: other docs still contradict the real-build validation and a test count is stale (R14-2). |

## New findings

| # | Severity | File:line | Issue | Impact / evidence | Fix |
|---|---|---|---|---|---|
| R14-1 | **Low** (cycle-15 evidence/doc numeric mismatches) | `docs/unity-assetbundle-auditing.md:236-239`; `docs/tool-assisted-evaluation.md:188-190`; `benchmarks/raw/unity-assetbundle-real/build-summary.json:9`; `benchmarks/raw/offline-eval-demo/offline-demo.json:27-29` | (1) `docs/unity-assetbundle-auditing.md:238` states `13.776 s` wall clock and that "rebuilt hashes were identical across two runs", but the committed raw build summary records `wallClockSeconds: 14.268` (`build-summary.json:9`, also `summary.json:37`) and no committed raw records a second run/hash comparison. (2) `docs/tool-assisted-evaluation.md:188-189` still says artifact metadata is `1 file, 289 bytes` with aggregate SHA-256 `76e80559...`, while the regenerated committed raw records `294` bytes and aggregate `cf5d9851...` (`offline-demo.json:27-29`); a fresh current-script probe matches the raw, not the doc. | Verified by reading committed raw and by fresh offline-eval probe (temp removed): current script emits `total_bytes: 294`, `aggregate_sha256: cf5d9851...`; normalized raw equals committed; summary JSON/MD byte-identical. Docs/evidence accuracy only; no overclaim of real parsed metadata (real-bundle result remains header-facts-only/partial) and no runtime security impact. | Update the two doc lines to the committed raw values (14.268 s; 294 bytes; `cf5d9851...`); either retain raw evidence for a second build hash comparison or remove the unverifiable two-run sentence. |
| R14-2 | **Low** (R13-5 residual doc drift) | `docs/leaderboard.md:241-242`; `docs/index.md:56-57`; `docs/benchmark-results.md:363,371,374,384-386`; `docs/support-matrix.md:52`; `STATUS.md:11-21` | Stale statements remain despite cycle-14/15 real Unity validations: `docs/leaderboard.md:241-242` still mark "Real-engine/toolchain validation for experimental adapters" and "Unity IL2CPP metadata adapter on a real IL2CPP build" as **NOT MEASURED** / synthetic-fixtures-only; `docs/index.md:56-57` labels both Unity IL2CPP metadata and Unity AssetBundle "Experimental; synthetic fixtures only"; `docs/benchmark-results.md:371` says "no real IL2CPP build inspected" and `:384-386` says UnityFS has "no real Unity build output"; `docs/support-matrix.md:52` still cites "42 `nrea-scan` unit tests" while current source has 72 (3 new tests in `scan.rs`). `STATUS.md` also has no cycle-15 development bullet (cycles 13/14 only at `:15-21`), and `TASKS.md:53` marks R13-5 "fixed" without noting the residual. | Static committed-blob and working-tree checks; docs honesty/consistency only. No runtime security impact; however public docs contradict committed real-build evidence and overstate the NOT MEASURED gap. | Update leaderboard/index/benchmark-results rows to state real Unity 6000.6.11f1 IL2CPP fail-closed validation (metadata version 108 unsupported; no real metadata parsed) and AssetBundle header-facts-only partial validation (no block/node metadata parsed), keeping the honest limits; refresh the `nrea-scan` unit-test count (72 total, or scope it to Godot tests); add a cycle-15 STATUS bullet if maintained. |
| R14-3 | **Low** (Unity AssetBundle real e2e narrative/assertion robustness) | `scripts/unity-assetbundle-real-e2e.ps1:448-455,405-426,66-85,537-558` | (1) `$headerNote` (`:450`) is computed only from the uncompressed bundle record but asserts "All three real bundles declare ... the adapter therefore reports every real bundle as partial/uninspected (`NREA-UNITYFS-002` info) ... No block count, node count, node paths or data-block metadata was parsed for any real bundle". It is appended even in the `$uncompressedComplete` true branch (`:451-452`), whose first sentence says uncompressed blocks-info was parsed completely — a self-contradictory/false note if a future Unity build emits uncompressed blocks-info. The script also never verifies that all three bundles share the header facts or that findings/exit codes are the expected `NREA-UNITYFS-002`/exit 0: it accepts exit codes `@(0,1)` (`:410,426`) and records actual findings/exit, but a regression to `NREA-UNITYFS-003` high (exit 1) or differing headers would still finish with status `real-build-validated-header-facts-only-partial` and a misleading hardcoded note. (2) `Invoke-Capture` (`:66-97`) builds a Windows argument string with naive quote escaping and reads stdout then stderr sequentially before `WaitForExit` (classic pipe-deadlock risk if a child fills stderr; safe for current fixed args/small Node output). (3) Hygiene failure throws after evidence is written (`:537-552`), leaving offending evidence in `rawDir` rather than staging/removing it (same residual pattern noted in R13-4). | Static evidence; current committed raw matches docs (3 bundles format 8 flags `0x243` `lz4hc`, 0 complete/3 partial, 3 `NREA-UNITYFS-002` info, exit 0; single scans 1 info each) and 10 evidence files scanned clean; no current overclaim. No High/Medium runtime impact; future-run honesty/robustness gap. | Build `$headerNote`/`$note` from per-bundle actual records (`complete`, findings/rule counts, `limited_reasons`, block/node null checks), assert all three bundles' header fields/expected rule set and exit code (or record a clearly conditional status), use `Builder.spawn_scoped`/fallible spawn or async stdout/stderr drain + `ArgumentList`, and stage evidence to a temp directory then replace `rawDir` only after hygiene passes. |
| R14-4 | **Low** (parallel scan robustness/resource bounds) | `crates/nrea-scan/src/scan.rs:566-599,552-564,198-210` | `scope.spawn` (`:573`) is infallible/unwrapped: if OS thread creation fails (thread limit/resource exhaustion), `std::thread::scope` panics out of `scan_directory` rather than returning the `Result::Err` or falling back to the sequential path (previous code never spawned threads). Bound is max 8 threads per scan call (`:17,198-210`), so not unbounded, but each concurrent library caller could spawn its own pool. Peak memory also rises: up to 8 concurrent per-file inspections (text reads up to `max_file_read_bytes`, default 1 MiB but policy allows up to 1 GiB; JAR/PCK archive caps 64 MiB, native cap 256 MiB with bounded reads) plus `slots` and the moved `inspections` vector coexist (`:567-599`), roughly doubling per-file result storage. | Static review; deterministic/fail-closed semantics look correct (see verified-good controls) and docs disclose parallel scope + sampled peak memory increase (+1,304 KiB scan on the 64 MiB benchmark). Robustness/resource amplification only; no missed findings/counters or nondeterminism found. | Use `std::thread::Builder::new().spawn_scoped` and on spawn error fall back to sequential execution (or return `Err`); optionally reuse a fixed pool/global limit and fold slots in place to avoid the second result vector. |
| R14-5 | **Low** (R13-1 residual: incomplete POSIX path redaction) | `integrations/dotnet/NreaVerifier.cs:937-952` (also `:181,212,229,268,277,388,413,497,523,552,575,767,804,817,904,1104,1150`) | `SafeExceptionMessage` redacts Windows drive paths, UNC paths and only selected POSIX prefixes (`/tmp`, `/home`, `/Users`, `/var`, `/private`, `/mnt`, `/opt`, `/etc`). Absolute POSIX paths under `/root`, `/srv`, `/workspace`, `/data`, `/usr`, `/Volumes`, `/run`, etc. remain verbatim in exception-derived issue details/IOException messages. Probe with the exact three regexes: `/home/<user>/secret` -> `<path>`, `C:\...` -> `<path>`, `\\server\share\file` -> `<path>`, but `/root/secret` and `/srv/data/secret` unchanged. The new `WalkDir` directory-enumeration detail itself is safe (type name + relative path only, `:984-985`); residual applies to other exception sites (manifest/signature/stat/read/parse/Ed25519-callback details). | Verified by inline PowerShell .NET-regex probe; local output only (issues/errors consumed by callers), fail-closed behavior and self-test assertions pass. | Broaden the POSIX regex to any absolute path-like token (e.g., `(?<![\w.-])/[^\s'"]+` with care for non-path slashes) or use `ex.GetType().Name`/generic messages for filesystem errors; add unit/self-test cases for `/root` and `/srv` paths. |
| R14-6 | **Low** (offline evaluator test hygiene/coverage residual) | `scripts/test_offline_eval.py:524-566` (`:541-546,556-557`); `scripts/evaluate-offline.py:253-267` | New unlistable-directory test's restore callbacks ignore the `icacls /remove:d` return code and `chmod` errors; if restore fails, the locked fixture directory can remain and `TemporaryDirectory` cleanup can fail/leak a temp directory (test still passes its assertions). No test directly exercises the new `entry_errors` branch (per-entry `is_symlink`/`is_dir`/`stat` `OSError`); only `listing_errors` is tested. | Static review + run: 10 tests OK (Windows ACL deny/restore path exercised successfully here). Test-only residual; `entry_errors`/`listing_errors` fail-closed counters and docs verified by code/probe. | Check restore return code / report restore failure explicitly (like the .NET self-test fix), restore original Unix mode, and add a skipped-where-unavailable regression test for per-entry metadata errors (or monkeypatch `DirEntry.stat` to raise `OSError`) asserting `entry_errors >= 1` and `truncated is true`. |

No Medium, High or Critical code security defect was identified in the reviewed cycle-15
additions.

## Area assessment and verified-good controls

- **Bounded deterministic parallel per-file scanning (`crates/nrea-scan/src/scan.rs:15-17,136-223,552-600,602-660`; tests `:985-1189`):**
  - Worker count is bounded: `MAX_SCAN_WORKERS = 8`; `resolve_worker_count` clamps explicit limits
    to `1..=8`, uses `available_parallelism` clamped to `1..=8` when no limit, and `min(files)`;
    zero/one-file trees and `workers <= 1` take the original sequential loop (`:198-210,557-564`).
    `scan_directory` public signature unchanged; `worker_limit` is private test-only
    (`scan_directory_with_worker_limit`, `:602-610`); `lib.rs` still exports only `scan_directory`.
  - Index queue/slots: each worker does `next.fetch_add(1, Relaxed)` for unique indices, inspects
    without holding the mutex, then writes `slots[index]` under a mutex with poison recovery
    (`unwrap_or_else(|e| e.into_inner())`, `:566-585`). `thread::scope` joins all workers before
    folding; slots are folded in original walked-file order (`:587-599`), so assets, findings,
    notes, counters and capability/limitation text match sequential order (and findings are
    additionally sorted by severity/path/rule/id as before). No deadlock (no nested locks, no lock
    held during I/O/inspection, scope join before reading slots).
  - Panic/error handling: `inspect_file_safely` catches panics per file and returns
    `Err("file inspection failed unexpectedly for '<rel>'")` (`:212-223`), including on the
    sequential path; parallel slots store that `Err` and folding returns `Err` (fail-closed, no
    partial report with missed findings). A worker that somehow leaves a slot `None` (e.g., panic
    outside `inspect_file_safely` before slot write) yields `Err("internal error: missing
    inspection result for file index ...")` (`:592-596`), not silent success. The worker loop
    also has an outer `catch_unwind` (`:574`). Panic hook still prints to stderr, but panic payload
    is not echoed into the report/error.
  - Shared read-only data: `ScanShared` holds `&Policy`, `&[SecretRule]` (regexes built once per
    scan, same as before), precomputed lowercased architecture keywords and recommendation
    (`:136-170`); no interior mutability/globals in scan/jar/godot/native (`rg` found no
    static/thread_local/RefCell/unsafe state); parsers take shared refs only. Semantics compared
    with sequential old code: metadata-prefix skip still returns default inspection before asset
    classification; `manifest_present` now computed as `walked.files.iter().any(|f| f.rel ==
    MANIFEST_FILE)` before inspection (`:635`), equivalent to old pre-skip flag set during the
    loop; `lower`/`sha`/globs/secret/arch checks identical; JAR/PCK/native findings/notes/counters
    aggregated in file order; walk/hash/skip/limits/symlink/reparse handling untouched and still
    sequential; external adapters/ignore-glob filtering/final sort unchanged (`:684-722`).
  - Tests: `worker_count_is_bounded_and_small_trees_are_sequential`,
    `empty_and_small_trees_match_between_sequential_and_parallel`, and
    `parallel_scan_matches_sequential_on_many_files_and_error_paths` (`:1045-1188`) compare
    normalized reports (equality + JSON) across 1/2/4/8/auto/repeated workers on a 93-file tree
    with source map, dev config, internal doc, sensitive asset, secret, arch keyword, and corrupt
    `.exe`/`.pck`/`.jar` error paths, asserting ordered notes and counts. Not re-run here (no
    cargo commands); static review found no missed findings/counters, nondeterminism or
    race/deadlock. Residuals: thread-spawn panic and memory amplification (R14-4).
- **Real Unity AssetBundle e2e and evidence (`scripts/unity-assetbundle-real-e2e.ps1`; `benchmarks/raw/unity-assetbundle-real/` 10 files; `docs/unity-assetbundle-auditing.md`):**
  - Builds three variants in a temp copy of `fixtures/unity-demo`; removes the fixture player
    build script + `.meta` and `com.nrea.shield` package dependency in the temp copy only
    (`:284-327`), writes a temp-only editor build script, verifies Unity exit 0 + exactly 3
    `Build result: Succeeded` lines + zero compile errors + all 3 files present (`:331-356`),
    hashes each bundle and verifies single-scan and directory-scan SHA-256s match (`:358-365,421-445`).
  - Evidence matches docs and raw: Unity exit 0, 0 compile errors/warnings, 14.268 s wall clock
    (doc mismatch R14-1), 3 bundles 643,024 / 67,477 / 156,524 bytes with SHA-256 prefixes
    `9b35a754` / `488e2caa` / `9c6da927`; all format 8, unity_version `5.x.x`, revision
    `6000.6.11f1`, flags_raw 579 (`0x243`), blocks-info `lz4hc` (75/121, 77/121, 103/161), all
    `complete: false`, `blocks_info_readable: false`, limited reasons
    `blocks-info-compressed`, `encryption-status-unknown`, `block_count`/`node_count` null,
    `node_paths` empty; directory scan 3/3 bundles, 0 complete/3 partial, 3 findings (0
    critical/high/medium/low, 3 info `NREA-UNITYFS-002`), exit 0; single scans each 1 info, exit 0;
    `parsed_block_or_node_metadata: false`; summary status
    `real-build-validated-header-facts-only-partial`, `uncompressed_metadata_complete: false`.
    Honest header-facts-only/partial labelling, no real metadata/decompression/decryption/extraction
    claimed. No repo `.meta` side effects: `integrations/unity` has only its tracked `.meta` set and
    no untracked `.meta`; script copies fixture to temp and drops the local package dependency.
  - Path hygiene: all 10 evidence files independently scanned for drive-letter/user-home/UNC/
    email/repo/temp/local-username patterns: 0 hits; script clears `rawDir` at start, catches
    temp-removal failure, scopes leftover check to this run's tempRoot, scrubs UNC paths and
    failing arguments, checks UNC/email patterns (`:33,47-64,92-94,515-558`). Residuals R14-3.
- **Large-build benchmark evidence/docs/counts (`benchmarks/raw/large-build-benchmark/`, `docs/large-build-benchmark.md`, `docs/support-matrix.md`, `docs/leaderboard.md`, `CHANGELOG.md`, `TASKS.md`):**
  - Raw summary matches docs/CHANGELOG/TASKS/leaderboard: 64 MiB / 873-file synthetic tree,
    12 logical CPUs, `nrea 0.8.0` on branch `feat/protection-cycle15` @ `88300f5`, scan median
    1,778.275 ms (raw 1970.723, 1778.275, 1735.113; 86 findings: 0 critical, 66 high, 18 medium,
    2 low; complete true; exit 1 expected), protect median 3,520.289 ms (raw 3765.07, 3459.858,
    3520.289; 86 -> 0 findings, 788 copied/4 removed/81 archived, manifest true, exit 0), verify
    median 69.287 ms (raw 69.287, 71.069, 69.111; 788/788, ok true, exit 0); sampled peak memory
    11,212 / 12,436 / 8,716 KiB; functional probes passed 1/failed 0.
  - Arithmetic in the before/after table checks out (scan -470.927 ms/-20.9%, min -16.4%;
    protect -551.836 ms/-13.6%; verify -12.999 ms/-15.8% labelled noise; memory +1,304/+1,724/
    +1,604 KiB; older baseline deltas -34.5%/-27.6%/-17.5%). Worker count stated as
    `min(available_parallelism, 8, files)` -> 8 workers on this host, walk/hash and external
    adapters sequential; parallel scope and sampled-memory/noise caveats are honest, including
    that the fresh pre-change raw was overwritten and that two earlier post-change runs were noisy
    (up to ~4.4 s under load). Path hygiene of 8 raw benchmark files clean (0 hits).
  - Cycle-15 counts updated in `TASKS.md` T29 (10 tests), T35 (parallel scanning), T36 (PARTIAL
    real Unity validations), T43/T44 (match raw), T45 (R13 review; residual doc drift R14-2);
    `CHANGELOG.md` cycle-15 numbers match raw; `docs/support-matrix.md` offline/large-build/Unity
    rows match raw; `docs/leaderboard.md` large-build and evidence counts match
    `docs/evidence/SESSIONS.md` (115 sessions, 28,469,328 in / 7,407,760 out) and
    `COMMITS.md` (68 of 73); `docs/SUBMISSION.md` task-log wording no longer hardcodes a count.
    Residual stale docs/count noted in R14-2.
- **Offline evaluator remediation (`scripts/evaluate-offline.py`, `scripts/test_offline_eval.py`, `benchmarks/raw/offline-eval-demo/`, `docs/tool-assisted-evaluation.md`):**
  - Root link/reparse rejection preserved with lstat errors converted to `ValueError`
    (`:186-192,211-220`); iterative bounded `os.scandir` with entry cap checked during
    enumeration, sorted entries/subdirs/files; inner links/junctions skipped; unlistable directory
    increments `listing_errors` + `truncated`; per-entry metadata/stat `OSError` increments
    `entry_errors` + `truncated`; file open errors still `skipped_reason: "read_error"`; limits
    and aggregate SHA-256 over sorted rows preserved (`:221-322`); default no-artifacts metadata
    includes both counters and `max_entries` (`:456-470`). Demo raw is labelled synthetic
    (`mode: precomputed-synthetic`, model `synthetic-local-demo 0`, variant `synthetic-demo`,
    notes/honest limits) with result 1/3 tasks, 7/12 cases, failure classes none=1/wrong_answer=1/
    parse_error=1, cost 0. Fresh probe confirms deterministic normalized equality and
    summary JSON/MD byte-identical to committed; doc numeric mismatch R14-1 and test residual
    R14-6 remain.
- **Unity IL2CPP real e2e remediation (`scripts/unity-il2cpp-real-e2e.ps1`, `docs/unity-il2cpp-auditing.md`, 7 evidence files):**
  - Temp package copy prevents repo `.meta` writes (`:209-213`); manifest dependency points to
    temp package; `packages-lock.json` removed from temp copy (`:239-241`); `rawDir` cleared at
    start (`:26`); cleanup failure caught/reported (`:480-492,516-518`); leftover check scoped to
    this run's temp root (`:519-521`); UNC scrub/hygiene + email pattern added (`:54,498-510`);
    failing arguments scrubbed (`:83-85`). Committed evidence remains honestly labelled
    `MEASURED`, `status: real-build-validated-metadata-fail-closed`, `metadata_audited: false`,
    metadata version 108 unsupported, null metadata counts/samples, layout 244 entries / 2 high
    findings (`NREA-IL2CPP-004`, `NREA-IL2CPP-005`), exit 1 for both scans; 7 evidence files
    independently scanned clean (0 hits). Residual raw evidence not staged/deleted on hygiene
    failure noted under R14-3.
- **Secrets/hygiene and evidence counts:** `python tools/secret_scan.py --all` —
  `secret scan ok (--all)`, exit 0; `python scripts/validate-schemas.py` — `checked=112
  failed=0`, exit 0; offline demo raw dir 5 files, Unity AssetBundle raw dir 10 files, Unity
  IL2CPP raw dir 7 files, large-build raw dir 8 files, all 30 scanned clean for drive/user/UNC/
  email/repo/temp/local-username patterns; `docs/NEXUS-LOG.md` has 18 task rows through cycle 15;
  `scripts/test_offline_eval.py` has 10 `def test_`; `crates/nrea-scan/src/*.rs` has 72 `#[test]`
  (3 new in `scan.rs`); no untracked `.meta` files under `integrations/unity`.

## Residual risks

- **R14-3/R13-4 residual:** Unity e2e scripts write evidence directly into `rawDir` after clearing
  it at start; if a later hygiene/cleanup check throws, partially written evidence remains in the
  working tree until manually removed/reverted. Console cleanup-failure messages can contain a temp
  path (not written to evidence). `Remove-Item -Recurse` on a repo `rawDir` assumes it is not a
  reparse point (repo-owned path).
- **R14-4 residual:** parallel scanning is bounded per `scan_directory` call (max 8 threads) but not
  globally pooled; concurrent library callers can multiply threads. Peak memory can approach ~8×
  concurrent per-file buffers plus ~2× result slots; default text read is 1 MiB but policy permits
  larger `max_file_read_bytes`, and archive caps are 64 MiB (JAR/PCK) / 256 MiB (native). Panic
  hooks print default panic diagnostics to stderr before `catch_unwind` returns `Err`.
- **R14-5 residual:** `SafeExceptionMessage` leaves absolute POSIX paths outside the listed
  prefixes (`/root`, `/srv`, `/workspace`, `/data`, `/usr`, `/Volumes`, `/run`, etc.); issue
  details/errors should be treated as potentially containing local absolute paths on such roots.
- **Pre-existing / unchanged residuals:** .NET verifier check-then-open TOCTOU, linked-ancestor
  root resolution, Unix special-file handling, `IsReparseOrSymlink` attribute errors skipped
  without truncation, root `.git` skip, no built-in Ed25519; offline evaluator `_read_json_file_bounded`
  stat-then-read and `_answers_from_dir` check-then-open windows, linked answer-directory roots not
  rejected, raw output stores precomputed answer text/paths, cap-boundary enumeration ordering
  (documented), Markdown label sanitization; scan/walk pre-existing stat/open TOCTOU and parser
  limits; Unity real e2e Windows/Unity/MSVC dependence (not re-run here; committed evidence
  inspected); large-build single-machine noise and sampled-memory caveats; R4-9 historical tracked
  docs containing a local repo path; earlier review-round residuals (Unix archive permissions,
  descendant process cleanup, external adapter probes, legacy encryption memory cap, server
  isolation limiter eviction, Node/Python TOCTOU, paid-LLM approval provenance, CI mutable tags).
- **Release-state verification limitation:** live GitHub release/workflow/asset-hash claims were
  not independently verified live (local-only, no web tools); `verify-all` and cargo checks were
  not re-run per instruction.

## Checks and test results

Environment: Windows host, Node v24.14.1, Python 3.12.10, .NET SDK 10.0.300; existing repository
binaries `target/release/nrea.exe` (nrea 0.8.0) and existing .NET self-test Release binary used for
probes. Temp probes directed to a temporary directory under the approved temp location and removed
after review. No cargo commands were run, no temp repository copy was made, no full `verify-all`
was run, no web tools/paid calls were used, and no commit/push occurred.

- `python scripts/test_offline_eval.py` — **10 tests OK** (including unlistable-directory test;
  Windows `icacls` path exercised).
- Existing `integrations/dotnet/NreaVerifierSelfTest` Release binary with `target/release/nrea.exe`
  — **21 passed, 0 failed, 1 skipped** (file-symlink privilege unavailable; `unreadable
  subdirectory fails closed` PASS; temp fixture cleaned).
- `node --test integrations/unity/scan-unityfs.test.mjs` — **18 pass, 0 fail**;
  `node --test integrations/unity/scan-il2cpp.test.mjs` — **21 pass, 0 fail** (temp cleanup tests
  pass).
- `python tools/secret_scan.py --all` — `secret scan ok (--all)`, exit 0.
- `python scripts/validate-schemas.py` — `schema validation: checked=112 failed=0`, exit 0.
- Offline-eval probe (temp, removed): current `scripts/evaluate-offline.py` +
  `scripts/summarize-ai-runs.py` produced 1/3 tasks, 7/12 cases; normalized raw equal to
  committed `benchmarks/raw/offline-eval-demo/offline-demo.json` (True); summary JSON and
  Markdown byte-identical to committed; artifact metadata `file_count: 1`, `total_bytes: 294`,
  `aggregate_sha256: cf5d9851...`, `truncated: false`, `listing_errors: 0`, `entry_errors: 0`,
  `limits.max_entries: 100000` (supports R13-2 fixed, R14-1 doc stale).
- Path-hygiene regex scan of 30 committed evidence files under
  `benchmarks/raw/{unity-assetbundle-real,unity-il2cpp-real,offline-eval-demo,large-build-benchmark}`:
  0 hits for drive-letter, user-home, UNC, email, repo-absolute, temp-path or local-username
  patterns.
- `SafeExceptionMessage` regex probe (inline PowerShell, same three .NET regexes): Windows drive
  path, UNC path and `/home/<user>/secret` redacted to `<path>`; `/root/secret` and
  `/srv/data/secret` not redacted; controlled size-limit text unchanged (supports R14-5).
- Committed evidence/doc checks: offline-demo raw has `listing_errors: 0`, `entry_errors: 0`,
  `limits.max_entries: 100000`; Unity AssetBundle summary 3 bundles/3 `NREA-UNITYFS-002`/exit 0
  and 10 evidence files; Unity IL2CPP summary version 108 fail-closed/2 high findings/exit 1 and
  7 evidence files; large-build summary numbers match docs/CHANGELOG/TASKS/leaderboard;
  `docs/evidence/SESSIONS.md` 115 sessions / 28,469,328 input / 7,407,760 output;
  `docs/evidence/COMMITS.md` 68 of 73; `docs/NEXUS-LOG.md` 18 rows; 72 `#[test]` in
  `crates/nrea-scan/src/*.rs` (3 new in `scan.rs`); 10 tests in `test_offline_eval.py`.
- Not run: `cargo fmt/clippy/test/build` (instruction: no cargo against shared target);
  full `scripts/unity-assetbundle-real-e2e.ps1` / `scripts/unity-il2cpp-real-e2e.ps1` (require
  Unity Editor + MSVC; static script and committed evidence checked); full
  `scripts/large-build-benchmark.ps1` (static/committed evidence checked); full `verify-all`
  (instruction); Docker/GitHub Actions/live GitHub release verification (no web tools).

## Overall verdict

The merged `f2bcb4e` snapshot contains **no High, Medium or Critical code security defect** in the
reviewed cycle-15 additions. Round-13 remediation is verified as follows: **R13-1 fixed**
(`SafeExceptionMessage` + relative/type-only `WalkDir` detail + self-test path/restore assertions;
self-test 21 pass/0 fail/1 skip; residual Low R14-5 incomplete POSIX prefix redaction), **R13-2
fixed** (offline demo raw and default metadata now include `listing_errors`/`entry_errors`/
`max_entries`; fresh probe matches committed raw/summary; residual Low R14-1 stale doc numbers),
**R13-3 fixed** (`_is_link_like` no longer swallows errors; per-entry `OSError` tracked in
`entry_errors`/`truncated`; unlistable-directory test added; 10/10 tests pass; residual Low R14-6
test cleanup/coverage), **R13-4 fixed** (IL2CPP script copies the Unity package to temp; both Unity
scripts clear `rawDir`, catch cleanup failures, scope leftover checks, add UNC/email hygiene and
scrub failing arguments; no repo `.meta` side effects; committed evidence clean; residual Low
R14-3 AssetBundle narrative/assertion robustness), and **R13-5 partially fixed** (named
STATUS/README/support-matrix/TASKS/SUBMISSION items fixed; residual Low R14-2 stale
leaderboard/index/benchmark-results statements and test-count drift). Cycle-15 controls are
substantively sound: parallel per-file scanning is bounded (max 8 workers), deterministic
(index-addressed ordered folding), panic-fail-closed and semantics-preserving with new
sequential-vs-parallel unit tests; real Unity AssetBundle validation is honestly reported as
header-facts-only/partial/uninspected with clean path hygiene and no real metadata overclaim;
large-build benchmark numbers/caveats/worker count match raw evidence; offline evaluator bounds
and counters behave as documented; secret scan and schema validation pass. New findings are
**six Low** items: R14-1 (cycle-15 doc/evidence numeric mismatches), R14-2 (R13-5 residual doc
drift), R14-3 (Unity AssetBundle real script narrative/assertion robustness), R14-4 (parallel scan
thread-spawn panic and memory amplification), R14-5 (`SafeExceptionMessage` POSIX prefix redaction
gap), and R14-6 (offline unlistable-dir test restore/coverage residual). No commit, push, merge or
source edit was performed by this reviewer; the only file written is this document.

## Post-review remediation (cycle 16 development branch)

- **R14-1 fixed:** `docs/unity-assetbundle-auditing.md` now reports the committed run's wall clock
  (13.309 s after the validated rerun) and points to `summary.json` for hashes, without the
  unverifiable two-run claim; `docs/tool-assisted-evaluation.md` now records the regenerated raw
  values (294 bytes, aggregate SHA-256 `cf5d9851af4a68ee0193b4e65463a55e3b61d16b41528aad3fa9570d66f251c2`).
- **R14-2 fixed:** `docs/leaderboard.md` and `docs/index.md` now state the real Unity 6000.6.11f1
  IL2CPP fail-closed validation (metadata version 108 unsupported; no real metadata parsed) and
  AssetBundle header-facts-only partial validation (no block/node metadata parsed);
  `docs/benchmark-results.md` IL2CPP/AssetBundle/Godot sections updated; `docs/support-matrix.md`
  and `docs/benchmark-results.md` cite 72 `nrea-scan` unit tests; `STATUS.md` has a cycle-15
  development bullet; `TASKS.md` T45 notes the R13-5 residual was closed in cycle 16.
- **R14-3 fixed:** `scripts/unity-assetbundle-real-e2e.ps1` now builds its status/note from the
  actual per-bundle records (complete/partial, limited reasons, block/node counts, findings rules),
  asserts exit 0 and no high/critical findings for directory and single scans, asserts all three
  bundles share the header facts, drains stdout/stderr asynchronously, uses a backslash-aware
  argument-quoting helper, scrubs cleanup-failure messages, and removes staged raw evidence if the
  hygiene check fails. `scripts/unity-il2cpp-real-e2e.ps1` received the same cleanup-failure
  scrubbing and hygiene-failure raw-evidence removal. Both scripts were rerun successfully
  (IL2CPP exit 0, 7 files; AssetBundle exit 0, 10 files; hygiene clean; dynamic status remains
  `real-build-validated-header-facts-only-partial`).
- **R14-4 fixed:** `crates/nrea-scan/src/scan.rs` uses `std::thread::Builder::spawn_scoped`; if
  thread creation fails it stops spawning further workers and completes any unprocessed slots
  sequentially instead of panicking. Existing sequential-vs-parallel determinism and error-path
  tests pass (`cargo test -p nrea-scan`: 72 passed). The memory-sharing residual (slots plus
  output vector during folding) remains a documented low-risk resource note.
- **R14-5 fixed:** `SafeExceptionMessage` in `integrations/dotnet/NreaVerifier.cs` now redacts any
  absolute POSIX path-like token (`(?<![\w.-])/[^\s'"]+`) in addition to Windows drive and UNC
  paths. New self-test `TestSafeExceptionMessageRedactsPaths` covers `/root`, `/srv`, `/home`,
  Windows drive, UNC and preserved non-path messages; self-test **22 passed, 0 failed, 1 skipped**;
  SDK matrix PASS at 2026-12-16T20:40:46Z; `docs/sdk-verifiers.md` and `docs/support-matrix.md`
  updated to 23 checks (22 passed, 1 skipped).
- **R14-6 fixed:** `scripts/test_offline_eval.py` restore callbacks now check the `icacls` return
  code, restore the original Unix directory mode, and raise on restore failure; new test
  `test_artifact_metadata_entry_errors_are_counted` simulates a per-entry stat error via mocked
  `_is_link_like` and asserts `entry_errors >= 1`/`truncated`. `python scripts/test_offline_eval.py`
  — **11 tests OK**; docs counts updated to 11 tests.
