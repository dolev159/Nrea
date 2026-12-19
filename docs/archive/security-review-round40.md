# Security review round 40 - cycle-42 additions and R39 remediation

Date: 2026-12-17 (UTC)
Reviewer: independent read-only subagent review of merged snapshot `f197da8` (main, merge
`merge: refresh cycle 42 evidence and submission counts`), branch context
`feat/protection-cycle43`; no commit/push/merge performed
State reviewed: commit `f197da8` (tree includes cycle-42 CI `macos-smoke` full
`cargo test --workspace` with `TMPDIR` and x86_64 cross-build/`lipo -archs` assertion,
release workflow macOS x86_64 cross-build/architecture assertion/`shasum -a 256`, SDK C1
control-character path rejection in JS/.NET/Java/Python with tests and refreshed SDK evidence,
R39-1..R39-3 remediation docs, docs index/testing/roadmap updates, and evidence counts 142
sessions / 40,234,514 in / 9,442,589 out at 06:11 UTC)
Status: review only; no source/test/evidence/doc edits other than this document. The only file
written by the reviewer is `docs/security-review-round40.md`.

Working-tree note: while this review ran, another session began uncommitted cycle-43 working-tree
changes (notably `crates/nrea-scan/src/external.rs`, `docs/external-tools.md`, `docs/roadmap.md`,
`docs/support-matrix.md`, `CHANGELOG.md`, `STATUS.md`, `TASKS.md`,
`docs/nexus-build-log.md`). Those changes were not reviewed. All findings, line numbers and quotes
below were verified against committed `f197da8` blobs via `git show`/`git grep` and in-memory
Python reads; no repository snapshot was copied. SDK probes used the committed `f197da8` Python
blob loaded in memory and the JS/Python SDK files, which were unchanged from `f197da8` at probe
time. Read-only probes used temporary directories under the approved temp location and were
removed after use (0 leftovers). No cargo commands, no full `verify-all`, no web tools, no paid
calls and no commit/push were used.

## Scope

1. Cycle-42 CI/release additions: `.github/workflows/ci.yml` `macos-smoke` (`Tests` with
   `TMPDIR: ${{ runner.temp }}`, x86_64 cross-compile and `lipo -archs` assertion, existing CLI
   smoke), `.github/workflows/release.yml` macOS `x86_64-apple-darwin` cross-build, `lipo -archs`
   assertions before and after packaging, `shasum -a 256`, and macOS verification/support-matrix/
   release-verification/supply-chain-hardening/installation/FAQ/leaderboard/SUBMISSION/roadmap/
   README documentation updates.
2. SDK C1 control-character path rejection: `integrations/javascript/verify-manifest.mjs`,
   `integrations/dotnet/NreaVerifier.cs`, `integrations/java/NreaManifestVerifier.java`,
   `integrations/python-verifier/verify_manifest.py`, their added tests, and refreshed
   `benchmarks/raw/sdk-verifiers/` evidence and `docs/sdk-verifiers.md` counts.
3. Cycle-42 remediation of round-39 findings R39-1..R39-3, docs index/testing/roadmap round-39
   updates, evidence refresh, and link/schema/secret checks.
4. Changed-file hygiene over `66c1137..f197da8` (43 files, 635 insertions, 145 deletions).

## New findings

| # | Severity | File:line | Issue | Impact / evidence | Fix |
|---|---|---|---|---|---|
| R40-1 | **Low** (test precision for the Java/Python C1 regression cases; implementation itself is correct and Rust/SDK predicates now match) | `integrations/java/NreaVerifierSelfTest.java:319-331` (injects an extra entry into `files` at `:324-327` without updating `file_count`/`total_bytes`); `integrations/python-verifier/test_verify_manifest.py:250-262` (inserts an extra entry at `:257` without updating counts/total); `integrations/java/NreaManifestVerifier.java:751-755,776-797`; `integrations/python-verifier/verify_manifest.py:295-304,337-362` | The new C1 path cases in the Java and Python SDK tests add a sixth entry to a five-file fixture while leaving `file_count=5` and the original `total_bytes`. Both verifiers reject the manifest as `manifest_invalid` for the count/total mismatch even if the C1 predicate is reverted to the old ASCII-only check (`<0x20 || ==0x7f`). The assertions only require `!ok && !manifestOk` plus any `manifest_invalid` issue, so they do not distinguish C1 path rejection from count/total rejection. | Python in-memory probe on the committed `f197da8` blob: with the old ASCII-only predicate, `is_safe_manifest_path("a\u0085b.txt")` returns `True` and `_parse_manifest` accepts a consistent-counts C1 manifest; with the stale-counts shape used by the test, both the fixed and old predicates return `manifest_invalid` (fixed: `files[0] has an unsafe or invalid path`; old: `manifest file_count 5 ...` and `manifest total_bytes 5 ...`). Java `parseManifest` has the same ordering (`:776-797` count/total checks run when no prior issue was added), so the Java C1 case is likewise non-discriminating. The JS (`verify-manifest.test.mjs:199`) and .NET (`NreaVerifierSelfTest/Program.cs:397`) C1 tests mutate an existing entry path while keeping counts/total consistent and are discriminating. The production fixes themselves are correct (see R39-2 verification). | Make the Java/Python C1 case mutate an existing manifest entry's path (as JS/.NET do) or update `file_count`/`total_bytes` when inserting, and assert the unsafe/invalid-path detail (or directly assert `isSafeManifestPath`/`is_safe_manifest_path` is false for C1). |
| R40-2 | **Low** (documentation consistency; no runtime security impact) | `RELEASE-GATES.md:31` (G24 evidence still says `macOS experimental`); `docs/supply-chain-hardening.md:219-226` (validation section dated 2026-12-16 still lists `ci.yml` jobs `rust`, `schemas-and-secrets` and says `all 14 uses:` entries; committed `f197da8` has 16 `uses:` entries across the four workflows, including two in `macos-smoke`); `docs/support-matrix.md:68` (still says `(14 uses)`); `docs/installation.md:265` (says `The published v0.8.0 asset is x86_64` without the caveat in `:27-29` that its historical Mach-O architecture was not re-inspected offline) | R39-3 remediation updated README, FAQ, installation intro, leaderboard, SUBMISSION/checklist, benchmark-results, launch-drafts, demo-video-script, competitor-comparison, supply-chain pin/permission tables and roadmap date, but these residual statements still contradict the current measured status or workflow inventory. `RELEASE-GATES.md` G24 is marked PASS while citing `macOS experimental`, contradicting `docs/support-matrix.md:25`. The pin table at `docs/supply-chain-hardening.md:57` and permissions table at `:83` do include `macos-smoke`, but the validation summary and support-matrix count were not refreshed. | Update `RELEASE-GATES.md:31` to the current support-matrix wording; refresh the supply-chain validation inventory/count (16 uses, `macos-smoke` included) and `docs/support-matrix.md:68`; align `docs/installation.md:265` with the historical-architecture caveat. |

No High or Medium new security defect was identified in the reviewed cycle-42 additions. Two Low
findings are reported: R40-1 (Java/Python C1 regression tests are non-discriminating due to stale
counts/totals) and R40-2 (residual R39-3 documentation drift).

## R39-1, R39-2 and R39-3 remediation verification

### R39-1 (macOS release artifact architecture/labeling) - remediated in substance, with residual offline limitation

- **Release workflow:** `.github/workflows/release.yml:45-46` keeps `os: macos-latest` and
  `artifact: nrea-macos-x86_64`, but the macOS build step (`:56-63`) now runs
  `rustup target add x86_64-apple-darwin`, `cargo build --release --target x86_64-apple-darwin -p
  nrea-cli`, reads `lipo -archs target/x86_64-apple-darwin/release/nrea`, and fails unless the
  result is exactly `x86_64`. The macOS packaging step (`:71-80`) copies from the cross-target
  directory, re-runs `lipo -archs` on the packaged artifact and asserts `x86_64` again, then writes
  the checksum with `shasum -a 256`. The non-macOS build step (`:53-55`) is guarded by
  `runner.os != 'macOS'`; Linux/Windows packaging is unchanged (`:64-70,81-86`). `shasum -a 256`
  output format (`<64hex>  <filename>`) matches the `scripts/verify-release.sh` regex
  (`^([0-9A-Fa-f]{64})\ \ (.+)$`) and `scripts/install.sh` parsing.
- **CI alignment:** `.github/workflows/ci.yml:55-61` performs the same x86_64 cross-compile and
  `lipo -archs == x86_64` assertion in `macos-smoke`; docs (`docs/macos-verification.md:3-5,55-61`,
  `docs/support-matrix.md:25`, `docs/release-candidate.md:147-151,173-174`,
  `docs/release-verification.md:96`, `docs/roadmap.md:61-63,91-93`, `docs/FAQ.md:65-70`,
  `docs/leaderboard.md:239`, `README.md:240`, `docs/SUBMISSION.md:362-366`,
  `docs/SUBMISSION-CHECKLIST.md:187-190`, `docs/benchmark-results.md:554`,
  `docs/launch-drafts.md:56-58`, `docs/demo-video-script.md:45-48`,
  `docs/competitor-comparison.md:125,235,328`, `docs/installation.md:25-31`) now state the exact
  measured scope: arm64 full tests + CLI smoke and x86_64 cross-build architecture assertion are
  CI-measured; executing the published `v0.8.0` x86_64 binary on an Intel Mac and its historical
  Mach-O architecture remain NOT MEASURED offline; release workflow has not run on a new tag.
- **Residual:** the published `v0.8.0` macOS asset's live Mach-O header was not independently
  inspected offline (no web tools), and the release workflow has not been executed on a new tag
  since this change. `docs/installation.md:265` still phrases the asset as x86_64 without repeating
  the historical-architecture caveat (covered under R40-2).
- **Verdict on R39-1:** remediated in the workflow and docs; the future release path now
  cross-builds and asserts x86_64 regardless of the moving `macos-latest` runner architecture.
  Live release verification remains an offline limitation.

### R39-2 (SDK C1 control-character path parity) - remediated; test-precision caveat R40-1

- **Implementation parity:** Rust `validate_rel_component` rejects `c == '\0' || c.is_control()`
  (`crates/nrea-core/src/fsutil.rs:337`; Rust `is_control` covers C0 U+0000-U+001F, DEL U+007F and
  C1 U+0080-U+009F). All four SDK predicates now reject the same Cc range:
  - JavaScript: `integrations/javascript/verify-manifest.mjs:368-371`
    (`code < 0x20 || (code >= 0x7f && code <= 0x9f)`).
  - .NET: `integrations/dotnet/NreaVerifier.cs:1233-1236`
    (`c < 0x20 || (c >= 0x7f && c <= 0x9f)`).
  - Java: `integrations/java/NreaManifestVerifier.java:499-504`
    (`c < 0x20 || (c >= 0x7f && c <= 0x9f)`).
  - Python: `integrations/python-verifier/verify_manifest.py:178-179`
    (`ord(ch) < 0x20 or 0x7F <= ord(ch) <= 0x9F`).
  Other path checks (backslash, colon, leading `/`, empty/`.`/`..` segments, trailing dot/space,
  Windows reserved names) remain aligned with Rust's platform-independent checks.
- **Tests:** JS (`integrations/javascript/verify-manifest.test.mjs:199`) and .NET
  (`integrations/dotnet/NreaVerifierSelfTest/Program.cs:397`) add discriminating C1 mutations;
  Java (`integrations/java/NreaVerifierSelfTest.java:319`) and Python
  (`integrations/python-verifier/test_verify_manifest.py:252`) add C1 path strings, but their
  insertion method is non-discriminating as reported in R40-1.
- **Probes (temp removed):** Python committed-blob predicate returned `False` for `\x00`, `\x1f`,
  `\x7f`, `\u0080`, `\u0085`, `\u009f` and `True` for `\u00a0` and ASCII `app.txt`; in-memory
  `_parse_manifest` on a consistent-counts manifest with path `a\u0085b.txt` returned `None` with
  `files[0] has an unsafe or invalid path` under the fixed predicate, while the old ASCII-only
  predicate accepted it (proving the predicate change is effective). JS test suite
  (`node --test integrations/javascript/verify-manifest.test.mjs`) passed 18 tests / 0 failed /
  1 skipped (Windows file-symlink EPERM); Python unittest suite passed 17/17. Both used temp dirs
  under the approved temp location, removed afterwards.
- **Evidence/docs:** `benchmarks/raw/sdk-verifiers/summary.json`/`summary.txt` record
  `generated_utc` `2026-12-17T06:04:07Z`, overall `PASS`, JavaScript 18 passed/1 skipped, .NET demo
  6 passed, .NET self-test 22 passed/1 skipped, Java 20 passed, Python 17 passed, cross-check 3/3;
  `docs/sdk-verifiers.md:109-111` states the C0/DEL/C1 parity and `:270` records the refreshed
  timestamp; `docs/support-matrix.md:32-33` counts match the committed logs.
- **Verdict on R39-2:** implementation remediated; only the Java/Python test precision issue
  (R40-1) remains.

### R39-3 (stale macOS status docs and supply-chain inventory) - remediated in substance, residual drift R40-2

- Updated: `README.md:240`, `docs/FAQ.md:65-70,267,362`, `docs/installation.md:25-31,265`,
  `docs/leaderboard.md:239`, `docs/SUBMISSION.md:362-366,459-461`,
  `docs/SUBMISSION-CHECKLIST.md:187-190`, `docs/benchmark-results.md:554`,
  `docs/launch-drafts.md:56-58`, `docs/demo-video-script.md:45-48`,
  `docs/competitor-comparison.md:125,235,328`, `docs/supply-chain-hardening.md:1,57,67-70,83`
  (pin/permissions rows added for `macos-smoke`), and `docs/roadmap.md:5` date refreshed to
  2026-12-17 UTC. `docs/index.md:143` adds the round-39 link; `docs/testing.md:275,298` names the
  expanded `macos-smoke` mapping and round 39 as latest.
- Residual stale statements found in committed `f197da8`: `RELEASE-GATES.md:31` still says
  `macOS experimental`; `docs/supply-chain-hardening.md:219-226` still records the 2026-12-16
  validation inventory with only `rust`/`schemas-and-secrets` jobs and `14 uses` (actual: 16 uses
  across four workflows, including `macos-smoke`); `docs/support-matrix.md:68` still says
  `(14 uses)`; `docs/installation.md:265` omits the historical-architecture caveat. See R40-2.
- **Verdict on R39-3:** remediated for the main status pages and supply-chain tables; residual
  documentation drift remains (Low, R40-2).

## Verified-good controls

- **CI `macos-smoke` security posture:** `.github/workflows/ci.yml:42-76` uses top-level
  `permissions: contents: read` (`:5-6`), SHA-pinned `actions/checkout@11d5960...` with
  `persist-credentials: false` (`:45-47`) and `dtolnay/rust-toolchain@e3de266...` (`:48`), no
  repository secrets, no untrusted event-field interpolation in `run:` scripts, and a static
  script. `TMPDIR` is passed via step `env:` (`:49-52`), not shell interpolation. The cross-compile
  step (`:55-61`) asserts `lipo -archs == x86_64` and fails closed on a missing/wrong-architecture
  binary. The CLI smoke step (`:62-76`) creates a canonical temp path via
  `os.path.realpath(tempfile.mkdtemp(...))`, installs `trap 'rm -rf "$tmp"' EXIT`, handles the
  expected scan exit `1` with `set +e`/`test "$scan_status" -eq 1`, checks JSON schema `1.0` and
  findings, then runs keygen/protect/signed verify; temp key material is removed by the trap.
- **Release workflow security posture:** `.github/workflows/release.yml:6-7,11-12,33-35,96-97`
  keeps top-level `contents: read`, `preflight` read-only with `actions: read`, `build` read-only,
  and only `publish` with `contents: write`; `preflight` green-CI gate is unchanged. All 16 `uses:`
  entries across the four workflow files are SHA-pinned with tag comments (verified by in-memory
  Python pin check and YAML parse; 0 unpinned). `${{ matrix.artifact }}` and `${{ github.ref_name }}`
  values are static matrix/env values, not untrusted event fields; `GH_TOKEN` is passed via `env:`
  (`:108-110`). The new macOS cross-compile and `shasum -a 256` steps introduce no new third-party
  action; `rustup target add` is a Rust toolchain distribution download (documented residual risk).
- **Shared path-safety parity:** C1 fix now makes SDK path predicates match Rust `validate_rel`
  Cc semantics exactly; other path checks and count/total/overflow checks remain fail-closed. No
  signature or verification bypass was found in the changed code.
- **Docs/evidence hygiene:** `python scripts/check-docs-links.py` at `f197da8` ->
  `files=116 local_links=443 anchors=23 broken=0` (exit `0`), matching `TASKS.md:38,58` and
  `docs/NEXUS-LOG.md:55`; `python scripts/validate-schemas.py` -> `checked=112 failed=0`;
  `python tools/secret_scan.py --all` -> `secret scan ok (--all)`; `git diff --check 66c1137
  f197da8` exit `0`; `git diff --shortstat 66c1137 f197da8` -> `43 files changed, 635 insertions(+),
  145 deletions(-)`. Added-line hygiene over all 635 added lines: 0 email addresses, 0 personal/
  user-home paths, 0 key-like patterns; the only 40+ hex matches are the two pinned Action SHAs
  and the documented run commit `149b41c3c3345896dc2d3c9dfdfbf9e50517abc0` (plus the earlier run
  commit `3307e4c593d93bff5c20431b0004573d727ad4f4` in docs).
- **Evidence counts:** `docs/evidence/sessions.json` has 142 rows, all `models` values
  `nexus-fireworks/auto` (142/142 Nexus-only), sums 40,234,514 input / 9,442,589 output, matching
  `docs/evidence/SESSIONS.md:3-7`, `docs/SUBMISSION.md:16-19,225-235,251-254,425-429,483-486`,
  `docs/SUBMISSION-CHECKLIST.md:44-49,161-169,183-186`, `docs/leaderboard.md:255` and
  `autopilot/journal/core.md:561-571` (generated 2026-12-17 06:11 UTC). `docs/evidence/COMMITS.md:3`
  records `160 of 165 commits` at generation point (HEAD `e230f50`); verified `tools/evidence.py`
  trailer semantics: `e230f50` has 165 commits / 160 with a non-empty `Coding-Agent:` trailer
  (including one historical commit whose trailer value uses `nexus-Fireworks/auto` casing), and
  snapshot `f197da8` has 167 commits / 162 trailers (consistent +2/+2 for `0fb32ee` and merge
  `f197da8`). Committed SDK logs match `docs/support-matrix.md:32-33` counts.
- **Documentation accuracy spot checks:** `docs/macos-verification.md:21-24` documents the
  `TMPDIR: ${{ runner.temp }}` env and canonical CLI smoke temp path; `:55-61` accurately states
  release workflow alignment and that no new tag was published; `docs/support-matrix.md:25`,
  `docs/release-candidate.md:147-151,173-174`, `docs/roadmap.md:5,61-63,91-93`,
  `docs/testing.md:275,298`, `docs/index.md:143` and `docs/sdk-verifiers.md:109-111,270` are
  consistent with the committed workflows, tests and refreshed evidence (apart from R40-2).

## Residual risks

- **R39-1 offline residual:** published `v0.8.0` macOS Mach-O architecture was not inspected
  offline (no web tools); release workflow has not run on a new tag. The CI run claims
  (`49988798017`, `49986917131`, runner/toolchain versions) and live GitHub Actions runner mapping
  are documented CI claims not independently re-verified offline.
- **Canonical TMPDIR assumption:** `.github/workflows/ci.yml:49-52` passes
  `TMPDIR: ${{ runner.temp }}` directly and `docs/macos-verification.md:21-24` calls it the
  runner's canonical temporary directory, but the workflow does not assert `realpath` for that
  directory (unlike the CLI smoke step at `:66`). If GitHub changes the runner temp layout to a
  symlinked path, tests exercising symlink-ancestor rejection could fail; no security impact, but a
  future hardening could canonicalize `TMPDIR` explicitly.
- **Runtime downloads / runner labels:** `rustup target add x86_64-apple-darwin` downloads target
  components from Rust distribution at run time; `macos-latest`/`ubuntu-latest`/`windows-latest`
  are moving runner labels. Linux/Windows release artifacts are built for host architecture
  without an explicit architecture assertion (only macOS has the `lipo` assertion). No new
  third-party action was added.
- **Test-breadth residuals:** cargo fmt/clippy/test/build, full `verify-all`, Java/.NET SDK suites
  (this review ran JS and Python suites only; committed logs inspected for Java/.NET), full
  `scripts/verifier-sdk-tests.ps1` (writes evidence), Unity/MSVC e2e, Docker/GitHub Actions live
  verification, live gitleaks and paid LLM harnesses were not run per instruction. Earlier residual
  lists in `docs/security-review-round27.md` through `docs/security-review-round39.md` remain
  applicable and were not re-audited in depth here.
- **Review-process note:** `docs/index.md`, `docs/testing.md`, `docs/roadmap.md` and the review
  count will need the round-40 entry/count update in the next docs commit; this reviewer was
  instructed to write only this document and did not edit them. Another session's uncommitted
  cycle-43 changes appeared in the working tree during review and were not reviewed.

## Checks and test results

Environment: Windows host, Python 3.12.10, Node v24.14.1, existing release binary
`target/release/nrea.exe` (version `0.8.0`, not rebuilt by this reviewer). Temp probes were directed
to temporary directories under the approved temp location and removed after review (0 leftovers).
No cargo commands were run, no temp repository copy was made, no full `verify-all` was run, no web
tools/paid calls were used, and no commit/push occurred. All committed-blob inspections used
`git show f197da8:<path>`/in-memory Python reads; working-tree SDK test runs occurred while SDK
files matched `f197da8`.

- Committed-blob inspection (`git show`/`git grep`/in-memory Python) of `f197da8`:
  `.github/workflows/ci.yml`, `.github/workflows/release.yml`, `.github/workflows/dogfood.yml`,
  `.github/workflows/secret-scan.yml`, `crates/nrea-core/src/fsutil.rs`,
  `integrations/javascript/verify-manifest.mjs`,
  `integrations/javascript/verify-manifest.test.mjs`,
  `integrations/dotnet/NreaVerifier.cs`,
  `integrations/dotnet/NreaVerifierSelfTest/Program.cs`,
  `integrations/java/NreaManifestVerifier.java`,
  `integrations/java/NreaVerifierSelfTest.java`,
  `integrations/python-verifier/verify_manifest.py`,
  `integrations/python-verifier/test_verify_manifest.py`, `docs/macos-verification.md`,
  `docs/support-matrix.md`, `docs/release-verification.md`, `docs/supply-chain-hardening.md`,
  `docs/roadmap.md`, `docs/release-candidate.md`, `docs/testing.md`, `docs/index.md`,
  `docs/sdk-verifiers.md`, `docs/installation.md`, `docs/FAQ.md`, `docs/leaderboard.md`,
  `docs/SUBMISSION.md`, `docs/SUBMISSION-CHECKLIST.md`, `docs/benchmark-results.md`,
  `docs/launch-drafts.md`, `docs/demo-video-script.md`, `docs/competitor-comparison.md`,
  `docs/evidence/*`, `RELEASE-GATES.md`, `scripts/verify-release.sh`, `scripts/install.sh`,
  `scripts/verifier-sdk-tests.ps1`, `tools/evidence.py`, `benchmarks/raw/sdk-verifiers/*`,
  `CHANGELOG.md`, `STATUS.md`, `TASKS.md`, `docs/NEXUS-LOG.md`, `docs/nexus-build-log.md`,
  `autopilot/journal/core.md`.
- Workflow checks: Python YAML parse of all four workflow files OK; in-memory pin check found 16
  `uses:` entries, all `owner/repo@<40-hex-sha> # <comment>`, 0 unpinned.
- Python committed-blob C1 probe (temp removed): predicate False for C0/DEL/C1 samples
  (`\x00`, `\x1f`, `\x7f`, `\u0080`, `\u0085`, `\u009f`), True for `\u00a0` and ASCII; consistent
  C1 manifest rejected under fixed predicate (`unsafe or invalid path`) and accepted under old
  ASCII-only predicate; stale-counts test shape rejected as `manifest_invalid` under both fixed
  and old predicates (R40-1 evidence).
- SDK suites run with temp env under approved temp location (temp removed): JavaScript 18 passed,
  0 failed, 1 skipped (EPERM symlink); Python 17 tests OK.
- Snapshot checks: `python scripts/check-docs-links.py` -> `files=116 local_links=443 anchors=23
  broken=0`, exit `0`; `python scripts/validate-schemas.py` -> `checked=112 failed=0`, exit `0`;
  `python tools/secret_scan.py --all` -> `secret scan ok (--all)`, exit `0`;
  `git diff --check 66c1137 f197da8` exit `0`; `git diff --shortstat 66c1137 f197da8` -> `43 files
  changed, 635 insertions(+), 145 deletions(-)`; 39 committed security-review documents at
  `f197da8`; added-line hygiene over 635 lines -> 0 emails/personal paths/key-like patterns (only
  pinned Action SHAs and documented commit hashes as long hex).
- Evidence checks: `sessions.json` 142 rows, models `{'nexus-fireworks/auto'}`, sums 40,234,514 in
  / 9,442,589 out, created range 2026-12-16 13:13 to 2026-12-17 06:00 UTC; `COMMITS.md:3` 160/165 at
  `e230f50` (verified per `tools/evidence.py` trailer semantics); `f197da8` has 167 commits / 162
  trailers; committed SDK logs match support-matrix counts and `summary.json` `generated_utc`
  `2026-12-17T06:04:07Z`.
- Not run: `cargo fmt/clippy/test/build` (instruction: no cargo against shared target); full
  `scripts/verify-all.ps1` / `scripts/verify-all.sh`; Java/.NET SDK execution; full
  `scripts/verifier-sdk-tests.ps1` (writes evidence under `benchmarks/raw/sdk-verifiers/`);
  Unity/MSVC e2e scripts; Docker/GitHub Actions/live release verification (no web tools); gitleaks
  live execution; paid LLM harness; cycle-43 working-tree changes.

## Overall verdict

At merged snapshot `f197da8`, **R39-1, R39-2 and R39-3 are remediated in substance**:
the macOS release workflow cross-compiles `x86_64-apple-darwin` and asserts `lipo -archs ==
x86_64` before and after packaging with `shasum -a 256`; CI `macos-smoke` runs full
`cargo test --workspace` with `TMPDIR` and the same x86_64 cross-build assertion; all four SDK
verifiers reject C1 control characters U+0080-U+009F matching Rust `validate_rel`; main macOS
status docs, supply-chain pin/permission tables, roadmap date, docs index/testing and refreshed
evidence are updated and accurate. **No High or Medium new security defect was identified.** Two
new Low findings are reported: **R40-1** (Java/Python C1 path regression cases are
non-discriminating because they insert an entry without updating `file_count`/`total_bytes`, so
count/total rejection masks the path check; production predicates are correct and JS/.NET tests are
discriminating) and **R40-2** (residual R39-3 documentation drift: `RELEASE-GATES.md:31` still
says macOS experimental, supply-chain/support-matrix still state 14 uses instead of 16 and omit
`macos-smoke` in the validation inventory, and `docs/installation.md:265` omits the historical
Mach-O caveat). Residual offline limitations (published v0.8.0 macOS Mach-O not inspected, release
workflow not rerun on a new tag, unasserted canonicality of `${{ runner.temp }}`, runtime rustup
target download) are documented above. No commit, push, merge or source edit was performed by this
reviewer; the only file written is `docs/security-review-round40.md`.

## Post-review remediation (cycle 43 development branch)

- **R40-1 fixed:** Java and Python unsafe-path tests now keep `file_count`/`total_bytes` consistent
  when inserting the test entry, assert the `manifest_invalid` detail mentions
  `unsafe or invalid path`, and directly assert the C1 path predicate is false. The tests now fail
  if C1 rejection regresses instead of being masked by count/total mismatch. SDK matrix re-ran PASS
  with refreshed evidence (`generated_utc` 2026-12-17T06:18:41Z).
- **R40-2 fixed:** `RELEASE-GATES.md` G24 now reflects the measured macOS arm64 full-tests/smoke
  and x86_64 cross-build architecture state with Intel runtime caveat; supply-chain validation
  section updated to 2026-12-17 with `macos-smoke` and 16 pinned `uses:` entries (verified by local
  pin scan); `docs/support-matrix.md` updated to 16 uses; `docs/installation.md` troubleshooting row
  includes the historical Mach-O caveat.
- **Cycle 43 addition:** Syft adapter now strictly validates CycloneDX JSON (duplicate-key
  rejection, `bomFormat`/`specVersion`, components array of objects capped at 20,000) and reports
  component count/spec in capability detail; unit test added; docs updated.
