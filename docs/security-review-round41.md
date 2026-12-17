# Security review round 41 - cycle-43 additions and R40 remediation

Date: 2026-12-17 (UTC)
Reviewer: independent read-only subagent review of merged snapshot `6ef4f56` (main, merge
`merge: refresh cycle 43 evidence and submission counts`), branch context
`feat/protection-cycle44`; no commit/push/merge performed
State reviewed: commit `6ef4f56` (includes cycle-43 strict Syft CycloneDX validation in
`crates/nrea-scan/src/external.rs`, unit test, docs updates; R40-1 Java/Python C1 test
discrimination; R40-2 `RELEASE-GATES.md` G24, supply-chain 16-uses validation inventory,
`docs/support-matrix.md` 16 uses, `docs/installation.md` Mach-O caveat, docs index/testing/roadmap
round-40 updates; refreshed SDK evidence `generated_utc` `2026-12-17T06:18:41Z`; refreshed
session/commit/submission evidence 143 sessions / 40,443,273 in / 9,506,803 out at 06:21 UTC)
Status: review only; no source/test/evidence/doc edits other than this document. The only file
written by the reviewer is `docs/security-review-round41.md`.

Working-tree note: while this review ran, another session began uncommitted cycle-44 working-tree
changes (`crates/nrea-assets/src/lib.rs`, `CHANGELOG.md`, `STATUS.md`, `TASKS.md`,
`docs/asset-protection.md`, `docs/nexus-build-log.md`). Those changes were not reviewed. All
findings, line numbers and quotes below were verified against committed `6ef4f56` blobs via
`git show`/`git grep` and in-memory Python reads; no repository snapshot was copied. Snapshot
checks (`check-docs-links.py`, `validate-schemas.py`, `secret_scan.py --all`, `git diff --check`)
ran while the working tree's docs/workflows matched `6ef4f56` (only `crates/nrea-assets/src/lib.rs`
was modified at that moment). Probes used temporary directories under the approved temp location
and were removed after use (0 leftovers). No cargo commands, no full `verify-all`, no web tools, no
paid calls and no commit/push were used.

## Scope

1. Cycle-43 Syft CycloneDX validation: `parse_syft_sbom` and `run_syft` error handling in
   `crates/nrea-scan/src/external.rs`, `MAX_SYFT_COMPONENTS` cap, `parse_unique_json` duplicate-key
   behavior in `crates/nrea-core/src/json.rs`, bounded output capture in
   `crates/nrea-scan/src/tools.rs`, unit test
   `parse_syft_sbom_validates_cyclonedx_and_bounds_components`, and
   `docs/external-tools.md`/`docs/support-matrix.md`/`docs/roadmap.md`/`CHANGELOG.md` updates.
2. Cycle-43 remediation of round-40 findings R40-1..R40-2: Java
   (`integrations/java/NreaVerifierSelfTest.java`) and Python
   (`integrations/python-verifier/test_verify_manifest.py`) C1 test discrimination, `RELEASE-GATES.md`
   G24, `docs/supply-chain-hardening.md` validation inventory, `docs/support-matrix.md` 16 uses,
   `docs/installation.md` caveat, refreshed SDK evidence and `docs/sdk-verifiers.md`, docs
   index/testing/roadmap round-40 updates, and `docs/security-review-round40.md` post-review
   remediation section.
3. Merged cycle-43 evidence/submission refresh (`5ab5f02`/`6ef4f56`) and changed-file hygiene over
   `f197da8..6ef4f56` (30 files, 568 insertions, 90 deletions).

## New findings

| # | Severity | File:line | Issue | Impact / evidence | Fix |
|---|---|---|---|---|---|
| R41-1 | **Low** (validation precision for `specVersion`; no injection, no report-content exposure, no false-clean findings derived from the SBOM) | `crates/nrea-scan/src/external.rs:376-384` (`specVersion` accepts any non-empty ASCII alphanumeric/dot string up to 16 chars); unit test `crates/nrea-scan/src/external.rs:831-862` lacks negative cases for missing/non-object root, missing `bomFormat`, missing/empty/overlong/non-numeric `specVersion`; docs wording `docs/external-tools.md:80-86` | `parse_syft_sbom` claims strict CycloneDX validation, but `specVersion` only checks charset/length, so non-version tokens such as `"..."`, `"zzz"` or `"abc"` are accepted as valid CycloneDX. End-to-end probe against the existing `target/release/nrea.exe` with a fake `syft` emitting `{"bomFormat":"CycloneDX","specVersion":"..."}` returned capability `status: "supported"` with detail `CycloneDX JSON SBOM validated (... spec ...)`. The value is charset-constrained (alphanumeric/dot, <=16) and JSON-escaped in the report, and the SBOM is not embedded, so impact is limited to mislabeling a malformed SBOM as validated. | Require a dotted numeric version (for example 1-3 numeric components separated by dots, or an explicit allowlist such as CycloneDX `1.0`-`1.6`) and add unit tests for non-object root, missing `bomFormat`, missing/empty/overlong/non-numeric `specVersion`, and a nested duplicate key. |
| R41-2 | **Low** (documentation consistency; no runtime security impact) | `README.md:213` (groups Syft under "capability detection" alongside OSV-Scanner/Trivy/Cosign); `docs/roadmap.md:28-29` ("syft/... detected"); `docs/architecture.md:103-106` and `docs/protection-audit.md:77-78` ("syft CycloneDX check") | Cycle 43 updated `docs/external-tools.md:80-86`, `docs/support-matrix.md:57`, `docs/roadmap.md:101-103` and `CHANGELOG.md:10-13` to describe strict CycloneDX validation plus component-count/spec summary, but these older summary lines still describe Syft as detection or a generic "CycloneDX check", not strict validation/summarization. No contradiction of the new behavior, but G22 documentation consistency is incomplete. | Align `README.md:213`, `docs/roadmap.md:28-29`, `docs/architecture.md:103-106` and `docs/protection-audit.md:77-78` with the updated Syft wording (strict CycloneDX validation, component count/spec in capability detail, SBOM not embedded, invalid output => UNKNOWN). |

No High or Medium new security defect was identified in the reviewed cycle-43 additions. Two Low
findings are reported: R41-1 (`specVersion` accepts non-version tokens) and R41-2 (residual Syft
summary-doc wording drift).

## R40-1 and R40-2 remediation verification

### R40-1 (Java/Python C1 test discrimination) - remediated and verified

- **Java test:** `integrations/java/NreaVerifierSelfTest.java:323-343` now locates `file_count` and
  `total_bytes` in the copied fixture manifest, increments both by 1 for the injected size-1 entry
  (`:323-331`), asserts a `manifest_invalid` issue whose detail contains `unsafe or invalid path`
  (`:340-341`), and directly asserts
  `!NreaManifestVerifier.isSafeManifestPath("a\u0085b.txt")` (`:343`). The injected entry keeps the
  manifest counts/total consistent, so a reverted ASCII-only predicate would accept the manifest
  path check instead of being masked by a count/total error.
- **Python test:** `integrations/python-verifier/test_verify_manifest.py:255-271` increments
  `manifest["file_count"]` and `manifest["total_bytes"]` by 1 (`:258-259`), asserts the
  `manifest_invalid` issue detail contains `unsafe or invalid path` (`:265-268`), and directly
  asserts `not vm.is_safe_manifest_path("a\u0085b.txt")` (`:271`).
- **Python in-memory probe (committed `6ef4f56` blob, no temp copy):** fixed predicate returns
  `False` for `a\u0085b.txt` and `a\x00b.txt`, `True` for `a\u00a0b.txt`; a consistent-counts
  manifest containing `a\u0085b.txt` is rejected with
  `files[0] has an unsafe or invalid path`. With an in-memory old ASCII-only predicate
  (`<0x20 || ==0x7f`), the same manifest produces no issues and is accepted as records, so the new
  test assertion would fail on regression. The updated Python suite ran 17 tests OK (exit 0) using
  committed-matching files, existing `target/release/nrea.exe`, and temp dirs under the approved
  temp location (cleaned).
- **Java probe:** compiled the committed `6ef4f56` Java verifier and self-test in a temp directory
  and ran the self-test with existing `target/release/nrea.exe` and temp dirs under the approved
  temp location: `SUMMARY: 20 passed, 0 failed`, exit 0 (cleaned). A second temp-only probe replaced
  the C1 predicate with the old ASCII-only check and removed the direct predicate assertion;
  compilation succeeded and the self-test failed with
  `FAIL: AssertionError: unsafe path should fail manifest: a\u0085b.txt`, proving the manifest test
  itself now discriminates (cleaned).
- **Verdict on R40-1:** remediated; both Java and Python tests are discriminating and pass on the
  committed code.

### R40-2 (residual R39-3 documentation drift) - remediated

- `RELEASE-GATES.md:31` G24 now states macOS arm64 full tests + CLI smoke and x86_64 cross-build
  architecture asserted, with published x86_64 runtime on Intel NOT MEASURED and
  `docs/macos-verification.md`, matching `docs/support-matrix.md:25`.
- `docs/supply-chain-hardening.md:219-227` validation section is dated 2026-12-17, lists `ci.yml`
  jobs `rust`, `macos-smoke`, `schemas-and-secrets` plus `dogfood.yml`/`release.yml`/`secret-scan.yml`,
  and records all 16 `uses:` entries pinned; it honestly notes the earlier 2026-12-16 `actionlint`
  run and recommends a re-run after workflow edits. Independent in-memory pin scan of the committed
  `6ef4f56` workflow blobs found 16 `uses:` entries (6 in `ci.yml`, 5 in `release.yml`, 4 in
  `dogfood.yml`, 1 in `secret-scan.yml`), all `owner/repo@<40-hex-sha> # <tag>`, 0 unpinned.
- `docs/support-matrix.md:68` now says `(16 uses)`, matching the pin scan.
- `docs/installation.md:265` troubleshooting row now includes the historical Mach-O architecture
  caveat and Intel runtime caveat; intro `:25-31` already has the same caveat.
- `docs/sdk-verifiers.md:270` records `generated_utc` `2026-12-17T06:18:41Z`, matching committed
  `benchmarks/raw/sdk-verifiers/summary.json` and `summary.txt` (overall `PASS`, JS 18 passed/0
  failed, .NET demo 6/0, .NET self-test 22/0, Java 20/0, Python 17/0, cross-check 3/3); committed
  logs match `docs/support-matrix.md:31-33` counts.
- `docs/index.md:144` links round 40, `docs/testing.md:298` names round 40 as latest, and
  `docs/roadmap.md:66` updates the count to forty rounds. No stale `14 uses`, `macOS experimental`,
  or `06:04:07Z` remained outside the historical journal entry.
- **Verdict on R40-2:** remediated; only the minor Syft wording drift in R41-2 remains.

## Verified-good controls

- **Syft strict validation core:** `parse_syft_sbom` (`crates/nrea-scan/src/external.rs:363-404`)
  strips a leading BOM/whitespace (`:364`), parses with `parse_unique_json` (`:365`) which rejects
  duplicate object keys at any nesting level (`crates/nrea-core/src/json.rs:107-117`) and rejects
  trailing input (`:16-20`), requires an object root (`:366-368`), requires `bomFormat ==
  "CycloneDX"` (`:369-375`), validates `specVersion` to <=16 ASCII alphanumeric/dot chars
  (`:376-384`, see R41-1), requires `components` to be absent or an array of JSON objects
  (`:385-399`), and rejects arrays larger than 20,000 entries (`:27`, `:392-396`).
- **Bounded output and error handling:** `run_with_timeout` caps each child stream at 4 MiB
  (`crates/nrea-scan/src/tools.rs:15`, `:64-77`) and uses lossy UTF-8 (`:175-176`), bounding
  `parse_syft_sbom` input size; `run_syft` (`external.rs:406-447`) canonicalizes the root before
  passing it as a positional argument, treats exit 0 + invalid JSON as `unknown` with a generic
  message (`:429-432`) that does not include parse errors or SBOM content, and treats non-zero
  exit/timeout/spawn failure as `unknown` (`:434-446`). Capability detail includes only version
  (sanitized), captured byte count, component count and constrained spec token; no SBOM body or
  absolute path is embedded.
- **End-to-end fake-syft probe (existing `target/release/nrea.exe`, temp dirs cleaned):** valid
  CycloneDX (2 components, spec 1.5), zero components (spec 1.6), BOM-prefixed valid JSON, and
  exactly 20,000 components returned `supported` with expected counts/spec; duplicate key,
  `bomFormat: SPDX`, `components: {}`, `components: [1]`, `specVersion: "1.5/evil"`, trailing
  garbage, and 20,001 components all returned `unknown` with `result is UNKNOWN, not clean.`;
  `specVersion: "..."` returned `supported` (R41-1 evidence). The reviewer did not rebuild the
  binary; it reports `nrea 0.8.0` and contains the new capability string.
- **Unit test:** `parse_syft_sbom_validates_cyclonedx_and_bounds_components`
  (`external.rs:831-862`) covers valid/zero components, duplicate root key, SPDX, components
  object, non-object component, invalid spec token and 20,001-component rejection; core JSON tests
  cover nested duplicate keys and trailing input.
- **Docs updated accurately for the main pages:** `docs/external-tools.md:9-23,71-88` documents the
  4 MiB capture cap, captured-size caveat, strict validation, 20,000 cap, non-embedded SBOM and
  UNKNOWN behavior; `docs/support-matrix.md:57` and `docs/roadmap.md:101-103` match the
  implementation; `CHANGELOG.md:10-15`, `STATUS.md:131-133`, `TASKS.md:106-107`,
  `docs/nexus-build-log.md:314-321` and `docs/NEXUS-LOG.md:56` record cycle 43.
- **Evidence consistency:** committed `docs/evidence/sessions.json` has 143 rows, all models
  `nexus-fireworks/auto`, sums 40,443,273 input / 9,506,803 output, matching
  `docs/evidence/SESSIONS.md:3-8`, `docs/SUBMISSION.md:16-19,225-235,251-254,425-429,483-486`,
  `docs/SUBMISSION-CHECKLIST.md:42-49,160-169,183-186`, `docs/leaderboard.md:255` and
  `autopilot/journal/core.md:572-583` (generated 2026-12-17 06:21 UTC). `docs/evidence/COMMITS.md:3`
  records `164 of 169 commits` at generation point (HEAD `a4ce7db` has 169 commits / 164 with a
  `Coding-Agent:` trailer); snapshot `6ef4f56` has 171 commits / 166 trailers, consistent +2/+2 for
  `5ab5f02` and merge `6ef4f56`.
- **Docs/secret hygiene:** `python scripts/check-docs-links.py` -> `files=117 local_links=444
  anchors=23 broken=0` (exit 0), matching `TASKS.md:38,58` and `docs/NEXUS-LOG.md:56`;
  `python scripts/validate-schemas.py` -> `checked=112 failed=0`; `python tools/secret_scan.py
  --all` -> `secret scan ok (--all)`; `git diff --check f197da8 6ef4f56` exit 0;
  `git diff --shortstat f197da8 6ef4f56` -> `30 files changed, 568 insertions(+), 90 deletions(-)`.
  Added-line hygiene over all 568 added lines: 0 email addresses, 0 personal/user-home paths, 0
  key-like patterns; the only 40+ hex matches are documented run commit hashes
  `149b41c3c3345896dc2d3c9dfdfbf9e50517abc0` and `3307e4c593d93bff5c20431b0004573d727ad4f4`.

## Residual risks

- **R41-1 validation looseness:** `specVersion` accepts non-version tokens (bounded charset/length);
  no report injection or false findings, but malformed SBOMs can be labeled validated.
- **Top-level component cap scope:** the 20,000 cap and reported count apply to the top-level
  `components` array only; nested `components` inside components (and other CycloneDX sections) are
  parsed by `parse_unique_json` but not counted/capped. Memory remains bounded by the 4 MiB stdout
  capture cap (`tools.rs:15`), so this is a counting/validation precision residual, not an
  unbounded resource risk.
- **Large SBOM availability:** syft output larger than the 4 MiB capture cap is truncated before
  parsing and therefore reported `unknown` even if the underlying SBOM would have been valid; this
  is fail-closed (not clean), documented at `docs/external-tools.md:21-23`.
- **Live Syft not executed:** `syft` is not installed on this host; validation was probed with a
  fake `syft.cmd` wrapper around the existing release binary, not a real Syft run. Real Syft
  output/flag compatibility remains NOT MEASURED.
- **Workflow lint:** `docs/supply-chain-hardening.md:224-225` notes `actionlint` was last run
  2026-12-16 before cycle-42 workflow edits and recommends a re-run; pin/YAML checks passed in this
  review, but `actionlint` itself was not available/run.
- **Offline/previous residuals:** published v0.8.0 macOS Mach-O architecture not inspected offline,
  release workflow not rerun on a new tag, unasserted canonicality of `${{ runner.temp }}`, runtime
  `rustup target add` download, and earlier residual lists in
  `docs/security-review-round27.md` through `docs/security-review-round40.md` remain applicable and
  were not re-audited in depth here.
- **Test-breadth residuals:** cargo fmt/clippy/test/build, full `scripts/verify-all.*`, JS/.NET SDK
  suites (committed logs inspected; Python/Java rerun this round), full
  `scripts/verifier-sdk-tests.ps1` (writes evidence), Unity/MSVC e2e, Docker/GitHub Actions live
  verification, live gitleaks and paid LLM harnesses were not run per instruction.

## Checks and test results

Environment: Windows host, Python 3.12.10, Node v24.14.1, OpenJDK/javac 21.0.10, existing release
binary `target/release/nrea.exe` (version `0.8.0`, not rebuilt by this reviewer). Temp probes were
directed to temporary directories under the approved temp location and removed after review
(0 leftovers). No cargo commands were run, no temp repository copy was made, no full `verify-all`
was run, no web tools/paid calls were used, and no commit/push occurred. All committed-blob
inspections used `git show 6ef4f56:<path>`/in-memory Python reads; working-tree probes occurred
while the reviewed source/docs/workflows matched `6ef4f56`.

- Committed-blob inspection (`git show`/`git grep`/in-memory Python) of `6ef4f56`:
  `crates/nrea-scan/src/external.rs`, `crates/nrea-scan/src/tools.rs`,
  `crates/nrea-core/src/json.rs`, `integrations/java/NreaVerifierSelfTest.java`,
  `integrations/java/NreaManifestVerifier.java`,
  `integrations/python-verifier/test_verify_manifest.py`,
  `integrations/python-verifier/verify_manifest.py`,
  `integrations/javascript/verify-manifest.mjs`, `integrations/dotnet/NreaVerifier.cs`,
  `scripts/verifier-sdk-tests.ps1`, `RELEASE-GATES.md`, `CHANGELOG.md`, `STATUS.md`, `TASKS.md`,
  `README.md`, `docs/external-tools.md`, `docs/support-matrix.md`, `docs/supply-chain-hardening.md`,
  `docs/installation.md`, `docs/roadmap.md`, `docs/index.md`, `docs/testing.md`,
  `docs/release-candidate.md`, `docs/sdk-verifiers.md`, `docs/architecture.md`,
  `docs/protection-audit.md`, `docs/security-review-round40.md`, `docs/evidence/*`,
  `benchmarks/raw/sdk-verifiers/*`, `.github/workflows/{ci,release,dogfood,secret-scan}.yml`,
  `docs/NEXUS-LOG.md`, `docs/nexus-build-log.md`, `autopilot/journal/core.md`,
  `docs/SUBMISSION.md`, `docs/SUBMISSION-CHECKLIST.md`, `docs/leaderboard.md`.
- End-to-end fake-syft probe (12 payload cases, temp removed): valid/zero/BOM/20,000-component
  payloads -> `supported` with expected detail; duplicate key/SPDX/components object/components
  non-object/invalid spec slash/trailing garbage/20,001 components -> `unknown`; `specVersion:"..."`
  -> `supported` (R41-1).
- Python C1 probe (committed blob, in memory): fixed predicate `False` for C1/NUL, `True` for
  NBSP; consistent C1 manifest rejected with `unsafe or invalid path`; simulated old ASCII-only
  predicate accepted the same manifest with no path issue (test discrimination proven).
- Python unittest suite (committed-matching files, temp env): 17 tests, `OK`, exit 0, temp cleaned.
- Java self-test (committed `6ef4f56` blobs compiled in temp): 20 passed, 0 failed, exit 0; mutated
  temp-only old-predicate probe with direct predicate assertion removed failed at
  `unsafe path should fail manifest: a\u0085b.txt`, exit 1; temps cleaned.
- Snapshot checks: `check-docs-links.py` -> `files=117 local_links=444 anchors=23 broken=0`, exit
  0; `validate-schemas.py` -> `checked=112 failed=0`, exit 0; `secret_scan.py --all` -> `secret
  scan ok (--all)`, exit 0; `git diff --check f197da8 6ef4f56` exit 0; `git diff --shortstat
  f197da8 6ef4f56` -> 30 files changed, 568 insertions(+), 90 deletions(-); 568 added-line hygiene
  -> 0 emails/personal paths/key-like patterns (only documented commit hashes as long hex); 39
  committed security-review documents at `6ef4f56` (rounds 2-40).
- Workflow/evidence checks: Python in-memory pin scan of four committed workflows -> 16 `uses:`
  entries, all `owner/repo@<40-hex-sha> # <tag>`, 0 unpinned; `sessions.json` 143 rows, models
  `{'nexus-fireworks/auto'}`, sums 40,443,273 in / 9,506,803 out matching docs; `COMMITS.md:3`
  164/169 at `a4ce7db` (169 commits / 164 trailers), `6ef4f56` 171 commits / 166 trailers;
  `summary.json`/`summary.txt` `generated_utc` `2026-12-17T06:18:41Z`, overall `PASS`, suite counts
  match `docs/support-matrix.md:31-33` and `docs/sdk-verifiers.md:270`.
- Not run: `cargo fmt/clippy/test/build` (instruction: no cargo against shared target); full
  `scripts/verify-all.ps1` / `scripts/verify-all.sh`; JS/.NET SDK suites; full
  `scripts/verifier-sdk-tests.ps1` (writes evidence under `benchmarks/raw/sdk-verifiers/`);
  Unity/MSVC e2e scripts; Docker/GitHub Actions/live release verification (no web tools); gitleaks
  live execution; real Syft execution (not installed); paid LLM harness; cycle-44 working-tree
  changes.

## Overall verdict

At merged snapshot `6ef4f56`, **R40-1 and R40-2 are remediated**: Java and Python C1 unsafe-path
tests now keep counts/totals consistent, assert the path-specific `manifest_invalid` detail and
directly check the C1 predicate, and mutation probes confirm they fail if C1 rejection regresses;
`RELEASE-GATES.md` G24, `docs/supply-chain-hardening.md` validation inventory (16 pinned uses,
`macos-smoke`), `docs/support-matrix.md` 16 uses and `docs/installation.md` Mach-O caveat match the
committed workflows and measured state; SDK evidence timestamp/counts and docs index/testing/roadmap
round-40 updates are consistent. Cycle 43's Syft CycloneDX validation rejects duplicate keys, wrong
`bomFormat`, malformed `components`, trailing input and >20,000 top-level components, reports
invalid output as `unknown` (not clean), and bounds parsing with the 4 MiB output capture;
BOM-prefixed valid input and the exact 20,000 boundary work as documented. **No High or Medium new
security defect was identified.** Two Low findings are reported: **R41-1** (`specVersion`
validation accepts arbitrary short alphanumeric/dot tokens such as `"..."` and the unit test omits
several malformed-input cases) and **R41-2** (residual Syft summary wording in README/roadmap/
architecture/protection-audit docs). Residual limitations (top-level-only component cap, >4 MiB
SBOMs reported unknown, real Syft not installed, cargo/verify-all/JS/.NET not rerun, actionlint not
rerun) are documented above. No commit, push, merge or source edit was performed by this reviewer;
the only file written is `docs/security-review-round41.md`.

## Post-review remediation (cycle 44 development branch)

- **R41-1 fixed:** `specVersion` must now be a dotted numeric version (2-3 numeric components,
  1-3 digits each); non-version tokens such as `"..."`, `"zzz"`, `"1."`, `"1"`, `"1.5.0.0"` and
  overlong components are rejected. Unit tests add non-object root, missing `bomFormat`, missing
  `specVersion`, BOM/trailing input, nested duplicate key and valid dotted versions.
- **R41-2 fixed:** README, roadmap, architecture and protection-audit summaries now describe Syft
  strict CycloneDX validation + bounded component-count/spec summary in capability detail, SBOM not
  embedded, invalid output => UNKNOWN; external-tools doc states dotted numeric specVersion.
- **Cycle 44 addition:** asset manifest verification now requires canonical relative asset paths
  and rejects non-canonical/alias duplicate asset paths as `manifest_invalid`; unit tests added.
