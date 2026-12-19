# Security review round 39 - cycle-40 and cycle-41 additions and R38 remediation

Date: 2026-12-17 (UTC)
Reviewer: independent read-only subagent review of merged snapshot `66c1137` (main, merge
`merge: refresh cycle 41 evidence and submission counts`), branch context
`feat/protection-cycle42`; no commit/push/merge performed
State reviewed: commit `66c1137` (tree includes cycle-40 canonical/unsafe manifest path validation,
cycle-40 test-precision closures, cycle-41 `macos-smoke` CI job and `docs/macos-verification.md`,
support-matrix/roadmap/release-candidate/testing updates, round-38 remediation wording, and
refreshed docs/evidence)
Status: review only; no source/test/evidence/doc edits other than this document. The only file
written by the reviewer is `docs/security-review-round39.md`.

Working-tree note: while this review ran, another session merged cycle-42 commit `03e0150`
(`merge: run full cargo test suite on macOS with canonical TMPDIR`), which changes
`.github/workflows/ci.yml`, and the working tree switched to `main` at `03e0150`. That cycle-42
change was not reviewed. All findings, line numbers and quotes below were verified against
committed `66c1137` blobs via `git show`/`git grep` and in-memory Python reads; no repository
snapshot was copied. Read-only probes used temporary directories under the approved temp location
and the existing release binary `target/release/nrea.exe` (version `0.8.0`; not rebuilt by this
reviewer; observed mtime 2026-12-17 05:45:46 UTC, before the cycle-40 commit `ba993af` at 05:46:40
UTC; probes matched cycle-40 source behavior) and Python 3.12.10. All temp probes, generated keys
and outputs were removed after use (0 leftovers). No cargo commands, no full `verify-all`, no web
tools, no paid calls and no commit/push were used.

## Scope

1. Cycle 40 manifest path validation: `crates/nrea-integrity/src/manifest.rs` (`manifest_semantic_issues`
   calls `validate_rel` and compares each path with `normalize_rel`), `crates/nrea-core/src/fsutil.rs`
   (`validate_rel`/`validate_rel_component`/`normalize_rel`), `crates/nrea-protect/src/pipeline.rs`
   (protect-side path validation and manifest build), and integration tests in
   `crates/nrea-cli/tests/provenance.rs` (single `./`, `//`, trailing slash, backslash aliases,
   unsafe `../` path, duplicate aliases, Linux portability fix `7427fde`).
2. Cycle 40 test-precision closures: `crates/nrea-cli/tests/integration.rs` BOM+malformed source-map
   assertions, `crates/nrea-scan/src/scan.rs` source-map evidence/severity, `crates/nrea-scan/src/external.rs`
   gitleaks duplicate-key error detail, `crates/nrea-scan/src/godot.rs` PCK map severity/evidence.
3. Cycle 40 remediation of round-38 findings R38-1 (docs classification precision) and R38-2
   (single-alias manifest paths): `docs/cli-reference.md`, `docs/sdk-verifiers.md`,
   `docs/security-review-round37.md`, `docs/security-review-round38.md` remediation section, SDK
   `isSafeManifestPath` implementations.
4. Cycle 41 additions: `.github/workflows/ci.yml` `macos-smoke` job, `docs/macos-verification.md`,
   `docs/support-matrix.md`, `docs/roadmap.md`, `docs/release-candidate.md`, `docs/testing.md`,
   `.github/workflows/release.yml` interaction, supply-chain hardening inventory.
5. Docs/evidence and changed-file hygiene in `53fbf18..66c1137` (28 files, 775 added lines) and
   `73ba08f..66c1137` (cycle 41 only: 20 files, 168 added lines).

## New findings

| # | Severity | File:line | Issue | Impact / evidence | Fix |
|---|---|---|---|---|---|
| R39-1 | **Medium** (release artifact architecture/labeling inconsistency; no cryptographic or verification bypass; live Mach-O architecture not independently confirmed offline) | `.github/workflows/ci.yml:42-43` (`macos-smoke` uses `runs-on: macos-latest`); `docs/macos-verification.md:9-12,32,46-48` (measured `macos-latest` runner is `macos-26-arm64`, `macos/aarch64`; says published `x86_64` release binary is a distinct artifact and CI smoke builds arm64 from source); `.github/workflows/release.yml:45-46` (`os: macos-latest`, `artifact: nrea-macos-x86_64`), `:53-61` (no architecture assertion before packaging), `:68-73` (uploads artifact); `docs/support-matrix.md:25`, `docs/release-candidate.md:147-150,171-172`, `docs/roadmap.md:61-63,91-93`, `docs/installation.md:17,25-28,85-86`, `scripts/install.sh:119-131`, `docs/release-verification.md:85,96` | Cycle 41 records that `macos-smoke` (`runs-on: macos-latest`) ran on `macos-26-arm64`/`macos/aarch64`, yet the release workflow builds its `nrea-macos-x86_64` asset on the same moving `macos-latest` label and never checks `uname -m`/Mach-O architecture. Docs and install scripts treat the published asset as x86_64 and reject arm64 hosts; `docs/release-verification.md:85` only checksum-verifies the macOS binary (not executed). If `macos-latest` resolves to arm64 as documented, future releases (and possibly v0.8.0) publish an arm64 binary named `nrea-macos-x86_64`, which Intel Macs cannot execute and arm64 users are told is unsupported; if the label instead resolves to x86_64, the cycle-41 arm64 claim is inaccurate. The committed snapshot cannot guarantee the artifact matches its x86_64 name, and docs claim a separate "published x86_64 binary" that the same runner label builds. Offline review could not inspect the published Mach-O header (no web tools). | Pin the release macOS runner explicitly (for example a documented x86_64 runner) or explicitly build/name arm64 assets and update installers/docs accordingly; add an architecture assertion in release packaging (`uname -m` and/or `file`/`lipo -info` must match the artifact name) and record it in release verification. Align `docs/macos-verification.md`/support-matrix/roadmap/release-candidate wording with the actual published asset architecture. |
| R39-2 | **Low** (SDK verifier path-validation parity gap for C1 control characters; no Rust verification bypass) | `crates/nrea-core/src/fsutil.rs:337` (`name.chars().any(|c| c == '\0' || c.is_control())`; Rust `char::is_control` covers C0 U+0000-U+001F, DEL U+007F and C1 U+0080-U+009F); `crates/nrea-integrity/src/manifest.rs:64-66` (uses `validate_rel` -> `manifest_invalid` unsafe path); `integrations/javascript/verify-manifest.mjs:368-371`, `integrations/python-verifier/verify_manifest.py:178-179`, `integrations/java/NreaManifestVerifier.java:499-503`, `integrations/dotnet/NreaVerifier.cs:1233-1236` (all reject only `code < 0x20` or `0x7f`); `docs/sdk-verifiers.md:100-102` ("Unsafe or non-canonical manifest paths are likewise rejected (`manifest_invalid` in `verify` and the SDKs; pre-sign error in `attest`)") | Cycle 40 added shared unsafe/canonical path validation and documented parity with the SDKs, but the four SDK path predicates accept C1 control characters (for example U+0085) that Rust rejects. Probe (temp removed): manifest path `bin/app<U+0085>.dat` -> `verify` exit `1` with `[manifest_invalid] ... control character in path`; `attest` exit `2`, no provenance file; Python `is_safe_manifest_path("bin/app\u0085.dat")` returned `True`; JS/Java/.NET use the same ASCII-only range check. `nrea protect` also rejects a real file named `a<U+0085>b.txt` (exit `2`, output cleaned up), so normal Rust-produced manifests are unaffected. An external signer with a valid key could craft a manifest that SDKs accept while `nrea verify` rejects; Rust remains fail-closed and the gap is parity/documentation precision. | Extend SDK path checks to reject Unicode control category Cc (U+0080-U+009F) or match Rust's `is_control()` semantics, add a test case to each SDK suite, or narrow the `docs/sdk-verifiers.md` parity sentence to state the exact ASCII control range enforced by SDKs. |
| R39-3 | **Low** (documentation consistency after cycle 41; no runtime security impact) | `docs/FAQ.md:65-68,266,358` ("macOS workflows are experimental and not runtime-verified", "Experimental: macOS workflows", "macOS runtime is not verified"); `docs/installation.md:25-28,262` ("have not been verified on macOS", "macOS support is experimental and not verified on macOS"); `docs/leaderboard.md:239` ("macOS runtime NOT MEASURED ... not runtime-verified on macOS"); `docs/SUBMISSION-CHECKLIST.md:187-189` ("macOS binary published but not runtime-verified"); `docs/SUBMISSION.md:362-364,456-457`; `docs/benchmark-results.md:554`; `docs/launch-drafts.md:56-57`; `docs/demo-video-script.md:45-46`; `docs/competitor-comparison.md:125,235,328`; `docs/supply-chain-hardening.md:5-6,51-60,74-82` (pin-usage and permissions tables list only `ci.yml` `rust` and `schemas-and-secrets`, omitting the new `macos-smoke` job); `docs/roadmap.md:5` (still "Last updated 2026-12-16 UTC" after 2026-12-17 cycle-41 edits) | Cycle 41 updated support-matrix, roadmap, release-candidate, testing and index, but many other tracked docs still say macOS runtime is not verified or macOS workflows are experimental, and the supply-chain-hardening job inventory was not extended for `macos-smoke`. `macos-smoke` itself reuses SHA-pinned actions (`actions/checkout@11d5960...`, `dtolnay/rust-toolchain@e3de266...`) with `persist-credentials: false` and inherits top-level `contents: read`, so there is no new workflow pinning/permission violation; the issue is stale/contradictory documentation (for example support-matrix says "Supported (arm64 CLI smoke)" while FAQ/installation say "not runtime-verified"/"experimental"). | Update remaining macOS status statements to the precise state (arm64 CLI smoke MEASURED in CI; published artifact architecture and full macOS cargo test suite NOT MEASURED - see R39-1), add `macos-smoke` rows to `docs/supply-chain-hardening.md` pin/permissions tables, and refresh the roadmap date. |

No High new security defect was identified in the reviewed cycle-40/cycle-41 additions. One
Medium finding is reported: R39-1 (macOS release artifact architecture/labeling inconsistency with
the cycle-41 measured `macos-latest` arm64 runner). Two Low findings are reported: R39-2 (SDK C1
control-character path parity gap) and R39-3 (stale macOS status docs and supply-chain job
inventory).

## R38-1 and R38-2 remediation verification

### R38-2 (single-alias manifest paths) - remediated

- **Shared validator:** `crates/nrea-integrity/src/manifest.rs:63-77` now calls
  `validate_rel(&rec.path)` and pushes `manifest contains unsafe path ...`, then compares
  `rec.path` with `normalize_rel(std::path::Path::new(&rec.path))` and pushes
  `manifest path ... is not canonical (expected ...)` when they differ, before normalized
  duplicate detection (`:74-83`). Both `verify_directory` (`:406-412`, all semantic issues emitted
  as `manifest_invalid`, `manifest_ok` false at `:477`, final `ok` requires no `manifest_invalid`
  at `:571-578`) and `create_statement` (`crates/nrea-integrity/src/provenance.rs:175-183`, error
  before signing) use the same function.
- **Integration tests:** `crates/nrea-cli/tests/provenance.rs:666-766` adds duplicate `//` alias
  (`:666-701`), unsafe `../escape.txt` (`:703-725`), and the four single-alias cases
  `bin/./app.dat`, `bin//app.dat`, `bin/app.dat/`, `bin\app.dat` (`:727-766`), asserting `verify`
  exit `1` with `manifest_invalid` plus `canonical` or `unsafe path`, `attest` exit `2` with
  `not canonical` or `unsafe path`, and no `nrea-provenance.json`. Commit `7427fde` made the
  backslash case portable on Linux: `validate_rel_component` rejects backslashes on every platform
  (`crates/nrea-core/src/fsutil.rs:340-347`), so Linux reports `unsafe path` while Windows reports
  `not canonical`; the test accepts either fail-closed reason while still requiring exit codes and
  no provenance file. Fixture `make_fixture` includes `bin/app.dat` (`provenance.rs:64-70`), so the
  alias replacement targets a real manifest entry.
- **Release-binary probes (temp removed):** consistent `file_count`/`total_bytes`, replacing
  `bin/app.dat` with each of the four single aliases gave `verify` exit `1` with
  `[manifest_invalid] ... not canonical (expected 'bin/app.dat')` and `attest` exit `2` with
  `nrea: error: manifest path ... is not canonical` and no provenance file. `../escape.txt` gave
  `verify` exit `1` with `manifest_invalid`/`unsafe path` and `attest` exit `2` with no provenance.
  Adding duplicate `./bin/app.dat` with updated `file_count`/`total_bytes` gave `verify` exit `1`
  with `unsafe path`, `not canonical` and `manifest lists duplicate file path(s): bin/app.dat`, and
  `attest` exit `2` with no provenance. No signature or verification bypass found.
- **Verdict on R38-2:** remediated in substance; runtime probes and tests match the documented
  fail-closed behavior.

### R38-1 (documentation classification precision) - remediated

- `docs/cli-reference.md:249-255` now states that `verify` reports violations as
  `manifest_invalid` issues while `attest` exits `2` with an error before signing and writes no
  provenance file; it also documents safe canonical relative paths (no interior `.`/empty segments,
  trailing slash or backslash aliases) and duplicate paths.
- `docs/sdk-verifiers.md:96-102` now separates `nrea verify`/SDK `manifest_invalid` classification
  from `nrea attest` pre-sign error and states unsafe/non-canonical path rejection (see R39-2 for
  the C1 control-character parity caveat).
- `docs/security-review-round37.md:329-333` no longer claims `attest` emits `manifest_invalid`.
- **Probe confirmation:** with cycle-40 `validate_rel` in the shared validator, `verify` now reports
  `../escape.txt` as `manifest_invalid` (not only `missing`/`unexpected`), and `attest` exits `2`
  with a plain `nrea: error: ...` message and no provenance file. Runtime behavior is fail-closed.
- **Verdict on R38-1:** remediated; only the R39-2 SDK parity nuance remains.

## Cycle-40 test-precision closures verification

- **BOM+malformed source map:** `crates/nrea-cli/tests/integration.rs:1042-1050` asserts
  `bommalformed.js.map` severity `medium` and evidence containing
  `malformed, truncated or invalid encoding`. Source behavior matches:
  `crates/nrea-scan/src/scan.rs:387-404` treats an unparseable JSON-like `.map` as a fail-closed
  source-map candidate with `Severity::Medium` (`:399`) and the asserted evidence text (`:393`);
  duplicate-key maps retain `Severity::High` with duplicate-key evidence (`:362-364,373-377`).
- **Gitleaks strict JSON error detail:** `crates/nrea-scan/src/external.rs:434-435` preserves the
  strict parser error (`format!("invalid gitleaks JSON report: {e}")`); unit tests
  `:753-775` assert `duplicate JSON object key` for both `parse_gitleaks_findings` and
  `read_gitleaks_report`. The gitleaks report is written to a private NREA-created temp directory
  (`:105-136,229-263`), removed after reading, and values are redacted/limited to RuleID/File/
  StartLine/redacted Description (`:429-467`); the preserved detail is limited to parser errors
  (duplicate key name or syntax location) and the serde type error remains generic. No sensitive
  value leak or new injection path found.
- **Godot PCK map findings:** `crates/nrea-scan/src/godot.rs:679-694` asserts each expected PCK
  `.map` finding has rule `NREA-PCK-002`, `Severity::Medium`, and evidence containing
  `Debug symbol or source map entry`. Source matches: `RULE_DEBUG_SYMBOL` is
  `NREA-PCK-002`/`Severity::Medium` (`:174-180`), `entry_finding` uses `rule.severity` (`:190-203`),
  and the evidence string is emitted at `:563-570`; XML `settings.map` remains excluded (`:695-698`).

## Cycle-41 macOS smoke and docs/evidence verification

- **Workflow security review (verified good, apart from R39-1 architecture issue):**
  `.github/workflows/ci.yml:42-65` `macos-smoke` uses top-level `permissions: contents: read`
  (`:5-6`), SHA-pinned `actions/checkout@11d5960a326750d5838078e36cf38b85af677262` with
  `persist-credentials: false` and `dtolnay/rust-toolchain@e3de266d830a87de7ef0d2a8fd0427848d6e58f1`
  (the same pins used by existing jobs), no repository secrets, no untrusted event-field
  interpolation, and a static shell script. The smoke test creates a canonical temp directory via
  Python `os.path.realpath(tempfile.mkdtemp(...))`, installs `trap 'rm -rf "$tmp"' EXIT`, handles
  the expected scan exit `1` with `set +e`/`test "$scan_status" -eq 1`, asserts JSON schema `1.0`
  and non-empty findings, then runs keygen/protect/signed verify. Temp key material is removed by
  the trap. `docs/testing.md:275` maps the job correctly.
- **Measured-doc consistency (local fixture probe):** running the existing release binary on
  Windows matched the cycle-41 observed fixture numbers in `docs/macos-verification.md:35-40`:
  `scan fixtures/generic-release` -> 11 files (2,605 bytes), 7 findings (3 high, 3 medium, 1 low),
  exit `1`; `protect fixtures/javascript-demo` -> copied 3 files (1,234 bytes), removed 3,
  archived 1, findings `5 -> 0`, signed manifest; signed `verify` -> `OK (expected 3, verified 3,
  missing 0, modified 0, unexpected 0, signature: valid)` with provenance-absent note. The macOS
  run itself (run `49986917131`, job `154081060482`, commit `3307e4c`) and `doctor` tool versions
  are documented CI claims and were not independently re-verified offline.
- **Support-matrix/roadmap/release-candidate/testing/index updates:** `docs/support-matrix.md:13`
  provenance `(7 tests)` matches the 7 `#[test]` functions in `crates/nrea-cli/tests/provenance.rs`;
  `:25` macOS row records the arm64 smoke run and limitations; `:32-33` Java 20 tests / Python 17
  tests / JS 18 passed 1 skipped / .NET 23 checks (22 passed, 1 skipped) match committed logs under
  `benchmarks/raw/sdk-verifiers/` (`java.log` SUMMARY 20/0, `python.log` Ran 17 OK,
  `javascript.log` tests 19 pass 18 fail 0 skipped 1, `dotnet-selftest.log` 22 passed/1 skipped,
  `dotnet.log` 6 PASS lines). `docs/roadmap.md:61-63,66,91-93` records partial macOS validation and
  thirty-eight review rounds (matches 38 committed review documents at `66c1137`:
  `docs/security-review.md` plus rounds 2-38); `docs/release-candidate.md:147-150,171-172` records
  the arm64/x86_64 distinction (see R39-1); `docs/testing.md:275,298` names the macos-smoke mapping
  and round 38 latest; `docs/index.md:142-143` links round 38 and `macos-verification.md`.
- **Evidence counts:** `docs/evidence/sessions.json` has 141 rows, all models
  `nexus-fireworks/auto`, sums 39,966,058 input / 9,357,729 output, matching
  `docs/evidence/SESSIONS.md:3-7`, `docs/SUBMISSION.md:16-18,225-235,251-253,422-426,479-481`,
  `docs/SUBMISSION-CHECKLIST.md:44-49,161-169,183-186`, `docs/leaderboard.md:255` and
  `autopilot/journal/core.md` (generated 2026-12-17 05:53 UTC). `docs/evidence/COMMITS.md:3`
  states 152 of 157 commits with a `Coding-Agent:` trailer at generation point: verified
  `816484b` has 157 commits / 152 trailers; snapshot `66c1137` has 159 commits / 154 trailers
  (consistent +2/+2 for `491e1d6` and merge `66c1137`).
- **Snapshot checks:** `python scripts/check-docs-links.py` at the snapshot docs (working tree
  `03e0150` has identical docs and no round-39 file yet) -> `files=115 local_links=441 anchors=23
  broken=0`, matching `TASKS.md:38,58` and `docs/NEXUS-LOG.md:52-54`; `python
  scripts/validate-schemas.py` -> `checked=112 failed=0`; `python tools/secret_scan.py --all` ->
  `secret scan ok (--all)`; `git diff --check 53fbf18 66c1137` exit `0`; `git diff --shortstat
  53fbf18 66c1137` -> `28 files changed, 775 insertions(+), 56 deletions(-)` (cycle 41 only
  `73ba08f..66c1137`: `20 files changed, 168 insertions(+), 39 deletions(-)`).
- **Added-line hygiene:** over all 775 added lines in `53fbf18..66c1137` (and 168 in
  `73ba08f..66c1137`): 0 email addresses, 0 personal/user-home paths, 0 key-like patterns; the only
  40+ hex matches are the two pinned GitHub Action SHAs and the documented run commit
  `3307e4c593d93bff5c20431b0004573d727ad4f4`. No secrets were staged or committed by this reviewer.

## Area assessment and verified-good controls

- **Shared manifest validator and fail-closed verify/attest (verified good):**
  `manifest_semantic_issues` (`crates/nrea-integrity/src/manifest.rs:25-85`) validates schema,
  algorithm, `file_count`, checked `total_bytes`, unsafe paths, canonical path form and duplicate
  normalized paths in one place; `verify_directory` (`:406-412,477,571-578`) and `create_statement`
  (`crates/nrea-integrity/src/provenance.rs:175-183`) both consume it; `attest` calls
  `create_statement` before signing/writing (`crates/nrea-cli/src/main.rs:852-854`). Release-binary
  probes confirmed valid signed `protect`/`verify` exit `0`, and alias/unsafe/duplicate failures
  reject with no provenance file.
- **Protect-side alignment (verified good):** `nrea-protect` validates each walked relative path
  with `validate_rel` before copying (`crates/nrea-protect/src/pipeline.rs:543`) and builds the
  manifest from the staged output (`:601-631`); `build_manifest`
  (`crates/nrea-integrity/src/manifest.rs:209-247`) sorts paths and uses checked totals. A real
  file with a C1 control character was refused by `protect` (exit `2`, created output removed), so
  the new canonical check does not make protect emit a manifest that verify rejects. `harden`
  builds its manifest from the output tree (`crates/nrea-harden/src/harden.rs:828`) after the same
  shared validation rules apply to `verify`/`attest`.
- **Checked arithmetic and canonicalization (unchanged, verified good):** manifest/asset totals
  use checked `u64` arithmetic and fail closed on overflow; canonicalization errors propagate and
  signature verification is skipped when `manifest_invalid` issues exist.
- **SDK parity (verified good except R39-2 C1 nuance):** all four SDK verifiers reject unsafe
  paths (`\`, `:`, `/` prefix, empty/`.`/`..` segments, trailing dot/space, Windows reserved names,
  ASCII controls) and enforce count/total/overflow validation; committed SDK logs match
  support-matrix counts. Python predicate probe confirmed the C1 gap only.
- **Cycle-41 CI job (verified good except R39-1 runner label):** pinned actions, read-only
  permissions, non-persisted checkout credentials, canonical temp path, cleanup trap, expected
  exit-code handling and signed roundtrip smoke are sound; no secrets or untrusted input in the
  job.

## Residual risks

- **R39-1 follow-up:** live GitHub Actions runner mapping and the published v0.8.0 macOS Mach-O
  architecture were not independently verified offline (no web tools); the release workflow still
  cannot assert artifact architecture. Pin runner/assert architecture and reconcile docs/installers.
- **R39-2 follow-up:** SDKs accept C1 control characters in manifest paths that Rust rejects; Rust
  remains fail-closed, and only externally signed manifests could be accepted by SDKs while
  rejected by `nrea verify`.
- **R39-3 follow-up:** many secondary docs still describe macOS runtime as unverified/experimental
  and `docs/supply-chain-hardening.md` lacks `macos-smoke` rows; `docs/roadmap.md` date is stale.
- **Review-process note:** `docs/index.md`/`docs/testing.md`/`docs/roadmap.md` will need the round
  39 entry/count update in the next docs commit; this reviewer was instructed to write only this
  document and did not edit them. The cycle-42 CI change merged at `03e0150` during review was not
  reviewed.
- **Test-breadth residuals from earlier rounds remain:** .NET demo/self-test, JS/Java/Python SDK
  suites and macOS CI run were not re-executed this round (committed logs and cycle-41 evidence
  inspected); asset parent-junction test still skips if junction creation fails and does not cover
  legacy envelope decrypt/rotate; .NET self-test file-symlink case skipped where Windows denies
  privilege; check-then-open timing residual in `reject_link_components`; opt-in provenance gating
  without `--provenance`; symlinked-ancestor rejection on hosts with symlinked temp paths. Earlier
  residual lists in `docs/security-review-round27.md` through `docs/security-review-round38.md`
  remain applicable and were not re-audited in depth here.
- **Verification limitations:** cargo fmt/clippy/test/build, full `verify-all`, full
  `scripts/verifier-sdk-tests.ps1` matrix (writes evidence under `benchmarks/raw/sdk-verifiers/`),
  .NET/JS/Java SDK execution, Unity/MSVC e2e, Docker/GitHub Actions/live release verification,
  live gitleaks execution and paid LLM harnesses were not run per instruction. The existing release
  binary was not rebuilt by this reviewer; its probes matched cycle-40 source behavior but do not
  replace cargo test/clippy. The default `verify-all` "44 steps: 43 pass, 1 skip" claim was not
  re-run.

## Checks and test results

Environment: Windows host, Python 3.12.10, existing release binary `target/release/nrea.exe`
version `0.8.0` (observed mtime 2026-12-17 05:45:46 UTC, not rebuilt by this reviewer; probes
confirmed cycle-40 behavior). Temp probes were directed to temporary directories under the
approved temp location and removed after review (0 leftovers). No cargo commands were run, no temp
repository copy was made, no full `verify-all` was run, no web tools/paid calls were used, and no
commit/push occurred. The working tree was at `main` `03e0150` (other session's cycle-42 merge)
when this document was written; only `docs/security-review-round39.md` was added.

- Committed-blob inspection (`git show`/`git grep`/in-memory Python) of `66c1137`:
  `crates/nrea-integrity/src/manifest.rs`, `crates/nrea-integrity/src/provenance.rs`,
  `crates/nrea-core/src/fsutil.rs`, `crates/nrea-core/src/json.rs`,
  `crates/nrea-protect/src/pipeline.rs`, `crates/nrea-cli/src/main.rs`,
  `crates/nrea-cli/tests/provenance.rs`, `crates/nrea-cli/tests/integration.rs`,
  `crates/nrea-scan/src/external.rs`, `crates/nrea-scan/src/godot.rs`,
  `crates/nrea-scan/src/scan.rs`, `integrations/javascript/verify-manifest.mjs`,
  `integrations/python-verifier/verify_manifest.py`,
  `integrations/java/NreaManifestVerifier.java`, `integrations/dotnet/NreaVerifier.cs`,
  `.github/workflows/ci.yml`, `.github/workflows/release.yml`,
  `docs/macos-verification.md`, `docs/support-matrix.md`, `docs/roadmap.md`,
  `docs/release-candidate.md`, `docs/testing.md`, `docs/cli-reference.md`,
  `docs/sdk-verifiers.md`, `docs/supply-chain-hardening.md`, `docs/index.md`,
  `docs/security-review-round37.md`, `docs/security-review-round38.md`, `docs/FAQ.md`,
  `docs/installation.md`, `docs/leaderboard.md`, `docs/SUBMISSION.md`,
  `docs/SUBMISSION-CHECKLIST.md`, `docs/benchmark-results.md`, `docs/release-verification.md`,
  `docs/evidence/*`, `scripts/install.sh`, `benchmarks/raw/sdk-verifiers/*`, `TASKS.md`,
  `CHANGELOG.md`, `STATUS.md`, `docs/NEXUS-LOG.md`, `docs/nexus-build-log.md`,
  `autopilot/journal/core.md`.
- Release-binary probes (all temp dirs/keys removed; no key material, secrets or personal paths
  included in this document):
  - Control: `keygen` exit `0`; `protect fixtures/javascript-demo --sign-key` exit `0` (3 files,
    1,234 bytes; findings 5 -> 0); `verify --public-key --require-signature` exit `0` (`expected 3,
    verified 3, signature: valid`).
  - Fixture scan: `scan fixtures/generic-release --json` exit `1`; 11 files (2,605 bytes), 7
    findings (3 high, 3 medium, 1 low).
  - Single aliases with consistent counts/total (`bin/./app.dat`, `bin//app.dat`,
    `bin/app.dat/`, `bin\app.dat`): `verify` exit `1` with `manifest_invalid` + `not canonical`;
    `attest` exit `2` with `not canonical` and no provenance file.
  - Unsafe path `../escape.txt`: `verify` exit `1` with `manifest_invalid`/`unsafe path` (and
    `not canonical`); `attest` exit `2` with `unsafe path`, no provenance.
  - Duplicate `./bin/app.dat` with updated counts/total: `verify` exit `1` with `unsafe path`,
    `not canonical`, `duplicate file path`; `attest` exit `2`, no provenance.
  - C1 control path `bin/app<U+0085>.dat`: `verify` exit `1` with `manifest_invalid` `control
    character in path`; `attest` exit `2`, no provenance; Python `is_safe_manifest_path` returned
    `True`; `protect` on a real file `a<U+0085>b.txt` exit `2` with `control character in path`
    and created output removed.
- Snapshot checks: `python scripts/check-docs-links.py` -> `files=115 local_links=441 anchors=23
  broken=0`, exit `0`; `python scripts/validate-schemas.py` -> `checked=112 failed=0`, exit `0`;
  `python tools/secret_scan.py --all` -> `secret scan ok (--all)`, exit `0`;
  `git diff --check 53fbf18 66c1137` exit `0`; `git diff --shortstat 53fbf18 66c1137` -> `28 files
  changed, 775 insertions(+), 56 deletions(-)`; 38 committed security-review documents at
  `66c1137`; added-line hygiene over 775/168 lines -> 0 emails/personal paths/key-like patterns
  (only pinned Action SHAs and commit hash as long hex).
- Evidence checks: `sessions.json` 141 rows, models `{'nexus-fireworks/auto'}`, sums 39,966,058 in
  / 9,357,729 out, matching `SESSIONS.md:3-7`; `COMMITS.md:3` 152/157 at `816484b` (verified 157
  commits / 152 trailers); `66c1137` has 159 commits / 154 trailers (consistent +2/+2); committed
  SDK logs match support-matrix counts.
- Not run: `cargo fmt/clippy/test/build` (instruction: no cargo against shared target); full
  `scripts/verify-all.ps1` / `scripts/verify-all.sh`; full dotnet/JS/Java/Python SDK suites;
  full `scripts/verifier-sdk-tests.ps1` (writes evidence under `benchmarks/raw/sdk-verifiers/`);
  full Unity/MSVC e2e scripts; Docker/GitHub Actions/live release verification (no web tools);
  gitleaks live execution; paid LLM harness; cycle-42 working-tree/merge changes at `03e0150`.

## Overall verdict

At merged snapshot `66c1137`, **R38-1 and R38-2 are remediated** in substance: single non-canonical
manifest paths (`./`, `//`, trailing slash, Windows backslash), unsafe `../` paths and duplicate
aliases are rejected by both `verify` (`manifest_invalid`) and `attest` (exit `2`, pre-sign error,
no provenance file), with integration tests covering all four single aliases, the unsafe path,
duplicate aliases and the Linux portability fallback; docs now state the `verify` vs `attest`
classification accurately. Cycle-40 test-precision closures (BOM+malformed source-map severity/
evidence, gitleaks duplicate-key error detail, PCK map severity/evidence) match source behavior.
Cycle-41 `macos-smoke` is a sound, pinned, read-only-permission CI smoke job with canonical temp
handling and cleanup, and its fixture numbers match local probe output; evidence counts (141
sessions, 39,966,058 in / 9,357,729 out; COMMITS 152/157 at `816484b`), link check (441 links / 23
anchors / 0 broken; 115 files), schema (112/0), secret scan and changed-file hygiene are accurate/
clean at `66c1137`. **No High new security defect was identified.** Three new findings are
reported: **R39-1 Medium** (macOS `macos-latest` arm64 measurement vs release workflow still
building/naming `nrea-macos-x86_64` on the same label with no architecture assertion; live Mach-O
not independently confirmed offline), **R39-2 Low** (SDK path predicates accept C1 control
characters Rust rejects; no Rust bypass), and **R39-3 Low** (stale macOS status statements across
secondary docs and supply-chain job inventory missing `macos-smoke`). No commit, push, merge or
source edit was performed by this reviewer; the only file written is
`docs/security-review-round39.md`.

## Post-review remediation (cycle 42 development branch)

- **R39-1 fixed:** `.github/workflows/release.yml` now cross-compiles `x86_64-apple-darwin` on the
  macOS runner, asserts `lipo -archs == x86_64` before packaging and after copying the artifact, and
  uses `shasum -a 256` on macOS. The CI `macos-smoke` job runs the same cross-compile/assertion and
  passed (run `49988798017`, `lipo -archs` output `x86_64`). Docs (`macos-verification`,
  support-matrix, roadmap, release-candidate, installation, FAQ, README, submission/leaderboard and
  related pages) now state the exact measured scope; the published v0.8.0 macOS x86_64 asset's
  historical Mach-O architecture remains un-inspected offline and release workflow has not been
  rerun on a new tag (no release published).
- **R39-2 fixed:** JavaScript, .NET, Java and Python manifest path predicates now reject Unicode C1
  control characters U+0080-U+009F in addition to C0/DEL, matching Rust `validate_rel`; each SDK
  suite has a C1-control path test. `scripts/verifier-sdk-tests.ps1` re-ran PASS with refreshed
  evidence (`generated_utc` 2026-12-17T06:04:07Z; JS 18/1 skip, .NET 6 + 22/1 skip, Java 20,
  Python 17, cross-check 3/3).
- **R39-3 fixed:** stale macOS experimental/not-verified statements were updated across README,
  FAQ, installation, leaderboard, SUBMISSION/SUBMISSION-CHECKLIST, benchmark-results,
  launch-drafts, demo-video-script and competitor-comparison; `docs/supply-chain-hardening.md` now
  lists `macos-smoke` pins/permissions and the macOS cross-build; roadmap date refreshed to
  2026-12-17 UTC.
- **Cycle 42 CI addition:** `macos-smoke` now runs full `cargo test --workspace` with canonical
  `TMPDIR` and the x86_64 cross-build assertion in addition to CLI smoke; run `49988798017` passed
  (Tests, Build release, Cross-compile macOS x86_64 release binary, CLI smoke test).
