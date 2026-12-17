# Security review round 37 - cycle-38 additions and R36-1 remediation

Date: 2026-12-17 (UTC)
Reviewer: independent read-only subagent review of merged snapshot `74a53e7` (main, merge
`merge: protection R&D cycle 38 (shared manifest validator, security round 36 fixes)`), branch
`feat/protection-cycle39`; no commit/push/merge performed
State reviewed: commit `74a53e7` (tree includes cycle-38 shared manifest semantic validator
`manifest_semantic_issues` in `crates/nrea-integrity/src/manifest.rs` used by `verify_directory`
and `create_statement`, `file_count`/`total_bytes` checks and the tampered `file_count`
integration test; cycle-38 R36-1 remediation in `crates/nrea-assets/src/lib.rs` and
`crates/nrea-cli/tests/provenance.rs`; docs round-34/35/36 wording, index/testing/roadmap/
changelog/build-log/release-candidate updates, and refreshed evidence/submission counts)
Status: review only; no source/test/evidence/doc edits other than this document. The only file
written by the reviewer is `docs/security-review-round37.md`.

Working-tree note: while this review ran, another session had uncommitted cycle-39 changes in
`crates/nrea-integrity/src/manifest.rs`, `crates/nrea-cli/tests/provenance.rs` and several docs
(reported as normalized manifest path duplicate detection work). Those working-tree changes were
not reviewed. All findings, line numbers and quotes below were verified against committed
`74a53e7` blobs via `git show`/`git grep` and in-memory Python reads; no repository snapshot was
copied. Read-only probes used temporary directories under the approved temp location, the existing
release binary `target/release/nrea.exe` (version `0.8.0`; not rebuilt by this reviewer; observed
mtime 2026-12-17 07:21 local, immediately before the cycle-38 commit at 07:22 local; probes matched
cycle-38 source behavior), Node v24.14.1 and Python 3.12.10. All temp probes, generated keys and
outputs were removed after use (0 leftovers). No cargo commands, no full `verify-all`, no web
tools, no paid calls and no commit/push were used.

## Scope

1. `crates/nrea-integrity/src/manifest.rs`: shared `manifest_semantic_issues` (`:23-67`),
   `verify_directory` integration (`:380-387`, `:452-453`, `:546-553`),
   `crates/nrea-integrity/src/provenance.rs` `create_statement` integration (`:167-187`), and
   `crates/nrea-cli/tests/provenance.rs` tampered `file_count` integration test (`:671-689`).
2. Cycle-38 remediation of round-36 finding R36-1:
   - `crates/nrea-assets/src/lib.rs`: envelope invalid-UTF-8 assertion (`:3699-3701`), extended
     parent-junction test (`:3704-3764`), duplicate asset path test (`:3800-3820`).
   - `crates/nrea-cli/tests/provenance.rs`: repeated no-provenance-file assertions (`:633`,
     `:650`, `:670`).
   - Docs round-34/35/36 wording (`docs/security-review-round34.md:342-343`,
     `docs/security-review-round35.md:363-365`, `docs/security-review-round36.md:294-301`) and
     index/testing/roadmap/changelog/build-log/release-candidate/NEXUS-LOG accuracy.
3. Behavior and documentation parity of the new `verify` count/total checks with the SDK
   verifiers (`integrations/javascript`, `integrations/dotnet`, `integrations/java`,
   `integrations/python-verifier`, `docs/sdk-verifiers.md`).
4. Docs/evidence and changed-file hygiene in `1acdaf2..74a53e7` (23 files, 524 added lines).

## New findings

| # | Severity | File:line | Issue | Impact / evidence | Fix |
|---|---|---|---|---|---|
| R37-1 | **Low** (CLI/SDK verifier parity regression, stale SDK docs and failing committed SDK test; no signature/file-integrity bypass) | `crates/nrea-integrity/src/manifest.rs:39-52,381-387` (cycle 38 now rejects `file_count`/`total_bytes` mismatches as `manifest_invalid`); `docs/sdk-verifiers.md:92-100` (still says a manifest with `file_count`/`total_bytes` disagreeing with entries still verifies and "`nrea verify` accepts mismatched `file_count`/`total_bytes`... The verifiers mirror that"), `docs/sdk-verifiers.md:257-260,269-274` (measured PASS table from 2026-12-16 with `nrea 0.7.0`, including JavaScript 18 passed / 0 failed / 1 skipped); `integrations/javascript/verify-manifest.test.mjs:168-188` (writes `total_bytes: 0`, `file_count: 0`, then calls `runNrea(["verify", ...])` which asserts exit `0` at `:38-41`); `integrations/dotnet/NreaVerifierSelfTest/Program.cs:229-249` (same zeroed counts then `RunNrea("verify", ...)`, which fails on non-zero exit); SDK verifiers still accept mismatched counts (`integrations/javascript/verify-manifest.mjs:480-481`, `integrations/dotnet/NreaVerifier.cs:408-409`, `integrations/java/NreaManifestVerifier.java:727-728`, `integrations/python-verifier/verify_manifest.py:278-279`) | Cycle 38 made `nrea verify` stricter (rejects inconsistent counts/totals as `manifest_invalid`, probe exit `1`), but the four SDK verifiers and `docs/sdk-verifiers.md` still implement/document acceptance of mismatched counts, and two committed SDK tests cross-check real `nrea verify` on zeroed-count reformatted manifests. Probe: `node --test integrations/javascript/verify-manifest.test.mjs` with the existing release binary -> 19 tests, 17 passed, 1 failed, 1 skipped; the failure at `verify-manifest.test.mjs:188` reports `[manifest_invalid] nrea-manifest.json: manifest file_count 0 does not match files length 2` and `total_bytes 0 does not match sum of file sizes 17`. Static inspection shows the .NET self-test `TestReformattedManifest` would fail its `RunNrea` check for the same reason (not executed here). Default `scripts/verify-all.ps1` does not list `integrations/javascript/verify-manifest.test.mjs` in its Node steps and `scripts/verifier-sdk-tests.ps1` is opt-in e2e (`scripts/verify-all.ps1:496-507`), so the default "43 steps, 42 pass, 1 skip" gate can pass while this regression is unexercised. There is no signature or file-integrity bypass: canonicalization recomputes counts, file hashes/sizes are still checked, and the CLI is the stricter side. Impact is false parity documentation, stale measured SDK evidence, and a broken committed JS test / .NET self-test check. | Choose one invariant and align everything: either update the four SDK verifiers to reject `file_count`/`total_bytes` mismatches (matching the shared validator) or document the intentional CLI strictness and divergence; update the JS and .NET reformat tests to keep consistent counts (and add explicit mismatch-rejection assertions if SDKs are made strict); refresh `docs/sdk-verifiers.md:88-100` and measured results, re-run `scripts/verifier-sdk-tests.ps1` with the current binary and refresh SDK evidence. |
| R37-2 | **Low** (unchecked `u64` sum overflow in new shared validator; release wrap accepted by `attest`, debug/test panic) | `crates/nrea-integrity/src/manifest.rs:46` (`let total_bytes: u64 = manifest.files.iter().map(|f| f.size).sum();`); same pattern at `manifest.rs:233` (`canonical_manifest_bytes`) and pre-existing `crates/nrea-assets/src/lib.rs:599` (`verify_asset_manifest`); release profile `Cargo.toml` `[profile.release]` sets no `overflow-checks` | A crafted manifest with `files` sizes `u64::MAX` and `1`, `file_count: 2`, `total_bytes: 0` wraps the sum to `0` in release builds, so the new `total_bytes` check passes. Probe: `nrea verify` exit `1` with only `[missing]`, `[modified]`, `[signature_invalid]` (no `file_count`/`total_bytes` semantic issue); `nrea attest --sign-key` exit `0` and wrote `nrea-provenance.json` ("files 2"). In debug/test builds the same input panics on overflow. No verification bypass: per-file size/hash checks still fail `verify`, and attestation binds the raw manifest bytes (which `verify` rejects at file checks), so impact is bypassing the new self-consistency check at attest and a potential debug-build panic/DoS on malformed input. | Sum with `checked_add`/`try_fold`; on overflow emit a `manifest_invalid` issue (for example `manifest total_bytes overflow`) rather than wrapping or panicking. Apply the same handling to `canonical_manifest_bytes` and the asset manifest total. |
| R37-3 | **Low** (test/documentation precision residual of R36-1; runtime fail-closed confirmed, no bypass) | `crates/nrea-cli/tests/provenance.rs:671-688` (new `file_count` tamper case asserts verify exit `1` and attest exit `2` but does not assert `!nrea-provenance.json.exists()` after the attest failure, unlike `:633`, `:650`, `:670`; no integration case for `total_bytes` tamper); `crates/nrea-assets/src/lib.rs:3737-3741` (manifest/signature parent-junction cases call private `read_regular_bounded` rather than `verify_asset_manifest`), `:3756-3761` (only streaming `decrypt_file`/`rotate_file`, not `decrypt_file_stream`, `decrypt_file_with_keyring`, or legacy envelope decrypt/rotate), `:3712-3726` (still silently skips if junction creation fails); `crates/nrea-assets/src/lib.rs:3699-3701` (envelope invalid-UTF-8 test exercises `decrypt_bytes` only, not file-based legacy `decrypt_file`/`rotate_file`, though both use `parse_unique_json_bytes` at `:1177-1178`, `:1504-1506`, `:1999-2001`); `crates/nrea-assets/src/lib.rs:3800-3820` (duplicate asset path test does not assert `!result.valid` or update `asset_count`/`total_bytes`, though the issue-substring assertion catches removal of the duplicate check at `:658-663`); "full asset parent-junction coverage/cases" wording at `docs/security-review-round35.md:363-365`, `docs/security-review-round34.md:342-343`, `CHANGELOG.md:14-16`, `STATUS.md:112-113`, `docs/nexus-build-log.md:318-320`, `docs/NEXUS-LOG.md:50`; `docs/cli-reference.md:249-252` omits the new `file_count`/`total_bytes` consistency requirement for `verify`/`attest` | Runtime behavior is fail-closed: probes confirm `attest` writes no provenance on `file_count` and `total_bytes` failures (`cmd_attest` at `crates/nrea-cli/src/main.rs:852-854` calls `create_statement` before `write_provenance`), and `verify` reports `manifest_invalid` for both. The parent-junction test now covers the five requested categories at helper/entry-point level and the repeated no-provenance assertions cover duplicate/schema/algorithm cases; the residual gaps are assertion breadth, helper-level rather than end-to-end manifest/signature coverage, streaming-only decrypt/rotate cases, and slightly overstated "full" wording. | Add the no-provenance assertion after the `file_count` attest failure and a `total_bytes` tamper case; optionally exercise `verify_asset_manifest` directly on the junction path and add legacy/keyring decrypt/rotate junction cases (or soften "full" wording); assert `!result.valid` in the duplicate asset path test; mention `file_count`/`total_bytes` consistency in the provenance CLI-reference paragraph. |

No High or Medium new security defect was identified in the reviewed cycle-38 additions. Three
Low findings are listed: R37-1 (CLI/SDK parity regression, stale SDK docs and failing JS SDK
test), R37-2 (unchecked `u64` sum overflow in the shared validator) and R37-3 (test/documentation
precision residual of R36-1).

## R36-1 remediation verification

R36-1 asked for: an asset envelope invalid-UTF-8 test; a duplicate asset path test; parent-junction
cases for asset manifest, signature, keyring directory, stream decrypt and rotate; repeated
no-provenance-file assertions after schema/algorithm `attest` failures; and alignment of
round-35/round-34 plus STATUS/TASKS/build-log/NEXUS-LOG/journal wording.

- **Envelope invalid UTF-8 (present):** `crates/nrea-assets/src/lib.rs:3699-3701` adds
  `decrypt_bytes(b"{\"algorithm\":\"\xff\"}", ...)` asserting `not valid UTF-8`, alongside the
  existing duplicate-key assertion. `decrypt_bytes` (`:1177-1179`), `decrypt_legacy_file`
  (`:1504-1506`) and `rotate_legacy_file` (`:1999-2001`) all use `parse_unique_json_bytes`
  (`crates/nrea-core/src/json.rs:30-39`), which rejects invalid UTF-8. Coverage caveat: only the
  in-memory `decrypt_bytes` path is exercised (R37-3).
- **Duplicate asset path (present):** `crates/nrea-assets/src/lib.rs:3800-3820` duplicates the
  first `assets` entry in `nrea-assets.json` and asserts `verify_asset_manifest` issues contain
  `duplicate asset path`; production check remains at `:658-663`. It restores the original manifest
  at `:3820`. Caveat: does not assert `!result.valid` and leaves `asset_count`/`total_bytes`
  inconsistent (R37-3); the issue-substring assertion still fails if the duplicate check is removed.
- **Extended parent-junction coverage (present with caveats):**
  `crates/nrea-assets/src/lib.rs:3733-3746` builds/writes an asset manifest and dummy signature and
  asserts `read_regular_bounded(&link.join(name), ...)` rejects manifest and signature paths with
  `symlink or reparse point`; `:3742-3746` creates a keyring directory and asserts
  `load_keyring(&link.join("keyring"))` rejects it; `:3748-3761` encrypts a stream and asserts
  `decrypt_file` and `rotate_file` reject the junction input. All call `reject_link_components`
  (`crates/nrea-core/src/fsutil.rs`, error `path ... contains a symlink or reparse point`). Caveats:
  manifest/signature are tested through the private `read_regular_bounded` helper rather than
  `verify_asset_manifest`; decrypt/rotate cover streaming paths only; the test still silently skips
  if junction creation fails (`:3712-3726`) (R37-3).
- **Repeated no-provenance assertions (present):** `crates/nrea-cli/tests/provenance.rs:633`
  (duplicate path), `:650` (schema `9.9`), `:670` (algorithm `md5`) assert
  `!nrea-provenance.json.exists()` after each `attest` exit `2`. The new `file_count` tamper case
  (`:671-688`) asserts verify exit `1` with `file_count` in stderr and attest exit `2` with
  `file_count` in stderr, but omits the no-provenance assertion; probe confirms no provenance file
  is written (R37-3).
- **Docs wording aligned (present with R37-3 caveat):** `docs/security-review-round34.md:342-343`,
  `docs/security-review-round35.md:363-365` and `docs/security-review-round36.md:294-301` record
  the added tests; `CHANGELOG.md:14-17`, `STATUS.md:111-114`, `TASKS.md:97-98`,
  `docs/nexus-build-log.md:314-320`, `docs/release-candidate.md:68-69`, `docs/NEXUS-LOG.md:50` and
  `autopilot/journal/core.md:501-513` describe cycle 38. The "full asset parent-junction" phrasing
  is slightly stronger than the helper-level manifest/signature coverage (R37-3).
- **Verdict on R36-1:** remediated in substance (all requested test areas are present and runtime
  behavior is fail-closed); minor residual test/documentation precision is tracked as R37-3.

## Shared manifest semantic validator verification

- **Single validator used by verify and attest (verified good):**
  `crates/nrea-integrity/src/manifest.rs:25-67` checks `schema_version == MANIFEST_SCHEMA_VERSION`
  (`:27-32`), `algorithm == "sha256"` (`:33-38`), `file_count == files.len()` (`:39-45`),
  `total_bytes == sum(files.size)` (`:46-52`), and exact duplicate `files` paths (`:53-65`, deduped
  sorted list). `verify_directory` adds each issue as `manifest_invalid` (`:381-387`) before
  computing `manifest_ok = issues.iter().all(|i| i.kind != "manifest_invalid")` (`:452`); when
  `manifest_ok` is false, signature verification is skipped (`:453`) and `ok` requires no
  `manifest_invalid` issues (`:546-553`). `create_statement` calls the same validator and returns
  all issues joined with `; ` before hashing/signing (`crates/nrea-integrity/src/provenance.rs:175-178`),
  then validates every path with `validate_rel` (`:181-187`). `cmd_attest` calls `create_statement`
  before `sign_statement`/`write_provenance` (`crates/nrea-cli/src/main.rs:852-854`).
- **Release-binary probes (temp dirs/keys removed; no key material or personal paths included):**
  valid control `protect` exit `0`, `verify --public-key` exit `0`; `file_count` tampered to `999`
  -> `verify` exit `1` with `[manifest_invalid] nrea-manifest.json: manifest file_count 999 does
  not match files length 1`, `attest --sign-key` exit `2` with `manifest file_count 999 does not
  match files length 1` and no `nrea-provenance.json`; `total_bytes` tampered to `999` -> `verify`
  exit `1` with `[manifest_invalid] ... manifest total_bytes 999 does not match sum of file sizes
  7`, `attest` exit `2` with `manifest total_bytes 999 does not match sum of file sizes 7` and no
  provenance file.
- **Integration test (present):** `crates/nrea-cli/tests/provenance.rs:671-689` sets
  `file_count = 999`, asserts `verify` exit `1` with `file_count` in stderr and `attest` exit `2`
  with `file_count` in stderr, then restores the original manifest (`:689`). `total_bytes` is
  covered only by the shared validator source and probe, not by this test (R37-3).
- **Overflow edge (new finding R37-2):** the `u64` sum at `manifest.rs:46` is unchecked; probe
  with sizes `u64::MAX` + `1` and `total_bytes: 0` passed the semantic check (`verify` reported no
  `total_bytes`/`file_count` issue) and `attest` succeeded and wrote provenance. Fix with checked
  arithmetic as described in R37-2.
- **Alias duplicate residual (unchanged at `74a53e7`):** duplicate detection uses exact path
  strings (`manifest.rs:53-65`); probe with `bin/app.dat` plus `bin//app.dat` made `attest` exit
  `0` and write provenance, while `verify --provenance --public-key` exited `1` (`[missing]
  bin//app.dat`, `[modified] bin/app.dat`, `[signature_invalid]`). Same residual noted in round 36;
  the cycle-39 working-tree change was not reviewed.

## Area assessment and verified-good controls

- **Asset strict JSON and duplicate asset path controls (verified good):** loaders for asset
  manifest (`crates/nrea-assets/src/lib.rs:540-562`), signature (`:710-714`), encrypted envelope
  (`:1177-1178`, `:1504-1506`, `:1999-2001`) and stream header (`:1619-1620`, `:1833-1836`,
  `:1866-1867`) use `parse_unique_json_bytes`, which rejects invalid UTF-8 and duplicate keys at
  any depth (`crates/nrea-core/src/json.rs:16-52`); duplicate asset paths are rejected as
  `[manifest_invalid] ... duplicate asset path in manifest` (`crates/nrea-assets/src/lib.rs:658-663`)
  and make `valid` false via non-empty issues (`:772`). Cycle-38 tests cover envelope invalid UTF-8
  and duplicate asset path (with R37-3 precision caveats).
- **Asset ancestor link checks (verified good):** `read_regular_bounded`
  (`crates/nrea-assets/src/lib.rs:404-427`), `open_regular_input` (`:1248-1262`) and `load_keyring`
  (`:1009-1040`) call `reject_link_components`, which rejects symlink/reparse points on every
  existing component (`crates/nrea-core/src/fsutil.rs`); the extended cycle-38 unit test asserts
  `symlink or reparse point` for manifest/signature/keyring/stream decrypt/rotate paths.
- **Attest provenance binding (unchanged, verified good):** `create_statement` binds the raw
  manifest bytes via SHA-256 subject digest and predicate `manifest_sha256`
  (`crates/nrea-integrity/src/provenance.rs:179,192-193,211`); `verify_provenance` remains strict
  on envelope/statement types, canonical statement hash, subject digest binding and Ed25519
  signature (reviewed in round 36; unchanged by cycle 38).
- **Docs accuracy at `74a53e7` (with R37-1/R37-3 caveats):**
  - `docs/index.md:140` links round 36; `docs/testing.md:297` names round 36 latest;
    `docs/roadmap.md:63` says thirty-six internal security review rounds, matching 36 committed
    security-review documents at `74a53e7` (`docs/security-review.md` plus rounds 2-36). After this
    round-37 document is added, the next cycle will need the usual index/testing/roadmap update.
  - `CHANGELOG.md:9-17`, `STATUS.md:111-114`, `TASKS.md:97-98`,
    `docs/nexus-build-log.md:314-320`, `docs/release-candidate.md:68-69`,
    `docs/NEXUS-LOG.md:50` and `autopilot/journal/core.md:501-513` describe cycle 38 accurately
    apart from the "full parent-junction" wording (R37-3); `docs/security-review-round36.md:294-301`
    records the cycle-38 R36-1 remediation.
  - `docs/sdk-verifiers.md:92-100,257-274` is stale after the cycle-38 `verify` behavior change
    (R37-1); `docs/cli-reference.md:249-252` omits the new `file_count`/`total_bytes` consistency
    requirement (R37-3).
  - `docs/evidence/sessions.json` has 139 rows, all models `nexus-fireworks/auto`, sums
    39,162,299 input / 9,160,989 output, matching `docs/evidence/SESSIONS.md:6-7`,
    `docs/SUBMISSION.md`, `docs/SUBMISSION-CHECKLIST.md`, `docs/leaderboard.md:255` and
    `autopilot/journal/core.md:509-510` (generated 2026-12-17 05:22 UTC). `docs/evidence/COMMITS.md:3`
    states 137 of 142 commits with a `Coding-Agent:` trailer at the generation point (`b7202ea`:
    142 commits / 137 trailers); snapshot `74a53e7` has 144 commits / 139 trailers after
    `8cfaad5` and the merge commit (consistent: +2 commits, +2 trailers).
  - `python scripts/check-docs-links.py` on the working tree (docs unchanged from `74a53e7` at
    check time; cycle-39 doc edits started later) -> `files=112 local_links=438 anchors=23
    broken=0`, exit `0`, matching `docs/NEXUS-LOG.md:50` and `autopilot/journal/core.md:508`
    (`438/23/0`). `python scripts/validate-schemas.py` -> `checked=112 failed=0`, exit `0`.
    `python tools/secret_scan.py --all` -> `secret scan ok (--all)`, exit `0`.
  - Hygiene at `74a53e7`: `git diff --check 1acdaf2 74a53e7` exit `0`; `git diff --shortstat
    1acdaf2 74a53e7` -> `23 files changed, 524 insertions(+), 78 deletions(-)`; added-line scan
    over all 524 added lines found 0 personal paths/user-home paths, 0 email addresses, 0 long
    hex/key patterns and 0 key-like patterns. No secrets were staged or committed by this reviewer.

## Residual risks

- **R37-1 follow-up:** align the four SDK verifiers, `docs/sdk-verifiers.md`, the JS test and the
  .NET self-test with the new `nrea verify` count/total rejection; re-run
  `scripts/verifier-sdk-tests.ps1` and refresh SDK evidence. Note the default `verify-all` step
  list does not include `integrations/javascript/verify-manifest.test.mjs`, and
  `scripts/verifier-sdk-tests.ps1` is opt-in e2e, so the regression is outside the default gate.
- **R37-2 follow-up:** replace unchecked `u64` sums with checked arithmetic in
  `manifest_semantic_issues`, `canonical_manifest_bytes` and (optionally) the asset manifest
  verifier; add an overflow test.
- **R37-3 follow-up:** add the missing no-provenance assertion and `total_bytes` tamper integration
  case; broaden or accurately describe parent-junction coverage; update CLI reference provenance
  manifest rules.
- **Alias duplicate manifest paths (residual at `74a53e7`):** exact-string duplicate detection
  still lets `attest` sign an alias duplicate (`bin//app.dat` probe exit `0`, provenance written)
  while `verify` exits `1` (missing/modified/signature invalid); no verification bypass. The
  cycle-39 working-tree change may address this and was not reviewed.
- **Check-then-open timing (R31-1/R32-1/R33-2/R34-3 residual, unchanged):**
  `reject_link_components` and pre-open `symlink_metadata` checks precede `File::open`; opened-handle
  metadata checks verify `is_file`/size but cannot detect a link swapped between check and open.
  Exploiting this needs a local attacker racing a writable path against a CLI invocation; impact is
  bounded by signature/manifest verification and trusted-input nature.
- **Source-map reader limitations (pre-existing):** lossy UTF-8 bounded reads can turn
  UTF-16/non-UTF-8 `.map` content into replacement text that is not `{`-like; only leading
  whitespace/U+FEFF is stripped. `parse_unique_json` duplicate-key classification in `scan.rs:325`
  depends on the error substring `"duplicate JSON object key"`.
- **Pre-existing opt-in provenance gating (documented):** without `--provenance`, an invalid
  provenance envelope prints issues but does not by itself fail `verify`; `--provenance` gates
  exit `1` (`docs/cli-reference.md:246-249`).
- **Test-coverage residuals:** parent-junction tests silently skip when link creation is not
  permitted; gitleaks duplicate-key test asserts only `is_err()`; PCK map test is unit-level;
  BOM+malformed map has no explicit severity assertion; SDK reformat tests rely on zeroed counts
  (R37-1).
- **Platform path note (not a new defect):** `reject_link_components` rejects symlinked ancestor
  components by design; on hosts where system temp paths contain symlinks (for example macOS
  `/tmp` -> `/private/tmp`), config/policy/integrity/asset paths under those aliases are rejected
  fail-closed. Not probed on macOS.
- **Pre-existing residuals from earlier rounds:** residual lists in
  `docs/security-review-round27.md` through `docs/security-review-round36.md` remain applicable
  and were not re-audited in depth here.
- **Verification limitations:** cargo fmt/clippy/test/build, full `verify-all`, full
  dotnet/Java/Python SDK self-tests, Unity/MSVC e2e, Docker/GitHub Actions/live release
  verification, live gitleaks execution and paid LLM harnesses were not run per instruction. The
  existing release binary was not rebuilt by this reviewer; its probes matched cycle-38 source
  behavior but do not replace cargo test/clippy. The default `verify-all` "43 steps: 42 pass, 1
  skip" claim in `docs/NEXUS-LOG.md:50` / journal was not independently re-run, and the SDK test
  script was not run because it writes evidence under `benchmarks/raw/sdk-verifiers/`. Uncommitted
  cycle-39 working-tree changes were not reviewed.

## Checks and test results

Environment: Windows host, Python 3.12.10, Node v24.14.1, existing release binary
`target/release/nrea.exe` version `0.8.0` (observed mtime 2026-12-17 07:21 local, not rebuilt by
this reviewer; probes confirmed cycle-38 behavior). Temp probes were directed to temporary
directories under the approved temp location and removed after review (0 leftovers). No cargo
commands were run, no temp repository copy was made, no full `verify-all` was run, no web
tools/paid calls were used, and no commit/push occurred.

- Committed-blob inspection (`git show`/`git grep`/in-memory Python) of `74a53e7`:
  `crates/nrea-integrity/src/manifest.rs`, `crates/nrea-integrity/src/provenance.rs`,
  `crates/nrea-core/src/json.rs`, `crates/nrea-core/src/fsutil.rs`,
  `crates/nrea-assets/src/lib.rs`, `crates/nrea-cli/src/main.rs`,
  `crates/nrea-cli/tests/provenance.rs`, `docs/cli-reference.md`, `docs/provenance.md`,
  `docs/sdk-verifiers.md`, `docs/security-review-round34.md`,
  `docs/security-review-round35.md`, `docs/security-review-round36.md`, `docs/index.md`,
  `docs/testing.md`, `docs/roadmap.md`, `docs/nexus-build-log.md`, `docs/release-candidate.md`,
  `docs/NEXUS-LOG.md`, `docs/evidence/*`, `docs/SUBMISSION.md`, `docs/SUBMISSION-CHECKLIST.md`,
  `docs/leaderboard.md`, `CHANGELOG.md`, `STATUS.md`, `TASKS.md`, `autopilot/journal/core.md`,
  `integrations/javascript/verify-manifest.test.mjs`,
  `integrations/javascript/verify-manifest.mjs`,
  `integrations/dotnet/NreaVerifier.cs`,
  `integrations/dotnet/NreaVerifierSelfTest/Program.cs`,
  `integrations/dotnet/NreaVerifierDemo/test-demo.ps1`,
  `integrations/java/NreaManifestVerifier.java`, `integrations/java/NreaVerifierSelfTest.java`,
  `integrations/python-verifier/verify_manifest.py`,
  `integrations/python-verifier/test_verify_manifest.py`, `scripts/verify-all.ps1`,
  `scripts/verifier-sdk-tests.ps1`.
- Release-binary probes (all temp dirs and generated keys removed; no key material, secrets or
  personal paths included in this document):
  - Manifest semantic probes: valid control `protect` exit `0`, `verify --public-key` exit `0`;
    `file_count: 999` -> `verify` exit `1` (`[manifest_invalid] ... file_count 999 does not match
    files length 1`), `attest` exit `2` (`manifest file_count 999 does not match files length 1`),
    no provenance file; `total_bytes: 999` -> `verify` exit `1` (`[manifest_invalid] ...
    total_bytes 999 does not match sum of file sizes 7`), `attest` exit `2` (`manifest total_bytes
    999 does not match sum of file sizes 7`), no provenance file; overflow manifest (sizes
    `u64::MAX` + `1`, `file_count: 2`, `total_bytes: 0`) -> `verify` exit `1` with only
    `[missing]`, `[modified]`, `[signature_invalid]` (no `total_bytes`/`file_count` semantic
    issue), `attest --sign-key` exit `0` and wrote `nrea-provenance.json` ("files 2") (R37-2);
    alias duplicate `bin//app.dat` -> `attest` exit `0` and wrote provenance, `verify
    --provenance --public-key` exit `1` (`[missing] bin//app.dat`, `[modified] bin/app.dat`,
    `[signature_invalid]`) (residual).
  - SDK test probe: `node --test integrations/javascript/verify-manifest.test.mjs` with
    `NREA_BIN` pointing at the existing release binary and `TEMP`/`TMP`/`TMPDIR` set to a temp
    directory under the approved temp location (removed afterward) -> 19 tests, 17 passed, 1
    failed, 1 skipped; failure at `integrations/javascript/verify-manifest.test.mjs:188`:
    `nrea verify ... --require-signature failed: [manifest_invalid] nrea-manifest.json: manifest
    file_count 0 does not match files length 2` and `total_bytes 0 does not match sum of file
    sizes 17` (R37-1). The .NET self-test was not run to avoid creating build artifacts in the
    repository; its `TestReformattedManifest` `RunNrea` check (`Program.cs:248-249`) has the same
    zeroed-count expectation and `RunNrea` fails on non-zero exit.
- Snapshot-matching checks: `python scripts/check-docs-links.py` -> `files=112 local_links=438
  anchors=23 broken=0`, exit `0`; `python scripts/validate-schemas.py` -> `checked=112 failed=0`,
  exit `0`; `python tools/secret_scan.py --all` -> `secret scan ok (--all)`, exit `0`;
  `git diff --check 1acdaf2 74a53e7` exit `0`; `git diff --shortstat 1acdaf2 74a53e7` -> `23
  files changed, 524 insertions(+), 78 deletions(-)`; 36 committed security-review documents at
  `74a53e7`; added-line hygiene over 524 lines -> 0 personal paths/emails/long hex/key-like
  patterns.
- Evidence checks: `sessions.json` 139 rows, models `{'nexus-fireworks/auto'}`, sums 39,162,299
  in / 9,160,989 out, matching `SESSIONS.md:6-7`; `COMMITS.md:3` 137/142 trailer count at the
  generation point (`b7202ea`: 142 commits / 137 trailers); `74a53e7` has 144 commits / 139 with
  `Coding-Agent:` trailer (consistent: +2/+2 after `8cfaad5` and merge).
- Not run: `cargo fmt/clippy/test/build` (instruction: no cargo against shared target); full
  `scripts/verify-all.ps1` / `scripts/verify-all.sh`; full dotnet/Java/Python SDK self-tests;
  full Unity/MSVC e2e scripts; Docker/GitHub Actions/live release verification (no web tools);
  gitleaks live execution (not installed on this host); paid LLM harness; uncommitted cycle-39
  working-tree changes.

## Overall verdict

At merged snapshot `74a53e7`, **R36-1 is remediated** in substance: the asset envelope
invalid-UTF-8 test, duplicate asset path manifest test, extended parent-junction unit cases
(manifest/signature/keyring/stream decrypt/rotate), and repeated no-provenance-file assertions for
duplicate/schema/algorithm attest failures are committed, runtime behavior is fail-closed in
probes, and round-34/35/36 wording is updated (minor residual precision tracked as R37-3). The
shared `manifest_semantic_issues` validator is correctly reused by `verify_directory` and
`create_statement`; `file_count` and `total_bytes` tampering are rejected fail-closed by `verify`
(exit `1`, `manifest_invalid`) and `attest` (exit `2`, no provenance file), and no signature or
verification bypass was found. **No High or Medium new security defect was identified.** Three
Low findings are reported: **R37-1** (cycle-38 `verify` count/total rejection broke documented
CLI/SDK parity, stale `docs/sdk-verifiers.md`, and fails the committed JS SDK test with 17 pass /
1 fail / 1 skip; .NET self-test has the same stale zeroed-count expectation), **R37-2** (unchecked
`u64` sum overflow in `manifest_semantic_issues` wraps in release and lets `attest` accept a
crafted wrapped `total_bytes`; debug builds panic), and **R37-3** (test/documentation precision
residuals of R36-1). Docs index/testing/roadmap/changelog/build-log/release-candidate/NEXUS-LOG
wording and evidence counts (139 sessions, 39,162,299 in / 9,160,989 out; COMMITS 137/142 at
`b7202ea`; 36 review documents), link check (`438/23/0`), schema (`112/0`), secret scan and
changed-file hygiene are accurate/clean at `74a53e7`, except the stale SDK verifier document and
the minor R37-3 wording. No commit, push, merge or source edit was performed by this reviewer; the
only file written is `docs/security-review-round37.md`.

## Post-review remediation (cycle 39 development branch)

- **R37-1 fixed:** JavaScript, .NET, Java and Python verifiers now validate `file_count` and
  `total_bytes` against the parsed entries and reject mismatches (and totals beyond their
  integer bounds) as `manifest_invalid`, matching `nrea verify`; `nrea attest` fails before signing
  with an error message and writes no provenance file. The JS reformat test,
  .NET demo/self-test and Java/Python mismatch tests were updated; `docs/sdk-verifiers.md` and the
  four SDK READMEs were refreshed. `scripts/verifier-sdk-tests.ps1` was re-run with `nrea 0.8.0`
  and the current release binary: overall PASS (JS 18 passed / 1 skipped, .NET demo 6, .NET
  self-test 22 passed / 1 skipped, Java 20, Python 17, cross-check 3/3). A PowerShell `-and`
  precedence bug in the script's summary logic (which could report overall PASS despite an
  optional .NET suite failure) was fixed. The JS verifier test is now included in the default
  `verify-all.ps1`/`verify-all.sh` Node suite (44 steps: 43 pass, 1 opt-in e2e skip).
- **R37-2 fixed:** `manifest_semantic_issues`, `build_manifest`, `canonical_manifest_bytes`,
  asset manifest build/canonicalization and asset verification use checked `u64` totals; overflow
  produces `manifest_invalid` / `total_bytes overflow` instead of wrapping or panicking. The
  provenance integration test covers a `u64::MAX + 1` overflow manifest for verify and attest
  (no provenance written), and the asset test covers overflow.
- **R37-3 fixed:** provenance integration tests add `total_bytes` tamper and overflow cases plus
  no-provenance assertions after every attest failure; the duplicate asset path test asserts
  `!result.valid`, keeps `asset_count`/`total_bytes` consistent and checks no count/total issue;
  parent-junction coverage adds `verify_asset_manifest` root rejection and stream/keyring decrypt
  paths, with wording changed from "full" to "extended" where appropriate; the CLI reference
  provenance paragraph documents normalized duplicate paths and count/total consistency/overflow.
- **Alias duplicate residual fixed:** normalized-path duplicate detection in the shared manifest
  validator rejects `./`/`//` aliases in both verify and attest (integration test).
