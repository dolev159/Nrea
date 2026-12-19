# Security review round 36 - cycle-37 additions and R35-1..R35-2 remediation

Date: 2026-12-17 (UTC)
Reviewer: independent read-only subagent review of merged snapshot `1acdaf2` (main, merge
`merge: protection R&D cycle 37 (attest manifest validation, security round 35 fixes)`), branch
`feat/protection-cycle38`; no commit/push/merge performed
State reviewed: commit `1acdaf2` (tree includes cycle-37 `nrea attest` manifest validation for
`schema_version`, `algorithm`, safe relative paths and duplicate `manifest.files` paths, integration
test `attest_rejects_duplicate_paths_or_unsupported_manifest_metadata`, asset manifest/signature/
stream-header strict-JSON tests, BOM source-map severity/evidence and BOM+malformed integration
assertions, provenance CLI-reference wording, round-35 post-review appendix, and refreshed
docs/index/testing/roadmap/changelog/build-log/release-candidate/evidence counts)
Status: review only; no source/test/evidence/doc edits other than this document. The only file
written by the reviewer is `docs/security-review-round36.md`.

Working-tree note: when this review started, `HEAD` was `1acdaf2` on branch
`feat/protection-cycle38`, and the working tree already had uncommitted cycle-38 modifications in
`crates/nrea-integrity/src/manifest.rs`, `crates/nrea-integrity/src/provenance.rs` and
`crates/nrea-cli/tests/provenance.rs` (reported by another session as a shared manifest semantic
validator with `file_count`/`total_bytes` checks; not reviewed here). All findings, line numbers and
quotes below were verified against committed `1acdaf2` blobs via `git show`/`git grep` and
in-memory Python reads; no repository snapshot was copied. Read-only probes used temporary
directories under the approved temp location and the existing release binary
`target/release/nrea.exe` (version `0.8.0`; not rebuilt by this reviewer; observed mtime
2026-12-17 07:11 local, immediately before the cycle-37 commit at 07:12 local; probes matched
cycle-37 source behavior) plus Python 3.12.10. All temp probes, generated keys and outputs were
removed after use (0 leftovers). No cargo commands, no full `verify-all`, no web tools, no paid
calls and no commit/push were used.

## Scope

1. `crates/nrea-integrity/src/provenance.rs`: `create_statement` manifest validation
   (`schema_version`, `algorithm`, `validate_rel`, duplicate `manifest.files` paths) and
   integration test `crates/nrea-cli/tests/provenance.rs` `:609-670`.
2. `crates/nrea-assets/src/lib.rs`: cycle-37 test
   `asset_manifest_signature_and_stream_header_reject_strict_json_errors` (`:3732-3825`) and
   existing asset strict-JSON/parent-junction tests (`:3679-3731`).
3. `crates/nrea-cli/tests/integration.rs`: BOM source-map integration additions
   (`:954-1042`, new `bommalformed.js.map` at `:980-984` and `:1014`, BOM severity/evidence
   assertions at `:1028-1041`).
4. Cycle-37 remediation of round 35 findings R35-1..R35-2; `docs/cli-reference.md:249-252`
   provenance wording; `docs/security-review-round35.md:350-361` appendix;
   `docs/security-review-round34.md:339-340` follow-up; accuracy of `docs/index.md:139`,
   `docs/testing.md:297`, `docs/roadmap.md:63`, `CHANGELOG.md:9-17`, `STATUS.md:107-110`,
   `TASKS.md:95-96`, `docs/nexus-build-log.md:314-320`, `docs/release-candidate.md:66-67`,
   `docs/NEXUS-LOG.md:49`, `autopilot/journal/core.md:488-498` and refreshed
   evidence/submission/leaderboard counts.
5. Docs/evidence and changed-file hygiene in `81a0a2c..1acdaf2` (23 files, 647 added lines).

## New findings

| # | Severity | File:line | Issue | Impact / evidence | Fix |
|---|---|---|---|---|---|
| R36-1 | **Low** (documentation/test-precision residual of R35-2; no runtime bypass) | `docs/security-review-round35.md:356-360` (post-review remediation says **R35-2 fixed**, "including duplicate asset path coverage via existing verifier", "extended asset parent-junction test coverage"); `crates/nrea-assets/src/lib.rs:658-663` (duplicate asset path production check; no test in the file references it - `git grep` finds only the production line), `crates/nrea-assets/src/lib.rs:3679-3699` (existing test covers asset key duplicate/invalid UTF-8 and `decrypt_bytes` duplicate only; no envelope invalid-UTF-8 test), `crates/nrea-assets/src/lib.rs:3700-3731` (parent-junction test is unchanged from cycle 36: only `encrypt_file` plaintext input and `load_asset_key`, silently skips if junction creation fails; no manifest/signature/keyring/decrypt/rotate cases), `crates/nrea-assets/src/lib.rs:3732-3825` (new test covers asset manifest, signature and stream-header duplicate-key and invalid-UTF-8 only), `crates/nrea-cli/tests/provenance.rs:633,644-649,663-668` (no-provenance-file assertion appears only after the duplicate-path failure, not after the schema `9.9` or algorithm `md5` failures), docs claims `docs/security-review-round35.md:354-355` ("asserts no provenance file is written on failure"), `TASKS.md:95-96` (T87 "no provenance file written", T88 "R35-1..R35-2 Low fixed in cycle 37"), `docs/nexus-build-log.md:316-320` ("no provenance output on failure"; "R35-1..R35-2 Low fixed"), `CHANGELOG.md:14-15` ("R35-2 fixed with asset manifest/signature/stream-header duplicate/invalid-UTF-8 tests, BOM map severity/evidence and BOM+malformed integration assertions"), `STATUS.md:107-110`, `docs/NEXUS-LOG.md:49`, `autopilot/journal/core.md:492-495`, `docs/security-review-round34.md:339-340` ("R34-4 remaining test gaps were closed") | Cycle 37 did add the missing asset manifest/signature/stream-header duplicate-key and invalid-UTF-8 tests and the BOM malformed/severity/evidence assertions, and runtime behavior is correct in probes (asset manifest/signature/stream-header malformed inputs rejected; duplicate asset path manifest `assets verify` exit `1` with duplicate asset path issue; `attest` rejects duplicate/schema/algorithm/unsafe paths and writes no provenance). However, the R35-2 recommendation also asked for an envelope invalid-UTF-8 test, duplicate asset path coverage, and extending the parent-junction test to manifest/signature/keyring/decrypt/rotate; those are still absent. The round-35 appendix explicitly claims duplicate asset path coverage and extended parent-junction coverage that are not in the committed tree, and several docs mark R35-2 fully fixed. The attest integration test also asserts no provenance output only after the duplicate-path case, although probe confirms no provenance is written for schema/algorithm failures too. This is test/documentation precision only, not a current verification bypass. | Add the remaining tests (envelope invalid UTF-8; duplicate asset path rejection; parent-junction cases for asset manifest, signature, keyring directory, stream decrypt and rotate), repeat the no-provenance-file assertion after the schema `9.9` and algorithm `md5` `attest` cases (and optionally for an unsafe-path case), and align the round-35 appendix plus STATUS/TASKS/build-log/NEXUS-LOG/journal/round-34 follow-up wording with the actual delivered test matrix. |

No High or Medium new security defect was identified in the reviewed cycle-37 additions. One
Low finding (R36-1: R35-2 is only partially fixed and the "fixed"/coverage wording overstates the
committed test matrix) is listed.

## R35-1..R35-2 remediation verification

- **R35-1 (`nrea attest` manifest validation): fixed for the reported schema/algorithm/duplicate
  cases.**
  - `crates/nrea-integrity/src/provenance.rs:167-174` parses the manifest strictly (UTF-8,
    `parse_unique_json` duplicate-key rejection, typed `Manifest`); `:175-180` rejects
    `schema_version != MANIFEST_SCHEMA_VERSION`; `:181-186` rejects `algorithm != "sha256"`;
    `:190-199` validates every path with `validate_rel` and rejects exact duplicate path strings
    with a `BTreeSet`, counting only non-metadata files. `cmd_attest`
    (`crates/nrea-cli/src/main.rs:839-856`) calls `create_statement` before `sign_statement` and
    `write_provenance`, so validation errors return exit `2` before any provenance file is written.
  - Integration test `crates/nrea-cli/tests/provenance.rs:609-670` duplicates the first
    `manifest.files` entry and asserts exit `2`, `duplicate file path` stderr and no
    `nrea-provenance.json` (`:627-633`); sets `schema_version` to `9.9` and asserts exit `2` plus
    `unsupported manifest schema_version` (`:635-649`); sets `algorithm` to `md5` and asserts exit
    `2` plus `unsupported manifest algorithm` (`:650-668`); restores the manifest (`:669`). Test
    precision caveat: the no-provenance-file assertion is only after the duplicate case (R36-1).
  - Release-binary probes (temp dirs/keys removed; no key material or personal paths included):
    valid control `attest` exit `0`, `verify --provenance --public-key` exit `0`; duplicate
    manifest path `attest` exit `2` with `manifest lists duplicate file path 'bin/app.dat'` and no
    provenance file; `schema_version: "9.9"` `attest` exit `2` with
    `unsupported manifest schema_version '9.9' (expected 1.0)` and no provenance file; `algorithm:
    "md5"` `attest` exit `2` with `unsupported manifest algorithm 'md5' (expected sha256)` and no
    provenance file; unsafe path `../escape.txt` `attest` exit `2` with
    `manifest contains unsafe path` and no provenance file, while `verify --provenance` exit `1`.
  - Docs: `docs/cli-reference.md:249-252` now states both `attest` and `verify` require manifest
    schema_version `1.0`, algorithm `sha256`, safe relative paths and no duplicate
    `manifest.files` paths (duplicate paths fail `verify` as `manifest_invalid` and fail `attest`
    before signing). Note `verify_directory` (`crates/nrea-integrity/src/manifest.rs:335-374`)
    checks schema/algorithm/duplicate paths explicitly and does not call `validate_rel`, but an
    unsafe manifest path fails verification as missing/unexpected (probe exit `1`), so the CLI
    reference is accurate at outcome level.
  - Residual: exact-string duplicate detection matches `verify_directory` semantics
    (`manifest.rs:355-374`), so path aliases are not caught as duplicates. Probe: manifest with
    `bin/app.dat` plus alias `bin//app.dat` (accepted by `validate_rel`) made `attest` exit `0`
    and report `files 3`, while `verify --provenance --public-key` exited `1` with `missing 1`
    and signature invalid; verify still fails closed and there is no verification bypass.
    Manifest self-consistency fields `file_count`/`total_bytes` are not validated by
    `create_statement` or `verify_directory` at `1acdaf2` (the signed statement's
    `external_parameters.file_count` is recomputed from `manifest.files`, not copied from the
    manifest field); the uncommitted cycle-38 shared validator is noted but not reviewed here.
- **R35-2 (remaining R34-4 strict-JSON, parent-junction and BOM assertion precision): partially
  fixed; new Low R36-1.**
  - Fixed/verified: `crates/nrea-assets/src/lib.rs:3732-3825` adds
    `asset_manifest_signature_and_stream_header_reject_strict_json_errors`, covering duplicate
    JSON object keys and invalid UTF-8 for the asset manifest (`:3742-3768`, asserts `!valid`),
    signature (`:3770-3796`, issues contain duplicate key / not valid UTF-8), and streaming header
    via `decrypt_file` (`:3798-3823`, duplicate key and invalid UTF-8 errors). The source loaders
    use `parse_unique_json_bytes` for manifest (`:540-562`), signature (`:710-714`), envelope
    (`:1177-1178`, `:1833-1836`) and stream header (`:1503-1505`, `:1618-1620`, `:1865-1867`,
    `:1998-2000`), and duplicate asset path rejection at `:658-663`.
  - Fixed/verified: `crates/nrea-cli/tests/integration.rs:980-984` adds BOM+malformed
    `bommalformed.js.map`, includes it in the expected `NREA-MAP-001` path list (`:1014`), and
    `:1028-1041` asserts `bom.js.map` High, `bomdup.js.map` High and the duplicate-key evidence
    note; `top.js.map` High/evidence remains at `:1019-1027`; XML `settings.map` stays absent from
    findings. `bommalformed.js.map` has no explicit Medium severity assertion (path-list/order
    only), which is a minor residual, not a bypass.
  - Still missing (R36-1): envelope invalid-UTF-8 test (existing
    `asset_key_and_envelope_reject_duplicate_keys_and_invalid_utf8` at `:3679-3699` tests asset
    key duplicate/invalid UTF-8 and `decrypt_bytes` duplicate only); duplicate asset path test
    (production check at `:658-663` has no test; release-binary probe confirmed runtime `assets
    verify` exit `1`, `valid: false`, duplicate asset path issue); parent-junction test coverage
    for asset manifest/signature/keyring/decrypt/rotate (`:3700-3731` is unchanged and covers only
    `encrypt_file` plaintext input and `load_asset_key`, and silently skips when junction creation
    fails); and the round-35 appendix's "R35-2 fixed" claims are overstated.

## Area assessment and verified-good controls

- **Attest manifest validation (verified good):** `create_statement`
  (`crates/nrea-integrity/src/provenance.rs:167-199`) fails closed before signing for unsupported
  schema_version, unsupported algorithm, unsafe relative paths and exact duplicate
  `manifest.files` paths; `cmd_attest` (`crates/nrea-cli/src/main.rs:852-854`) writes provenance
  only after statement creation/signing. Probe and integration test confirm exit `2` and no
  provenance file for the reported cases. The statement still binds the raw manifest bytes
  (SHA-256 subject digest and predicate `manifest_sha256`), and `verify_provenance` remains
  strict on envelope/statement types, canonical hash, subject digest binding and Ed25519
  signature (`provenance.rs:300-500`). No signature/verification bypass found.
- **Asset strict JSON loaders and duplicate asset path (verified good at runtime):**
  `parse_unique_json_bytes` rejects invalid UTF-8 and duplicate keys at any depth
  (`crates/nrea-core/src/json.rs:16-52`); asset manifest/signature/envelope/stream-header readers
  use it, and `verify_asset_manifest` records `manifest_invalid`/`signature_invalid` issues so
  `valid` is false (`crates/nrea-assets/src/lib.rs:540-562,710-760,658-663`). New cycle-37 test
  covers manifest/signature/stream-header malformed inputs; duplicate asset path probe confirmed
  runtime fail-closed behavior.
- **Asset ancestor link checks (unchanged, verified in round 35):** `open_regular_input`
  (`crates/nrea-assets/src/lib.rs:1248-1262`), `read_regular_bounded` (`:404-427`) and
  `load_keyring` (`:1009-1040`) call `reject_link_components`; cycle 37 did not change them.
- **BOM source-map integration precision (improved):**
  `crates/nrea-cli/tests/integration.rs:980-1041` now pins BOM valid/duplicate High and
  duplicate evidence and adds BOM+malformed path; XML `.map` remains unflagged.
- **Provenance CLI reference (accurate):** `docs/cli-reference.md:244-253` documents `attest`
  inputs/outputs, `--provenance` opt-in gating, `--provenance-json`, and the now-enforced
  manifest schema/algorithm/safe-path/duplicate-path rules for both `attest` and `verify`.
- **Docs/evidence accuracy and hygiene (verified at `1acdaf2`):**
  - `docs/index.md:139` links round 35; `docs/testing.md:297` names round 35 latest;
    `docs/roadmap.md:63` says thirty-five internal security review rounds, matching 35 committed
    security-review documents at `1acdaf2` (`docs/security-review.md` plus rounds 2-35). After
    this round-36 document is added, index/testing/roadmap will need the usual next-cycle update.
  - `CHANGELOG.md:9-17`, `STATUS.md:107-110`, `TASKS.md:95-96`,
    `docs/nexus-build-log.md:314-320`, `docs/release-candidate.md:66-67` and
    `docs/security-review-round34.md:339-340` document cycle 37; the R35-2 "fixed" overstatement
    is R36-1.
  - `docs/evidence/sessions.json` has 138 rows, all models `nexus-fireworks/auto`, sums
    39,020,082 input / 9,110,560 output, matching `docs/evidence/SESSIONS.md:6-7`,
    `docs/SUBMISSION.md`, `docs/SUBMISSION-CHECKLIST.md`, `docs/leaderboard.md:255` and
    `autopilot/journal/core.md:496-497` (generated 2026-12-17 05:12 UTC).
    `docs/evidence/COMMITS.md:3` states 134 of 139 commits with a `Coding-Agent:` trailer at the
    evidence generation point (`1b89749`: 139 commits / 134 trailers); snapshot `1acdaf2` has 141
    commits / 136 trailers after `f79a2b8` and the merge commit (consistent: +2 commits, +2
    trailers).
  - `python scripts/check-docs-links.py` on the working tree (docs unchanged from `1acdaf2` at
    check time) -> `files=111 local_links=437 anchors=23 broken=0`, exit `0`, matching
    `docs/NEXUS-LOG.md:49` link check `437/23/0`.
  - `python scripts/validate-schemas.py` -> `checked=112 failed=0`, exit `0`.
  - `python tools/secret_scan.py --all` -> `secret scan ok (--all)`, exit `0`.
  - Hygiene at `1acdaf2`: `git diff --check 81a0a2c 1acdaf2` exit `0`; `git diff --shortstat
    81a0a2c 1acdaf2` -> `23 files changed, 647 insertions(+), 32 deletions(-)`; added-line scan
    over all 647 added lines found 0 user-home/personal paths, 0 email addresses, 0 long hex/key
    patterns and 0 key-like patterns. No secrets were staged or committed by this reviewer.

## Residual risks

- **R36-1 follow-up:** add the missing envelope invalid-UTF-8, duplicate asset path and
  parent-junction tests, repeat the no-provenance assertion for schema/algorithm failures, and
  correct the round-35 appendix / R35-2 "fixed" wording in STATUS/TASKS/build-log/NEXUS-LOG/
  journal/round-34 follow-up.
- **Alias duplicate manifest paths (residual, fail-closed at verify):** `attest` checks exact
  path strings and `validate_rel` normalizes redundant separators/trailing slashes, so an alias
  duplicate such as `bin/app.dat` plus `bin//app.dat` can still be attested (probe exit `0`,
  `files 3`) while `verify` exits `1` (missing/unexpected); same class as the round-35 residual,
  no verification bypass. Normalized-path duplicate detection in a shared validator would close
  it.
- **Manifest `file_count`/`total_bytes` self-consistency (residual at `1acdaf2`):** neither
  `create_statement` nor `verify_directory` validates these manifest fields at the reviewed
  snapshot; the signed statement recomputes `file_count` from `manifest.files`. The uncommitted
  cycle-38 working-tree validator noted above was not reviewed.
- **Check-then-open timing (R31-1/R32-1/R33-2/R34-3 residual, unchanged):**
  `reject_link_components` and pre-open `symlink_metadata` checks precede `File::open`;
  opened-handle metadata checks verify `is_file`/size but cannot detect a link swapped between
  check and open. Exploiting this needs a local attacker racing a writable path against a CLI
  invocation; impact is bounded by signature/manifest verification and trusted-input nature.
- **Source-map reader limitations (pre-existing):** lossy UTF-8 bounded reads can turn
  UTF-16/non-UTF-8 `.map` content into replacement text that is not `{`-like; only leading
  whitespace/U+FEFF is stripped. `parse_unique_json` duplicate-key classification in
  `scan.rs:325` depends on the error substring `"duplicate JSON object key"`.
- **Pre-existing opt-in provenance gating (documented):** without `--provenance`, an invalid
  provenance envelope prints issues but does not by itself fail `verify`; `--provenance` gates
  exit `1` (`docs/cli-reference.md:246-249`).
- **Test-coverage residuals:** parent-junction tests silently skip when link creation is not
  permitted; gitleaks duplicate-key test asserts only `is_err()`; PCK map test is unit-level;
  BOM+malformed map has no explicit severity assertion.
- **Platform path note (not a new defect):** `reject_link_components` rejects symlinked ancestor
  components by design; on hosts where system temp paths contain symlinks (for example macOS
  `/tmp` -> `/private/tmp`), config/policy/integrity/asset paths under those aliases are rejected
  fail-closed. Not probed on macOS.
- **Pre-existing residuals from earlier rounds:** residual lists in
  `docs/security-review-round27.md` through `docs/security-review-round35.md` remain applicable
  and were not re-audited in depth here.
- **Verification limitations:** cargo fmt/clippy/test/build, full `verify-all`, Unity/MSVC e2e,
  Docker/GitHub Actions/live release verification, live gitleaks execution and paid LLM harnesses
  were not run per instruction. The existing release binary was not rebuilt by this reviewer; its
  probes matched cycle-37 source behavior but do not replace cargo test/clippy. `TASKS.md`
  T87/T88 "clippy/tests clean"/VERIFIED claims and the verify-all/secret-scan claims in
  `docs/NEXUS-LOG.md:49` were not independently verified beyond the checks listed below.
  Uncommitted cycle-38 working-tree changes were not reviewed.

## Checks and test results

Environment: Windows host, Python 3.12.10, existing release binary `target/release/nrea.exe`
version `0.8.0` (observed mtime 2026-12-17 07:11 local, not rebuilt by this reviewer; probes
confirmed cycle-37 behavior). Temp probes were directed to temporary directories under the
approved temp location and removed after review (0 leftovers). No cargo commands were run, no
temp repository copy was made, no full `verify-all` was run, no web tools/paid calls were used,
and no commit/push occurred.

- Committed-blob inspection (`git show`/`git grep`/in-memory Python) of `1acdaf2`:
  `crates/nrea-integrity/src/provenance.rs`, `crates/nrea-integrity/src/manifest.rs`,
  `crates/nrea-core/src/json.rs`, `crates/nrea-core/src/fsutil.rs`,
  `crates/nrea-assets/src/lib.rs`, `crates/nrea-cli/src/main.rs`,
  `crates/nrea-cli/tests/provenance.rs`, `crates/nrea-cli/tests/integration.rs`,
  `docs/cli-reference.md`, `docs/provenance.md`, `docs/security-review-round34.md`,
  `docs/security-review-round35.md`, `docs/index.md`, `docs/testing.md`, `docs/roadmap.md`,
  `docs/nexus-build-log.md`, `docs/release-candidate.md`, `docs/NEXUS-LOG.md`,
  `docs/evidence/*`, `docs/SUBMISSION.md`, `docs/SUBMISSION-CHECKLIST.md`,
  `docs/leaderboard.md`, `CHANGELOG.md`, `STATUS.md`, `TASKS.md`,
  `autopilot/journal/core.md`.
- Release-binary probes (all temp dirs and generated keys removed; no key material, secrets or
  personal paths included in this document):
  - Attestation probes: valid control `attest` exit `0`, `verify --provenance --public-key` exit
    `0`; duplicate manifest path `attest` exit `2`, no provenance file; `schema_version: "9.9"`
    `attest` exit `2`, no provenance file; `algorithm: "md5"` `attest` exit `2`, no provenance
    file; unsafe path `../escape.txt` `attest` exit `2`, no provenance file, `verify --provenance`
    exit `1`; alias duplicate `bin//app.dat` `attest` exit `0` (`files 3`), `verify --provenance
    --public-key` exit `1` (missing 1, signature invalid) (residual).
  - Asset duplicate-path probe: `assets manifest` exit `0`; edited manifest with duplicated asset
    entry and matching `asset_count`/`total_bytes` -> `assets verify` exit `1`, `valid: false`,
    duplicate asset path issue present (runtime control; committed test coverage missing, R36-1).
- Snapshot-matching checks: `python scripts/check-docs-links.py` -> `files=111 local_links=437
  anchors=23 broken=0`, exit `0`; `python scripts/validate-schemas.py` -> `checked=112 failed=0`,
  exit `0`; `python tools/secret_scan.py --all` -> `secret scan ok (--all)`, exit `0`;
  `git diff --check 81a0a2c 1acdaf2` exit `0`; `git diff --shortstat 81a0a2c 1acdaf2` -> `23
  files changed, 647 insertions(+), 32 deletions(-)`; 35 committed security-review documents at
  `1acdaf2`; added-line hygiene over 647 lines -> 0 personal paths/emails/long hex/key-like
  patterns.
- Evidence checks: `sessions.json` 138 rows, models `{'nexus-fireworks/auto'}`, sums 39,020,082
  in / 9,110,560 out, matching `SESSIONS.md:6-7`; `COMMITS.md:3` 134/139 trailer count at the
  generation point (`1b89749`: 139/134); `1acdaf2` has 141 commits / 136 with `Coding-Agent:`
  trailer (consistent).
- Not run: `cargo fmt/clippy/test/build` (instruction: no cargo against shared target); full
  `scripts/verify-all.ps1` / `scripts/verify-all.sh`; full Unity/MSVC e2e scripts;
  Docker/GitHub Actions/live release verification (no web tools); gitleaks live execution (not
  installed on this host); paid LLM harness; uncommitted cycle-38 working-tree changes.

## Overall verdict

At merged snapshot `1acdaf2`, **R35-1 is fixed** (`create_statement` validates manifest
schema_version, algorithm, safe relative paths and exact duplicate `manifest.files` paths before
signing; integration test covers duplicate path, schema `9.9`, algorithm `md5`; release-binary
probes confirm exit `2` and no provenance file for duplicate/schema/algorithm/unsafe-path cases,
with valid control exit `0`; CLI reference provenance wording is accurate). **R35-2 is partially
fixed**: the asset manifest/signature/stream-header duplicate-key and invalid-UTF-8 tests and the
BOM severity/evidence plus BOM+malformed integration assertions are committed and verified, and
runtime strict loaders/duplicate-asset-path rejection behave fail-closed, but envelope invalid
UTF-8, duplicate asset path and broader parent-junction tests are still missing, the
no-provenance assertion is only on the duplicate-path case, and the round-35 appendix/docs claim
R35-2 "fixed" with coverage not present -> **new Low finding R36-1**. No High or Medium new
security defect was found. Manifest attestation validation, asset strict JSON loaders, asset
ancestor link checks, BOM source-map classification/assertions, provenance CLI reference,
docs/index/testing/roadmap/changelog/build-log/release-candidate wording (with R36-1 caveat),
evidence/submission/leaderboard counts (138 sessions, 39,020,082 in / 9,110,560 out), link check
(`437/23/0`), schema (`112/0`), secret scan and changed-file hygiene are accurate/clean at
`1acdaf2`. No commit, push, merge or source edit was performed by this reviewer; the only file
written is `docs/security-review-round36.md`.

## Post-review remediation (cycle 38 development branch)

- **R36-1 fixed:** added asset envelope invalid-UTF-8 test, duplicate asset path manifest test,
  extended asset parent-junction unit test to manifest/signature/keyring/decrypt/rotate paths
  (cycle 39 adds verify_asset_manifest root rejection and stream/keyring decrypt paths), and
  repeated no-provenance-file assertions after schema/algorithm attest failures. Round-35/
  round-34 coverage wording aligned with the actual committed test matrix; cycle 38 also shares
  manifest semantic validation between verify and attest with file_count/total_bytes checks.
  `docs/testing.md` names this round latest and `docs/index.md` links it.
