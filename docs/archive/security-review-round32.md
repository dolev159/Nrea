# Security review round 32 - cycle-33 additions and R31-1..R31-3 remediation

Date: 2026-12-17 (UTC)
Reviewer: independent read-only subagent review of merged snapshot `f05ae9e` (merge
`merge: protection R&D cycle 33 (integrity JSON hardening, ancestor symlink checks, security round 31 fixes)`,
branch `feat/protection-cycle34`); no commit/push/merge performed
State reviewed: commit `f05ae9e` (tree includes cycle-33 strict UTF-8/duplicate-key integrity JSON
loaders, `reject_link_components` ancestor symlink/reparse checks for config/policy, opened-handle
metadata re-checks, `nrea plan` duplicate-key rejection, round-31 remediation appendix, docs
updates, and refreshed evidence)
Status: review only; no source/test/evidence/doc edits other than this document. The only file
written by the reviewer is this document.

Working-tree note: when this review started, `HEAD` was `f05ae9e` on branch
`feat/protection-cycle34` with a clean working tree. Another session modified tracked files for
cycle 34 while this review was in progress (observed at the end of review: `CHANGELOG.md`,
`STATUS.md`, `TASKS.md`, `crates/nrea-assets/src/lib.rs`, `crates/nrea-core/src/json.rs`,
`crates/nrea-scan/src/external.rs`, `crates/nrea-scan/src/scan.rs`, `docs/nexus-build-log.md`,
`docs/release-candidate.md`). Those cycle-34 changes (remaining JSON loaders/assets/gitleaks/
source-map hardening) are not reviewed here. All findings, line numbers and code/doc quotes below
were verified against committed `f05ae9e` blobs via `git show`/`git grep` and in-memory Python
reads; no repository snapshot was copied. Read-only probes used temporary directories under the
approved temp location and the existing release binary `target/release/nrea.exe` (version `0.8.0`;
not rebuilt by this reviewer; observed mtime 2026-12-17 01:27 local, immediately before the
cycle-33 merge; probes confirmed cycle-33 behavior including `nrea plan` duplicate-key rejection
and parent-junction rejection), plus Python 3.12.10; all temp probes were removed after use
(0 leftovers). No cargo commands, no full `verify-all`, no web tools, no paid calls and no
commit/push were used.

## Scope

1. `crates/nrea-integrity/src/manifest.rs` and `crates/nrea-integrity/src/provenance.rs`: strict
   UTF-8 + duplicate-key JSON loading via `nrea_core::json::parse_unique_json` for manifest,
   signature envelope, provenance envelope/statement manifest, and Ed25519 signing/public key
   files (previously `from_slice`/`from_utf8_lossy` accepted duplicate keys last-wins and replaced
   invalid UTF-8).
2. `crates/nrea-core/src/fsutil.rs`: new `reject_link_components` (every existing path component);
   `crates/nrea-cli/src/config.rs` and `crates/nrea-core/src/policy.rs`: all-existing-component
   symlink/reparse checks, pre-open regular-file/metadata checks, opened-handle metadata
   re-checks; parent-junction integration test in `crates/nrea-cli/tests/config.rs`.
3. `crates/nrea-plan/src/lib.rs`: `plan_from_json_str` duplicate-key rejection + unit test.
4. Round-31 remediation appendix in `docs/security-review-round31.md`;
   `docs/cli-reference.md` updated wording; `docs/index.md` round-31 link; `docs/testing.md`
   latest round; `docs/roadmap.md` 31 rounds; cycle-33 `CHANGELOG.md`, `docs/nexus-build-log.md`,
   `docs/release-candidate.md`, `STATUS.md`, `TASKS.md`, `docs/NEXUS-LOG.md`,
   evidence/submission/leaderboard counts.
5. Changed-file hygiene in `b8f0769..f05ae9e` (25 files, 568 added lines).

## New findings

| # | Severity | File:line | Issue | Impact / evidence | Fix |
|---|---|---|---|---|---|
| R32-1 | **Low** (hardening coverage inconsistency; no validation bypass) | `crates/nrea-integrity/src/manifest.rs:23-46` (`read_regular_bounded`), used by `load_signing_key` (`manifest.rs:91-93`) and `load_public_key` (`manifest.rs:110-116`) and the manifest/signature reads; `crates/nrea-integrity/src/provenance.rs:21-47` (`read_bounded`); contrast `crates/nrea-core/src/fsutil.rs:83-105` applied only at `crates/nrea-cli/src/config.rs:46` and `crates/nrea-core/src/policy.rs:485` | The R31-1 ancestor-component fix was applied to config/policy only. The integrity loaders touched in the same cycle still check `fs::symlink_metadata` on the final path component only, so a symlink/junction in an ancestor directory of a `--sign-key`/`--public-key` path (or of a manifest/signature/provenance path whose root was not walk-checked) is followed. | Release-binary probes on the committed behavior (temp dirs and junctions removed): with a directory junction `linked-keys -> real-keys` containing the keypair, `protect <release> --output <out> --sign-key <junction>\signing-key.json` exited `0` (manifest signed) and `verify <out> --public-key <junction>\public-key.json` exited `0` (signature valid), while `scan --policy <junction>\policy.json` and `--config <junction>\cfg.json` through an equivalent junction exited `2` with `contains a symlink or reparse point`. Signing/verification still completed correctly, so there is no integrity bypass; this is the same Low local-input hardening class as the original R31-1, now inconsistent across loaders. Docs wording is accurate because `docs/cli-reference.md:139-141,162-164` scopes all-component rejection to config/policy only. | Call `reject_link_components` in `read_regular_bounded`/`read_bounded` (or in the key loaders) so key and metadata file paths get the same ancestor-component rejection, and extend the parent-junction integration test to `--sign-key`/`--public-key`. |
| R32-2 | **Low** (test-coverage / acceptance-wording precision; behavior verified by probes) | `crates/nrea-integrity/src/manifest.rs:91-130,315-330,443-455`; `crates/nrea-integrity/src/provenance.rs:163-172,249-256,297-306`; `TASKS.md` T79 row | Cycle 33 added no committed regression tests for the new strict integrity loaders: `git diff b8f0769 f05ae9e --stat -- crates/nrea-integrity/` shows only source changes (39 insertions, 11 deletions; no test module changes), and `git grep -ln duplicate f05ae9e -- crates/nrea-integrity` has no matches. T79's acceptance column says "tests/docs" and its evidence says "integrity tests pass", which refers to the pre-existing integrity tests (e.g. the provenance roundtrip/tamper tests), not new duplicate-key/UTF-8 cases. By contrast R31-2's fix added a `plan` duplicate-key unit test (`crates/nrea-plan/src/lib.rs:4284-4288`) and R31-1's fix added the parent-junction integration test. | Runtime probes confirm the behavior is correct (duplicate keys and invalid UTF-8 rejected for manifest, signature, provenance, signing key and public key; see Checks), so this is not a functional defect; the risk is regression without committed tests, plus slightly overbroad T79 wording. | Add unit/integration tests asserting duplicate-key and invalid-UTF-8 rejection for manifest, signature envelope, provenance envelope and key files (mirroring the probe cases), or narrow the T79 wording. |

No Medium, High or Critical new security defect was identified in the reviewed cycle-33
additions. Two Low findings are listed: R32-1 is the ancestor symlink/reparse coverage gap for
integrity key/metadata loaders (the R31-1 fix class not extended to the files cycle 33 touched);
R32-2 is the absence of committed regression tests for the new strict integrity JSON loaders.

## Area assessment and verified-good controls

- **R31-1 remediation verification (fixed for config/policy; residual R32-1 for integrity
  loaders):**
  - New `nrea_core::fsutil::reject_link_components` (`crates/nrea-core/src/fsutil.rs:82-105`)
    walks `path.components()`, accumulates each component, and rejects when
    `fs::symlink_metadata` reports `is_link_or_reparse`; `NotFound` stops the walk (non-existing
    components cannot be links) and other metadata errors fail closed with `cannot stat path
    component`. `Config::load` calls it for both auto-discovered and explicit paths
    (`crates/nrea-cli/src/config.rs:46`); `Policy::load` calls it first
    (`crates/nrea-core/src/policy.rs:485`).
  - Both loaders keep final-component `symlink_metadata` + `is_link_or_reparse` + `is_file`
    checks before opening and re-check the opened handle's metadata `is_file`
    (`config.rs:144-163`, `policy.rs:486-504`).
  - Committed integration test `symlink_config_and_policy_are_rejected_when_supported`
    (`crates/nrea-cli/tests/config.rs:643-697`) now also creates a parent directory symlink
    (Unix) or `mklink /J` junction (Windows) and asserts policy and explicit-config paths through
    it exit `2` with `symlink or reparse point`.
  - Release-binary probes (temp dirs/junctions removed): policy via parent junction exit `2`
    (`policy <path>: path '<path>' contains a symlink or reparse point at '<junction>'`);
    explicit config via parent junction exit `2` (same message class); valid policy control
    exit `0`. On this Windows host junction creation required no admin; file-symlink creation was
    not exercised (same host limitation as round 31).
  - Scope notes (not defects): relative auto-discovered `nrea.config.json` checks components of
    the relative path only (the user's own cwd ancestry is out of scope); on Windows the drive
    prefix component stat is harmless; the check-then-open window remains (see Residual risks).
- **R31-2 remediation verification (fixed):**
  - `plan_from_json_str` parses with `nrea_core::json::parse_unique_json`
    (`crates/nrea-plan/src/lib.rs:257-258`) after the 16 MiB input bound; `cmd_plan` routes
    through it (`crates/nrea-cli/src/main.rs:642`). Unit test asserts duplicate top-level
    `schema_version` is rejected with `duplicate JSON object key` (`lib.rs:4284-4288`).
  - Release-binary probes: valid `nrea scan --json` report accepted by `nrea plan` exit `0`;
    the same report with a duplicated finding severity (`"severity": "high", "severity": "low"`)
    now exits `2` (`invalid scan report JSON: duplicate JSON object key 'severity'`); duplicated
    top-level `schema_version` (`"9.9","1.0"`) exits `2`. The round-31 severity-downgrade
    ambiguity (risk/plan-id change via last-wins) is no longer reachable through the CLI.
  - The cycle-32 changelog/round-30 appendix "CLI JSON/report inputs" wording is now accurate
    for `nrea plan` as well. `plan_from_value` remains a public library entry point taking an
    already-parsed `Value`; CLI input is strict.
- **R31-3 remediation verification (fixed):**
  - `Config::read_bounded` now performs `symlink_metadata` + link/reparse + regular-file checks
    before `File::open` (`crates/nrea-cli/src/config.rs:144-156`), then re-checks opened-handle
    metadata and enforces the 64 KiB bound (`config.rs:157-176`), matching `Policy::load`
    ordering. Explicit-path metadata errors propagate: `reject_link_components` fails closed on
    non-`NotFound` stat errors, and a missing explicit path still surfaces as `read config`.
  - Release-binary probes: a directory passed as `--config` exits `2` with `config <path> is not
    a regular file` (rejected pre-open); a missing explicit `--config` exits `2` with
    `read config <path>: ... (os error 2)` (message preserved, matching the committed
    integration test expectations).
- **New strict integrity JSON loaders (verified good; test gap R32-2):**
  - `load_signing_key` (`manifest.rs:91-108`): bounded regular-file read, strict
    `std::str::from_utf8` (no more lossy replacement), `parse_unique_json`, then hex/32-byte
    Ed25519 key validation. `load_public_key` (`manifest.rs:110-133`): same strict loading for
    JSON key files; raw 64-char hex specs/files still supported.
  - `verify_directory` manifest parsing (`manifest.rs:318-328`): strict UTF-8 +
    `parse_unique_json` + `serde_json::from_value::<Manifest>`; parse failures become
    `manifest_invalid` issues and fail the report. Signature envelope parsing
    (`manifest.rs:443-455`): strict UTF-8 + `parse_unique_json` + `from_value`; failures become
    `signature_invalid` and fail the report.
  - Provenance: `create_statement` manifest parse (`provenance.rs:166-172`), `read_provenance`
    (`provenance.rs:249-256`) and `verify_provenance` envelope parse (`provenance.rs:297-306`)
    all use strict UTF-8 + `parse_unique_json`; envelope parse failure yields a
    `[provenance_invalid]` issue and `valid=false`.
  - `git grep` at `f05ae9e` confirms no remaining non-strict production JSON parse in
    `crates/nrea-integrity` (the only `serde_json::from_slice` left is test code at
    `provenance.rs:605`).
  - Release-binary probes on a signed+attested release (all temp artifacts removed):
    - Control: `verify --public-key <pub>` exit `0` (1 file verified, signature valid,
      provenance OK).
    - Manifest with a duplicated `size` key in the first file record: exit `1`,
      `[manifest_invalid] ... cannot parse manifest: duplicate JSON object key 'size'`.
    - Manifest with appended invalid UTF-8 byte: exit `1`, `manifest is not valid UTF-8`.
    - Signature envelope with duplicated `algorithm`: exit `1`,
      `[signature_invalid] ... parse signature: duplicate JSON object key 'algorithm'`.
    - Signature with appended invalid UTF-8: exit `1`, `signature is not valid UTF-8`.
    - Provenance envelope with duplicated `schema_version`: `provenance: FAILED` with
      `[provenance_invalid] ... parse provenance: duplicate JSON object key 'schema_version'`;
      exit `1` when `--provenance` is passed (see residual note on opt-in gating).
    - Provenance with appended invalid UTF-8: `provenance: FAILED`, `provenance is not valid
      UTF-8`; exit `1` with `--provenance`.
    - Signing key with duplicated `private_key`: `protect --sign-key` exit `2`,
      `parse key ...: duplicate JSON object key 'private_key'`; key with invalid UTF-8 exit `2`,
      `key file ... is not valid UTF-8`.
    - Trusted public key JSON with duplicated `public_key`: `verify --public-key` exit `1`,
      `[signature_invalid] ... cannot load trusted public key: parse public key ...: duplicate
      JSON object key 'public_key'`; invalid UTF-8 public key file exit `1`, `public key file
      ... is not valid UTF-8`.
  - Parser semantics preserved: `parse_unique_json` still rejects trailing input via `de.end()`
    and non-finite numbers, serde_json's default recursion limit keeps deeply nested input
    fail-closed, integer fields round-trip through `visit_i64`/`visit_u64`, and fractional
    numbers for integer fields remain rejected through `from_value` (same as the previous
    `from_slice` behavior).
- **Docs accuracy at `f05ae9e`:**
  - `docs/security-review-round31.md` post-review remediation appendix accurately records the
    R31-1/R31-2/R31-3 fixes and the cycle-33 strict integrity loading; verified against the
    committed code and probes above.
  - `docs/cli-reference.md:139-141` (config) and `:162-164` (policy) now say symlinks/reparse
    points on any existing path component are rejected and metadata is checked before opening /
    re-checked on the opened handle; this matches the implementation and probes, and is correctly
    scoped to config/policy (no overpromise for key files; see R32-1).
  - `docs/index.md:135` links `security-review-round31.md`; `docs/testing.md:297` names round 31
    as latest; `docs/roadmap.md:63` says "Thirty-one internal security review rounds", matching
    31 committed security-review documents at `f05ae9e` (`docs/security-review.md` plus rounds
    2-31, verified via `git ls-tree`). This round-32 document is the only file written by the
    reviewer; index/testing/roadmap updates for round 32 remain for the next cycle.
  - `CHANGELOG.md` cycle-33 entry, `docs/nexus-build-log.md` cycle-33 entry,
    `docs/release-candidate.md:58-59`, `STATUS.md` cycle-33 bullet, `TASKS.md` T77/T79/T80 rows,
    and `docs/NEXUS-LOG.md:45` accurately describe the strict integrity loaders, ancestor
    symlink/reparse checks, opened-handle re-checks, `nrea plan` duplicate-key rejection and
    docs index round 31. Precision caveats: T79 "tests" refers to pre-existing integrity tests
    (R32-2); T77's all-components claim is config/policy-scoped (accurate); the NEXUS-LOG
    verify-all/secret-scan claims were not independently re-run (see limitations).
  - Evidence refresh: `docs/evidence/sessions.json` has 134 rows, all models
    `nexus-fireworks/auto`, token sums 33,879,235 input / 8,840,277 output, matching
    `docs/evidence/SESSIONS.md:6-7`, `docs/SUBMISSION.md`, `docs/SUBMISSION-CHECKLIST.md` and
    `docs/leaderboard.md:255` (generated 2026-12-16 23:28 UTC). `docs/evidence/COMMITS.md:3`
    states 122 of 127 commits with a `Coding-Agent` trailer at the evidence generation point;
    `f05ae9e` has 129 commits / 124 trailers after the docs refresh and merge commits
    (consistent: +2 commits, +2 trailers).
- **Hygiene at `f05ae9e`:** `git diff --check b8f0769 f05ae9e` exit `0`; `git diff --shortstat
  b8f0769 f05ae9e` -> `25 files changed, 568 insertions(+), 68 deletions(-)`; added-line scan
  over all 568 added lines found 0 user-home/personal paths, 0 email addresses and 0 long
  hex/key patterns. No secrets were staged or committed by this reviewer.

## Residual risks

- **R32-1 follow-up:** extend `reject_link_components` to the integrity key/metadata readers
  (`read_regular_bounded`/`read_bounded`) and add parent-junction coverage for
  `--sign-key`/`--public-key`.
- **R32-2 follow-up:** add committed duplicate-key/invalid-UTF-8 regression tests for manifest,
  signature, provenance and key loaders.
- **Check-then-open timing (R31-1 residual, unchanged):** `reject_link_components` and the
  pre-open `symlink_metadata` checks precede `File::open`; the opened-handle re-check verifies
  `is_file` but cannot detect a link swapped in between check and open (on Windows the opened
  handle's metadata describes the target). Exploiting this needs a local attacker racing a
  writable path against a CLI invocation; impact is bounded by signature/manifest verification
  and the trusted-input nature of these files. No-follow opens would close this further.
- **Pre-existing opt-in provenance gating (observed during probes, not cycle-33):** an invalid
  provenance envelope prints `provenance: FAILED` and a `[provenance_invalid]` issue but
  `nrea verify` exits `0` unless `--provenance` is passed (`crates/nrea-cli/src/main.rs`
  `provenance_ok = !provenance || (pv.present && pv.valid)`; the flag is documented in
  `verify --help` as "fail if it is missing or invalid"). `docs/cli-reference.md` does not
  document the provenance options at all (0 matches for "provenance"), a pre-existing docs gap.
- **Pre-existing manifest semantics (not cycle-33):** duplicate `files` array entries for the
  same path remain last-wins in the verifier's `BTreeMap` (`manifest.rs` `expected.insert`);
  manifests are normally signed, so this is signer-controlled input, but a duplicate-path
  rejection would be stricter.
- **Pre-existing JSON loaders outside the cycle-33 strict set (verified at `f05ae9e`; cycle-34
  working-tree changes by another session are not reviewed):** asset manifest/signature/key/
  envelope/header loaders use `serde_json::from_str`/`from_slice` without duplicate-key
  rejection (`crates/nrea-assets/src/lib.rs:538,708,867,1172,1499,1613,1828,1860,1994`);
  external gitleaks report parsing uses `from_utf8_lossy` + plain parse
  (`crates/nrea-scan/src/external.rs:423-433`); artifact `package.json` parsing uses plain
  `serde_json::Value` (`crates/nrea-scan/src/scan.rs:320`).
- **Test-coverage residuals:** the parent-junction/symlink integration test silently skips when
  link creation is not permitted (Windows file symlinks need privilege); no committed test
  covers an explicit `--config` file symlink or integrity key paths through junctions (R32-1);
  integrity strict loaders lack committed tests (R32-2).
- **Pre-existing residuals from earlier rounds:** residual lists in
  `docs/security-review-round27.md` through `docs/security-review-round31.md` remain applicable
  and were not re-audited in depth here (including `SafeExceptionMessage` redaction boundary,
  Unity e2e evidence publish, .NET verifier/offline evaluator TOCTOU, baseline id-only matching/
  trusted-baseline semantics, advisory AI logic markers, HTML `--html` second `scan_directory`
  TOCTOU, Unix archive permissions, descendant process cleanup, external adapter probes, legacy
  encryption memory cap, server isolation limiter eviction, Node/Python TOCTOU, paid-LLM
  approval provenance, and tag-pinned composite action upload actions).
- **Verification limitations:** cargo fmt/clippy/test/build, full `verify-all`, Unity/MSVC e2e,
  Docker/GitHub Actions/live release verification, gitleaks live execution and paid LLM
  harnesses were not run per instruction. The existing release binary was not rebuilt by this
  reviewer; its probes matched cycle-33 source behavior but do not replace cargo test/clippy.
  `TASKS.md` T79/T80 "passes; clippy clean"/VERIFIED claims and the verify-all/secret-scan
  claims in `docs/NEXUS-LOG.md:45` were not independently verified.

## Checks and test results

Environment: Windows host, Python 3.12.10, existing release binary `target/release/nrea.exe`
version `0.8.0` (observed mtime 2026-12-17 01:27 local, not rebuilt by this reviewer; probes
confirmed cycle-33 behavior). Temp probes were directed to temporary directories under the
approved temp location and removed after review (0 leftovers). No cargo commands were run, no
temp repository copy was made, no full `verify-all` was run, no web tools/paid calls were used,
and no commit/push occurred.

- Committed-blob inspection (`git show`/`git grep`/in-memory Python) of `f05ae9e`:
  `crates/nrea-integrity/src/manifest.rs`, `crates/nrea-integrity/src/provenance.rs`,
  `crates/nrea-core/src/fsutil.rs`, `crates/nrea-core/src/json.rs`,
  `crates/nrea-core/src/policy.rs`, `crates/nrea-cli/src/config.rs`,
  `crates/nrea-cli/src/main.rs`, `crates/nrea-cli/tests/config.rs`,
  `crates/nrea-plan/src/lib.rs`, `crates/nrea-core/src/lib.rs`, `docs/cli-reference.md`,
  `docs/security-review-round31.md`, `docs/index.md`, `docs/testing.md`, `docs/roadmap.md`,
  `CHANGELOG.md`, `docs/nexus-build-log.md`, `docs/release-candidate.md`, `STATUS.md`,
  `TASKS.md`, `docs/NEXUS-LOG.md`, `docs/evidence/*`, `docs/SUBMISSION.md`,
  `docs/SUBMISSION-CHECKLIST.md`, `docs/leaderboard.md`, and pre-existing residual loaders in
  `crates/nrea-assets/src/lib.rs`, `crates/nrea-scan/src/external.rs`,
  `crates/nrea-scan/src/scan.rs`.
- Release-binary probes (29 checks total across four probe scripts; all temp dirs, junctions and
  generated keys removed; no key material included in this document):
  - `nrea plan`: valid report exit `0`; duplicate finding severity exit `2` (`duplicate JSON
    object key 'severity'`); duplicate top-level `schema_version` exit `2`.
  - Signed release lifecycle: `keygen`, `protect --sign-key`, `attest`, `verify --public-key`
    control all exit `0` (1 file verified, signature valid, provenance OK).
  - Strict loaders: manifest duplicate key exit `1` (`manifest_invalid`); manifest invalid UTF-8
    exit `1`; signature duplicate key exit `1` (`signature_invalid`); signature invalid UTF-8
    exit `1`; provenance duplicate key and invalid UTF-8 report `provenance: FAILED` and gate
    exit `1` with `--provenance` (exit `0` without the flag, pre-existing opt-in semantics);
    signing-key duplicate `private_key` exit `2`; signing-key invalid UTF-8 exit `2`; trusted
    public-key duplicate `public_key` exit `1` (`cannot load trusted public key ... duplicate
    JSON object key 'public_key'`); public-key invalid UTF-8 exit `1`.
  - Junction probes: policy via parent junction exit `2`; explicit config via parent junction
    exit `2`; signing key via parent junction exit `0` (R32-1); public key via parent junction
    exit `0` (R32-1); valid policy control exit `0`.
  - Config ordering: directory as `--config` exit `2` (`is not a regular file`, pre-open);
    missing explicit `--config` exit `2` (`read config ... os error 2`).
  - Two initial probe failures were probe-authoring artifacts, not product defects: provenance
    exit-code expectations lacked `--provenance`, and one crafted public-key file contained a
    double comma (malformed JSON, still rejected fail-closed exit `1` with `key must be a
    string`); corrected probes passed.
- Snapshot-matching checks (run while `docs/` matched `f05ae9e`; only source files were modified
  by the other session at that time): `python scripts/check-docs-links.py` ->
  `files=107 local_links=432 anchors=23 broken=0`, exit `0` (matches the 432/23/0 counts in
  `TASKS.md` T33/T50/T67 and `docs/NEXUS-LOG.md:45`); `python scripts/validate-schemas.py` ->
  `checked=112 failed=0`; `git diff --check b8f0769 f05ae9e` exit `0`; `git diff --shortstat
  b8f0769 f05ae9e` -> `25 files changed, 568 insertions(+), 68 deletions(-)`; 31 committed
  security-review documents at `f05ae9e`; added-line hygiene over 568 lines -> 0 personal
  paths/emails/long hex.
- Evidence checks: `sessions.json` 134 rows, models `{'nexus-fireworks/auto'}`, sums
  33,879,235 in / 8,840,277 out, matching `SESSIONS.md:6-7`; `COMMITS.md:3` 122/127 trailer
  count at the generation point; `f05ae9e` has 129 commits / 124 with `Coding-Agent:` trailer
  (consistent).
- Not run: `cargo fmt/clippy/test/build` (instruction: no cargo against shared target); full
  `scripts/verify-all.ps1` / `scripts/verify-all.sh`; full Unity/MSVC e2e scripts;
  Docker/GitHub Actions/live release verification (no web tools); gitleaks live execution;
  paid LLM harness; cycle-34 working-tree changes.

## Overall verdict

At merged snapshot `f05ae9e`, **R31-1, R31-2 and R31-3 are fixed**: config and policy reject
symlink/reparse points on every existing path component with pre-open regular-file checks and
opened-handle metadata re-checks (parent-junction integration test committed; junction probes
exit `2`), `nrea plan` scan-report input rejects duplicate keys at any depth (unit test committed;
probes exit `2`), and config metadata is checked before opening with explicit-path errors
propagated (missing-path `read config` message preserved). **The new strict integrity JSON
loaders work as documented**: manifest, signature, provenance and Ed25519 key files require valid
UTF-8 and reject duplicate object keys fail-closed, confirmed by 29 release-binary probe checks
and by the absence of non-strict production JSON parses in `crates/nrea-integrity` at `f05ae9e`.
Two new **Low** findings: R32-1 (ancestor symlink/reparse coverage not extended to integrity
key/metadata loaders; key-via-junction probes still exit `0`) and R32-2 (no committed regression
tests for the new strict integrity loaders; T79 wording slightly overbroad). No High, Medium or
Critical new security defect was found. Docs index/testing/roadmap, round-31 remediation
appendix, cycle-33 changelog/build-log/release-candidate/STATUS/TASKS/NEXUS-LOG, docs-link
(`107/432/23/0`), schema (`112/0`), evidence/submission counts and changed-file hygiene are
accurate/clean at `f05ae9e` with the R32-1/R32-2 precision caveats. No commit, push, merge or
source edit was performed by this reviewer; the only file written is this document.

## Post-review remediation (cycle 34 development branch)

- **R32-1 fixed:** `nrea_integrity::manifest::read_regular_bounded` and
  `nrea_provenance::read_bounded` now call `reject_link_components` before their final
  component/regular-file checks, so manifest, signature, provenance, signing-key and public-key
  paths reject a symlink/reparse point in any existing ancestor. Integration test creates a parent
  junction and verifies `--sign-key` exits `2` and `--public-key` fails closed with the symlink/
  reparse message.
- **R32-2 fixed:** added integration test `strict_integrity_json_inputs_fail_closed`: duplicate
  keys in manifest, signature envelope and provenance envelope each fail verification with
  `duplicate JSON object key`; invalid-UTF-8 signing key exits `2`. Cycle 34 also extends strict
  UTF-8/duplicate-key parsing to asset manifest/signature/key/envelope/stream-header loaders,
  gitleaks reports and source-map JSON detection with helper/gitleaks tests.

Note (cycle 35): source-map detection reads bounded lossy text and then uses the duplicate-key
parser; duplicate-key or JSON-like unparseable `.map` files are now classified fail-closed as
source-map candidates (see round 33 R33-1/R33-3), not strict UTF-8 rejection.
