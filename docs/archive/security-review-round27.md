# Security review round 27 - cycle-28 additions and policy schema/loader parity

Date: 2026-12-16 (UTC)
Reviewer: independent read-only subagent review of merged snapshot `710c762` (merge
`merge: protection R&D cycle 28 (strict policy validation, security round 26)`, branch
`feat/protection-cycle29`); no commit/push/merge performed
State reviewed: commit `710c762` (tree includes strict unknown-field validation for all seven
policy structs, core unit test and CLI integration test, tightened `schemas/policy.schema.json`,
CLI reference policy-validation paragraph, security review round 26 document, docs
index/testing/roadmap updates, cycle-28 changelog/build-log/release-candidate/NEXUS-LOG entries,
and refreshed evidence)
Status: review only; no source/test/evidence/doc edits other than this document. The only file
written by the reviewer is this document.

Working-tree note: when this review started, `HEAD` was `710c762` and the working tree was clean.
Another session later modified tracked files for cycle 29 while this review was in progress
(observed at the time of writing: `CHANGELOG.md`, `STATUS.md`, `TASKS.md`,
`crates/nrea-cli/src/baseline.rs`, `crates/nrea-cli/tests/baseline.rs`,
`docs/nexus-build-log.md`, `docs/release-candidate.md`). Those cycle-29 changes are not reviewed
here. All findings, line numbers and code/doc quotes below were verified against committed
`710c762` blobs via `git show` and in-memory Python reads; no repository snapshot was copied. The
docs-link check and schema validation were run while the in-scope docs/schema still matched
`710c762`. Read-only probes used temporary directories under the approved temp location and the
existing release binary `target/release/nrea.exe` (version `0.8.0`, observed to include the
cycle-28 unknown-field rejection behavior); all temp probes were removed after use. No cargo
commands, no full `verify-all`, no web tools and no paid calls were used.

## Scope

1. Strict policy validation: `crates/nrea-core/src/policy.rs` `#[serde(default,
   deny_unknown_fields)]` on all seven policy structs (`Limits`, `ScanRules`, `ProtectRules`,
   `AssetPolicy`, `ArchitecturePolicy`, `VerificationPolicy`, `Policy`), unit test
   `rejects_unknown_fields_fail_closed`; `crates/nrea-cli/tests/config.rs`
   `policy_with_unknown_field_fails_closed` (CLI exit `2`); `schemas/policy.schema.json` full
   nested properties and `additionalProperties: false`; `docs/cli-reference.md` policy validation
   paragraph.
2. Cycle-28 docs: `docs/security-review-round26.md` (no-findings note), `docs/index.md` round-26
   link, `docs/testing.md` latest round, `docs/roadmap.md` 26 rounds,
   changelog/build-log/release-candidate/NEXUS-LOG accuracy.
3. Evidence/submission count refresh and changed-file hygiene in the cycle-28 merge diff
   (`710c762^1..710c762`, 21 changed files total).

## New findings

| # | Severity | File:line | Issue | Impact / evidence | Fix |
|---|---|---|---|---|---|
| R27-1 | **Low** (schema/runtime validation parity only; runtime remains fail-closed; no gate or security bypass) | `schemas/policy.schema.json:8,19-20,56-57`; `crates/nrea-core/src/policy.rs:316-317,330-334,425-468`; `docs/cli-reference.md:160-165` | Cycle 28 added complete nested properties and `additionalProperties: false`, but the policy schema still does not match `Policy::validate()` and serde defaults in either direction: (a) `limits.max_total_bytes` is declared `minimum: 0` with no maximum (`schemas/policy.schema.json:19`), while `Policy::validate` requires `1..=1099511627776` (`crates/nrea-core/src/policy.rs:438-442`); (b) `limits.max_file_read_bytes` has no maximum (`schemas/policy.schema.json:20`), while `Policy::validate` caps it at `1073741824` (`policy.rs:443-448`); (c) `protect.metadata_prefix` and `protect.private_dir_suffix` are only `type: string` (`schemas/policy.schema.json:56-57`), while `Policy::validate` fixes the prefix to `nrea-` (`crates/nrea-core/src/lib.rs:19`; `policy.rs:449-454`) and rejects unsafe suffixes (`policy.rs:455-467`); (d) the schema requires `schema_version`, `name` and `profile` (`schemas/policy.schema.json:8`), while `Policy` has `#[serde(default)]` (`policy.rs:316-317`) and `Default` delegates to `for_profile(Standard)` (`policy.rs:330-334`), so the loader accepts partial top-level policies. Some range/required mismatches pre-date cycle 28, but the cycle-28 schema update and the CLI-reference sentence "limits must be in range" (`docs/cli-reference.md:161`) still present the schema as the policy contract without full loader parity. | Release-binary probes against the committed schema and loader (temp dirs removed): `max_total_bytes` `0` and `1099511627777` both pass schema validation but CLI exits `2` (`limits.max_total_bytes must be between 1 and 1099511627776`), while boundary `1099511627776` exits `0`; `max_file_read_bytes` `1073741825` passes schema validation but CLI exits `2` (`must be between 1 and 1073741824`), while boundary `1073741824` exits `0`; `metadata_prefix: "custom-"`, `private_dir_suffix: "../evil"` and `"-private:"` all pass schema validation but CLI exits `2`; policies missing `schema_version`, `name` or `profile` (and `{}`) are rejected by the schema but accepted by the CLI (exit `0`, standard defaults). Impact is schema/CI false confidence for schema-valid but loader-rejected policies, and schema rejection of loader-accepted partial policies. Unknown fields are not affected: all seven structs reject them and the schema has `additionalProperties: false` on the root and all six nested sections. | Align the schema with the loader: set `max_total_bytes` `minimum: 1` / `maximum: 1099511627776` and `max_file_read_bytes` `maximum: 1073741824`; constrain `metadata_prefix` to `"nrea-"`; express or clearly document the `private_dir_suffix` constraints; and resolve the top-level required-field mismatch (either require `schema_version`/`name`/`profile` in the loader or make them optional in the schema and document defaulting). Add schema/loader parity regression tests for boundary limits, prefix/suffix constraints and partial top-level policies. |

No Medium, High or Critical code security defect was identified in the reviewed cycle-28 additions.
One new Low schema/runtime validation-parity finding is listed above; its runtime behavior remains
fail-closed.

## Area assessment and verified-good controls

- **Strict policy unknown-field validation (`crates/nrea-core/src/policy.rs:105-106,125-126,
  219-220,255-256,293-294,300-301,316-317`):**
  - All seven policy structs carry `#[serde(default, deny_unknown_fields)]`: `Limits` (`:106`),
    `ScanRules` (`:126`), `ProtectRules` (`:220`), `AssetPolicy` (`:256`),
    `ArchitecturePolicy` (`:294`), `VerificationPolicy` (`:301`) and `Policy` (`:317`).
    `Profile` and `Severity` are enums, so unknown variants fail deserialization by default.
  - `Policy::load` (`policy.rs:402-423`) opens the file once, reads at most 1 MiB plus one byte
    and rejects larger files, parses JSON with `serde_json::from_str` (unknown-field errors are
    mapped to `parse policy ...`), then calls `Policy::validate()` (`:425-468`). CLI policy
    resolution (`crates/nrea-cli/src/main.rs:451-485`) routes explicit `--policy`, config
    `policy`, and default profiles through `Policy::load`; errors propagate to `main`
    (`main.rs:2235-2243`) and exit `2`.
  - Core unit test `rejects_unknown_fields_fail_closed` (`policy.rs:551-572`) injects an unknown
    top-level field and an unknown field in each of the six nested sections and asserts
    deserialization error. CLI integration test `policy_with_unknown_field_fails_closed`
    (`crates/nrea-cli/tests/config.rs:478-496`) injects `scan.typo_field`, runs `scan --policy`,
    asserts exit `2` and stderr containing `unknown field`.
  - Release-binary probes on `710c762` (temp dirs removed): valid generated starter policy scan
    exits `0`; unknown field at top level and in each of `limits`, `scan`, `protect`, `assets`,
    `architecture`, `verification` exits `2` with `unknown field`; a config-referenced policy with
    an unknown `assets` field fails closed via auto-discovered `nrea.config.json` for both `scan`
    and `verify` (exit `2`, stderr contains `unknown field`); a duplicate top-level JSON key
    exits `2` (`duplicate field`); wrong-case profile `Standard` exits `2` (`unknown variant`).
    Generated `init` policies (default, hardened, game, app, agent, strict) all validate against
    the schema and scan with exit `0`.
- **Policy schema field coverage (`schemas/policy.schema.json:1-86`):**
  - In-memory comparison of committed Rust struct fields vs schema properties found exact
    name/order coverage for all seven structs: `Limits` 4, `ScanRules` 13, `ProtectRules` 12,
    `AssetPolicy` 3, `ArchitecturePolicy` 2, `VerificationPolicy` 2, `Policy` 9. The root object
    and all six nested policy objects have `additionalProperties: false`.
  - `profile` enum matches the four lowercase Rust `Profile` variants; `verification.fail_on`
    enum matches the five lowercase `Severity` variants; `schema_version` const `"1.0"` matches
    `POLICY_SCHEMA_VERSION` (`crates/nrea-core/src/lib.rs:13`). No unknown-field acceptance gap
    was found in the schema; the range/constraint/required mismatches are R27-1.
- **CLI reference and cycle-28 docs at `710c762`:**
  - `docs/cli-reference.md:160-165` accurately states that policy files are validated
    fail-closed for `schema_version`, limit ranges, prefix/suffix restrictions, and unknown fields
    at the top level and inside all six nested sections, and links the policy schema; the
    schema-parity caveat is R27-1.
  - `docs/security-review-round26.md` accurately scopes its review to `155df72` (lines 1-25),
    records no new Low/Medium/High/Critical findings for cycle 27 (lines 52-55), states the
    verdict (lines 226-241), and its post-review note (lines 243-247) notes cycle-28 policy
    unknown-field rejection/schema tightening plus testing/index updates. R27-1 is a new
    cycle-28 schema-parity finding, not a contradiction of round 26's cycle-27 findings.
  - `docs/index.md:130` links `security-review-round26.md`; `docs/testing.md:297` names round 26
    as the latest round; `docs/roadmap.md:63` says "Twenty-six internal security review rounds",
    matching the 26 committed review documents (`docs/security-review.md` plus rounds 2-26,
    verified via `git ls-tree`).
  - `CHANGELOG.md:9-16`, `docs/nexus-build-log.md:314-320`,
    `docs/release-candidate.md:48-49` and `docs/NEXUS-LOG.md:40` accurately describe cycle-28
    unknown-field validation, schema tightening, unit/CLI tests, CLI-reference documentation,
    round-26 no-findings review, and docs-index round 26. `docs/release-candidate.md:5-10,48-49`
    marks cycle 28 untagged while v0.8.0 remains the latest verified release. The build-log entry
    date `2026-12-17` is the local presentation date; commit `710c762` is
    `2026-12-16T22:12:00Z`, and `docs/NEXUS-LOG.md:40` uses the UTC date `2026-12-16`.
- **Evidence, docs checks and hygiene at `710c762`:**
  - Snapshot-matching tree checks: `python scripts/check-docs-links.py` ->
    `docs link check: files=102 local_links=427 anchors=23 broken=0`, exit `0`, matching the
    `427/23/0` claim in `docs/NEXUS-LOG.md:40` and `TASKS.md` T33/T50/T67; `python
    scripts/validate-schemas.py` -> `schema validation: checked=112 failed=0`, matching the
    `112/0` claim. `python tools/secret_scan.py --all` -> `secret scan ok (--all)` (run while
    cycle-29 working-tree edits were present; cycle-28 changed-file hygiene was checked
    separately from committed blobs).
  - `docs/evidence/sessions.json` has 129 rows, all models `nexus-fireworks/auto`, token sums
    32,263,008 input / 8,521,852 output, matching `docs/evidence/SESSIONS.md:3-7`,
    `docs/SUBMISSION.md`, `docs/SUBMISSION-CHECKLIST.md` and `docs/leaderboard.md` (generated
    2026-12-16 22:11 UTC).
  - `docs/evidence/COMMITS.md:3` reports 107 of 112 commits with a `Coding-Agent:` trailer,
    matching commit `241e503` (112 commits / 107 trailers) at evidence generation; evidence commit
    `fa720c5` has 113/108 and merge `710c762` has 114/109, the expected post-evidence
    commit/merge lag.
  - Changed-file hygiene over the 21 files in `710c762^1..710c762` (435 added lines): 0
    user-home/personal paths, 0 email addresses, 0 AWS/GitHub/sk/private-key/API-key assignment
    patterns; `git diff --check` exit `0`.

## Residual risks

- **R27-1 schema parity follow-up:** the schema/loader divergence in R27-1 is not fixed by this
  review (the reviewer was instructed to write only this document). Align the bounds,
  prefix/suffix constraints and top-level required behavior, and add schema/loader parity tests in
  the next cycle.
- **Docs follow-up after this review:** at `710c762`, `docs/roadmap.md:63` says 26 rounds,
  `docs/testing.md:297` names round 26 latest, and `docs/index.md:130` is the last round link;
  this round-27 document is not yet linked or counted. Update the roadmap count to 27, name round
  27 as latest in `docs/testing.md`, and link it from `docs/index.md` in the next cycle.
- **Test coverage residuals:** the CLI integration test covers only a nested `scan.typo_field`
  via `scan --policy`; the core unit test covers top-level and all six nested sections but does
  not exercise CLI exit codes for each section, config-referenced policies, or other
  policy-using commands (`verify`, `protect`, `attest`, `ai scan`). The release-binary probes
  covered representative cases (all seven sections, config-referenced `scan`/`verify`, duplicate
  keys), but the Rust test suite was not rerun by this reviewer. No schema-vs-loader parity test
  exists yet (R27-1).
- **Policy loader pre-existing residual:** `Policy::load` uses `String::from_utf8_lossy`
  (`crates/nrea-core/src/policy.rs:418`), so invalid UTF-8 bytes inside JSON string values can be
  replaced with U+FFFD and accepted, unlike config loading which rejects non-UTF-8
  (`crates/nrea-cli/src/config.rs:168`). Unknown fields still fail closed; this pre-dates cycle 28
  and is noted for completeness.
- **Pre-existing residuals from earlier rounds:** the residual list in
  `docs/security-review-round26.md:160-168` remains applicable and was not re-audited in depth
  here (config symlink-follow/trusted auto-discovered config, `SafeExceptionMessage` redaction
  boundary, Unity e2e evidence publish, .NET verifier/offline evaluator TOCTOU, baseline id-only
  matching/trusted-baseline semantics, advisory AI logic markers, HTML `--html` second
  `scan_directory` TOCTOU, Unix archive permissions, descendant process cleanup, external adapter
  probes, legacy encryption memory cap, server isolation limiter eviction, Node/Python TOCTOU,
  paid-LLM approval provenance, and tag-pinned composite action upload actions).
- **Cycle-29 working-tree changes not reviewed:** baseline/test and docs changes observed during
  this review are outside `710c762` and not reviewed here.
- **Verification limitations:** cargo fmt/clippy/test/build, full `verify-all`, Unity/MSVC e2e,
  Docker/GitHub Actions/live release verification, and paid LLM harnesses were not run per
  instruction. The existing release binary was not rebuilt by this reviewer; source behavior was
  verified by committed-blob reads and release-binary probes.

## Checks and test results

Environment: Windows host, Python 3.12.10, `jsonschema` 4.26.0, existing release binary
`target/release/nrea.exe` version `0.8.0`. Temp probes were directed to temporary directories
under the approved temp location and removed after review (no `nrea-r27-*` leftovers). No cargo
commands were run, no temp repository copy was made, no full `verify-all` was run, no web
tools/paid calls were used, and no commit/push occurred.

- Committed-blob inspection (`git show`/`git grep`/in-memory Python) of `710c762`:
  `crates/nrea-core/src/policy.rs`, `crates/nrea-core/src/lib.rs`,
  `crates/nrea-cli/src/main.rs`, `crates/nrea-cli/src/config.rs`,
  `crates/nrea-cli/tests/config.rs`, `crates/nrea-cli/tests/presets.rs`,
  `schemas/policy.schema.json`, `schemas/config.schema.json`, `docs/cli-reference.md`,
  `docs/security-review-round26.md`, `docs/index.md`, `docs/testing.md`, `docs/roadmap.md`,
  `CHANGELOG.md`, `docs/nexus-build-log.md`, `docs/release-candidate.md`, `docs/NEXUS-LOG.md`,
  `docs/evidence/*`, `docs/SUBMISSION.md`, `docs/SUBMISSION-CHECKLIST.md`,
  `docs/leaderboard.md`, `STATUS.md`, `TASKS.md`, and `autopilot/journal/core.md`.
- In-memory schema/Rust field comparison: all seven structs match schema property names/order;
  all seven object nodes (root + six nested) have `additionalProperties: false`.
- Snapshot-matching tree checks: `python scripts/check-docs-links.py` -> `files=102
  local_links=427 anchors=23 broken=0`, exit `0`; `python scripts/validate-schemas.py` ->
  `checked=112 failed=0`; `python tools/secret_scan.py --all` -> `secret scan ok (--all)`.
- Release-binary probes (temp dirs removed, generated `nrea.policy.json` base):
  - `scan --policy` with valid generated policy -> exit `0`; generated default, hardened, game,
    app, agent and strict policies all schema-valid and scan exit `0`.
  - Unknown field in top-level and in each of `limits`, `scan`, `protect`, `assets`,
    `architecture`, `verification` -> schema-invalid and CLI exit `2` (`unknown field`).
  - Config-referenced policy with unknown `assets` field via auto-discovered `nrea.config.json`
    -> `scan` exit `2`, `verify` exit `2` (`unknown field`).
  - Duplicate top-level JSON key -> exit `2` (`duplicate field`); profile `"Standard"` -> exit
    `2` (`unknown variant`).
  - Schema/loader divergence probes: `max_total_bytes` `0` and `1099511627777` schema-valid but
    CLI exit `2`; `1099511627776` schema-valid and CLI exit `0`; `max_file_read_bytes`
    `1073741825` schema-valid but CLI exit `2`; `1073741824` schema-valid and CLI exit `0`;
    `metadata_prefix: "custom-"`, `private_dir_suffix: "../evil"` and `"-private:"` schema-valid
    but CLI exit `2`; missing `schema_version`/`name`/`profile` and `{}` schema-invalid but CLI
    exit `0`.
- Evidence/hygiene checks: `sessions.json` 129 rows, models `['nexus-fireworks/auto']`, sums
  32,263,008 in / 8,521,852 out; `SESSIONS.md` header matches; commit/trailer counts
  `241e503=112/107`, `fa720c5=113/108`, `710c762=114/109`; changed-file hygiene over 21 files
  in `710c762^1..710c762` clean (0 personal paths/emails/keys); `git diff --check` clean.
- Not run: `cargo fmt/clippy/test/build` (instruction: no cargo against shared target); full
  `scripts/verify-all.ps1` / `scripts/verify-all.sh`; full Unity/MSVC e2e scripts;
  Docker/GitHub Actions/live release verification (no web tools); paid LLM harness; cycle-29
  working-tree changes.

## Overall verdict

Strict policy validation at merged snapshot `710c762` is **fail-closed for unknown fields**:
all seven policy structs use `deny_unknown_fields`, `Policy::load` parses and validates before
use, and the CLI maps failures to exit `2`. The schema has exact property-name coverage and
`additionalProperties: false` on the root and all six nested sections; unit/CLI tests and
release-binary probes confirm unknown top-level/nested fields, config-referenced unknown fields
and duplicate keys are rejected. One **Low** finding remains: **R27-1**, schema/runtime
validation-parity gaps in limit bounds, prefix/suffix constraints and top-level required fields
versus serde defaults (schema can accept loader-rejected policies or reject loader-accepted
partial policies; runtime stays fail-closed, so no security/gate bypass). No High, Medium or
Critical defect was found. Cycle-28 docs (round-26 no-findings note, index round-26 link, testing
latest round, roadmap 26-round count, changelog/build-log/release-candidate/NEXUS-LOG) and
evidence/submission counts are accurate at `710c762`; docs-link (`427/23/0`), schema
(`112/0`) and secret-scan checks pass; changed-file hygiene is clean. Follow-up items are R27-1
schema parity and the round-27 docs index/testing/roadmap updates. No commit, push, merge or
source edit was performed by this reviewer; the only file written is this document.

## Post-review remediation (cycle 29 development branch)

- **R27-1 fixed:** `crates/nrea-core/src/policy.rs` now requires top-level `schema_version`,
  `name`, and `profile` during deserialization (nested sections still default) and adds loader
  tests for partial top-level policies and limit ceilings; `schemas/policy.schema.json` sets
  `max_total_bytes` 1..=1099511627776, `max_file_read_bytes` <=1073741824,
  `metadata_prefix` const `nrea-`, and a `private_dir_suffix` pattern rejecting `..`, separators,
  control/Windows-invalid characters, and trailing dot/space. `docs/cli-reference.md` documents
  the top-level required fields and constraints; `docs/testing.md` names this round as latest and
  `docs/index.md` links it. Cycle 29 also adds baseline + `ignore_globs` integration coverage and
  a gitleaks contained-count unit test.
