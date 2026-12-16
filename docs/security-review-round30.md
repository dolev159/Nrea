# Security review round 30 - cycle-31 additions and R29-1..R29-2 remediation

Date: 2026-12-16 (UTC)
Reviewer: independent read-only subagent review of merged snapshot `084b405` (merge
`merge: protection R&D cycle 31 (policy section merge, schema drift test, security round 29 fixes)`,
branch `feat/protection-cycle32`); no commit/push/merge performed
State reviewed: commit `084b405` (tree includes cycle-31 policy section deserialization/merge
changes, schema drift unit test, CLI integration test, docs updates, round-29 document with
remediation appendix, and refreshed evidence)
Status: review only; no source/test/evidence/doc edits other than this document. The only file
written by the reviewer is this document.

Working-tree note: when this review started, `HEAD` was `084b405` on branch
`feat/protection-cycle32`. Another session modified tracked files for cycle 32 while this review
was in progress (observed modified: `CHANGELOG.md`, `STATUS.md`, `TASKS.md`,
`crates/nrea-cli/src/config.rs`, `crates/nrea-cli/tests/config.rs`,
`crates/nrea-core/src/policy.rs`, `docs/cli-reference.md`, `docs/nexus-build-log.md`,
`docs/release-candidate.md`). Those cycle-32 changes (including symlink/reparse rejection work)
are not reviewed here. All findings, line numbers and code/doc quotes below were verified against
committed `084b405` blobs via `git show` and in-memory Python reads; no repository snapshot was
copied. Read-only probes used temporary directories under the approved temp location and the
existing release binary `target/release/nrea.exe` (version `0.8.0`, observed via probes to include
cycle-31 null-section rejection and partial-section merge behavior; not rebuilt by this reviewer),
plus Python `jsonschema` 4.26.0; all temp probes were removed after use. No cargo commands, no
full `verify-all`, no web tools, no paid calls and no commit/push were used.

## Scope

1. `crates/nrea-core/src/policy.rs`: `RawPolicy` + `deserialize_present` explicit-null section
   rejection; `apply_section` partial section merge over declared profile defaults; core tests for
   null rejection, partial hardened/audit sections, and schema drift test
   `policy_schema_matches_loader_contract`.
2. `crates/nrea-cli/tests/config.rs`: CLI integration test
   `partial_hardened_policy_keeps_signature_requirement`; `docs/cli-reference.md` policy section
   wording; `docs/security-review-round29.md` remediation appendix; `docs/index.md` round-29 link;
   `docs/testing.md` latest round; `docs/roadmap.md` 29 rounds; `CHANGELOG.md`,
   `docs/nexus-build-log.md`, `docs/release-candidate.md`, `STATUS.md`, `TASKS.md`,
   `docs/NEXUS-LOG.md` and evidence/submission count accuracy.
3. Changed-file hygiene in `30ff971..084b405` (20 files, 576 added lines).

## New findings

| # | Severity | File:line | Issue | Impact / evidence | Fix |
|---|---|---|---|---|---|
| R30-1 | **Low** (fail-closed validation regression; no gate or security bypass) | `crates/nrea-core/src/policy.rs:344-355,358-379` | `RawPolicy` now stores all six nested sections as `Option<serde_json::Value>` (`policy.rs:344-355`), so a section object is parsed into `serde_json::Value` before `apply_section` merges it (`policy.rs:358-379`). `serde_json::Value` map deserialization inserts duplicate keys without error (last value wins), whereas cycle 30 deserialized present sections directly into typed structs (`Option<Limits>`, `Option<ProtectRules>`, ...) whose derived `Deserialize` rejects duplicate fields. Top-level duplicate fields are still rejected by `RawPolicy`'s derived `Deserialize`, but duplicate keys inside any nested section are now silently accepted. | Release-binary probes (temp dirs removed): policies with duplicate nested keys `"verification":{"require_signature":false,"require_signature":false}` and `"protect":{"write_manifest":true,"write_manifest":false}` both scanned with exit `0` (accepted, last-wins); a top-level duplicate `"profile"` scanned with exit `2` (`duplicate field 'profile'`). Ambiguous policy JSON can be interpreted differently by external parsers/validators or hide an override from human review; the effective value is the last one, which an operator could already set explicitly, so there is no new gate bypass. | Reject duplicate keys inside section objects (for example deserialize each section through a map visitor/helper that errors on duplicate keys, or deserialize partial structs with optional fields and overlay them onto profile defaults). Add core and CLI regression tests for duplicate keys in nested policy sections. |
| R30-2 | **Low** (schema-drift test robustness; no current runtime defect) | `crates/nrea-core/src/policy.rs:755-825`; `schemas/policy.schema.json:6-8,13-22,23-41,42-62,63-71,72-79,80-87` | `policy_schema_matches_loader_contract` asserts top-level `additionalProperties: false`, top-level `required` list, top-level/section property key sets, per-section `additionalProperties: false`, `limits` min/max, `metadata_prefix` const, and three suffix-pattern substrings (`\u0000-\u001f`, `\u007f-\u009f`, `[\s\S]`). It does not assert root or section `"type": "object"`, property types/array item types, `profile` enum values, `fail_on` enum values, or `schema_version` const; the suffix pattern check is substring-only and does not assert the `..` lookahead, the trailing `[^. ]$` rule, or exact character class. | Python `jsonschema` Draft202012Validator probe on the committed schema (in memory): the current schema has `"type": "object"` on root and all six sections, correct `profile` enum (`audit`/`standard`/`hardened`/`custom`), `fail_on` enum (`critical`/`high`/`medium`/`low`/`info`) and `schema_version` const `1.0`; removing `properties.verification.type` in memory makes `"verification": null` schema-valid while every drift-test assertion still holds (`properties`/`additionalProperties` remain). A future schema drift could therefore reintroduce null/non-object acceptance or enum/type mismatch while the drift test stays green. | Assert root and each section `"type": "object"`, every property type (and array `items`), `profile` and `fail_on` enums, `schema_version` const, and the full suffix pattern (or a case table checked against Python/Node regex engines). Add explicit null-rejection tests for all six sections; currently only `"verification": null` is tested (`policy.rs:686-689`). |

No Medium, High or Critical new security defect was identified in the reviewed cycle-31
additions. Two Low findings are listed: R30-1 is a new nested-duplicate-key validation regression
from the `serde_json::Value` intermediate (top-level duplicates remain rejected; no gate bypass),
and R30-2 is incomplete schema-drift test coverage (the committed schema currently matches the
loader on the unchecked aspects).

## Area assessment and verified-good controls

- **R29-1 remediation verification (fixed; residual coverage noted):**
  - `deserialize_present` (`crates/nrea-core/src/policy.rs:330-336`) deserializes any present
    value into `Some(Value)`, including `Value::Null`; a missing field uses serde `default` and
    yields `None`. All six `RawPolicy` section fields (`policy.rs:344-355`) use
    `#[serde(default, deserialize_with = "deserialize_present")]`.
  - `apply_section` (`policy.rs:358-379`) returns the profile base when `provided` is `None`;
    when present it requires `value.as_object()`, returning
    `policy section must be a JSON object (null/array/scalar rejected)` for null/array/scalar,
    then merges and deserializes. Explicit `null` sections are therefore rejected while omitted
    sections still inherit declared profile defaults.
  - Core test `partial_top_level_policy_is_rejected_and_sections_use_profile_defaults`
    (`policy.rs:686-689`) asserts `"verification": null` is rejected. Release-binary probes
    (temp dirs removed): `"verification": null` and `"verification": []` both scanned with exit
    `2` and the object-required message. Only one of the six sections has a committed null test;
    the attribute is applied uniformly to all six (residual coverage note).
- **R29-2 remediation verification (fixed):**
  - `apply_section` serializes the profile base with `serde_json::to_value`, overlays provided
    object keys, and deserializes the merged object into the typed section with its
    `#[serde(default, deny_unknown_fields)]` attributes (`policy.rs:371-378`). `Deserialize`
    for `Policy` (`policy.rs:386-404`) builds the base from
    `Policy::for_profile(raw.profile)` for all six sections, so omitted fields inside a present
    partial section inherit declared profile defaults; explicit fields override; unknown fields
    and wrong types still fail closed (existing `rejects_unknown_fields_fail_closed` at
    `policy.rs:630-651` and CLI `policy_with_unknown_field_fails_closed`).
  - Core tests (`policy.rs:690-705`): partial hardened `verification: {"fail_on":"high"}` keeps
    `verification.require_signature == true` and `protect.sign_manifest == true`; partial audit
    `protect: {"write_manifest":true}` keeps `remove_source_files == false` and
    `sign_manifest == false`. CLI integration test
    `partial_hardened_policy_keeps_signature_requirement`
    (`crates/nrea-cli/tests/config.rs:555-588`) protects a tree with `--profile standard`
    (unsigned manifest) and verifies it with the partial hardened policy, asserting exit `1` and
    `requires a signed manifest`. Release-binary probe reproduced exit `1` with
    `policy requires a signed manifest but no signature file was found`.
  - `docs/cli-reference.md:160-177` now documents that omitted nested sections take defaults
    from the declared `profile`, `custom` uses standard defaults, partial sections merge missing
    fields from declared profile defaults, explicit `null` sections are rejected, and unknown
    fields/limit ranges/suffix restrictions remain fail-closed; wording matches loader behavior.
- **Schema drift test and current schema (verified good, with R30-2 gaps):**
  - `policy_schema_matches_loader_contract` (`policy.rs:755-825`) reads
    `schemas/policy.schema.json` via `CARGO_MANIFEST_DIR`; asserts root
    `additionalProperties: false`, `required == ["schema_version","name","profile"]`, root
    property key set equal to serialized `Policy::for_profile(Profile::Standard)`, per-section
    `additionalProperties: false` and property key sets for all six sections, `limits`
    min/max (`1/256`, `1/1_000_000`, `1/1_099_511_627_776`, `1/1_073_741_824`),
    `metadata_prefix` const `nrea-`, and suffix pattern containing C0/C1 classes and `[\s\S]`.
  - Committed schema `schemas/policy.schema.json:6-8,13-22,23-41,42-62,63-71,72-79,80-87`
    matches loader fields, consts and bounds; Python Draft202012Validator probe confirmed null
    for each of the six sections is invalid and a partial hardened `verification` object is
    valid. Fractional-number divergence remains documented (`docs/cli-reference.md:173-177`):
    schema accepts zero-fraction floats such as `max_depth: 1.0`, loader rejects them; this is
    pre-existing and unit-tested at `policy.rs:708-720`.
  - Residual test-shape limitation: the drift test compares the schema against `Policy`'s
    serialized shape, not against `RawPolicy`'s accepted input contract or actual schema
    validation behavior; gaps are captured as R30-2.
- **Duplicate-key behavior (R30-1):** `RawPolicy`'s direct struct deserialization rejects
  duplicate top-level fields (`duplicate field 'profile'`, release-binary probe exit `2`), but
  nested sections pass through `serde_json::Value` maps (`policy.rs:344-355,375-377`) where
  duplicate keys collapse to the last value; release-binary probes confirmed nested duplicate
  keys in `verification` and `protect` exit `0`. This is a new cycle-31 regression from the
  cycle-30 typed-section deserialization.
- **Docs accuracy at `084b405`:**
  - `docs/security-review-round29.md:290-300` remediation appendix accurately records R29-1
    fixed via `deserialize_present` + object check + unit test, R29-2 fixed via `apply_section`
    merge + core/CLI tests, `docs/cli-reference.md` update, docs index link, and the
    `policy_schema_matches_loader_contract` drift test. Minor precision: the appendix says core
    unit tests and CLI integration test cover both; its parenthetical correctly identifies the
    CLI test as the hardened verify case, and the audit partial `protect` case is covered by the
    core unit test. The round-28 appendix (`docs/security-review-round28.md:291-304`) was not
    updated in cycle 31 and still describes the cycle-30 state; its wording that Python/Node
    schema probes match loader behavior remains overbroad for fractional numbers (documented)
    and nested duplicate keys (R30-1). The round-29 document is the current remediation record.
  - `docs/index.md:133` links `security-review-round29.md`; `docs/testing.md:297` names round
    29 as latest; `docs/roadmap.md:63` says "Twenty-nine internal security review rounds",
    matching 29 committed security-review documents at `084b405` (`docs/security-review.md`
    plus rounds 2-29, verified via `git ls-tree`). `python scripts/check-docs-links.py` reported
    `files=105 local_links=430 anchors=23 broken=0`; `python scripts/validate-schemas.py`
    reported `checked=112 failed=0`, matching the `430/23/0` and `112/0` claims in
    `docs/NEXUS-LOG.md:43`, `TASKS.md` T33/T50/T67.
  - `CHANGELOG.md:9-18`, `docs/nexus-build-log.md:314-319`,
    `docs/release-candidate.md:54-55`, `STATUS.md:84-86`, `TASKS.md:83-84` and
    `docs/NEXUS-LOG.md:43` accurately describe the cycle-31 drift test and round-29 fixes, and
    keep v0.8.0 as the latest verified published release. Minor changelog wording precision:
    "(core + CLI tests for hardened signature requirement and audit partial protect)" - the CLI
    integration test covers only the hardened signature requirement; audit partial `protect` is
    covered by the core unit test (`policy.rs:698-705`).
  - Build-log date `2026-12-17` is the local presentation date; commit `62be49e` is
    `2026-12-16T22:50:07Z` and `docs/NEXUS-LOG.md:43` uses UTC date `2026-12-16`, consistent
    with prior cycles.
  - Evidence refresh at `084b405`: `docs/evidence/sessions.json` has 132 rows, all models
    `nexus-fireworks/auto`, token sums 32,815,906 input / 8,701,469 output, matching
    `docs/evidence/SESSIONS.md:6-7`, `docs/SUBMISSION.md`, `docs/SUBMISSION-CHECKLIST.md` and
    `docs/leaderboard.md` (generated 2026-12-16 22:50 UTC). `docs/evidence/COMMITS.md` states
    116 of 121 commits with `Coding-Agent` trailer, matching `git rev-list` at `62be49e`
    (121 commits, 116 with trailer; the evidence generation point).
- **Hygiene at `084b405`:** `git diff --check 30ff971 084b405` exit `0`; changed-file scan over
  the 20 files in `30ff971..084b405` (576 added lines) found 0 user-home/personal paths, 0 email
  addresses and 0 key patterns.

## Residual risks

- **R30-1 follow-up:** reject duplicate keys inside nested policy sections (or explicitly
  document last-wins) and add core + CLI regression tests; consider a strict JSON duplicate-key
  check for policy files generally.
- **R30-2 follow-up:** extend `policy_schema_matches_loader_contract` to assert root/section
  `"type": "object"`, property types/items, `profile`/`fail_on` enums, `schema_version` const,
  and exact suffix pattern (or a case table); add null-section tests for all six sections
  (currently only `verification`) and consider schema-vs-loader validation probes.
- **Test-coverage residuals:** partial-section merge tests cover hardened `verification` and
  audit `protect` in core, and hardened `verification` in CLI; there is no CLI integration test
  for partial audit `protect`, no test for `custom` partial merge, and the drift test compares
  schema to `Policy` serialized shape rather than `RawPolicy` input acceptance.
- **Docs residuals:** `docs/security-review-round28.md:291-304` was not updated with the
  cycle-31 null/partial-section refinements and its "Python/Node schema probes match loader
  behavior" wording remains broader than the documented fractional-number divergence and the new
  nested duplicate-key acceptance; `CHANGELOG.md:16-17` slightly overstates CLI test coverage
  for audit partial `protect` (core-only).
- **Pre-existing residuals from earlier rounds:** residual lists in
  `docs/security-review-round27.md`, `docs/security-review-round28.md` and
  `docs/security-review-round29.md` remain applicable and were not re-audited in depth here
  (config symlink-follow/trusted auto-discovered config, `SafeExceptionMessage` redaction
  boundary, Unity e2e evidence publish, .NET verifier/offline evaluator TOCTOU, baseline
  id-only matching/trusted-baseline semantics, advisory AI logic markers, HTML `--html` second
  `scan_directory` TOCTOU, Unix archive permissions, descendant process cleanup, external
  adapter probes, legacy encryption memory cap, server isolation limiter eviction, Node/Python
  TOCTOU, paid-LLM approval provenance, tag-pinned composite action upload actions, and
  signing/public-key JSON `from_utf8_lossy`). Cycle-32 working-tree changes (including
  symlink/reparse rejection for config/policy loaders) are outside `084b405` and not reviewed.
- **Verification limitations:** cargo fmt/clippy/test/build, full `verify-all`, Unity/MSVC e2e,
  Docker/GitHub Actions/live release verification, gitleaks live execution and paid LLM
  harnesses were not run per instruction. The existing release binary was not rebuilt by this
  reviewer; its probes matched cycle-31 source behavior but do not replace cargo test/clippy.
  `TASKS.md` T75 "passes; clippy clean" and the verify-all/secret-scan claims in
  `docs/NEXUS-LOG.md:43` were not independently verified.

## Checks and test results

Environment: Windows host, Python 3.12.10, `jsonschema` 4.26.0, existing release binary
`target/release/nrea.exe` version `0.8.0`. Temp probes were directed to temporary directories
under the approved temp location and removed after review (0 leftovers). No cargo commands were
run, no temp repository copy was made, no full `verify-all` was run, no web tools/paid calls were
used, and no commit/push occurred.

- Committed-blob inspection (`git show`/`git grep`/in-memory Python) of `084b405`:
  `crates/nrea-core/src/policy.rs`, `crates/nrea-cli/tests/config.rs`,
  `schemas/policy.schema.json`, `docs/cli-reference.md`, `docs/security-review-round29.md`,
  `docs/security-review-round28.md`, `docs/index.md`, `docs/testing.md`, `docs/roadmap.md`,
  `CHANGELOG.md`, `docs/nexus-build-log.md`, `docs/release-candidate.md`, `STATUS.md`,
  `TASKS.md`, `docs/NEXUS-LOG.md`, `docs/evidence/*`, `docs/SUBMISSION.md`,
  `docs/SUBMISSION-CHECKLIST.md`, and `docs/leaderboard.md`.
- Python `jsonschema` Draft202012Validator probes on the committed
  `schemas/policy.schema.json`: explicit `null` for each of `limits`, `scan`, `protect`,
  `assets`, `architecture`, `verification` invalid (1 error each); partial hardened
  `verification: {"fail_on":"high"}` valid; current root/section `"type": "object"` on all
  seven objects; `profile` enum `audit/standard/hardened/custom`; `fail_on` enum
  `critical/high/medium/low/info`; `schema_version` const `1.0`; removing
  `properties.verification.type` in memory makes `"verification": null` schema-valid (R30-2
  drift-test gap demonstration).
- Release-binary probes (temp dirs removed; UTF-8 JSON without BOM):
  - Explicit `null` section (`verification`): scan exit `2`, message
    `policy section must be a JSON object (null/array/scalar rejected)`; array section
    (`verification: []`): scan exit `2`, same message.
  - Nested duplicate keys (`verification` duplicate `require_signature`; `protect` duplicate
    `write_manifest`): scan exit `0` (accepted, last-wins); top-level duplicate `profile`:
    scan exit `2`, `duplicate field 'profile'` (R30-1 evidence).
  - `protect` with `--profile standard` exit `0`, then `verify` with partial hardened policy
    `{"schema_version":"1.0","name":"p","profile":"hardened","verification":{"fail_on":"high"}}`
    exit `1` with `policy requires a signed manifest but no signature file was found`
    (R29-2 remediation runtime check).
- Snapshot-matching checks: `python scripts/check-docs-links.py` ->
    `files=105 local_links=430 anchors=23 broken=0`, exit `0`;
    `python scripts/validate-schemas.py` -> `checked=112 failed=0`;
    `git diff --check 30ff971 084b405` exit `0`; `git diff --shortstat 30ff971 084b405` ->
    `20 files changed, 576 insertions(+), 62 deletions(-)`; 29 committed security-review
    documents at `084b405`; added-line hygiene over 576 lines -> 0 personal paths/emails/keys.
- Evidence checks: `sessions.json` 132 rows, models `{'nexus-fireworks/auto'}`, sums
    32,815,906 in / 8,701,469 out, matching `SESSIONS.md` header; `COMMITS.md` 116/121 trailer
    count matches `62be49e`.
- Not run: `cargo fmt/clippy/test/build` (instruction: no cargo against shared target); full
    `scripts/verify-all.ps1` / `scripts/verify-all.sh`; full Unity/MSVC e2e scripts;
    Docker/GitHub Actions/live release verification (no web tools); gitleaks live execution;
    paid LLM harness; cycle-32 working-tree changes.

## Overall verdict

At merged snapshot `084b405`, **R29-1 is fixed**: explicit `null`/non-object policy sections
are rejected by `deserialize_present` plus `apply_section`'s object check, while omitted sections
still inherit declared profile defaults; core unit test and release-binary probes confirm the
behavior (only `verification` is covered by the null test). **R29-2 is fixed**: `apply_section`
merges provided partial sections over `Policy::for_profile` defaults, preserving hardened
`require_signature`/`sign_manifest` and audit non-destructive `protect` flags; core tests cover
hardened and audit partial sections, the CLI integration test covers the partial hardened
signature requirement, and the release-binary verify probe reproduces exit `1`. Two new Low
findings remain: **R30-1** nested duplicate keys in policy sections are now silently accepted
with last-wins due to the `serde_json::Value` intermediate (top-level duplicates still rejected;
no gate bypass), and **R30-2** the schema drift test does not assert root/section
`"type": "object"`, property types/enums/`schema_version` const, or the full suffix pattern, so
future schema drift could slip through while the test stays green (the current schema matches
the loader on these aspects). No High, Medium or Critical new security defect was found. Docs
index/testing/roadmap, round-29 remediation appendix, cycle-31 changelog/build-log/
release-candidate/STATUS/TASKS/NEXUS-LOG, docs-link (`430/23/0`), schema (`112/0`), evidence/
submission counts and changed-file hygiene are accurate/clean at `084b405`. No commit, push,
merge or source edit was performed by this reviewer; the only file written is this document.

## Post-review remediation (cycle 32 development branch)

- **R30-1 fixed:** new `nrea-core::json` module (`UniqueValue` visitor + `parse_unique_json`)
  rejects duplicate object keys at any nesting level; policy, config, CLI JSON (`--baseline`,
  report inputs) and AI task loaders use it. Tests cover duplicate keys at top level/nested/array
  depths and CLI policy/config duplicate-key exit 2.
- **R30-2 fixed:** `policy_schema_matches_loader_contract` now also asserts root/section
  `"type": "object"`, every field type, profile/fail_on enums, `schema_version` const, and the
  exact `private_dir_suffix` pattern. Cycle 32 also rejects symlink/reparse config and policy
  files (`Config::load`/`Policy::load`) with integration test when symlinks are supported;
  `docs/cli-reference.md` updated; docs index links this round.
