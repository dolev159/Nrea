# Security review round 31 - cycle-32 additions and R30-1..R30-2 remediation

Date: 2026-12-16 (UTC; local presentation date 2026-12-17)
Reviewer: independent read-only subagent review of merged snapshot `b8f0769` (merge
`merge: protection R&D cycle 32 (symlink rejection, duplicate JSON key rejection, security round 30 fixes)`,
branch `feat/protection-cycle33`); no commit/push/merge performed
State reviewed: commit `b8f0769` (tree includes cycle-32 symlink/reparse rejection, duplicate
JSON key rejection, strengthened schema drift test, round-30 remediation appendix, docs updates,
and refreshed evidence)
Status: review only; no source/test/evidence/doc edits other than this document. The only file
written by the reviewer is this document.

Working-tree note: when this review started, `HEAD` was `b8f0769` on branch
`feat/protection-cycle33` with a clean working tree. Another session modified tracked files for
cycle 33 while this review was in progress (observed at the end of review: `CHANGELOG.md`,
`STATUS.md`, `TASKS.md`, `crates/nrea-integrity/src/manifest.rs`,
`crates/nrea-integrity/src/provenance.rs`, `docs/nexus-build-log.md`,
`docs/release-candidate.md`). Those cycle-33 changes (manifest/provenance/key JSON hardening
work) are not reviewed here. All findings, line numbers and code/doc quotes below were verified
against committed `b8f0769` blobs via `git show` and in-memory Python reads; no repository snapshot
was copied. Read-only probes used temporary directories under the approved temp location and the
existing release binary `target/release/nrea.exe` (version `0.8.0`; not rebuilt by this reviewer,
observed via probes to include cycle-32 duplicate-key and null-section behavior), plus Python
3.12.10 and `jsonschema` 4.26.0; all temp probes were removed after use (0 leftovers). No cargo
commands, no full `verify-all`, no web tools, no paid calls and no commit/push were used.

## Scope

1. `crates/nrea-cli/src/config.rs`: `Config::load` symlink/reparse rejection (auto-discovered and
   explicit config), regular-file/UTF-8/size checks in `read_bounded`; integration test
   `symlink_config_and_policy_are_rejected_when_supported` in `crates/nrea-cli/tests/config.rs`.
2. `crates/nrea-core/src/policy.rs`: `Policy::load` symlink/reparse and regular-file checks;
   `RawPolicy` sections wrapped in `UniqueValue`; `Policy::load` strict JSON parse; duplicate-key
   and schema-drift tests.
3. New `crates/nrea-core/src/json.rs`: `UniqueValue` visitor and `parse_unique_json`; use in
   policy/config/CLI `load_json` (`crates/nrea-cli/src/main.rs`) and AI `load_tasks`
   (`crates/nrea-benchmark/src/ai.rs`); tests in `json.rs`, `policy.rs`, and
   `crates/nrea-cli/tests/config.rs`.
4. Strengthened `policy_schema_matches_loader_contract` versus `schemas/policy.schema.json`;
   round-30 remediation appendix in `docs/security-review-round30.md`.
5. `docs/cli-reference.md` UTF-8/duplicate/symlink wording; `docs/index.md` round-30 link;
   `docs/testing.md` latest round; `docs/roadmap.md` 30 rounds; `CHANGELOG.md`,
   `docs/nexus-build-log.md`, `docs/release-candidate.md`, `STATUS.md`, `TASKS.md`,
   `docs/NEXUS-LOG.md`, evidence/submission/leaderboard counts.
6. Changed-file hygiene in `084b405..b8f0769` (25 files, 759 added lines).

## New findings

| # | Severity | File:line | Issue | Impact / evidence | Fix |
|---|---|---|---|---|---|
| R31-1 | **Low** (symlink/reparse check scope; no validation bypass) | `crates/nrea-cli/src/config.rs:33-64,161-168`; `crates/nrea-core/src/policy.rs:485-497`; `docs/cli-reference.md:138-140,160-162` | `Config::load` and `Policy::load` check `fs::symlink_metadata` only on the final path component, so a symlink/junction in an ancestor directory is followed when `symlink_metadata`/`File::open` resolve the path. Both also have a check-then-open window (`symlink_metadata` at `policy.rs:485-497` / `config.rs:37-63`, then `File::open` at `policy.rs:496-497` / `config.rs:162`). The explicit-config branch additionally ignores `symlink_metadata` errors (`if let Ok(meta)` at `config.rs:55-61`), unlike the auto-discovery branch (`config.rs:37-50`). | Windows junction probes (no admin required; temp dirs removed): a directory junction `junction-cfgdir -> realcfgdir` containing `policy.json`/`cfg.json` was accepted: `scan release --policy <junction>\policy.json` exited `1` (policy applied) and `--config <junction>\cfg.json scan release` exited `0` (config applied). Passing the junction directory itself as `--policy` exited `2` with `must not be a symlink or reparse point`, confirming the final-component check works. File-symlink creation was unavailable on this host (OSError, administrator privilege required), so the committed integration test's file-symlink branches would skip here. Docs say symlinks/reparse points are rejected without limiting this to the final component; config/policy are already trusted project input and the CLI user chooses the path, so severity is Low. | Reject link/reparse points on every existing path component (reuse/extend the `fsutil` component check pattern), open no-follow where supported, re-check opened metadata/regular-file state, and propagate explicit-path metadata errors. Add tests for parent-directory junction/reparse and update docs wording if final-component scope is intentional. |
| R31-2 | **Low** (R30-1 remediation coverage gap; no gate bypass) | `crates/nrea-plan/src/lib.rs:251-259`; `crates/nrea-cli/src/main.rs:615-642`; `CHANGELOG.md:12-15`; `docs/NEXUS-LOG.md:44`; `docs/security-review-round30.md:261-264` | `nrea plan <SCAN_REPORT>` reads the scan report in `cmd_plan` and calls `nrea_plan::plan_from_json_str`, which parses with plain `serde_json::from_str` (`nrea-plan/src/lib.rs:257-258`) instead of `nrea_core::json::parse_unique_json`. Duplicate object keys in a CLI scan-report input are therefore accepted with last-wins, unlike `load_json` inputs. The cycle-32 changelog, `docs/NEXUS-LOG.md:44`, and the round-30 remediation appendix state that CLI JSON/report inputs use `parse_unique_json`; `nrea plan` is a CLI report input not covered. | Release-binary probes (temp dirs removed): a valid `nrea scan --json` report modified to duplicate the first finding's severity (`"severity":"high","severity":"low"`) was accepted by `nrea plan` with exit `0`, changing the plan from risk `high` / P0 `1` / plan id `b0b204ed7a1c` to risk `low` / P0 `0` / plan id `ce4f6f70491f`; duplicating top-level `schema_version` as `"9.9","1.0"` also exited `0`. By contrast `nrea report --input` on a duplicate `schema_version` exited `2` (`duplicate JSON object key 'schema_version'`), as did `nrea scan --baseline` on a duplicate object inside an array (`duplicate JSON object key 'id'`) and `nrea ai scan --tasks` on a duplicate `marker` key. Plan output is read-only advisory and the effective value is last-wins, so there is no gate bypass; ambiguous JSON can still hide a severity downgrade from human review. | Parse the planner input with `nrea_core::json::parse_unique_json` before `plan_from_value` (`nrea-plan` already depends on `nrea-core`), add a duplicate-key unit/CLI test for `plan`, and either scope the docs wording to the loaders covered or cover all CLI JSON inputs. |
| R31-3 | **Low** (fail-closed ordering inconsistency; no validation bypass) | `crates/nrea-cli/src/config.rs:54-64,161-168` (contrast `crates/nrea-core/src/policy.rs:485-497`) | `Config::load` reaches `read_bounded`, which calls `fs::File::open(path)` before checking `file.metadata()?.is_file()` (`config.rs:162-168`), unlike `Policy::load` which checks `symlink_metadata` and `meta.is_file()` before opening (`policy.rs:485-497`). The explicit-config symlink check also swallows `symlink_metadata` errors (`if let Ok(meta)` at `config.rs:55-61`). | Source inspection: on Unix a config path pointing to a FIFO/special file can block in `File::open` before the regular-file rejection, and the explicit-path check is skipped on metadata errors (open then normally fails, so no bypass was found). On this Windows host a directory config path is rejected after open; the docs state config must be a regular UTF-8 file (`docs/cli-reference.md:138-140`). This open-before-check ordering predates cycle 32, but the cycle-32 `Config::load` hardening did not align it with `Policy::load`; severity Low (local input / fail-closed ordering). | Perform `symlink_metadata` + link/reparse + `is_file` checks before opening in `Config::load`/`read_bounded`, propagate non-`NotFound` metadata errors (preserving the expected `read config` message for missing explicit paths if needed), and re-check opened metadata; align with `Policy::load`. |

No Medium, High or Critical new security defect was identified in the reviewed cycle-32
additions. Three Low findings are listed: R31-1 is incomplete ancestor-path coverage plus
check-then-open timing in the new symlink/reparse checks; R31-2 is a duplicate-key coverage gap
for the `nrea plan` scan-report input with overbroad CLI-JSON wording; R31-3 is a pre-existing
config open-before-regular-file-check ordering left unchanged by the cycle-32 config hardening.

## Area assessment and verified-good controls

- **R30-1 remediation verification (fixed for policy/config/CLI `load_json`/AI tasks; residual
  R31-2 noted):**
  - New `nrea-core::json` (`crates/nrea-core/src/json.rs:16-21,96-111`): `UniqueValue` implements
    `deserialize_any` with a `MapAccess` visitor that decodes keys as `String`, rejects
    `object.contains_key(&key)` with `duplicate JSON object key '<key>'`, and recurses through
    arrays/maps; `parse_unique_json` also calls `de.end()` so trailing input is rejected
    (`json.rs:16-21,138-140`). Escaped spellings that decode to the same key are detected.
  - Policy: `RawPolicy` wraps all six sections in `Option<UniqueValue>`
    (`crates/nrea-core/src/policy.rs:341-357`); `apply_section` still requires an object
    (`policy.rs:359-381`); `Policy::load` parses with `parse_unique_json` before
    `serde_json::from_value::<Policy>` (`policy.rs:511-514`). Direct
    `serde_json::from_str::<Policy>` still rejects duplicate top-level fields via `RawPolicy`'s
    derived `Deserialize` and nested duplicates via `UniqueValue` (unit test
    `rejects_duplicate_keys_in_policy_sections`, `policy.rs:771-792`).
  - Config: `Config::parse` uses `parse_unique_json` then `from_value` (`config.rs:70-83`); CLI
    `load_json` uses `parse_unique_json` for `--baseline`, `report` inputs, `ai report` and
    `load_llm_bundle` (`main.rs:518-536`); AI `load_tasks` uses it for tasks files
    (`crates/nrea-benchmark/src/ai.rs:37-62`).
  - Tests: `json.rs:118-140` cover normal nested parse, duplicate keys at top level, nested
    section and array depths, and trailing input; CLI integration test
    `duplicate_json_keys_fail_closed_for_policy_and_config`
    (`crates/nrea-cli/tests/config.rs:645-682`) covers nested duplicate policy and top-level
    duplicate config, both exit `2` with `duplicate JSON object key`.
  - Release-binary probes (temp dirs removed): policy nested duplicate `fail_on` exit `2`
    (`duplicate JSON object key 'fail_on'`); policy top-level duplicate `profile` exit `2`;
    escaped duplicate `"fail_on"` + `"\u0066ail_on"` exit `2`; `scan --baseline` duplicate key in
    an array object exit `2`; `ai scan --tasks` duplicate `marker` exit `2`; config duplicate
    `profile` exit `2`. Residual: `nrea plan` report input still accepts duplicates (R31-2).
- **R30-2 remediation verification (fixed):**
  - `policy_schema_matches_loader_contract` (`crates/nrea-core/src/policy.rs:795-940`) now
    asserts root `"type":"object"` and `additionalProperties:false` (`:803-804`), exact
    `required` list, `schema_version` const `1.0`, `name` type string, `profile` enum
    `audit/standard/hardened/custom`, top-level and per-section property key sets, per-section
    `"type":"object"` and `additionalProperties:false` (`:837-841`), `limits` min/max and
    integer types, all `scan` array/item and boolean types, all `protect` boolean/array/items
    types, `metadata_prefix` const, `private_dir_suffix` string type and exact pattern
    (`:914-918`), all `assets` array/item types, `architecture` array/item and string types,
    and `verification.fail_on` enum plus `require_signature` boolean.
  - Python in-memory check on committed `b8f0769:schemas/policy.schema.json`: root/section
    `type` all `object`; `additionalProperties` false; required list exact; `schema_version`
    const `1.0`; `profile` enum and `fail_on` enum exact; `metadata_prefix` const `nrea-`;
    decoded `private_dir_suffix` pattern equals the Rust raw-string expectation exactly.
    `jsonschema` 4.26.0 Draft202012Validator probes: explicit `null` for each of `limits`,
    `scan`, `protect`, `assets`, `architecture`, `verification` invalid (1 error each); partial
    `limits: {"max_depth":1}` valid; bad `profile` invalid.
  - Release-binary probes: explicit `null` for all six sections exit `2` with `policy section
    must be a JSON object (null/array/scalar rejected)`; invalid UTF-8 policy exit `2` with
    `is not valid UTF-8`; fractional `max_depth: 1.0` exit `2` (`invalid type: floating point
    \`1.0\`, expected usize`), matching the documented schema/loader fractional-number
    divergence (`docs/cli-reference.md:173-177`). Minor precision note: `schema_version`,
    `profile`, and `fail_on` are constrained in the schema by `const`/`enum` rather than an
    explicit `"type":"string"` keyword; the drift test asserts those const/enum values, and the
    committed schema matches the loader.
- **Symlink/reparse rejection and regular-file checks (verified good for final component, with
  R31-1/R31-3 residuals):**
  - `Policy::load` (`policy.rs:482-517`) uses `symlink_metadata`, rejects
    `is_link_or_reparse` with `must not be a symlink or reparse point`, rejects non-regular
    files before open with `is not a regular file`, bounds reads to 1 MiB, rejects invalid UTF-8,
    then applies `parse_unique_json` and `validate`.
  - `Config::load` (`config.rs:32-67`) auto-discovery uses `match fs::symlink_metadata`:
    final symlink/reparse is rejected, `NotFound` returns `Ok(None)`, other metadata errors
    fail closed; explicit path checks final symlink/reparse; `read_bounded` bounds 64 KiB and
    requires valid UTF-8. Integration test
    `symlink_config_and_policy_are_rejected_when_supported`
    (`crates/nrea-cli/tests/config.rs:590-642`) creates auto-config and policy symlinks on Unix
    or Windows when permitted, asserts exit `2` and `symlink or reparse point`, and removes the
    config link. On this Windows host file-symlink creation failed without privilege, so those
    file-symlink branches were skipped at runtime; final-component rejection was verified by
    code inspection and by the junction-directory policy probe (`--policy <junction-dir>` exit
    `2`, `must not be a symlink or reparse point`). Policy directory path probe exited `2` with
    `is not a regular file`.
  - Residual coverage note: the integration test does not directly exercise an explicit
    `--config` symlink path or a parent-directory junction/reparse, and Windows silently skips
    both symlink branches when `symlink_file` fails.
- **Docs accuracy at `b8f0769`:**
  - `docs/security-review-round30.md:259-269` remediation appendix accurately records R30-1
    fixed via `nrea-core::json`, R30-2 fixed via strengthened drift assertions, and cycle-32
    symlink rejection/tests/docs/index; precision caveats are R31-2 (plan report input is not
    covered by `parse_unique_json` despite CLI/report wording) and R31-1 (final-component scope).
  - `docs/cli-reference.md:138-140,160-177` documents config/policy UTF-8, duplicate-key
    rejection, symlink/reparse rejection, required top-level fields, profile defaults, partial
    section merge, explicit-null rejection, unknown-field rejection, suffix restrictions, and
    fractional-number divergence; matches loader behavior with the R31-1 ancestor-path wording
    caveat. The baseline section's "same bounded JSON loader" wording matches `load_json`'s
    strict parse.
  - `docs/index.md:134` links `security-review-round30.md`; `docs/testing.md:297` names round
    30 as latest; `docs/roadmap.md:63` says "Thirty internal security review rounds", matching
    30 committed security-review documents at `b8f0769` (`docs/security-review.md` plus rounds
    2-30, verified via `git ls-tree`). This round-31 document is the only file written by the
    reviewer; index/testing/roadmap updates for round 31 remain for the next cycle.
  - `CHANGELOG.md:9-18`, `docs/nexus-build-log.md:314-321`, `docs/release-candidate.md:56-57`,
    `STATUS.md` cycle-32 bullet, `TASKS.md:85-86`, and `docs/NEXUS-LOG.md:44` accurately
    describe cycle-32 symlink rejection, duplicate-key rejection, strengthened schema drift
    test, and docs index round 30. Minor precision: broad "CLI JSON"/"report inputs" wording
    omits the `nrea plan` gap (R31-2); "tests" refers to the shared helper tests plus
    policy/config CLI tests (no committed direct duplicate-key test for AI tasks or CLI
    `load_json`; runtime probes verified those paths); T77's "fail closed on symlinks/reparse
    points" is accurate for final path components only (R31-1).
  - Evidence refresh: `docs/evidence/sessions.json` has 133 rows, all models
    `nexus-fireworks/auto`, token sums 33,001,617 input / 8,761,347 output, matching
    `docs/evidence/SESSIONS.md:6-7`, `docs/SUBMISSION.md:231`,
    `docs/SUBMISSION-CHECKLIST.md`, and `docs/leaderboard.md:255` (generated 2026-12-16 23:02
    UTC). `docs/evidence/COMMITS.md:3` states 119 of 124 commits with a `Coding-Agent` trailer,
    matching `git rev-list` at `4ee3707` (124 commits, 119 with trailer; the evidence generation
    point); `b8f0769` has 126 commits/121 trailers after the docs refresh and merge commits.
    `docs/NEXUS-LOG.md:44` uses UTC date `2026-12-16`, consistent with commit `4ee3707` at
    `2026-12-16T23:01Z`; build-log date `2026-12-17` is the local presentation date consistent
    with prior cycles.
- **Hygiene at `b8f0769`:** `git diff --check 084b405 b8f0769` exit `0`; `git diff --shortstat
  084b405 b8f0769` -> `25 files changed, 759 insertions(+), 56 deletions(-)`; added-line scan
  over all 759 added lines found 0 user-home/personal paths, 0 email addresses and 0 key
  patterns. No secrets were staged or committed by this reviewer.

## Residual risks

- **R31-1 follow-up:** check ancestor path components for symlink/reparse, use no-follow opens
  and opened-metadata re-checks where available, propagate explicit config metadata errors, and
  add parent-junction tests; document final-component scope if kept.
- **R31-2 follow-up:** route `nrea plan` scan-report parsing through `parse_unique_json` and
  add duplicate-key regression tests; align changelog/round-30 appendix wording with actual
  coverage.
- **R31-3 follow-up:** move the config regular-file check before `File::open` and align error
  propagation with `Policy::load`/manifest `read_regular_bounded`.
- **Pre-existing JSON loaders outside the cycle-32 strict set (verified at `b8f0769`):**
  `crates/nrea-integrity` signing/public-key loaders use `String::from_utf8_lossy` +
  `serde_json::from_str` without duplicate-key rejection
  (`crates/nrea-integrity/src/manifest.rs:90-120`); manifest verification/signature parsing uses
  `serde_json::from_slice` without duplicate-key rejection (`manifest.rs:315,434`);
  provenance manifest/envelope parsing uses `serde_json::from_slice` without duplicate-key
  rejection (`crates/nrea-integrity/src/provenance.rs:165,246,291`); asset key/manifest/
  signature/envelope loaders use `serde_json::from_str`/`from_slice` without duplicate-key
  rejection (`crates/nrea-assets/src/lib.rs:538,708,863-868,1172,1499,1613,1860,1994`);
  external gitleaks report parsing uses `from_utf8_lossy` + plain parse
  (`crates/nrea-scan/src/external.rs:423-433`); artifact `package.json` parsing uses plain
  `serde_json::Value` (`crates/nrea-scan/src/scan.rs:320`). Another session's working-tree
  changes to manifest/provenance were observed but are outside `b8f0769` and not reviewed.
- **Test-coverage residuals:** no committed direct duplicate-key test for AI tasks, CLI
  `load_json` inputs, or `nrea plan`; symlink integration test skips Windows when
  `symlink_file` fails and does not cover explicit `--config` symlink or parent junctions;
  schema drift test compares against serialized `Policy` shape rather than `RawPolicy` input
  acceptance and relies on const/enum for three string-like fields (current schema matches).
- **Pre-existing residuals from earlier rounds:** residual lists in
  `docs/security-review-round27.md` through `docs/security-review-round30.md` remain applicable
  and were not re-audited in depth here (including `SafeExceptionMessage` redaction boundary,
  Unity e2e evidence publish, .NET verifier/offline evaluator TOCTOU, baseline id-only matching/
  trusted-baseline semantics, advisory AI logic markers, HTML `--html` second `scan_directory`
  TOCTOU, Unix archive permissions, descendant process cleanup, external adapter probes, legacy
  encryption memory cap, server isolation limiter eviction, Node/Python TOCTOU, paid-LLM
  approval provenance, tag-pinned composite action upload actions, and signing/public-key JSON
  lossy UTF-8). Cycle-33 working-tree changes are outside `b8f0769` and not reviewed.
- **Verification limitations:** cargo fmt/clippy/test/build, full `verify-all`, Unity/MSVC e2e,
  Docker/GitHub Actions/live release verification, gitleaks live execution and paid LLM
  harnesses were not run per instruction. The existing release binary was not rebuilt by this
  reviewer; its probes matched cycle-32 source behavior but do not replace cargo test/clippy.
  `TASKS.md` T75/T77/T78 "passes; clippy clean"/VERIFIED claims and the verify-all/secret-scan
  claims in `docs/NEXUS-LOG.md:44` were not independently verified.

## Checks and test results

Environment: Windows host, Python 3.12.10, `jsonschema` 4.26.0, existing release binary
`target/release/nrea.exe` version `0.8.0` (observed mtime 2026-12-17 01:00:56 local, not rebuilt
by this reviewer; probes observed cycle-32 behavior). Temp probes were directed to temporary
directories under the approved temp location and removed after review (0 leftovers). No cargo
commands were run, no temp repository copy was made, no full `verify-all` was run, no web
tools/paid calls were used, and no commit/push occurred.

- Committed-blob inspection (`git show`/`git grep`/in-memory Python) of `b8f0769`:
  `crates/nrea-core/src/json.rs`, `crates/nrea-core/src/policy.rs`,
  `crates/nrea-cli/src/config.rs`, `crates/nrea-cli/src/main.rs`,
  `crates/nrea-cli/tests/config.rs`, `crates/nrea-benchmark/src/ai.rs`,
  `crates/nrea-plan/src/lib.rs`, `crates/nrea-core/src/lib.rs`,
  `schemas/policy.schema.json`, `docs/cli-reference.md`,
  `docs/security-review-round30.md`, `docs/index.md`, `docs/testing.md`, `docs/roadmap.md`,
  `CHANGELOG.md`, `docs/nexus-build-log.md`, `docs/release-candidate.md`, `STATUS.md`,
  `TASKS.md`, `docs/NEXUS-LOG.md`, `docs/evidence/*`, `docs/SUBMISSION.md`,
  `docs/SUBMISSION-CHECKLIST.md`, `docs/leaderboard.md`, and pre-existing residual loaders in
  `crates/nrea-integrity/src/manifest.rs`, `crates/nrea-integrity/src/provenance.rs`,
  `crates/nrea-assets/src/lib.rs`, `crates/nrea-scan/src/external.rs`, and
  `crates/nrea-scan/src/scan.rs`.
- Python `jsonschema` Draft202012Validator probes on committed `schemas/policy.schema.json`:
  root/section `type` all `object`; `additionalProperties` false; `required` exact;
  `schema_version` const `1.0`; `profile` enum `audit/standard/hardened/custom`; `fail_on` enum
  `critical/high/medium/low/info`; `metadata_prefix` const `nrea-`; decoded
  `private_dir_suffix` pattern equals the expected Rust raw string; explicit `null` for each of
  `limits`, `scan`, `protect`, `assets`, `architecture`, `verification` invalid (1 error each);
  partial `limits: {"max_depth":1}` valid; bad `profile` invalid.
- Release-binary probes (temp dirs removed; UTF-8 JSON without BOM unless noted):
  - Duplicate policy keys: nested `verification` duplicate `fail_on` exit `2` (`duplicate JSON
    object key 'fail_on'`); top-level duplicate `profile` exit `2`; escaped duplicate
    `"fail_on"` + `"\u0066ail_on"` exit `2`; duplicate config `profile` exit `2`; duplicate key
    in array object via `scan --baseline` exit `2` (`duplicate JSON object key 'id'`); duplicate
    `marker` in `ai scan --tasks` exit `2` (`duplicate JSON object key 'marker'`).
  - `nrea plan` duplicate-key gap: valid scan report accepted exit `0`; report with duplicate
    finding severity `"high","low"` accepted exit `0` and changed plan risk `high` -> `low`,
    P0 actions `1` -> `0`, plan id `b0b204ed7a1c` -> `ce4f6f70491f`; duplicate top-level
    `schema_version` `"9.9","1.0"` accepted exit `0`; `nrea report --input` on the same
    duplicate `schema_version` exited `2` (`duplicate JSON object key 'schema_version'`).
  - Policy validation: explicit `null` for all six sections exit `2` (`policy section must be
    a JSON object (null/array/scalar rejected)`); invalid UTF-8 policy exit `2` (`not valid
    UTF-8`); fractional `max_depth: 1.0` exit `2` (`invalid type: floating point \`1.0\`,
    expected usize`); policy directory path exit `2` (`is not a regular file`); valid policy
    control exit `0`.
  - Symlink/reparse probes: file-symlink creation unavailable on this host (OSError,
    administrator privilege required), so final file-symlink runtime branch was skipped;
    Windows directory junction final component as `--policy <junction-dir>` exit `2` (`must not
    be a symlink or reparse point`); policy file reached through a parent junction directory
    exit `1` (policy applied); explicit `--config` file reached through a parent junction
    directory exit `0` (config applied).
- Snapshot-matching checks (run while `docs/`/`schemas/` matched `b8f0769`; only integrity
  source files were modified by the other session at that time):
  `python scripts/check-docs-links.py` -> `files=106 local_links=431 anchors=23 broken=0`,
  exit `0`; `python scripts/validate-schemas.py` -> `checked=112 failed=0`;
  `git diff --check 084b405 b8f0769` exit `0`; `git diff --shortstat 084b405 b8f0769` ->
  `25 files changed, 759 insertions(+), 56 deletions(-)`; 30 committed security-review
  documents at `b8f0769`; added-line hygiene over 759 lines -> 0 personal paths/emails/keys.
- Evidence checks: `sessions.json` 133 rows, models `{'nexus-fireworks/auto'}`, sums
  33,001,617 in / 8,761,347 out, matching `SESSIONS.md:6-7`; `COMMITS.md:3` 119/124 trailer
  count matches `4ee3707` (`git rev-list` 124 commits, 119 with `Coding-Agent:` trailer;
  `b8f0769` has 126/121 including the docs refresh and merge).
- Not run: `cargo fmt/clippy/test/build` (instruction: no cargo against shared target); full
  `scripts/verify-all.ps1` / `scripts/verify-all.sh`; full Unity/MSVC e2e scripts;
  Docker/GitHub Actions/live release verification (no web tools); gitleaks live execution;
  paid LLM harness; cycle-33 working-tree changes.

## Overall verdict

At merged snapshot `b8f0769`, **R30-1 is fixed for the loaders it names**: duplicate object
keys at any nesting depth (including escaped spellings) are rejected by `parse_unique_json`/
`UniqueValue` for policy, config, CLI `load_json` (`--baseline`, `report`, AI report) and AI
`load_tasks`, with unit/integration tests and release-binary probes confirming exit `2`; one
CLI report input (`nrea plan`) still bypasses the strict parser and is recorded as Low R31-2.
**R30-2 is fixed**: `policy_schema_matches_loader_contract` now asserts root/section object
types, field types, enums, `schema_version` const, and the exact suffix pattern, and matches
the committed schema (jsonschema probes confirm null rejection for all six sections and partial
merge validity). Cycle-32 symlink/reparse rejection works for final path components (policy
junction directory rejected; file-symlink code path inspected and integration test conditional;
file-symlink creation unavailable on this host) but leaves ancestor path components/check-then-
open timing (R31-1) and config open-before-regular-file ordering (R31-3) as Low findings. No
High, Medium or Critical new security defect was found. Docs index/testing/roadmap, round-30
remediation appendix, cycle-32 changelog/build-log/release-candidate/STATUS/TASKS/NEXUS-LOG,
docs-link (`106/431/23/0`), schema (`112/0`), evidence/submission counts and changed-file
hygiene are accurate/clean at `b8f0769` with the R31-1/R31-2 wording precision caveats. No
commit, push, merge or source edit was performed by this reviewer; the only file written is
this document.

## Post-review remediation (cycle 33 development branch)

- **R31-1 fixed:** `nrea_core::fsutil::reject_link_components` checks every existing path
  component for symlink/reparse points; `Config::load` and `Policy::load` call it, re-check
  `symlink_metadata`/regular-file state before opening, and re-check opened-handle metadata.
  Integration test creates a parent directory junction/symlink and verifies config/policy paths
  through it exit `2` with a symlink/reparse message.
- **R31-2 fixed:** `nrea_plan::plan_from_json_str` now parses via
  `nrea_core::json::parse_unique_json`; unit test asserts duplicate keys are rejected. Cycle 32
  CLI/report wording is now accurate.
- **R31-3 fixed:** `Config::read_bounded` checks metadata/link/regular-file before `File::open`
  and re-checks opened metadata; explicit-path metadata errors are propagated (missing explicit
  path still reports `read config`). `docs/cli-reference.md` updated; docs index links this round.
- Cycle 33 also extends strict UTF-8/duplicate-key loading to manifest, signature, provenance and
  Ed25519 key JSON files.
