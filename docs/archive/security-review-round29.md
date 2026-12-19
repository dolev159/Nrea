# Security review round 29 - cycle-30 additions and R28-1..R28-2 remediation

Date: 2026-12-16 (UTC)
Reviewer: independent read-only subagent review of merged snapshot `30ff971` (merge
`merge: protection R&D cycle 30 (strict UTF-8 loaders, policy profile defaults, security round 28 fixes)`,
branch `feat/protection-cycle31`); no commit/push/merge performed
State reviewed: commit `30ff971` (tree includes strict UTF-8 JSON loaders, `Policy` custom
deserialization via `RawPolicy` with declared-profile defaults for omitted sections, R28-1 suffix
pattern C0/C1/DEL + `[\s\S]` remediation, fractional-number documentation, round-28 appendix,
core/CLI tests, docs index/testing/roadmap/changelog/build-log/release-candidate updates, and
refreshed evidence)
Status: review only; no source/test/evidence/doc edits other than this document. The only file
written by the reviewer is this document.

Working-tree note: when this review started, `HEAD` was `30ff971` on branch
`feat/protection-cycle31` with a clean working tree. Another session later modified tracked files
for cycle 31 while this review was in progress (observed modified during the review:
`CHANGELOG.md`, `STATUS.md`, `TASKS.md`, `crates/nrea-core/src/policy.rs`,
`docs/nexus-build-log.md`, `docs/release-candidate.md`). Those cycle-31 changes (including the
schema-drift unit test work) are not reviewed here. All findings, line numbers and code/doc quotes
below were verified against committed `30ff971` blobs via `git show` and in-memory Python/Node
reads; no repository snapshot was copied. Read-only probes used temporary directories under the
approved temp location and the existing release binary `target/release/nrea.exe` (version `0.8.0`,
observed via probes to include the cycle-30 strict-UTF-8 rejection and minimal-hardened profile
defaults); all temp probes were removed after use. No cargo commands, no full `verify-all`, no web
tools and no paid calls were used.

## Scope

1. Strict UTF-8 JSON loaders: `crates/nrea-core/src/policy.rs` (`Policy::load` from_utf8),
   `crates/nrea-cli/src/main.rs` (`load_json`, `cmd_plan`), `crates/nrea-benchmark/src/ai.rs`
   (`load_tasks`); tests in `policy.rs`, `crates/nrea-cli/tests/config.rs` and
   `crates/nrea-cli/tests/baseline.rs`.
2. Cycle-30 remediation of round 28 findings R28-1..R28-2: `schemas/policy.schema.json` suffix
   pattern C0/C1/DEL + `[\s\S]`, fractional-number documentation in `docs/cli-reference.md`,
   `Policy` custom `Deserialize` via `RawPolicy` for omitted nested-section profile defaults,
   core + CLI tests, and the round-28 remediation appendix.
3. Docs accuracy and hygiene: `docs/index.md`, `docs/testing.md`, `docs/roadmap.md`,
   `CHANGELOG.md`, `docs/nexus-build-log.md`, `docs/release-candidate.md`, `docs/NEXUS-LOG.md`,
   evidence/submission count refresh, and changed-file hygiene in `6ac38c6..30ff971` (24 files,
   599 added lines).

## New findings

| # | Severity | File:line | Issue | Impact / evidence | Fix |
|---|---|---|---|---|---|
| R29-1 | **Low** (schema/loader validation-parity regression; no gate or security bypass) | `crates/nrea-core/src/policy.rs:329-347,354-375`; `schemas/policy.schema.json:13-14,23-24,42-43,63-64,72-73,80-81`; `docs/cli-reference.md:161-175`; `docs/security-review-round28.md:291-304` | `RawPolicy` declares all six nested sections as `Option<T>` with `#[serde(default)]` (`policy.rs:335-346`). Serde maps both a missing field and an explicit JSON `null` to `None`, so `"limits": null`, `"scan": null`, `"protect": null`, `"assets": null`, `"architecture": null`, and `"verification": null` are accepted and silently replaced by the declared profile's defaults (`policy.rs:355-375`). The JSON Schema types every section as `"type": "object"` (`schemas/policy.schema.json:13-14,23-24,42-43,63-64,72-73,80-81`), so the schema rejects `null`. Before cycle 30, `Policy` used `#[serde(default)] limits: Limits` (non-`Option`), which rejected explicit `null`; `Config::parse` also explicitly rejects `null` for its optional fields (`crates/nrea-cli/src/config.rs:52-61`), so this is a new cycle-30 parity gap. | Release-binary probes (temp dirs removed): policies with each of the six sections set to `null` all exited `0` (accepted), while Python `jsonschema` Draft202012Validator rejected each one. A hardened policy with `"verification": null` still applied hardened defaults (unsigned `verify` exited `1` requiring signature), so there is no gate bypass; impact is that schema-invalid policy files are accepted instead of failing closed, and the CLI reference/round-28 appendix claim the schema mirrors loader constraints. | Reject explicit `null` for nested sections while still allowing omission (for example deserialize each section through a helper that rejects `null`, parse a `serde_json::Value` first and reject `null` like `Config::parse`, or use an enum/untagged wrapper distinguishing missing from `null`). Add a schema/loader parity test for `null` sections and update `docs/cli-reference.md` / the round-28 appendix once fixed. |
| R29-2 | **Low** (residual R28-2 partial-section footgun; generated full policies and CLI `--profile` are unaffected) | `crates/nrea-core/src/policy.rs:236-253,300-312,329-347,354-375,392-427`; `schemas/policy.schema.json:13-22,23-41,42-62,63-71,72-79,80-87`; `docs/cli-reference.md:161-164` | Cycle 30 fills omitted *whole* sections from `Policy::for_profile(profile)` (`policy.rs:354-375`), but a *present* section still deserializes through its nested struct's `#[serde(default)]`, which fills missing fields from the standard `Default` impls (`ProtectRules::default` has `remove_source_files: true`, `write_manifest: true`, `sign_manifest: false`, `remove_prohibited_globs: []` at `policy.rs:236-253`; `VerificationPolicy::default` has `fail_on: High`, `require_signature: false` at `policy.rs:300-312`; `ArchitecturePolicy::default` is empty at `policy.rs:293-298`). Assigning that whole section (`policy.rs:364-375`) overwrites the profile-adjusted values set in `Policy::for_profile` (`policy.rs:402-427`). Thus a hardened policy with `"verification": {"fail_on":"medium"}` silently loses `require_signature: true`, and an audit policy with a partial `"protect"` section (for example only `private_dir_suffix`) silently gets standard `remove_source_files: true` / `write_manifest: true` instead of audit's non-destructive defaults. | Release-binary probes (temp dirs removed): hardened policy `{"schema_version":"1.0","name":"partial-hard","profile":"hardened","verification":{"fail_on":"medium"}}` verified an unsigned protected tree with exit `0`, whereas the same minimal hardened policy with omitted `verification` exited `1` (`policy requires a signed manifest but no signature file was found`). The CLI reference only promises defaults for "omitted nested sections", so partial-section behavior is not explicitly disclosed; a hand-authored hardened/audit policy overriding one field can still be misled about effective protections (same class as R28-2, reduced scope). | Merge omitted fields within a present section from `Policy::for_profile(profile)` defaults (for example deserialize per-field optional partial structs and overlay onto profile defaults), or reject partial non-standard-profile sections / explicitly document that present sections use standard struct defaults for unspecified fields; add tests for partial hardened `verification` and partial audit `protect` sections. |

No Medium, High or Critical new security defect was identified in the reviewed cycle-30
additions. Two Low findings are listed: R29-1 is a newly introduced schema/loader parity regression
for explicit `null` nested sections (runtime remains fail-closed for invalid types and no gate
bypass exists), and R29-2 is the remaining partial-section profile-default footgun after the R28-2
fix (omitted whole sections are fixed; present partial sections still use standard struct
defaults).

## Area assessment and verified-good controls

- **Strict UTF-8 JSON loaders (verified good):**
  - `Policy::load` reads bounded bytes (1 MiB cap retained) and decodes with
    `String::from_utf8(bytes)` (`crates/nrea-core/src/policy.rs:452-473`, strict call at `:468-469`),
    returning `policy ... is not valid UTF-8` on failure. Core unit test
    `load_rejects_invalid_utf8_policy` (`policy.rs:688-705`) writes an invalid byte inside `name`
    and asserts rejection; CLI integration test `policy_with_invalid_utf8_fails_closed`
    (`crates/nrea-cli/tests/config.rs:498-516`) asserts exit `2` and `not valid UTF-8`.
  - CLI `load_json` reads bounded bytes (64 MiB cap retained) and uses strict
    `String::from_utf8` (`crates/nrea-cli/src/main.rs:518-534`, strict call at `:531-532`), used by
    baseline loading (`load_baseline_report`, `:536-544`), `report` inputs and AI report/LLM bundle
    inputs (`:1451-1501,1861-1864`). `cmd_plan` separately reads the planner scan report with a
    bounded read and strict `String::from_utf8` (`main.rs:613-636`, strict call at `:633-634`).
  - AI task loading `load_tasks` reads bounded bytes (2 MiB cap retained) and uses strict
    `String::from_utf8` (`crates/nrea-benchmark/src/ai.rs:37-66`, strict call at `:52-53`);
    `ai_benchmark` and `ai_scan` both call `load_tasks` (`ai.rs:197,403`). The second tasks-file
    open in `ai_benchmark` (`ai.rs:199-210`) only hashes the bytes after `load_tasks` succeeded.
  - Release-binary probes (temp dirs removed): invalid UTF-8 policy, invalid UTF-8 baseline
    (`--baseline`), invalid UTF-8 planner input (`plan <report>`), and invalid UTF-8 AI tasks
    (`ai scan --tasks`) all exited `2` with the corresponding `not valid UTF-8` message (no lossy
    replacement). Error messages include only the supplied path and reason, not file content.
  - Test coverage observation: new tests cover policy (core + CLI) and baseline invalid UTF-8;
    there are no committed integration tests for invalid UTF-8 planner scan reports or AI task
    files (both use separate loaders and were probe-confirmed). Recommend adding those tests to
    lock in the behavior.
  - Other JSON loaders in scope were already strict (`crates/nrea-cli/src/config.rs:168`,
    `serde_json::from_slice` in integrity/assets code, `read_to_string` in tests); signing/public
    key JSON files still use `from_utf8_lossy` (`crates/nrea-integrity/src/manifest.rs:92,115`) and
    `read_text_bounded` remains lossy for source scanning (`crates/nrea-core/src/fsutil.rs:70`) -
    out of cycle-30 JSON-loader scope and noted as residual.
- **R28-1 remediation verification (fixed; residual documented):**
  - `schemas/policy.schema.json:57-60` now uses
    `^(?![\s\S]*\.\.)(?![\s\S]*[/\\:*?"<>|\u0000-\u001f\u007f-\u009f])[\s\S]*[^. ]$`, which
    matches `Policy::validate`'s suffix rules (`policy.rs:506-518`): non-empty, no `..`, no
    `/ \ : < > " | ? *`, no Rust `char::is_control()` (C0 U+0000-U+001F, DEL U+007F, C1
    U+0080-U+009F), no trailing dot or space.
  - Python `jsonschema` 4.26.0 Draft202012Validator and Node.js ECMA `RegExp` probes on the
    committed schema blob produced 0 mismatches across `-private`, C1 `\u0085`/`\u0080`/`\u009f`,
    DEL, C0 newline, U+2028/U+2029, empty, `..`, separators, Windows-invalid characters, trailing
    dot/space, and combined trailing dot-space cases. U+2028/U+2029 are accepted by both
    validators and by the loader (release binary probes exit `0`); C1/DEL/C0 are rejected by both
    validators and the loader (release binary probes exit `2`).
  - Fractional-number divergence remains as documented in `docs/cli-reference.md:173-176`:
    JSON Schema `"type": "integer"` accepts zero-fraction JSON numbers such as `max_depth: 1.0`
    (Python probe valid), while serde rejects floating-point numbers for `usize`/`u64` (loader
    unit test `suffix_control_and_fractional_number_edges_match_loader` at `policy.rs:661-676`;
    release-binary probe `max_depth: 1.0` exited `2` with `invalid type: floating point ...`).
    The round-28 appendix (`docs/security-review-round28.md:293-298`) accurately records the
    suffix-pattern and fractional-docs remediation; the new `null` section mismatch is R29-1.
- **R28-2 remediation verification (omitted sections fixed; partial sections are R29-2):**
  - `Policy` now derives `Serialize` and implements `Deserialize` via `RawPolicy`
    (`policy.rs:329-378`): top-level `schema_version`/`name`/`profile` remain required,
    `RawPolicy` keeps `#[serde(deny_unknown_fields)]`, and omitted nested sections inherit
    `Policy::for_profile(raw.profile)` (`policy.rs:355-375,386-427`). For omitted sections,
    standard/hardened/audit/custom behavior matches `docs/cli-reference.md:161-164` (custom uses
    standard defaults because `for_profile(Custom)` performs no profile adjustments).
  - Core unit test `partial_top_level_policy_is_rejected_and_sections_use_profile_defaults`
    (`policy.rs:626-659`) asserts `{}` and missing-profile rejection, minimal standard defaults,
    and minimal hardened/audit profile-specific fields (`sign_manifest`,
    `require_signature`, `fail_on`, prohibited globs, audit non-destructive flags). CLI
    integration test `minimal_policy_uses_declared_profile_defaults`
    (`crates/nrea-cli/tests/config.rs:518-554`) asserts minimal standard scan exits `0` and
    minimal hardened scan exits `1` on a medium-only fixture.
  - Release-binary probes (temp dirs removed): minimal standard scan on medium fixture exit `0`;
    minimal hardened scan exit `1` (`policy gate: 1 finding(s) at or above 'medium'`); minimal
    hardened `verify` on an unsigned protected tree exit `1` (`policy requires a signed manifest
    but no signature file was found`). Unknown-field rejection remains fail-closed via
    `RawPolicy`/nested `deny_unknown_fields` and existing tests (`policy.rs:601-623`;
    `crates/nrea-cli/tests/config.rs` `policy_with_unknown_field_fails_closed`).
  - Remaining gaps: explicit `null` sections are accepted (R29-1), and present partial sections
    still use standard struct defaults (R29-2, probe: hardened `verification` partial verified
    unsigned tree with exit `0`).
- **Docs accuracy at `30ff971`:**
  - `docs/security-review-round28.md:291-304` records the R28-1/R28-2 remediation; it is accurate
    for suffix/control/line-separator parity, fractional docs, omitted-section profile defaults
    and tests, but its "Python/Node schema probes match loader behavior" wording is overbroad
    given the new `null`-section loader/schema mismatch (R29-1) and it does not mention the
    partial-section residual (R29-2).
  - `docs/index.md:132` links `security-review-round28.md`; `docs/testing.md:297` names round 28
    as latest; `docs/roadmap.md:63` says "Twenty-eight internal security review rounds", matching
    28 committed security-review documents at `30ff971` (`docs/security-review.md` plus rounds
    2-28, verified via `git ls-tree`). Round 29 is not yet linked/counted because this reviewer
    writes only this document (docs follow-up for next cycle).
  - `CHANGELOG.md:9-19`, `docs/nexus-build-log.md:314-322`, `docs/release-candidate.md:52-53` and
    `docs/NEXUS-LOG.md:42` accurately describe the cycle-30 strict UTF-8 loaders, R28-1/R28-2
    fixes, core/CLI tests, docs-index round-28 update, and cycle-30 untagged status while keeping
    v0.8.0 as the latest verified published release (`docs/release-candidate.md:5-10`). The
    build-log date `2026-12-17` is the local presentation date; commit `30ff971` is
    `2026-12-16T22:39:19Z` and `docs/NEXUS-LOG.md:42` uses UTC date `2026-12-16` (same convention
    as prior cycles).
  - Evidence/submission refresh at `30ff971`: `docs/evidence/sessions.json` has 131 rows, all
    models `nexus-fireworks/auto`, token sums 32,670,485 input / 8,645,798 output, matching
    `docs/evidence/SESSIONS.md:6-7`, `docs/SUBMISSION.md`, `docs/SUBMISSION-CHECKLIST.md` and
    `docs/leaderboard.md` (generated 2026-12-16 22:39 UTC); `docs/evidence/COMMITS.md` states
    113 of 118 commits with `Coding-Agent` trailer, which matches `git rev-list` at `4d6c8f0`
    (evidence generation point).
- **Evidence, docs checks and hygiene at `30ff971`:**
  - Read-only checks: `python scripts/check-docs-links.py` ->
    `docs link check: files=104 local_links=429 anchors=23 broken=0`, matching the `429/23/0`
    claim in `docs/NEXUS-LOG.md:42` and `TASKS.md` T33/T50/T67; `python scripts/validate-schemas.py`
    -> `schema validation: checked=112 failed=0`, matching the `112/0` claim. (Run on the current
    working tree, which had unrelated cycle-31 tracked-file modifications but no added/removed doc
    files or schema changes; counts match the `30ff971` docs/schema set.)
  - `git diff --check 6ac38c6 30ff971` exit `0`; changed-file hygiene over the 24 files in
    `6ac38c6..30ff971` (599 added lines) found 0 user-home/personal paths, 0 email addresses, and
    0 AWS/GitHub/sk/private-key patterns.

## Residual risks

- **R29-1 follow-up:** reject explicit `null` nested policy sections or align schema/docs; add a
  schema-vs-loader parity regression test for `null` sections. Update
  `docs/security-review-round28.md:291-304` / `docs/cli-reference.md:161-175` wording once fixed.
- **R29-2 follow-up:** decide whether fields omitted inside a present nested section should
  inherit the declared profile defaults (like omitted whole sections) or remain standard struct
  defaults; if they remain standard, explicitly document that and add minimal hardened/audit
  partial-section tests so operators are not misled (especially hardened `verification` dropping
  `require_signature` and audit `protect` reverting to standard removal/manifest flags).
- **Docs follow-up after this review:** at `30ff971`, `docs/roadmap.md:63` says 28 rounds,
  `docs/testing.md:297` names round 28 latest, and `docs/index.md:132` is the last round link;
  this round-29 document is not yet linked or counted. Update the roadmap count to 29, name round
  29 as latest in `docs/testing.md`, link it from `docs/index.md`, and add the TASKS/NEXUS-LOG
  entry in the next cycle; the reviewer was instructed to write only this document.
- **Strict UTF-8 test-coverage residual:** invalid UTF-8 is unit/integration tested for policy and
  baseline, and probe-confirmed for planner scan reports and AI task files, but the latter two
  loaders (`cmd_plan`, `load_tasks`) have no committed invalid-UTF-8 regression tests. Consider
  adding them. Signing/public key JSON loaders in `crates/nrea-integrity/src/manifest.rs:92,115`
  still use `from_utf8_lossy`; they were not part of cycle-30's strict-loader scope (hex decoding
  still rejects malformed key material), but they remain a pre-existing residual.
- **Policy loader pre-existing residuals:** the 1 MiB policy file-size cap (`policy.rs:452-465`)
  is not representable in the standalone JSON Schema; fractional-number acceptance by the schema
  remains documented rather than enforced. No automated schema-drift/parity test exists in
  `30ff971` for these policy constraints (another session is adding one for cycle 31; not
  reviewed here).
- **Pre-existing residuals from earlier rounds:** the residual lists in
  `docs/security-review-round27.md:153-176` and `docs/security-review-round28.md` remain
  applicable and were not re-audited in depth here (config symlink-follow/trusted auto-discovered
  config, `SafeExceptionMessage` redaction boundary, Unity e2e evidence publish, .NET
  verifier/offline evaluator TOCTOU, baseline id-only matching/trusted-baseline semantics,
  advisory AI logic markers, HTML `--html` second `scan_directory` TOCTOU, Unix archive
  permissions, descendant process cleanup, external adapter probes, legacy encryption memory cap,
  server isolation limiter eviction, Node/Python TOCTOU, paid-LLM approval provenance, and
  tag-pinned composite action upload actions).
- **Cycle-31 working-tree changes not reviewed:** the tracked files observed modified while this
  review was in progress (including `crates/nrea-core/src/policy.rs` and docs/status files) are
  outside `30ff971` and not reviewed here.
- **Verification limitations:** cargo fmt/clippy/test/build, full `verify-all`, Unity/MSVC e2e,
  Docker/GitHub Actions/live release verification, gitleaks live execution, and paid LLM harnesses
  were not run per instruction. The existing release binary was not rebuilt by this reviewer;
  source behavior was verified by committed-blob reads and release-binary/schema/regex probes.

## Checks and test results

Environment: Windows host, Python 3.12.10, `jsonschema` 4.26.0, Node.js available, existing release
binary `target/release/nrea.exe` version `0.8.0`. Temp probes were directed to temporary
directories under the approved temp location and removed after review (0 `nrea-r29-probe-*`
leftovers). No cargo commands were run, no temp repository copy was made, no full `verify-all` was
run, no web tools/paid calls were used, and no commit/push occurred.

- Committed-blob inspection (`git show`/`git grep`/in-memory Python) of `30ff971`:
  `crates/nrea-core/src/policy.rs`, `crates/nrea-core/src/lib.rs`, `crates/nrea-core/src/fsutil.rs`,
  `crates/nrea-cli/src/main.rs`, `crates/nrea-cli/src/config.rs`,
  `crates/nrea-cli/tests/config.rs`, `crates/nrea-cli/tests/baseline.rs`,
  `crates/nrea-benchmark/src/ai.rs`, `crates/nrea-integrity/src/manifest.rs`,
  `schemas/policy.schema.json`, `docs/cli-reference.md`,
  `docs/security-review-round28.md`, `docs/index.md`, `docs/testing.md`, `docs/roadmap.md`,
  `CHANGELOG.md`, `docs/nexus-build-log.md`, `docs/release-candidate.md`, `docs/NEXUS-LOG.md`,
  `docs/evidence/*`, `docs/SUBMISSION.md`, `docs/SUBMISSION-CHECKLIST.md`, `docs/leaderboard.md`,
  `TASKS.md`, `STATUS.md`, and `autopilot/journal/core.md`.
- Schema probes with Python `jsonschema` Draft202012Validator on the committed
  `schemas/policy.schema.json` (loaded via `git show` in memory): minimal standard/hardened valid;
  explicit `null` for `limits`/`scan`/`protect`/`assets`/`architecture`/`verification` all
  invalid; suffix cases `-private` valid, C1 `\u0085`/`\u0080`/`\u009f`, DEL, C0 newline, empty,
  `..`, `/`, `\`, `:`, `*`, `?`, `"`, `<`, `>`, `|`, trailing dot/space, trailing dot-space all
  invalid; U+2028/U+2029 embedded valid; fractional `max_depth: 1.0` and
  `max_total_bytes: 1.0` valid (documented divergence).
- Node.js ECMA `RegExp` probe on the committed suffix pattern: 0 mismatches across the same
  suffix cases (C1/DEL/C0 rejected; U+2028/U+2029 accepted; empty/`..`/separators/trailing
  dot/space rejected).
- Release-binary probes (temp dirs removed, JSON policies written per probe):
  - Invalid UTF-8 policy: exit `2`, `policy ... is not valid UTF-8`.
  - Invalid UTF-8 baseline (`--baseline`): exit `2`, `JSON input ... is not valid UTF-8`.
  - Invalid UTF-8 planner scan report (`plan <report>`): exit `2`,
    `scan report ... is not valid UTF-8`.
  - Invalid UTF-8 AI tasks (`ai scan --tasks`): exit `2`,
    `tasks file ... is not valid UTF-8`.
  - Minimal standard scan on medium-only fixture (`docs/dev-notes.md`): exit `0`; minimal
    hardened scan: exit `1` (`policy gate: 1 finding(s) at or above 'medium'`); minimal hardened
    `verify` on unsigned protected tree: exit `1` (`policy requires a signed manifest but no
    signature file was found`).
  - Explicit `null` nested sections (`limits`, `scan`, `protect`, `assets`, `architecture`,
    `verification`): each scan exit `0` (accepted by loader despite schema rejection); hardened
    policy with `"verification": null` verified unsigned tree exit `1` (hardened defaults still
    applied).
  - Hardened partial `verification: {"fail_on":"medium"}` verified unsigned tree exit `0`
    (dropped `require_signature: true`); hardened partial `protect: {"remove_source_files":false}`
    scanned medium fixture exit `1` (fail_on inherited from omitted verification).
  - Suffix loader: `-private` exit `0`; C1 `\u0085`, `\u0080`, DEL exit `2`; U+2028/U+2029 exit
    `0`; fractional `max_depth: 1.0` exit `2` (`invalid type: floating point ...`).
- Snapshot-matching checks: `python scripts/check-docs-links.py` -> `files=104 local_links=429
  anchors=23 broken=0`, exit `0`; `python scripts/validate-schemas.py` -> `checked=112 failed=0`;
  `git diff --check 6ac38c6 30ff971` exit `0`.
- Evidence/hygiene checks: `sessions.json` 131 rows, models `['nexus-fireworks/auto']`, sums
  32,670,485 in / 8,645,798 out, matching `SESSIONS.md` header; `COMMITS.md` 113/118 trailer count
  matches `4d6c8f0`; 28 committed security-review documents at `30ff971`; changed-file hygiene
  over 24 files in `6ac38c6..30ff971` (599 added lines) clean (0 personal paths/emails/keys).
- Not run: `cargo fmt/clippy/test/build` (instruction: no cargo against shared target); full
  `scripts/verify-all.ps1` / `scripts/verify-all.sh`; full Unity/MSVC e2e scripts;
  Docker/GitHub Actions/live release verification (no web tools); gitleaks live execution; paid
  LLM harness; cycle-31 working-tree changes.

## Overall verdict

At merged snapshot `30ff971`, the cycle-30 strict UTF-8 loaders are correctly implemented and
fail-closed: policy files, CLI JSON inputs (`load_json`/baseline/report inputs), planner scan
reports and AI task files reject invalid UTF-8 with exit `2`, with core and CLI regression tests
for policy and baseline and probe-confirmed behavior for planner/AI task inputs. **R28-1 is
fixed** (suffix pattern bans C0/C1/DEL and uses `[\s\S]` so Python/Node/loader agree on U+2028/
U+2029; fractional-number limitation is documented in the CLI reference and tested), and **R28-2
is fixed for omitted whole nested sections** (`RawPolicy` fills them from
`Policy::for_profile(profile)`; standard/hardened/audit minimal policies are core- and
CLI-tested and probe-confirmed). Two new Low findings remain: **R29-1** explicit JSON `null` for
any nested section is accepted by the loader (applying profile defaults) while the schema rejects
it, and **R29-2** present partial nested sections still use standard struct defaults instead of
the declared profile defaults (hardened partial `verification` drops `require_signature`; audit
partial `protect` reverts to standard removal/manifest flags). No High, Medium or Critical new
security defect was found. Docs index/testing/roadmap, round-28 appendix, cycle-30
changelog/build-log/release-candidate/NEXUS-LOG, docs-link (`429/23/0`), schema (`112/0`),
evidence/submission counts and changed-file hygiene are accurate/clean at `30ff971`. Follow-up
items are R29-1, R29-2, round-29 docs index/testing/roadmap updates and optional invalid-UTF-8
tests for planner/AI task loaders. No commit, push, merge or source edit was performed by this
reviewer; the only file written is this document.

## Post-review remediation (cycle 31 development branch)

- **R29-1 fixed:** `RawPolicy` uses `deserialize_present` so an explicitly present `null` section
  is not treated as omitted; `apply_section` rejects non-object values (including `null`/array/
  scalar) with a clear error. Unit test covers `"verification": null` rejection.
- **R29-2 fixed:** `apply_section` merges provided partial section fields over the declared
  profile's defaults before deserializing, so a partial `verification` in a `hardened` policy
  keeps `require_signature: true` and partial `protect` in an `audit` policy keeps audit defaults.
  Core unit tests and CLI integration test (unsigned protected tree fails verify under partial
  hardened policy) cover both; `docs/cli-reference.md` updated; docs index links this round.
- Cycle 31 also adds `policy_schema_matches_loader_contract` drift test in `nrea-core`.
