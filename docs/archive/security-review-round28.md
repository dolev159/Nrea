# Security review round 28 - cycle-29 additions and R27-1 policy schema/loader parity

Date: 2026-12-16 (UTC)
Reviewer: independent read-only subagent review of merged snapshot `6ac38c6` (merge
`merge: protection R&D cycle 29 (policy schema parity, baseline coverage, security round 27 fixes)`,
branch `feat/protection-cycle30`); no commit/push/merge performed
State reviewed: commit `6ac38c6` (tree includes R27-1 policy schema/loader parity changes and
loader tests, baseline `ignore_globs` + native fixture integration test, gitleaks contained-count
unit test, security review round 27 document and remediation appendix, docs index/testing/roadmap
updates, cycle-29 changelog/build-log/release-candidate/NEXUS-LOG entries, and refreshed evidence)
Status: review only; no source/test/evidence/doc edits other than this document. The only file
written by the reviewer is this document.

Working-tree note: when this review started, `HEAD` was `6ac38c6` on branch
`feat/protection-cycle30` with a clean working tree. Another session later modified tracked files
for cycle 30 while this review was in progress (observed modified during the review:
`CHANGELOG.md`, `STATUS.md`, `TASKS.md`, `crates/nrea-benchmark/src/ai.rs`,
`crates/nrea-cli/src/main.rs`, `crates/nrea-cli/tests/baseline.rs`,
`crates/nrea-cli/tests/config.rs`, `crates/nrea-core/src/policy.rs`, `docs/cli-reference.md`,
`docs/nexus-build-log.md`, `docs/release-candidate.md`). Those cycle-30 changes are not reviewed
here. All findings,
line numbers and code/doc quotes below were verified against committed `6ac38c6` blobs via
`git show` and in-memory Python reads; no repository snapshot was copied. The docs-link check and
schema validation were run while the in-scope docs/schema/benchmarks matched `6ac38c6`.
Read-only probes used temporary directories under the approved temp location and the existing
release binary `target/release/nrea.exe` (version `0.8.0`, observed via probes to include the
cycle-29 top-level required-field rejection behavior); all temp probes were removed after use. No
cargo commands, no full `verify-all`, no web tools and no paid calls were used.

## Scope

1. Policy schema/loader parity R27-1: `crates/nrea-core/src/policy.rs` top-level required
   `schema_version`/`name`/`profile` with nested section defaults, limit ceilings,
   `metadata_prefix`/`private_dir_suffix` validation, new loader tests; `schemas/policy.schema.json`
   bounds/const/pattern/required; `docs/cli-reference.md` policy validation paragraph.
2. Baseline coverage: `crates/nrea-cli/tests/baseline.rs` `ignore_globs` + baseline native fixture
   integration test; `crates/nrea-cli/src/baseline.rs` gitleaks contained-count unit test.
3. Docs: `docs/security-review-round27.md` remediation appendix, `docs/index.md` round-27 link,
   `docs/testing.md` latest round, `docs/roadmap.md` 27 rounds, cycle-29
   changelog/build-log/release-candidate/NEXUS-LOG accuracy, evidence/submission count refresh and
   changed-file hygiene in the cycle-29 merge diff (`6ac38c6^1..6ac38c6`, 22 files).

## New findings

| # | Severity | File:line | Issue | Impact / evidence | Fix |
|---|---|---|---|---|---|
| R28-1 | **Low** (schema/runtime validation-parity residual only; runtime remains fail-closed; no gate or security bypass) | `schemas/policy.schema.json:17-20,57-60`; `crates/nrea-core/src/policy.rs:316-334,431-475`; `docs/security-review-round27.md:233-240`; `docs/cli-reference.md:160-169` | R27-1's targeted gaps (top-level required fields, limit bounds, `metadata_prefix` const) are fixed, but the schema still does not exactly mirror the loader: (a) the `private_dir_suffix` pattern bans only `\u0000-\u001f` and `\u007f` (`schemas/policy.schema.json:59`), while the loader rejects every Rust `char::is_control()` character including C1 controls U+0080-U+009F (`policy.rs:463-465`), so `-private\u0085` and `-priv\u0080ate` pass schema validation but are rejected by the CLI (exit `2`); (b) in the opposite direction, ECMA-262 `.` does not match U+2028/U+2029 line separators, so the committed pattern rejects embedded `a\u2028b`/`a\u2029b` in a Node/ECMA regex while the loader accepts those suffixes (CLI exit `0`; Python `jsonschema` also accepts them because Python `.` matches those characters, so behavior is validator-dependent); (c) JSON Schema `"type": "integer"` accepts zero-fraction JSON numbers such as `max_depth: 1.0` and `max_total_bytes: 1.0` (confirmed with Python `jsonschema` Draft 2020-12), while serde deserialization to `usize`/`u64` rejects floating-point JSON numbers (`invalid type: floating point ...`, CLI exit `2`). The round-27 remediation appendix says the pattern rejects "control/Windows-invalid characters" (`docs/security-review-round27.md:237-238`) and the CLI reference says the schema "mirrors these loader constraints" (`docs/cli-reference.md:168-169`), which overstates exact parity. | Schema/CI validators can accept loader-rejected policies (C1 controls, fractional numbers), and ECMA-compliant schema validators can reject a loader-accepted suffix (embedded U+2028/U+2029). Runtime behavior is fail-closed for loader-rejected inputs, and these are validation-contract gaps rather than a scan/protect/verify gate bypass. | Make the banned-character set identical in both directions (add `\u0080-\u009f` to the schema pattern and either ban U+2028/U+2029 in the loader or express the pattern without `.`); clarify that integer fields accept JSON integer literals only or enforce equivalent validation in the schema/validator pipeline; add schema-vs-loader parity regression tests for C1 controls, line separators and fractional numbers; update the round-27 appendix/CLI "mirrors" wording accordingly. |
| R28-2 | **Low** (policy-file `profile` defaults footgun; pre-existing serde semantics now documented by cycle 29; generated policies and CLI `--profile` path are unaffected) | `crates/nrea-core/src/policy.rs:316-334,343-384,581-594`; `crates/nrea-cli/src/main.rs:451-470`; `docs/cli-reference.md:24-29,160-162`; `schemas/policy.schema.json:8-12` | Top-level `profile` is required and accepts `audit`/`hardened`, but omitted nested sections deserialize via serde field defaults (`ProtectRules::default()`, `VerificationPolicy::default()`, etc. at `policy.rs:322-333`) rather than via `Policy::for_profile(profile)` (`policy.rs:343-384`). A schema-valid minimal policy `{"schema_version":"1.0","name":"h","profile":"hardened"}` therefore gets standard defaults (`fail_on: high`, `require_signature: false`, `sign_manifest: false`, no prohibited globs) while its report still says `profile: hardened`; the new unit test only exercises `"profile":"standard"` (`policy.rs:581-594`). `Policy::load` is returned directly by `resolve_policy` for `--policy`/config-referenced policies (`main.rs:456-462`). | Release-binary probes (temp dirs removed): on a medium-only fixture (`docs/dev-notes.md`), minimal hardened policy scan exited `0` while a full `nrea init --profile hardened` policy exited `1` (`policy gate: 1 finding(s) at or above 'medium'`); on an unsigned protected tree, `verify` exited `0` with the minimal hardened policy (`signature: none`) but exited `1` with the full hardened policy (`policy requires a signed manifest but no signature file was found`). `docs/cli-reference.md:161-162` does state nested sections "default to standard values", so this is partly disclosed, but a hand-authored minimal policy labelled `hardened` (or `audit`) can mislead operators about effective protections. No bypass exists for policies generated by `nrea init --profile ...` or CLI `--profile`, which are full. | Either fill omitted sections from `Policy::for_profile(profile)` after reading the top-level `profile` (for example deserialize sections as optional then apply profile defaults), reject omitted sections for non-standard profiles, or explicitly state that policy-file `profile` is only a report label and nested defaults are always standard; add unit/integration tests for minimal `"profile":"hardened"` and `"profile":"audit"` policies. |

No Medium, High or Critical new security defect was identified in the reviewed cycle-29 additions.
Two Low findings are listed: R28-1 is a residual schema/runtime validation-parity gap (runtime
remains fail-closed), and R28-2 is a policy-file profile/default footgun (no bypass for generated
full policies).

## Area assessment and verified-good controls

- **R27-1 remediation verification (`crates/nrea-core/src/policy.rs:316-334,431-475`;
  `schemas/policy.schema.json:8,17-20,56-60`; `docs/cli-reference.md:160-169`):**
  - **Top-level required fields fixed:** `Policy` no longer has struct-level `#[serde(default)]`;
    it keeps `#[serde(deny_unknown_fields)]` and requires `schema_version`, `name`, and `profile`
    (`policy.rs:316-321`), while each nested section has `#[serde(default)]`
    (`policy.rs:322-333`). Schema `required` lists the same three fields
    (`schemas/policy.schema.json:8`). Unit test
    `partial_top_level_policy_is_rejected_and_sections_default` (`policy.rs:581-594`) checks `{}`
    and a policy missing `profile` are rejected and that minimal standard policy defaults pass.
    Release-binary probes: minimal `{"schema_version":"1.0","name":"probe","profile":"standard"}`
    exits `0`; `{}` and policies missing `schema_version`, `name`, or `profile` individually are
    schema-invalid and exit `2` with `missing field ...`; unknown top-level and nested fields are
    schema-invalid and still exit `2` (`unknown field ...`) after the serde attribute change.
  - **Limit ceilings fixed:** schema bounds `max_depth` 1..=256, `max_files` 1..=1000000,
    `max_total_bytes` 1..=1099511627776, `max_file_read_bytes` 1..=1073741824
    (`schemas/policy.schema.json:17-20`) match `Policy::validate` (`policy.rs:438-454`). Unit test
    `limit_ceilings_match_policy_schema` (`policy.rs:597-607`) covers the two byte ceilings; existing
    `rejects_zero_and_huge_limits` (`policy.rs:631-654`) covers zero/huge values. Probes:
    `max_total_bytes` `0` and `1099511627777` are schema-invalid and CLI exit `2`; boundary
    `1099511627776` is schema-valid and CLI exit `0`; `max_file_read_bytes` boundary `1073741824`
    is schema-valid and CLI exit `0`; `1073741825` is schema-invalid and CLI exit `2`. Fractional
    numbers remain a parity residual (R28-1).
  - **`metadata_prefix` fixed:** schema `const: "nrea-"` (`schemas/policy.schema.json:56`) matches
    loader validation against `crate::METADATA_PREFIX` (`crates/nrea-core/src/lib.rs:19`;
    `policy.rs:455-460`). Probe: `metadata_prefix: "custom-"` is schema-invalid and CLI exit `2`;
    `"nrea-"` is schema-valid and CLI exit `0`.
  - **`private_dir_suffix` partially fixed:** loader rejects empty, `..`, separators, control
    characters (C0+C1), Windows-invalid characters and trailing dot/space (`policy.rs:461-473`);
    existing unit test `rejects_unsafe_metadata_prefix_and_private_suffix` (`policy.rs:657-691`)
    covers representative cases. Schema pattern (`schemas/policy.schema.json:57-60`) rejects
    tested `..`, `/`, `\`, `:`, NUL/C0, DEL, trailing dot and trailing space, and accepts normal
    `-private` (CLI exit `0`). The C1-control and ECMA line-separator/float gaps are R28-1.
  - **Test coverage observation:** the new loader test covers only a minimal standard policy and
    checks only two nested defaults (`max_depth`, `fail_on`); it does not assert all nested section
    defaults or non-standard profiles (R28-2), and there is no automated schema-vs-loader parity
    test in the repository for the R28-1 edge cases.
- **Schema field coverage and unknown fields (`schemas/policy.schema.json:1-89`):**
  - All seven Rust policy structs (`Limits`, `ScanRules`, `ProtectRules`, `AssetPolicy`,
    `ArchitecturePolicy`, `VerificationPolicy`, `Policy`) have matching property names in the
    schema; the root and all six nested objects have `additionalProperties: false`. `profile` and
    `verification.fail_on` enums match the lowercase Rust enum variants; `schema_version` const
    `"1.0"` matches `POLICY_SCHEMA_VERSION` (`crates/nrea-core/src/lib.rs:13`).
  - Unknown fields remain fail-closed on both sides; probes confirmed unknown top-level and nested
    fields are schema-invalid and CLI exit `2`.
- **Nested defaults and architecture nuance (`policy.rs:293-298,322-333,343-357`;
  `crates/nrea-scan/src/scan.rs:145-161`):** Omitted `limits`, `scan`, `protect`, `assets` and
  `verification` equal standard profile defaults. `ArchitecturePolicy::default()` is empty rather
  than the populated standard recommendation in `Policy::for_profile`; the scanner falls back to
  `scan.architecture_keywords` and a generic recommendation, so detection is preserved but
  remediation text differs. Probe: full `nrea init` standard policy and minimal policy both produced
  one `NREA-ARCH-001` finding on an `isPremium` file; the full policy emitted the longer
  recommendation while the minimal policy emitted the generic fallback. This is a wording nuance,
  not a detection bypass.
- **Baseline coverage (`crates/nrea-cli/tests/baseline.rs:328-398`;
  `crates/nrea-cli/src/baseline.rs:121-135,340-358`):**
  - The new integration test scans `fixtures/native-audit-demo/release/baseline` with
    `scan.ignore_globs = ["linux/native-audit-debug.elf"]`, asserts the baseline scan exits `1`
    and its native capability detail says `with 5 native metadata finding(s)`, then rescans with
    `--baseline`, asserts exit `0`, summary total `0`, native detail
    `with 0 native metadata finding(s) (3 suppressed by baseline)`, and absence of the stale
    `with 5 ...` text. Release-binary probe reproduced this: baseline report summary total `4`
    (2 high, 1 medium, 1 low; three native findings plus `NREA-INT-001`), completeness note
    `2 finding(s) suppressed by policy scan.ignore_globs`, native detail with `5`; baseline
    rescan total `0`, native detail with `0 ... (3 suppressed by baseline)`, and completeness notes
    containing both the `2` ignore-glob suppression and `Suppressed 4 finding(s) matching baseline
    report 'base.json'`. The native capability detail's `3 suppressed by baseline` counts only
    baseline-suppressed findings; the 2 ignore-glob-suppressed native findings are recorded in
    completeness notes (existing behavior, no stale count).
  - The new gitleaks unit test (`baseline.rs:340-358`) matches the production exit-code-0 contained
    format `Executed (gitleaks{version}): exit code 0 but report contained {n} finding(s).`
    (`crates/nrea-scan/src/external.rs:294`) and the contained branch in `apply_baseline`
    (`baseline.rs:121-135`), asserting replacement with
    `0 finding(s) (1 suppressed by baseline)`. Source-verified; gitleaks was not live-executed by
    this reviewer.
  - Test counts claimed in `TASKS.md:79` (T71: 4 baseline integration tests + 6 baseline unit
    tests) match the committed files: 4 `#[test]` functions in `crates/nrea-cli/tests/baseline.rs`
    and 6 in `crates/nrea-cli/src/baseline.rs`. Cargo tests were not rerun per instruction.
- **Docs accuracy at `6ac38c6`:**
  - `docs/security-review-round27.md:231-241` accurately records the cycle-29 remediation items
    (top-level required fields, limit bounds, `metadata_prefix` const, suffix pattern, loader
    tests, CLI reference, testing/index updates, baseline coverage), but its "R27-1 fixed" and
    "pattern rejecting ... control ... characters" wording is overstated for C1 controls and
    fractional numbers (R28-1) and does not mention the profile-default nuance (R28-2).
  - `docs/index.md:131` links `security-review-round27.md`; `docs/testing.md:297` names round 27
    as the latest round; `docs/roadmap.md:63` says "Twenty-seven internal security review rounds",
    matching the 27 committed review documents at `6ac38c6` (`docs/security-review.md` plus rounds
    2-27, verified via `git ls-tree`).
  - `CHANGELOG.md:9-17`, `docs/nexus-build-log.md:314-320`, `docs/release-candidate.md:50-51` and
    `docs/NEXUS-LOG.md:41` accurately describe the cycle-29 baseline coverage, R27-1 changes, and
    docs-index round-27 update. `docs/release-candidate.md:5-10,50-51` keeps v0.8.0 as the latest
    verified published release and marks cycle 29 untagged. The build-log entry date `2026-12-17`
    is the local presentation date; commit `6ac38c6` is `2026-12-16T22:23:16Z`, and
    `docs/NEXUS-LOG.md:41` uses the UTC date `2026-12-16` (same convention as prior cycles).
  - Evidence/submission refresh at `6ac38c6`: `docs/evidence/sessions.json` has 130 rows, all
    models `nexus-fireworks/auto`, token sums 32,446,356 input / 8,574,212 output, matching
    `docs/evidence/SESSIONS.md:6-7`, `docs/SUBMISSION.md`, `docs/SUBMISSION-CHECKLIST.md` and
    `docs/leaderboard.md` (generated 2026-12-16 22:23 UTC).
- **Evidence, docs checks and hygiene at `6ac38c6`:**
  - Snapshot-matching checks: `python scripts/check-docs-links.py` ->
    `docs link check: files=103 local_links=428 anchors=23 broken=0`, exit `0`, matching the
    `428/23/0` claim in `docs/NEXUS-LOG.md:41` and `TASKS.md` T33/T50/T67; `python
    scripts/validate-schemas.py` -> `schema validation: checked=112 failed=0`, matching the
    `112/0` claim. `git diff --check 6ac38c6^1..6ac38c6` exit `0`.
  - Changed-file hygiene over the 22 files in `6ac38c6^1..6ac38c6` (474 added lines): 0 user-home
    or personal paths, 0 email addresses, and 0 AWS/GitHub/sk/private-key/API-key assignment
    patterns.

## Residual risks

- **R28-1 parity follow-up:** align the suffix pattern and loader banned-character sets (C1
  controls; U+2028/U+2029 behavior), address JSON Schema integer/fractional-number divergence or
  document it, and add schema/loader parity regression tests. Update
  `docs/security-review-round27.md:233-240` and `docs/cli-reference.md:168-169` once exact parity
  is achieved or the residual is explicitly documented.
- **R28-2 profile-default follow-up:** decide whether omitted nested sections in a policy file
  should follow the declared `profile` or remain standard defaults; if they remain standard,
  explicitly document that policy-file `profile` is a report label and add minimal hardened/audit
  tests so operators are not misled.
- **Docs follow-up after this review:** at `6ac38c6`, `docs/roadmap.md:63` says 27 rounds,
  `docs/testing.md:297` names round 27 latest, and `docs/index.md:131` is the last round link;
  this round-28 document is not yet linked or counted. Update the roadmap count to 28, name round
  28 as latest in `docs/testing.md`, and link it from `docs/index.md` in the next cycle; the
  reviewer was instructed to write only this document.
- **Policy loader pre-existing residuals:** `Policy::load` uses `String::from_utf8_lossy`
  (`crates/nrea-core/src/policy.rs:424`), so invalid UTF-8 bytes inside JSON string values can be
  replaced with U+FFFD and accepted, unlike config loading which rejects non-UTF-8. The CLI
  baseline/JSON input loader also uses `String::from_utf8_lossy` (`crates/nrea-cli/src/main.rs:531`
  in the reviewed blob). The policy loader also enforces a 1 MiB file-size cap
  (`policy.rs:410-423`) that a standalone JSON Schema check does not represent. These pre-date
  cycle 29 and are noted for completeness; cycle-30 working-tree changes mentioned in the brief
  were not reviewed.
- **Test coverage residuals:** the new minimal-policy unit test covers only standard profile and
  two default fields; the baseline integration test depends on fixture counts (5 native findings,
  2 ignore-glob suppressed, 3 baseline-suppressed) and the gitleaks contained branch is unit-tested
  with synthetic capability text rather than live gitleaks execution. No automated schema-vs-loader
  parity test exists for R28-1.
- **Pre-existing residuals from earlier rounds:** the residual list in
  `docs/security-review-round27.md:153-176` remains applicable and was not re-audited in depth
  here (config symlink-follow/trusted auto-discovered config, `SafeExceptionMessage` redaction
  boundary, Unity e2e evidence publish, .NET verifier/offline evaluator TOCTOU, baseline id-only
  matching/trusted-baseline semantics, advisory AI logic markers, HTML `--html` second
  `scan_directory` TOCTOU, Unix archive permissions, descendant process cleanup, external adapter
  probes, legacy encryption memory cap, server isolation limiter eviction, Node/Python TOCTOU,
  paid-LLM approval provenance, and tag-pinned composite action upload actions).
- **Cycle-30 working-tree changes not reviewed:** the tracked files observed modified while this
  review was in progress (including `crates/nrea-core/src/policy.rs`, `main.rs`,
  `tests/baseline.rs`, `tests/config.rs`, and several docs/status files) are outside `6ac38c6`
  and not reviewed here.
- **Verification limitations:** cargo fmt/clippy/test/build, full `verify-all`, Unity/MSVC e2e,
  Docker/GitHub Actions/live release verification, gitleaks live execution, and paid LLM harnesses
  were not run per instruction. The existing release binary was not rebuilt by this reviewer;
  source behavior was verified by committed-blob reads and release-binary/schema/regex probes.

## Checks and test results

Environment: Windows host, Python 3.12.10, `jsonschema` 4.26.0, Node.js available, existing release
binary `target/release/nrea.exe` version `0.8.0`. Temp probes were directed to temporary
directories under the approved temp location and removed after review (no `nrea-r28-probe-*`
leftovers). No cargo commands were run, no temp repository copy was made, no full `verify-all` was
run, no web tools/paid calls were used, and no commit/push occurred.

- Committed-blob inspection (`git show`/`git grep`/in-memory Python) of `6ac38c6`:
  `crates/nrea-core/src/policy.rs`, `crates/nrea-core/src/lib.rs`,
  `crates/nrea-cli/src/main.rs`, `crates/nrea-cli/src/baseline.rs`,
  `crates/nrea-cli/tests/baseline.rs`, `crates/nrea-cli/tests/config.rs`,
  `crates/nrea-cli/tests/presets.rs`, `crates/nrea-scan/src/scan.rs`,
  `crates/nrea-scan/src/external.rs`, `schemas/policy.schema.json`, `docs/cli-reference.md`,
  `docs/security-review-round27.md`, `docs/index.md`, `docs/testing.md`, `docs/roadmap.md`,
  `CHANGELOG.md`, `docs/nexus-build-log.md`, `docs/release-candidate.md`, `docs/NEXUS-LOG.md`,
  `docs/evidence/*`, `docs/SUBMISSION.md`, `docs/SUBMISSION-CHECKLIST.md`, `docs/leaderboard.md`,
  `TASKS.md`, and `STATUS.md`.
- Schema probes with Python `jsonschema` Draft202012Validator on the committed
  `schemas/policy.schema.json` (loaded via `git show` in memory): top-level required fields
  (`{}` and each missing field invalid; minimal valid), limit boundaries (`0`/over invalid,
  maximum valid), `metadata_prefix` (`custom-` invalid, `nrea-` valid), unknown top/nested fields
  invalid, suffix cases (`-private` valid; `..`, `/`, `\`, `:`, NUL/C0, DEL, trailing dot/space
  invalid), C1 controls `\u0085`/`\u0080` schema-valid, U+2028/U+2029 embedded schema-valid under
  Python, fractional `max_depth: 1.0` and `max_total_bytes: 1.0` schema-valid.
- Node.js ECMA regex probe on the committed pattern: `-private` valid; C1 `\u0085`/`\u0080`
  valid; embedded U+2028/U+2029 rejected; trailing dot/space, `..`, `/` rejected.
- Release-binary probes (temp dirs removed, JSON policies written per probe):
  - Top-level/unknown: minimal standard policy scan exit `0`; `{}` and missing
    `schema_version`/`name`/`profile` each exit `2` with `missing field`; unknown top-level and
    nested fields exit `2` with `unknown field`.
  - Limits: `max_total_bytes` `0` and `1099511627777` exit `2`; `1099511627776` exit `0`;
    `max_file_read_bytes` `1073741824` exit `0`, `1073741825` exit `2`; `max_depth: 1.0` and
    `max_total_bytes: 1.0` exit `2` with `invalid type: floating point ...`.
  - Prefix/suffix: `metadata_prefix: "custom-"` exit `2`, `"nrea-"` exit `0`; normal suffix
    `-private` exit `0`; C1 `-private\u0085` and `-priv\u0080ate` exit `2`; NUL suffix exit `2`;
    embedded `a\u2028b` and `a\u2029b` exit `0`.
  - Profile/default behavior: minimal `"profile":"hardened"` schema-valid, scan on medium-only
    fixture exit `0`, report `profile: hardened`; full `nrea init --profile hardened` policy scan
    exit `1` (`policy gate: ... at or above 'medium'`). On unsigned protected tree, minimal
    hardened `verify` exit `0` (`signature: none`); full hardened `verify` exit `1`
    (`policy requires a signed manifest ...`).
  - Architecture fallback: full standard policy vs minimal standard policy on `isPremium` file
    both exit `0`, total `2`, one `NREA-ARCH-001`; remediation text long vs generic fallback.
  - Baseline/native fixture probe: baseline scan exit `1`, summary total `4` (2 high, 1 medium,
    1 low), native detail `with 5 native metadata finding(s)`, note
    `2 finding(s) suppressed by policy scan.ignore_globs`; baseline rescan exit `0`, summary total
    `0`, native detail `with 0 native metadata finding(s) (3 suppressed by baseline)`, notes
    `2 finding(s) suppressed by policy scan.ignore_globs` and
    `Suppressed 4 finding(s) matching baseline report 'base.json'`.
- Snapshot-matching checks: `python scripts/check-docs-links.py` -> `files=103 local_links=428
  anchors=23 broken=0`, exit `0` before this document was added (`files=104 local_links=428
  anchors=23 broken=0` after adding only this document); `python scripts/validate-schemas.py` ->
  `checked=112 failed=0`; `git diff --check 6ac38c6^1..6ac38c6` exit `0`.
- Evidence/hygiene checks: `sessions.json` 130 rows, models `['nexus-fireworks/auto']`, sums
  32,446,356 in / 8,574,212 out, matching `SESSIONS.md` header; 27 committed security-review
  documents at `6ac38c6`; changed-file hygiene over 22 files in `6ac38c6^1..6ac38c6` (474 added
  lines) clean (0 personal paths/emails/keys).
- Not run: `cargo fmt/clippy/test/build` (instruction: no cargo against shared target); full
  `scripts/verify-all.ps1` / `scripts/verify-all.sh`; full Unity/MSVC e2e scripts;
  Docker/GitHub Actions/live release verification (no web tools); gitleaks live execution; paid
  LLM harness; cycle-30 working-tree changes.

## Overall verdict

At merged snapshot `6ac38c6`, the targeted R27-1 gaps are fixed: top-level
`schema_version`/`name`/`profile` are required by both loader and schema, limit ceilings match,
`metadata_prefix` is constrained to `nrea-`, the suffix pattern rejects the common unsafe cases,
loader tests cover partial top-level policies and byte ceilings, and unknown fields remain
fail-closed. However exact schema/loader parity is not complete: **R28-1 (Low)** covers C1
control characters and ECMA line separators in the suffix pattern plus JSON Schema
integer/fractional-number divergence, and **R28-2 (Low)** covers policy-file `profile: hardened`/
`audit` not applying profile-specific defaults when nested sections are omitted (generated full
policies and CLI `--profile` are unaffected). No High, Medium or Critical new security defect was
found. Cycle-29 baseline coverage (native fixture + `ignore_globs` integration test and gitleaks
contained-count unit test) is source-verified and probe-confirmed; docs index/testing/roadmap,
cycle-29 changelog/build-log/release-candidate/NEXUS-LOG, docs-link (`428/23/0`), schema
(`112/0`) and changed-file hygiene are accurate/clean at `6ac38c6`. Follow-up items are R28-1,
R28-2 and the round-28 docs index/testing/roadmap updates. No commit, push, merge or source edit
was performed by this reviewer; the only file written is this document.

## Post-review remediation (cycle 30 development branch)

- **R28-1 fixed:** `schemas/policy.schema.json` suffix pattern now bans `\u0000-\u001f`,
  `\u007f-\u009f` (C0/C1/DEL controls) and uses `[\s\S]` instead of `.` so ECMA-262 and Python
  validators agree on U+2028/U+2029; `docs/cli-reference.md` documents that JSON Schema cannot
  distinguish integer literals from zero-fraction floats while the CLI loader rejects fractional
  numbers. Loader unit test covers C1 controls, U+2029 and fractional `max_depth`; Python/Node
  schema probes match loader behavior.
- **R28-2 fixed:** `Policy` deserialization now fills omitted nested sections from
  `Policy::for_profile(profile)` (via `RawPolicy` with optional sections), so minimal
  `profile: hardened`/`audit` policies use hardened/audit defaults; core unit tests cover
  standard/hardened/audit minimal policies and CLI integration test checks minimal hardened
  gates a medium finding while standard does not. `docs/cli-reference.md` updated; docs index
  links this round.
