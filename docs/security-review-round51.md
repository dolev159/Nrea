# Security review round 51 - cycle-53 provenance validation, protect path hardening and round-50 remediation

Date: 2026-12-17 (UTC)
Reviewer: independent read-only subagent review of merged snapshot `7a5270f` (main, merge
`merge: refresh cycle 53 evidence and submission counts`), branch context
`feat/protection-cycle54`; no commit/push/merge performed
State reviewed: commit `7a5270f` (includes cycle-53 merge `1ed8ec9` / `e1651ef`: provenance
envelope validation wiring in `scripts/validate-schemas.py`, canonical path patterns and
independent path-field self-checks for `schemas/protect.schema.json`, protection-audit field-list
split, round-50 remediation R50-1..R50-2, docs index/testing/roadmap updates, and evidence refresh
`526a96b` with 153 sessions / 42,884,496 in / 10,033,370 out at 09:17 UTC; docs link count 454
local links / 23 anchors / 0 broken). Between `a34f66d` and `7a5270f`, code/schema/script changes
are limited to `scripts/validate-schemas.py` (+35/-8 lines) and `schemas/protect.schema.json`
(+6/-2 lines); there are no Cargo manifest/lockfile, workflow, integration, tool, Dockerfile or
production Rust changes.
Status: review only; no source/test/evidence/doc edits other than this document. The only file
written by the reviewer is `docs/security-review-round51.md`.

Working-tree note: concurrent cycle-54 working-tree edits appeared while this review was running
(modified `scripts/validate-schemas.py`, modified `CHANGELOG.md`, `RELEASE-GATES.md`, `STATUS.md`,
`TASKS.md`, `docs/nexus-build-log.md`, `docs/provenance.md`, `docs/support-matrix.md`,
`docs/testing.md`, and untracked `schemas/provenance-verify.schema.json`). Those edits were not
reviewed or modified; all findings, line numbers and quotes below were verified against committed
`7a5270f` blobs via `git show`, `git grep`, `git diff` and in-memory Python reads. The committed
`scripts/validate-schemas.py` source was executed in memory with its loader redirected to committed
`7a5270f` blobs (all 603 committed raw JSON paths selected, 171 matched by the validator), so the
cycle-54 working-tree script/doc changes did not affect the results. No repository snapshot was
copied, no temp repo copy or temp probe file was created, and no temp leftovers remain. No cargo
commands, no full `verify-all`, no web tools, no paid calls and no commit/push were used.

## Scope

1. Cycle-53 addition: `schemas/provenance.schema.json` validation wiring for committed provenance
   envelope reports in `scripts/validate-schemas.py` (6 committed envelopes; expected
   `checked=171 failed=0`) and `docs/provenance.md` update.
2. Cycle-53 protect hardening: canonical path patterns on `actions[].destination` and
   `private_archive_dir` in `schemas/protect.schema.json`, independent protect path-field self-checks
   (null/empty/valid/invalid) in `scripts/validate-schemas.py`, and remediation of round-50 findings
   R50-1 (protection-audit harden/protect field-list split) and R50-2 (protect path-like fields and
   self-check coverage).
3. Cycle-53 documentation metadata updates: `docs/index.md`, `docs/testing.md`, `docs/roadmap.md`,
   `docs/support-matrix.md`, `docs/protection-audit.md`, `docs/provenance.md`,
   `docs/security-review-round50.md`, changelog/status/task/log/journal entries.
4. Refreshed evidence consistency: `docs/evidence/sessions.json` and `docs/evidence/SESSIONS.md`
   counts, token sums, timestamps, model attribution and downstream submission/checklist/
   leaderboard/log/journal figures; `docs/evidence/COMMITS.md` snapshot counts; link count
   454/23/0; changed-line/secret hygiene.
5. Read-only probes: committed-blob schema validation and mutation probes in memory, independent
   validation of committed provenance and protect reports plus invalid/loose-value probes,
   `scripts/check-docs-links.py`, `tools/secret_scan.py --all`, `git diff --check` and added-line
   hygiene scanning.

## New findings

| # | Severity | File:line | Issue | Impact / evidence | Fix |
|---|---|---|---|---|---|
| R51-1 | **Low** (validation matching/documentation coverage gap; no current report defect) | `scripts/validate-schemas.py:71-72`; `TASKS.md:123`; `docs/support-matrix.md:13`; `docs/provenance.md:56-58,84` | Provenance validation matches only the exact basenames `provenance.json`, `provenance-file.json` and `nrea-provenance.json` (`scripts/validate-schemas.py:71`), while `TASKS.md:123` says `provenance*.json` reports are wired and `docs/provenance.md:84` demonstrates `nrea attest ... --json provenance-copy.json`. | In-memory probes against committed `7a5270f` blobs with a synthetic invalid envelope (uppercase signature): `provenance.json`, `provenance-file.json` and `nrea-provenance.json` each failed validation (`checked=0 failed=1`, exit 1), while `provenance-copy.json` and `provenance-verify.json` were silently skipped (`checked=0 failed=0`, exit 0). All 6 committed provenance envelopes are named `provenance.json` or `provenance-file.json` and are validated, so no current report is missed. A future committed copy or differently named envelope (for example following the documented `--json provenance-copy.json` example) would not be covered by `checked=171 failed=0`. | Align the naming contract: either broaden the matcher carefully (for example `provenance.json`, `provenance-*.json`, `nrea-provenance.json`, with an explicit exclusion/renaming rule for verification-result files so `verify-provenance.json` or `provenance-verify.json` is not misclassified) and add a matcher self-check/test, or keep the exact list and change the TASKS/support-matrix wording and docs example to a matched filename. |
| R51-2 | **Low** (schema contract/self-check coverage gap; no current report or runtime defect) | `schemas/provenance.schema.json:33,58-61,64-67,71-74,94-98`; `docs/provenance.md:40,47-48` | The newly wired provenance schema leaves documented formats and non-empty fields unconstrained: `profile`, `policy_name` and `tool.version` are plain strings, `invocation_id` only has `minLength: 1`, `started_on` and `generated_utc` are plain strings, `manifest_sha256` is optional (not in `required`), and `subject[].name` only has `minLength: 1`. | Independent `Draft202012Validator` probes confirmed the committed schema rejects 30 structural mutations (missing/uppercase/short signature, extra properties at every level, wrong consts, empty subject, missing required fields, bad hex/lengths, negative/string `file_count`), but accepts `generated_utc: ""` or `"not-a-date"`, `invocation_id: "x"`, empty `profile`/`policy_name`/`tool.version`, omitted `manifest_sha256`, an arbitrary extra digest algorithm value, `statement_sha256` set to all zeros, and `subject[0].name` set to `"/abs/path"`. All 6 committed envelopes contain well-formed values (`nrea-` + 32 hex invocation ids, `YYYY-MM-DDTHH:MM:SSZ` timestamps, non-empty profile/policy/tool fields, `manifest_sha256` present), and a candidate schema adding `invocation_id`/`generated_utc` patterns, `minLength: 1` on the free-form identity fields and requiring `manifest_sha256` still accepted 6/6 committed reports. Schema validation is structural and does not replace `nrea verify --provenance` cryptographic checks (statement hash binding, subject/manifest digest binding and Ed25519 verification). | Tighten the provenance schema to the documented contract (patterns for `invocation_id` and `generated_utc`, `minLength: 1` for `profile`, `policy_name`, `tool.version` and `started_on` if present, require `manifest_sha256` if the envelope contract always includes it) and add a provenance negative self-check/test corpus in `scripts/validate-schemas.py` (including malformed metadata and extra/omitted fields). Keep the schema explicitly documented as shape validation only. |
| R51-3 | **Low** (documentation accuracy; no runtime security impact) | `docs/protection-audit.md:229-231`; `crates/nrea-protect/src/pipeline.rs:356-381,599-625`; `crates/nrea-harden/src/harden.rs:825-838`; `crates/nrea-core/src/policy.rs:441`; `schemas/policy.schema.json:54` | The R50-1 rewording now says "Both reports are accompanied by `nrea-manifest.json` and optional `nrea-manifest.sig.json`", but protect and harden only write the manifest when `policy.protect.write_manifest` is true and the run is not a dry-run. | Protect dry-run reports set `manifest_written: false`/`manifest_signed: false` and create no output or manifest (`crates/nrea-protect/src/pipeline.rs:356-381`); non-dry-run protect and harden write the manifest only inside `if policy.protect.write_manifest` (`crates/nrea-protect/src/pipeline.rs:599-625`, `crates/nrea-harden/src/harden.rs:825-838`); the built-in `audit` profile sets `write_manifest = false` (`crates/nrea-core/src/policy.rs:441`), and `write_manifest` is a configurable boolean (`schemas/policy.schema.json:54`). Thus dry-run reports or audit-profile runs have no accompanying manifest/signature despite the unconditional sentence. No runtime defect or secret exposure; the report flags accurately state what was written. | Qualify the sentence: both reports include `manifest_written`/`manifest_signed` flags, and are accompanied by `nrea-manifest.json` plus optional `nrea-manifest.sig.json` only when `write_manifest` is enabled, the run is not a dry-run, and (for signatures) a signing key is supplied. |

No new High or Medium security defect was identified. Three Low findings are reported: R51-1
(provenance matcher exact-name list versus `provenance*.json` wording and the documented
`provenance-copy.json` example), R51-2 (provenance schema leaves documented metadata formats and
non-empty fields loosely constrained and has no negative self-check), and R51-3
(`docs/protection-audit.md` says both reports are accompanied by a manifest/signature
unconditionally). R50-1 and R50-2 are remediated and verified; R48-2 and R48-3 remain remediated
from cycle 51.

## Round-50 remediation verification

### R50-1: remediated and verified (with the R51-3 wording caveat)

- **Field lists split accurately:** committed `docs/protection-audit.md:223-229` now attaches the
  harden field list (`adapter`, adapter version, tool command, dry-run flag, targets, per-file
  before/after SHA-256 and sizes, artifact byte totals/files, before/after scan summaries,
  manifest/signing flags, mapping archive label, rollback note, notes) only to
  `nrea-harden.json` / `schemas/harden.schema.json`, and attaches the actual protect report fields
  (`source_label`, `output_label`, `profile`, `dry_run`, actions with
  `id`/`kind`/`path`/`status`/`purpose`/`reversible`/`destination`/`detail`, copied/removed/
  archived counts, bytes copied, before/after scan summaries, manifest/signing flags, private
  archive dir, rollback note, notes) to `nrea protect --json` / `schemas/protect.schema.json`.
  Those fields match `ProtectReport`/`ProtectionAction` in `crates/nrea-core/src/model.rs` and
  `schemas/protect.schema.json`.
- **R51-3 caveat:** the following sentence at `docs/protection-audit.md:229-231` overstates manifest
  accompaniment for dry-run and `write_manifest=false` runs; this is a new Low documentation finding
  (R51-3), not a runtime or schema defect.

### R50-2: remediated and verified

- **Protect schema constraints added:** committed `schemas/protect.schema.json:104-111` applies
  `minLength: 1` and the same canonical relative-path regex used for `actions[].path` to
  `actions[].destination` (keeping `null` allowed), and `:214-221` applies the same pattern and
  `minLength: 1` to `private_archive_dir` (keeping `null` allowed). Direct probes confirmed
  `destination: "out-private/x.dat"` and `null` are accepted while `"../escape.txt"`, `"/abs.txt"`,
  `"C:/win.txt"`, `"assets\\x"`, `"assets//x"`, `"con/x"` and `""` are rejected; `private_archive_dir`
  `"out-private"` and `null` are accepted while `"../escape.txt"`, `"/abs.txt"`, `""`, `"a/../b"`,
  `"con"`, `"foo."` and `"foo "` are rejected. All 39 committed protect reports remain valid.
- **Independent self-checks added:** committed `scripts/validate-schemas.py:154-213` defines a
  `protect_report(action_path="src/main.c", destination=None, private_dir=None)` factory and
  explicitly checks the default null `destination`/`private_archive_dir` report is valid (`:188-191`),
  empty `destination` and empty `private_archive_dir` are each rejected (`:192-198`), and runs the
  valid/invalid path corpus through `actions.path` (`:199-203`), `actions.destination` (`:204-208`)
  and `private_archive_dir` (`:209-213`) independently while all other path fields stay at valid
  defaults.
- **Mutation probes:** executing committed `scripts/validate-schemas.py` in memory against committed
  `7a5270f` blobs returned `schema validation: checked=171 failed=0` (exit 0). Loosening each of the
  three protect path regexes (`actions[].path`, `actions[].destination`, `private_archive_dir`)
  individually to `.*` made the committed self-check fail with exit 1, `checked=171 failed=1`, and a
  `FAIL schema path self-check protect.schema.json ...: accepted invalid ...` message for the
  mutated field. The self-check is not vacuous for any of the three fields.
- **Residual pipeline note:** the pipeline still derives the archive label from the user-supplied
  private-directory basename without `validate_rel` normalization
  (`crates/nrea-protect/src/pipeline.rs:568-572,656-658`), so an exotic Unix directory basename could
  produce a report that the tightened schema rejects; this was noted in round 50 and remains a
  residual risk (see Residual risks).

## Verified-good controls

- **Committed validator wiring and counts:** executing the committed `scripts/validate-schemas.py`
  source in memory with its loader redirected to committed `7a5270f` blobs (613 blobs loaded: all
  committed `schemas/*.json` and all 603 committed raw JSON paths) returned
  `schema validation: checked=171 failed=0` (exit 0). Selection breakdown: 97 `scan-*` reports, 39
  `protect*` reports, 14 `harden-*` reports, 3 `ai-benchmark.json` reports, 6 provenance envelopes
  and 12 `plan` reports = 171. The 6 selected provenance envelopes are exactly
  `benchmarks/raw/{dotnet-demo,generic-release,javascript-demo}/{provenance.json,provenance-file.json}`;
  all 6 validate directly with `Draft202012Validator`, and all 39 committed protect reports validate.
- **Provenance schema structural strength:** the committed schema requires all 6 envelope fields,
  constrains `schema_version`, `payload_type`, statement `_type`, `predicate_type`, `build_type`,
  tool `name` and builder `id` to exact constants, requires lowercase 64-hex `public_key`,
  `statement_sha256`, subject `sha256` and `manifest_sha256` (when present), requires lowercase
  128-hex `signature`, requires at least one subject with a non-empty name, requires non-negative
  integer `file_count`, and sets `additionalProperties: false` at every object level. Independent
  probes rejected 30 structural mutations listed in R51-2 and accepted all 6 committed envelopes.
  The 6 committed envelopes are internally consistent: for every report the compact JSON SHA-256 of
  `statement` equals `statement_sha256`, the subject `sha256` equals `external_parameters.manifest_sha256`,
  the signature is 128 hex characters, and each fixture's `provenance.json` and
  `provenance-file.json` are byte-identical. The schema is stricter than the runtime loader on
  unknown fields and uppercase hex, and all committed reports match it.
- **Provenance validation wiring:** committed `scripts/validate-schemas.py:35` loads
  `schemas/provenance.schema.json`; `:71-72` maps the three exact envelope basenames to it; synthetic
  invalid envelopes named `provenance.json`, `provenance-file.json` and `nrea-provenance.json` each
  produced `FAIL ... does not match '^[0-9a-f]{128}$'` with exit 1 (`checked=0 failed=1`). The
  matching caveat for other `provenance*.json` names is R51-1.
- **Protect schema remains sound on its constrained fields:** all 39 committed protect reports
  validate; the canonical path regex rejects traversal, absolute/drive paths, backslashes, double
  slashes, reserved device names, trailing dots/spaces and C0/C1 controls for `actions[].path`,
  `actions[].destination` and `private_archive_dir`; null remains valid for the two nullable fields.
- **R50-1/R50-2 remediation:** the protection-audit harden/protect field lists are split and match
  the schemas/models, the protect destination/private-archive patterns are applied and independently
  self-checked, and all three individual protect regex mutations fail the committed self-check.
- **Round-50 documentation metadata updated:** committed `docs/index.md:154` links
  `docs/security-review-round50.md`; `docs/testing.md:240` lists provenance in the schema family and
  `:298` names round 50 as the latest round; `docs/roadmap.md:69` says fifty rounds;
  `docs/provenance.md:56-58` documents the validation wiring; `docs/security-review-round50.md`
  records post-review remediation; `CHANGELOG.md:9-15`, `STATUS.md:161-163`, `TASKS.md:122-124`,
  `docs/nexus-build-log.md:314-319`, `docs/NEXUS-LOG.md:66` and `autopilot/journal/core.md:662-668`
  describe cycle 53; `RELEASE-GATES.md:21` G14 and `docs/support-matrix.md:18` report
  `checked=171 failed=0`; `TASKS.md:41,58` report link count 454/23/0.
- **Evidence counts and sums:** committed `docs/evidence/sessions.json` has 153 rows with 153 unique
  ids, all `models` entries `["nexus-fireworks/auto"]`, token sums 42,884,496 input and 10,033,370
  output, and created range 2026-12-16 13:13 UTC to 2026-12-17 09:10 UTC. The last row is
  `Security review round 50` with 31 assistant messages, 130,739 in / 43,532 out at 09:10 UTC.
  Independent parsing of committed `docs/evidence/SESSIONS.md` found 153 data rows with identical
  ids/order/models and the same sums; `:3,6-7` report generation 2026-12-17 09:17 UTC, 153 sessions
  all on `nexus-fireworks/*`, and the same sums.
- **Downstream evidence figures match:** committed `docs/SUBMISSION.md:19,228,232,254,428-429,486`,
  `docs/SUBMISSION-CHECKLIST.md:45-47,163-164,168-169,186`, `docs/leaderboard.md:255`,
  `docs/NEXUS-LOG.md:66` and `autopilot/journal/core.md:668` state 153 sessions / 42,884,496 in /
  10,033,370 out at 09:17 UTC. No stale 152-session / 42,724,861 / 9,978,417 / 08:45 UTC references
  remain as current figures outside historical round-50 documentation and the historical cycle-52
  journal/NEXUS-LOG lines.
- **Commit evidence consistency:** committed `docs/evidence/COMMITS.md:3` reports "204 of 209
  commits carry a `Coding-Agent:` trailer" and its table has 204 rows. Independent counting at the
  evidence generation point `1ed8ec9` (before the evidence commit `526a96b`) gives 209 commits, 204
  carrying `Coding-Agent:`, 205 carrying `Assisted-by:` and 204 carrying both, matching exactly.
  Snapshot `526a96b` has 210 commits / 205 both; snapshot `7a5270f` has 211 commits / 206 both.
  Cycle-53 commits `e1651ef`, `1ed8ec9`, `526a96b` and `7a5270f` all carry both `Coding-Agent:`
  and `Assisted-by:` trailers. Counts are documented as snapshotted at evidence generation time
  (`docs/leaderboard.md:256`, `docs/SUBMISSION.md:237-239`).
- **Link count:** `python scripts/check-docs-links.py` returned
  `docs link check: files=127 local_links=454 anchors=23 broken=0` (exit 0) while the committed docs
  were still unmodified by the concurrent cycle-54 session, matching `TASKS.md:41,58`,
  `docs/NEXUS-LOG.md:66` and `autopilot/journal/core.md:666`. This review document contains no
  Markdown links or anchor references, so it adds no links/anchors (it adds one docs file when
  present; post-add check would report files=128 with the same 454/23/0 if no concurrent doc edits
  intervened).
- **Secret scan and changed-line hygiene:** `python tools/secret_scan.py --all` returned
  `secret scan ok (--all)` (exit 0). `git diff --check a34f66d 7a5270f` exited 0;
  `git diff --shortstat a34f66d 7a5270f` -> 22 files changed, 507 insertions(+), 48 deletions(-).
  Scanning all 507 added lines found 0 email addresses, 0 personal/user-home paths, 0 key-like
  patterns (AWS/GitHub/Slack/OpenAI-style keys or private-key markers), 0 40+ hex literals, 0
  trailing whitespace and 0 NUL bytes.
- **Source scope and defensive-only posture:** between `a34f66d` and `7a5270f`, code/schema/script
  changes are limited to `schemas/protect.schema.json` and `scripts/validate-schemas.py`; Cargo
  manifests/lockfile, `.github`, `integrations`, `tools` and `Dockerfile` are unchanged
  (`git diff --quiet` over those paths returned no differences), and no production Rust source
  changed. No concealment, anti-debug/anti-VM, analyzer disruption, hidden prompt injection, DRM
  bypass or kernel component was added; cycle 53 is defensive-only schema-validation/docs/evidence.

## Residual risks

- **R51-1 provenance matcher breadth (Low):** exact-name matching (`scripts/validate-schemas.py:71`)
  covers the 6 committed reports but silently skips other `provenance*.json` names such as the
  documented `provenance-copy.json` example; TASKS/support-matrix wording overstates the glob.
- **R51-2 provenance schema looseness (Low):** documented `invocation_id`/`generated_utc` formats,
  non-empty identity fields and `manifest_sha256` presence are not enforced, and there is no
  provenance negative self-check; future malformed metadata could pass `checked=171 failed=0`.
- **R51-3 protection-audit manifest wording (Low):** `docs/protection-audit.md:229-231` says both
  reports are accompanied by `nrea-manifest.json`/optional signature without the dry-run,
  `write_manifest=false` and signing-key qualifications.
- **Protect archive-label normalization (inherited R50-2 residual):**
  `crates/nrea-protect/src/pipeline.rs:568-572,656-658` derives the archive label from the
  user-supplied private-directory basename without `validate_rel` normalization; an exotic Unix
  basename could produce a `destination`/`private_archive_dir` value that the tightened schema
  rejects, causing schema validation failure on that report even though current reports are clean.
- **Protect schema contract residuals (inherited from round 50):** `schemas/protect.schema.json`
  does not set `additionalProperties: false` at the top level, `tool`, `actions` items or
  finding-count objects (probe: an unknown top-level field is accepted); free-form strings
  (`source_label`, `output_label`, `profile`, `purpose`, `detail`, `rollback`, `notes`, tool
  name/version) have no maxLength or sanitization constraint; the canonical path regex is
  duplicated verbatim across manifest/assets/harden/protect schemas; `generated_utc` only
  pattern-checks shape, not calendar ranges; before/after severity totals are not cross-checked
  against individual counts; and U+2028/U+2029 path characters remain accepted (probe:
  `destination` containing U+2028 is valid; the invalid corpus covers C0/C1 controls only).
- **Provenance schema semantics residuals:** JSON Schema validation is structural only; it does not
  verify the Ed25519 signature, the canonical statement hash, the subject/manifest digest binding
  or the predicate `manifest_sha256` against the manifest (probe: `statement_sha256` set to all
  zeros is accepted by the schema). `nrea verify --provenance` performs those cryptographic checks.
  The schema is stricter than runtime deserialization on unknown fields and uppercase hex; actual
  emitted envelopes are lowercase and closed. `subject[].name` is only non-empty string, not
  canonical-path constrained. `manifest_sha256` optionality mirrors the Rust `Option` type and
  verification behavior, although `create_statement` always emits it.
- **Validator coverage residuals:** `scripts/validate-schemas.py:56` uses
  `name.startswith("protect") and name.endswith(".json")`, which is broader than
  `protect.json`/`protect-*.json` and would classify a future unrelated basename such as
  `protected-*.json` as a protect report; currently all 39 matches are genuine protect reports and
  there are no false positives among the 603 committed raw JSON paths. No tracked
  `nrea-harden.json` exists, so the `name == "nrea-harden.json"` branch at
  `scripts/validate-schemas.py:68-69` is only exercised when a path is passed explicitly; no
  dedicated unit test for `validate-schemas.py` exists beyond its built-in path self-checks. The
  valid path corpus label `unicode-?.txt` (`scripts/validate-schemas.py:83`) is actually ASCII `?`
  and does not exercise non-ASCII path acceptance.
- **Historical dry-run wording:** the five pre-cycle-49 `protect-dryrun.json` snapshots still
  contain the old overbroad wording by design; the protect schema validates structure/paths but not
  rollback wording. They are accurately annotated in `benchmarks/raw/README.md:7-20` and
  `RELEASE-GATES.md:14` G07; no runtime impact.
- **Dry-run tool side effects remain (inherited F10):** protect/harden dry-run still calls
  `scan_directory` and harden still calls `tool_version_for` before returning; optional external
  adapters and dotnet version probing can execute tools or create/use OS temp files. Explicit
  `--json`/`--html`/`--sarif` report outputs are written during dry-run by design. The wording and
  report caveat document temp-file behavior but do not prevent tool execution.
- **Inherited residuals not re-audited in depth:** Cargo fmt/clippy/test/build and full
  `scripts/verify-all.ps1`/`verify-all.sh` were not run per instruction, so the "verify-all 44
  steps: 43 pass, 1 skip" and "clippy/tests clean" claims in `TASKS.md`, `docs/NEXUS-LOG.md:66`
  and `autopilot/journal/core.md:667` were not independently reproduced; link check 454/23/0,
  secret scan, evidence counts, commit trailers, schema validation 171/0, mutation probes,
  provenance/protect report probes and diff hygiene were independently reproduced. Live
  gitleaks/Syft/paid LLM harnesses, Docker/GitHub Actions/release workflows, published v0.8.0
  macOS x86_64 runtime, and earlier residual lists in `docs/security-review-round27.md` through
  `docs/security-review-round50.md` remain unchanged and were not re-audited in depth here.
- **Concurrent cycle-54 working-tree changes:** the uncommitted provenance-verify schema/doc/script
  edits that appeared during this review were not reviewed or modified; all snapshot findings above
  apply to committed `7a5270f` blobs only.
- **Non-security cosmetic notes:** `TASKS.md` lists T116/T117 before T115; `autopilot/journal/core.md`
  uses `?` where an em dash would be expected; `docs/provenance.md:57` lists only two of the three
  validated envelope basenames (`nrea-provenance.json` is also matched); `RELEASE-GATES.md:19` G11
  and `TASKS.md:25` T16b still say "provenance tests (4)" while `docs/support-matrix.md:13` says 7
  tests; those pre-date cycle 53.

## Checks and test results

Environment: Windows host, Python 3.12.10 with `jsonschema`; committed-blob inspections used
`git show 7a5270f:<path>`, `git grep`, `git diff` and in-memory Python reads. No repository snapshot
was copied, no temp probe file/directory was created, no cargo commands were run, no full
`verify-all` was run, no web tools/paid calls were used, and no commit/push occurred.

- Committed-blob inspection of `7a5270f`: `scripts/validate-schemas.py`,
  `schemas/provenance.schema.json`, `schemas/protect.schema.json`, `schemas/harden.schema.json`,
  `schemas/policy.schema.json`, `crates/nrea-core/src/model.rs`, `crates/nrea-core/src/policy.rs`,
  `crates/nrea-core/src/fsutil.rs`, `crates/nrea-integrity/src/provenance.rs`,
  `crates/nrea-protect/src/pipeline.rs`, `crates/nrea-harden/src/harden.rs`,
  `crates/nrea-cli/tests/provenance.rs`, `docs/protection-audit.md`, `docs/provenance.md`,
  `docs/support-matrix.md`, `docs/index.md`, `docs/testing.md`, `docs/roadmap.md`,
  `docs/security-review-round50.md`, `docs/NEXUS-LOG.md`, `docs/nexus-build-log.md`,
  `autopilot/journal/core.md`, `TASKS.md`, `STATUS.md`, `CHANGELOG.md`, `RELEASE-GATES.md`,
  `docs/leaderboard.md`, `docs/evidence/COMMITS.md`, `docs/evidence/SESSIONS.md`,
  `docs/evidence/sessions.json`, `docs/SUBMISSION.md`, `docs/SUBMISSION-CHECKLIST.md`, the 6
  committed provenance envelopes and the 39 committed protect reports.
- `python scripts/check-docs-links.py` -> `docs link check: files=127 local_links=454 anchors=23
  broken=0`, exit 0 (run while committed docs were unmodified by concurrent cycle-54 edits; no
  links/anchors added by this document).
- `python tools/secret_scan.py --all` -> `secret scan ok (--all)`, exit 0.
- Committed `scripts/validate-schemas.py` executed in memory against committed `7a5270f` blobs
  (613 blobs, all 603 committed raw JSON paths) -> `schema validation: checked=171 failed=0`,
  exit 0; selected 97 report + 39 protect + 14 harden + 3 AI benchmark + 6 provenance + 12 plan =
  171.
- Mutation probes of committed validator/self-check -> loosening protect `actions[].path`,
  `actions[].destination` or `private_archive_dir` regex individually to `.*` made the committed
  self-check fail with exit 1, `checked=171 failed=1`, and a field-specific `FAIL schema path
  self-check ...: accepted invalid ...` message; base run was exit 0 / `checked=171 failed=0`.
- Independent in-memory validation of committed reports and probes -> 39/39 protect reports valid;
  committed protect schema accepts valid `destination`/`private_archive_dir` and `null`, rejects
  traversal/absolute/drive/backslash/double-slash/reserved/empty/trailing-dot/trailing-space
  values, still accepts unknown top-level fields and U+2028 path characters; 6/6 provenance
  envelopes valid; provenance schema rejects 30 structural mutations and accepts loose metadata
  values listed in R51-2; candidate tightened provenance schema accepted 6/6 committed envelopes;
  synthetic invalid envelope under `provenance.json`/`provenance-file.json`/`nrea-provenance.json`
  failed with exit 1, while `provenance-copy.json`/`provenance-verify.json` were skipped
  (`checked=0 failed=0`); all 6 committed envelopes have consistent statement hash, subject
  digest == predicate `manifest_sha256`, 128-hex signatures, and byte-identical fixture pairs.
- `git diff --check a34f66d 7a5270f` -> exit 0; `git diff --shortstat a34f66d 7a5270f` -> 22 files
  changed, 507 insertions(+), 48 deletions(-); 507 added-line hygiene scan -> 0 emails, 0
  personal/user-home paths, 0 key-like patterns, 0 40+ hex literals, 0 trailing whitespace, 0 NUL
  bytes.
- Source-scope check: `git diff --quiet a34f66d 7a5270f` over `Cargo.toml`, `Cargo.lock`,
  `.github`, `integrations`, `tools`, `Dockerfile` reported no differences; `crates`, `schemas`
  and `scripts` diffs are limited to `schemas/protect.schema.json` and
  `scripts/validate-schemas.py`.
- Evidence checks: `sessions.json` 153 rows / 153 unique ids, models
  `{('nexus-fireworks/auto',): 153}`, sums 42,884,496 in / 10,033,370 out, created range
  2026-12-16 13:13 to 2026-12-17 09:10 UTC, last row `Security review round 50` 31 replies /
  130,739 in / 43,532 out; `SESSIONS.md` 153 rows with identical ids/order/models/sums,
  `:3,6-7` generation 2026-12-17 09:17 UTC; `COMMITS.md:3` 204 of 209 at generation point
  `1ed8ec9` (independently counted 209 commits / 204 CA / 205 AB / 204 both; 204 table rows);
  snapshot `526a96b` 210/205 both; snapshot `7a5270f` 211/206 both; cycle-53 commits carry both
  required trailers.
- Not run: `cargo fmt/clippy/test/build` (instruction: no cargo against shared target); full
  `scripts/verify-all.ps1`/`verify-all.sh`; JS/.NET/Java/Python SDK suites; Unity/MSVC e2e
  scripts; Docker/GitHub Actions/live release verification; gitleaks live execution; real Syft
  execution (not installed); paid LLM harness; live protect dry-run binary probe (cycle 53 changed
  no runtime Rust code and round-50 already probed the release binary).

## Overall verdict

At merged snapshot `7a5270f`, **R50-1 and R50-2 are remediated and verified**: the protection-audit
harden and protect field lists are split accurately (with the R51-3 accompanying-manifest wording
caveat), `schemas/protect.schema.json` now applies the canonical path pattern and `minLength: 1` to
`actions[].destination` and `private_archive_dir` while keeping `null` valid, and
`scripts/validate-schemas.py` tests each protect path field independently plus null/empty cases;
loosening any one of the three protect path regexes fails with exit 1. The provenance schema is
wired for committed envelopes and validates all 6 committed provenance reports as part of
`checked=171 failed=0`; the committed validator passes in memory against committed blobs, rejects
invalid synthetic envelopes with the matched basenames, and all 39 committed protect reports remain
valid. Docs index/testing/roadmap/support-matrix/provenance/round-50 updates, evidence counts
(153 sessions / 42,884,496 in / 10,033,370 out at 09:17 UTC), commit trailer counts (204 of 209 at
generation point `1ed8ec9`; 205 of 210 at `526a96b`; 206 of 211 at `7a5270f`), link count 454/23/0,
secret scan and changed-line hygiene are consistent, and no production Rust, Cargo, workflow,
tool or integration changes occurred in cycle 53. Three Low findings are reported: R51-1
(provenance exact-name matcher versus `provenance*.json` wording/documented `provenance-copy.json`
example), R51-2 (provenance schema leaves documented metadata formats/non-empty fields loose and
has no negative self-check), and R51-3 (`docs/protection-audit.md:229-231` says both reports are
accompanied by a manifest/signature without dry-run/`write_manifest=false`/signing-key
qualifications). No High or Medium security finding was identified. Residual limitations are
documented above. No commit, push, merge or source edit was performed by this reviewer; the only
file written is `docs/security-review-round51.md`.

## Post-review remediation (cycle 54 development branch)

- **R51-1 fixed:** `scripts/validate-schemas.py` now matches `verify-provenance.json` /
  `provenance-verify.json` to the verification-result schema and `provenance.json`,
  `provenance-file.json`, `nrea-provenance.json` or `provenance-*.json` to the envelope schema,
  with a matcher self-check; docs wording aligned.
- **R51-2 fixed:** `schemas/provenance.schema.json` now requires `manifest_sha256`, enforces
  `nrea-<32 hex>` invocation ids and UTC timestamp format, requires non-empty profile/policy/tool
  version/started_on/subject names, canonical subject-name pattern, and sha256-only digest; the
  validator runs positive/negative provenance self-checks (including malformed metadata, missing
  fields, extra field and absolute subject path). `docs/provenance.md` notes schema validation is
  shape-only; cryptographic checks remain in `nrea verify --provenance`.
- **R51-3 fixed:** `docs/protection-audit.md` now qualifies manifest/signature accompaniment by
  `write_manifest`, non-dry-run and signing-key conditions.
- **Cycle 54 addition:** `schemas/provenance-verify.schema.json` validates 3 committed
  `verify-provenance.json` reports (`checked=174 failed=0`).
