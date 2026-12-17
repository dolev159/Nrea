# Security review round 52 - cycle-54 provenance verification schema, provenance hardening and round-51 remediation

Date: 2026-12-17 (UTC)
Reviewer: independent read-only subagent review of merged snapshot `5ce9b17` (main, merge
`merge: refresh cycle 54 evidence and submission counts`), branch context
`feat/protection-cycle55`; no commit/push/merge performed
State reviewed: commit `5ce9b17` (includes cycle-54 merge `3586b8e` / feature commit `479582e`:
new `schemas/provenance-verify.schema.json` wired for 3 committed `verify-provenance.json`
reports, broadened provenance matcher plus matcher self-check, `schemas/provenance.schema.json`
metadata/required-field hardening plus positive/negative self-check, `docs/provenance.md`
shape-only note, round-51 remediation R51-1..R51-3, docs index/testing/roadmap/support-matrix
updates, and evidence refresh `a3f7889` with 154 sessions / 43,062,853 in / 10,093,985 out at
09:45 UTC; docs link count 455 local links / 23 anchors / 0 broken). Between `7a5270f` and
`5ce9b17`, code/schema/script changes are limited to `schemas/provenance-verify.schema.json`
(new), `schemas/provenance.schema.json` and `scripts/validate-schemas.py`; there are no Cargo
manifest/lockfile, workflow, integration, tool, Dockerfile or production Rust changes.
Status: review only; no source/test/evidence/doc edits other than this document. The only file
written by the reviewer is `docs/security-review-round52.md`.

Working-tree note: concurrent cycle-55 working-tree edits appeared while this review was running
(modified `CHANGELOG.md`, `STATUS.md`, `TASKS.md`, `docs/nexus-build-log.md`,
`docs/protection-audit.md`, `schemas/harden.schema.json`, `schemas/protect.schema.json`,
`scripts/validate-schemas.py`). Those edits were not reviewed or modified; all findings, line
numbers and quotes below were verified against committed `5ce9b17` blobs via `git show`,
`git grep`, `git diff` and in-memory Python reads. The committed `scripts/validate-schemas.py`
source was executed in memory with its loader redirected to committed `5ce9b17` blobs (all 603
committed raw JSON paths selected, 174 matched by the validator), so the cycle-55 working-tree
script/schema changes did not affect the results. No repository snapshot was copied, no temp
repo copy or temp probe file was created, and no temp leftovers remain. No cargo commands, no
full `verify-all`, no web tools, no paid calls and no commit/push were used.

## Scope

1. Cycle-54 addition: `schemas/provenance-verify.schema.json` and its validation wiring for the
   3 committed `verify-provenance.json` reports in `scripts/validate-schemas.py` (expected
   `checked=174 failed=0`), plus `docs/provenance.md` update.
2. Cycle-54 provenance matcher broadening (`provenance-*.json`, `nrea-provenance.json`,
   `verify-provenance.json`, `provenance-verify.json`) and the matcher self-check.
3. Cycle-54 `schemas/provenance.schema.json` metadata/required-field hardening and
   positive/negative provenance self-check, plus remediation of round-51 findings R51-1..R51-3.
4. Cycle-54 documentation metadata updates: `docs/index.md`, `docs/testing.md`,
   `docs/roadmap.md`, `docs/support-matrix.md`, `docs/protection-audit.md`, `docs/provenance.md`,
   `docs/security-review-round51.md`, changelog/status/task/log/journal entries.
5. Refreshed evidence consistency: `docs/evidence/sessions.json` and
   `docs/evidence/SESSIONS.md` counts, token sums, timestamps, model attribution and downstream
   submission/checklist/leaderboard/log/journal figures; `docs/evidence/COMMITS.md` snapshot
   counts; link count 455/23/0; changed-line/secret hygiene.
6. Read-only probes: committed-blob schema validation and mutation probes in memory, matcher
   classification probes, independent validation of committed provenance and verification
   reports plus malformed metadata/type probes, `scripts/check-docs-links.py`,
   `tools/secret_scan.py --all`, `git diff --check` and added-line hygiene scanning.

## New findings

| # | Severity | File:line | Issue | Impact / evidence | Fix |
|---|---|---|---|---|---|
| R52-1 | **Low** (validation matcher/documentation coverage gap; no current report defect) | `scripts/validate-schemas.py:72-77`, `:273-292`; `docs/provenance.md:56-60,91` | The documented verification-result filename in the command example is `--provenance-json provenance-verification.json` (`docs/provenance.md:91`), but the broadened matcher only classifies the exact names `verify-provenance.json` and `provenance-verify.json` as verification results (`scripts/validate-schemas.py:72-73`) and then sends every other `provenance-*.json` to the provenance envelope schema (`:74-77`). `docs/provenance.md:58` says `provenance-*.json` is validated "(excluding verification results)", but only those two exact names are excluded. The matcher self-check (`scripts/validate-schemas.py:273-292`) reimplements the classifier instead of calling the `main()` branch and tests only 6 names, not the documented `provenance-verification.json` name or suffix variants. | In-memory probes with committed `5ce9b17` schemas: a valid verification-result payload named `provenance-verification.json` failed with `FAIL ...: 'schema_version' is a required property` (`rc=1`, `checked=0 failed=1`) because it was validated as an envelope, while `provenance-verify.json` and `verify-provenance.json` passed as results (`rc=0`, `checked=1 failed=0`). An invalid envelope payload named `provenance-verification.json` failed against the envelope schema, `provenance-verify-copy.json` was treated as an envelope, and `verify-provenance-copy.json` was silently skipped (`checked=0 failed=0`, `rc=0`). All 3 committed verification reports are named `verify-provenance.json` and all 6 committed envelopes are named `provenance.json` / `provenance-file.json`, so no current report is missed. A future committed result following the documented command example would fail validation, and a copied result with a suffix would be misclassified or skipped. | Use one shared classifier function in both the `main()` loop and the self-check; classify documented verification-result names (for example `provenance-verification.json` and suffix variants) before the `provenance-*.json` envelope glob, or change the `docs/provenance.md` command example to `provenance-verify.json` / `verify-provenance.json`; add self-check cases for `provenance-verification.json`, `provenance-verify-copy.json`, `verify-provenance-copy.json` and a non-provenance name expected `None`. |
| R52-2 | **Low** (documentation accuracy; no runtime security impact) | `docs/protection-audit.md:193-195`, `:282`; `crates/nrea-harden/src/harden.rs:827-841`; `crates/nrea-core/src/policy.rs:441`; contrast `docs/protection-audit.md:229-232` | The cycle-54 R51-3 fix correctly qualified manifest/signature accompaniment at `docs/protection-audit.md:229-232`, but the same document still says `harden` "always writes `nrea-manifest.json` over the hardened output" (`:193-195`) and finding F7 says "`harden` always writes a manifest" (`:282`). | Harden writes the manifest only inside `if policy.protect.write_manifest` (`crates/nrea-harden/src/harden.rs:827-841`) and otherwise records a note that no manifest was written; dry-run also returns before writing (`harden.rs:651-667`). The built-in `audit` profile sets `write_manifest = false` (`crates/nrea-core/src/policy.rs:441`), and `write_manifest` is a configurable policy boolean. Thus audit-profile or `write_manifest=false` runs produce no manifest despite the unconditional wording, and the document now contradicts its own newly qualified sentence at `:229-232`. No runtime defect or secret exposure; report flags are accurate. | Qualify both remaining statements: harden writes `nrea-manifest.json` when `write_manifest` is enabled and the run is not a dry-run, and signs it only when `--sign-key` is supplied; adjust F7 wording accordingly while keeping the accurate signing-policy observation. |
| R52-3 | **Low** (schema self-check coverage gap; no current report or schema defect) | `schemas/provenance-verify.schema.json:1-52`; `scripts/validate-schemas.py:72-73`, `:294-354` | The new `schemas/provenance-verify.schema.json` is wired for the 3 committed verification reports, but `scripts/validate-schemas.py` has no positive/negative self-check for it; the only schema self-checks are the path checks and the provenance envelope checks at `:294-354`. | Independent `Draft202012Validator` probes confirmed the committed schema currently accepts valid results (including `null` `signature_valid`/`signature_trusted`) and rejects missing fields, extra fields, wrong types (`issues: [1]`, `signature_valid: "true"`, `present: 1`). However, in-memory mutations of the schema (removing `additionalProperties: false`, removing `present` from `required`, or weakening `issues` to any array) all still produced `schema validation: checked=174 failed=0` with `rc=0`, because no committed report exercises the negative cases and the script has no self-check assertion for this schema. A future loosening of the verification-result schema would go unnoticed by the validator's own checks. | Add a provenance-verify positive/negative self-check block in `scripts/validate-schemas.py` (valid result with booleans, valid result with `null` signature fields, missing required field, extra field, wrong boolean/array item types), mirroring the provenance envelope self-check. |

No new High or Medium security defect was identified. Three Low findings are reported: R52-1
(documented `provenance-verification.json` result filename misclassified by the new matcher, and
the matcher self-check duplicates rather than exercises the real classifier), R52-2
(`docs/protection-audit.md` still says harden always writes a manifest, contradicting the code
and the new qualified wording), and R52-3 (the new provenance-verify schema has no
positive/negative self-check in `validate-schemas.py`). R51-2 is remediated and verified; R51-1
and R51-3 are remediated at their targeted points, with the related new Low residuals R52-1 and
R52-2 noted above.

## Round-51 remediation verification

### R51-1: targeted remediation verified, with new Low residual R52-1

- **Matcher broadened:** committed `scripts/validate-schemas.py:72-77` now classifies
  `verify-provenance.json` / `provenance-verify.json` as provenance-verify results, and
  `provenance.json`, `provenance-file.json`, `nrea-provenance.json` and `provenance-*.json` as
  provenance envelopes. In-memory probes with an invalid envelope payload confirmed
  `provenance.json`, `provenance-file.json`, `nrea-provenance.json` and the previously skipped
  `provenance-copy.json` each failed validation (`rc=1`, `checked=0 failed=1`), while
  `verify-provenance.json` and `provenance-verify.json` were validated as verification results
  (invalid envelope payload failed with `'present' is a required property`; valid result passed
  with `checked=1 failed=0`).
- **Self-check added:** committed `scripts/validate-schemas.py:273-292` checks 6 names against
  the expected kinds. It is a separate `schema_name_kind()` copy of the branch logic rather than
  a call into the `main()` classifier, so it does not prove the real branch order matches; the
  documented `provenance-verification.json` example and suffix variants are not covered. This is
  the R52-1 residual.
- **Docs wording aligned:** committed `docs/provenance.md:56-60` lists the matched envelope
  names and the verification-result schema, and states schema validation checks JSON shape and
  documented metadata formats only; cryptographic checks remain in `nrea verify --provenance`.
  The command example at `:91` still uses the misclassified `provenance-verification.json` name
  (R52-1).

### R51-2: remediated and verified

- **Schema hardened:** committed `schemas/provenance.schema.json` now requires `manifest_sha256`
  in `external_parameters.required` (`:100-106`), applies `minLength: 1` to `profile`
  (`:108-111`), `policy_name` (`:112-115`), `tool.version` (`:126-129`) and optional `started_on`
  (`:178-181`), enforces `invocation_id` pattern `^nrea-[0-9a-f]{32}$` (`:173-177`),
  `generated_utc` pattern `^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$`
  (`:182-185`), constrains subject names with `minLength: 1` plus the canonical relative-path
  pattern (`:56-59`), and closes subject digests to sha256-only (`additionalProperties: false`,
  `:62-72`). All object levels retain `additionalProperties: false`.
- **Committed reports still valid:** independent `Draft202012Validator` probes confirmed the
  committed base envelope is valid and all 6 committed envelopes validate; the 3 fixture pairs
  remain byte-identical and internally consistent (compact statement SHA-256 equals
  `statement_sha256`, subject sha256 equals predicate `manifest_sha256`).
- **Malformed metadata rejected:** independent probes confirmed rejection of empty `profile`,
  `policy_name`, `tool.version` and `started_on`; bad `invocation_id` (`x`, uppercase hex, short
  31-hex suffix); bad `generated_utc` (`not-a-date`); omitted `manifest_sha256`; extra digest
  algorithm (`sha512`); empty subject name; uppercase signature; extra nested field; and
  absolute/drive/traversal/dot-segment/double-slash/reserved/trailing-dot/trailing-space/
  backslash/control subject names (`/abs/path`, `C:/win`, `../x`, `a/../b`, `a/./b`, `a//b`,
  `con`, `CON .txt`, `foo.`, `foo `, `a\b`, NUL, newline). Valid labels such as `protected`,
  `My Release`, `release.v1`, `.hidden`, `unicode-?.txt` and `foo:bar` are accepted.
- **Positive/negative self-check added and non-vacuous for covered constraints:** committed
  `scripts/validate-schemas.py:294-354` defines a valid base envelope and 7 negative mutations.
  In-memory mutation probes showed that individually loosening the subject-name pattern to
  `.*`, the `invocation_id` pattern to `.*`, the `generated_utc` pattern to `.*`, removing
  `manifest_sha256` from `required`, removing `profile.minLength`, allowing uppercase signature
  hex, or removing top-level `additionalProperties` each made the committed self-check fail with
  `rc=1`, `checked=174 failed=1` and a matching `FAIL schema provenance negative self-check ...`
  message.
- **Self-check coverage residual:** removing `policy_name.minLength`, `tool.version.minLength`,
  `started_on.minLength` or digest `additionalProperties` still returned `rc=0`,
  `checked=174 failed=0` because those fields have no negative self-check case (the schema itself
  still rejects those malformed values, as probed above). Shape-only limits remain: `generated_utc`
  accepts out-of-range calendar values (`2026-13-40T99:99:99Z`) and `statement_sha256` of all
  zeros is accepted; `docs/provenance.md:60-61` now explicitly documents shape-only validation.

### R51-3: remediated at the targeted sentence, with new Low residual R52-2

- **Qualified wording fixed:** committed `docs/protection-audit.md:229-232` now says both reports
  include `manifest_written`/`manifest_signed` flags and that `nrea-manifest.json` plus optional
  `nrea-manifest.sig.json` accompany the output only when `write_manifest` is enabled, the run is
  not a dry-run, and (for signatures) a signing key is supplied. This matches protect
  (`crates/nrea-protect/src/pipeline.rs`, dry-run return and `if policy.protect.write_manifest`
  block) and harden (`crates/nrea-harden/src/harden.rs:651-667,827-841`).
- **Related residual:** the same document's earlier description at `:193-195` and F7 at `:282`
  still say harden always writes a manifest; this is new Low R52-2.

## Verified-good controls

- **Committed validator wiring and counts:** executing the committed
  `scripts/validate-schemas.py` source in memory with its loader redirected to committed
  `5ce9b17` blobs (603 committed raw JSON paths plus 11 schema blobs) returned
  `schema validation: checked=174 failed=0` (exit 0). Selection breakdown: 97 `scan-*` reports,
  39 `protect*` reports, 14 `harden-*` reports, 3 `ai-benchmark.json` reports, 6 provenance
  envelopes, 3 `verify-provenance.json` reports and 12 `plan` reports = 174. The 3 selected
  verification reports are exactly
  `benchmarks/raw/{dotnet-demo,generic-release,javascript-demo}/verify-provenance.json`; all 3
  validate directly and report `present=true`, `valid=true`, `signature_valid=true`,
  `signature_trusted=true`, `subject_digest_matches_manifest=true`.
- **Provenance-verify schema matches runtime output:** `schemas/provenance-verify.schema.json:1-52`
  requires all 7 fields of `ProvenanceVerification` (`crates/nrea-integrity/src/provenance.rs:129-137`),
  uses boolean/`boolean|null`/string-array types, and sets `additionalProperties: false`; the CLI
  writes the `ProvenanceVerification` struct directly (`crates/nrea-cli/src/main.rs:1228-1230`),
  with no wrapper `schema_version`, matching the schema description. Independent probes confirmed
  valid results (including `null` signature fields for missing/untrusted provenance) are accepted
  and missing field/extra field/wrong types are rejected.
- **Provenance envelope structural strength:** the committed schema requires all 6 envelope
  fields and all nested required fields, pins schema/payload/statement/predicate/build/tool/builder
  constants, enforces lowercase 64-hex public key/statement/subject/manifest hashes and 128-hex
  signature, requires non-negative integer `file_count`, and closes every object with
  `additionalProperties: false`. All 6 committed envelopes validate; each fixture's
  `provenance.json` and `provenance-file.json` are byte-identical, the compact statement hash
  matches `statement_sha256`, and the subject digest matches predicate `manifest_sha256`.
- **Provenance validation wiring:** committed `scripts/validate-schemas.py:35-36` loads both
  provenance schemas; `:72-77` routes the 3 committed verification reports and 6 committed
  envelopes; synthetic invalid envelopes named `provenance.json`, `provenance-file.json`,
  `nrea-provenance.json` and `provenance-copy.json` fail with exit 1. The `provenance-verification.json`
  caveat is R52-1.
- **Protect/harden schema regression safety:** cycle 54 did not change `schemas/protect.schema.json`
  or `schemas/harden.schema.json`; all 39 committed protect reports and 14 harden reports remain
  valid in the committed-blob run, and the protect/harden path self-checks remain non-vacuous.
- **Round-51 documentation metadata updated:** committed `docs/index.md:155` links
  `docs/security-review-round51.md`; `docs/testing.md:240` lists `provenance-verify` in the schema
  family and `:298` names round 51 as the latest round; `docs/roadmap.md:69` says fifty-one
  rounds; `docs/provenance.md:56-61` documents envelope/result validation and shape-only scope;
  `docs/support-matrix.md:18` reports `checked=174 failed=0 at cycle 54`;
  `docs/protection-audit.md:229-232` qualifies manifest/signature accompaniment;
  `CHANGELOG.md:9-15`, `STATUS.md:164-166`, `TASKS.md:123,125`, `docs/nexus-build-log.md:317-322`,
  `docs/NEXUS-LOG.md:67` and `autopilot/journal/core.md:670-676` describe cycle 54;
  `RELEASE-GATES.md:21` G14 reports `checked=174 failed=0`; `TASKS.md:41,58` report link count
  455/23/0.
- **Evidence counts and sums:** committed `docs/evidence/sessions.json` has 154 rows with 154
  unique ids, all `models` entries `["nexus-fireworks/auto"]`, token sums 43,062,853 input and
  10,093,985 output, and created range 2026-12-16 13:13 UTC to 2026-12-17 09:38 UTC. The last
  row is `Security review round 51` with 28 assistant messages, 152,551 in / 47,042 out at 09:38
  UTC. Independent parsing of committed `docs/evidence/SESSIONS.md` found 154 data rows with
  identical ids/order/models and the same sums; `:3,6-7` report generation 2026-12-17 09:45 UTC,
  154 sessions all on `nexus-fireworks/*`, and the same sums.
- **Downstream evidence figures match:** committed `docs/SUBMISSION.md:19,228,232,254,428-429,486`,
  `docs/SUBMISSION-CHECKLIST.md:45-47,163-164,168-169,186`, `docs/leaderboard.md:255`,
  `docs/NEXUS-LOG.md:67` and `autopilot/journal/core.md:676` state 154 sessions / 43,062,853 in /
  10,093,985 out at 09:45 UTC. No stale 153-session / 42,884,496 / 10,033,370 / 09:17 UTC
  references remain as current figures outside historical round-50/51 documentation and the
  historical cycle-53 journal/NEXUS-LOG lines.
- **Commit evidence consistency:** committed `docs/evidence/COMMITS.md:3` reports "208 of 213
  commits carry a `Coding-Agent:` trailer" and its table has 208 rows. Independent counting at
  the evidence generation point `3586b8e` (before evidence commit `a3f7889`) gives 213 commits,
  208 carrying `Coding-Agent:`, 209 carrying `Assisted-by:` and 208 carrying both, matching
  exactly. Snapshot `a3f7889` has 214 commits / 209 both; snapshot `5ce9b17` has 215 commits /
  210 both. Cycle-54 commits `479582e`, `3586b8e`, `a3f7889` and `5ce9b17` all carry both
  `Coding-Agent:` and `Assisted-by:` trailers.
- **Link count:** `python scripts/check-docs-links.py` returned
  `docs link check: files=128 local_links=455 anchors=23 broken=0` (exit 0) with the committed
  round-51 review document present and the cycle-55 working-tree doc edits adding no links,
  matching `TASKS.md:41,58`, `docs/NEXUS-LOG.md:67` and `autopilot/journal/core.md:674`. This
  review document contains no Markdown links or anchor references, so it adds no links/anchors
  (it adds one docs file when present; post-add check would report files=129 with the same
  455/23/0 if no concurrent doc link edits intervened).
- **Secret scan and changed-line hygiene:** `python tools/secret_scan.py --all` returned
  `secret scan ok (--all)` (exit 0). `git diff --check 7a5270f 5ce9b17` exited 0 (warnings only
  from concurrent working-tree CRLF conversion, no whitespace errors on the committed diff);
  `git diff --shortstat 7a5270f 5ce9b17` -> 23 files changed, 723 insertions(+), 72 deletions(-).
  Scanning all 723 added lines found 0 email addresses, 0 personal/user-home paths, 0 key-like
  patterns (AWS/GitHub/Slack/OpenAI-style keys or private-key markers), 0 40+ hex literals, 0
  trailing whitespace and 0 NUL bytes.
- **Source scope and defensive-only posture:** between `7a5270f` and `5ce9b17`, code/schema/script
  changes are limited to `schemas/provenance-verify.schema.json`,
  `schemas/provenance.schema.json` and `scripts/validate-schemas.py`; Cargo manifests/lockfile,
  `.github`, `integrations`, `tools` and `Dockerfile` are unchanged (`git diff --quiet` over
  those paths returned no differences), and no production Rust source changed. No concealment,
  anti-debug/anti-VM, analyzer disruption, hidden prompt injection, DRM bypass or kernel
  component was added; cycle 54 is defensive-only schema-validation/docs/evidence.

## Residual risks

- **R52-1 documented verification-result filename (Low):** `docs/provenance.md:91` uses
  `provenance-verification.json`, which matches the envelope glob
  (`scripts/validate-schemas.py:74-77`) rather than the verification-result branch; the
  self-check duplicates the matcher and omits this case. No current committed report uses this
  name.
- **R52-2 protection-audit harden manifest wording (Low):** `docs/protection-audit.md:193-195`
  and F7 at `:282` still say harden always writes a manifest despite the `write_manifest` gate
  in `crates/nrea-harden/src/harden.rs:827-841` and the newly qualified sentence at `:229-232`.
- **R52-3 provenance-verify schema self-check gap (Low):** the new schema validates the 3
  committed reports but has no positive/negative self-check; mutations removing
  `additionalProperties: false`, required `present`, or `issues` item typing still pass
  `checked=174 failed=0`.
- **Provenance schema self-check coverage residuals:** the negative self-check covers 7
  representative constraints, not `policy_name`/`tool.version`/`started_on` emptiness or extra
  digest algorithms; those are still enforced by the schema today. `generated_utc` is
  pattern-shape only (out-of-range calendar values accepted), `statement_sha256` all-zeros is
  accepted, and subject-name canonical regex accepts interior colons in multi-character segments
  (for example `foo:bar`) and U+2028 while rejecting single-letter colon labels (`x:y`) and
  reserved names; an exotic Unix release-directory name could therefore fail the tightened
  schema even though `nrea attest` emits it. Schema validation is structural only; `nrea verify
  --provenance` performs the Ed25519, statement-hash and manifest-digest checks.
- **Inherited residuals not re-audited in depth:** protect archive-label normalization
  (`crates/nrea-protect/src/pipeline.rs`), protect/harden schema `additionalProperties` and
  free-form string residuals (cycle-55 working-tree edits target these; not reviewed here),
  validator `protect*` prefix breadth, historical dry-run wording, dry-run tool side effects
  (F10), and earlier residual lists in `docs/security-review-round27.md` through
  `docs/security-review-round51.md` remain unchanged and were not re-audited in depth here.
- **Inherited verification limits:** Cargo fmt/clippy/test/build and full
  `scripts/verify-all.ps1`/`verify-all.sh` were not run per instruction, so the "verify-all 44
  steps: 43 pass, 1 skip" and "clippy/tests clean" claims in `TASKS.md`, `docs/NEXUS-LOG.md:67`
  and `autopilot/journal/core.md:675` were not independently reproduced; link check 455/23/0,
  secret scan, evidence counts, commit trailers, schema validation 174/0, matcher/mutation
  probes, provenance/verification report probes and diff hygiene were independently reproduced.
  Live gitleaks/Syft/paid LLM harnesses, Docker/GitHub Actions/release workflows, published
  v0.8.0 macOS x86_64 runtime, and earlier residual lists remain unchanged and were not
  re-audited in depth here.
- **Concurrent cycle-55 working-tree changes:** uncommitted cycle-55 edits to schemas/scripts/
  docs appeared during this review and were not reviewed or modified; all snapshot findings
  above apply to committed `5ce9b17` blobs only.

## Checks and test results

Environment: Windows host, Python 3.12.10 with `jsonschema`; committed-blob inspections used
`git show 5ce9b17:<path>`, `git grep`, `git diff` and in-memory Python reads. No repository
snapshot was copied, no temp probe file/directory was created, no cargo commands were run, no
full `verify-all` was run, no web tools/paid calls were used, and no commit/push occurred.

- Committed-blob inspection of `5ce9b17`: `scripts/validate-schemas.py`,
  `schemas/provenance.schema.json`, `schemas/provenance-verify.schema.json`,
  `schemas/protect.schema.json`, `schemas/harden.schema.json`, `schemas/policy.schema.json`,
  `crates/nrea-integrity/src/provenance.rs`, `crates/nrea-cli/src/main.rs`,
  `crates/nrea-harden/src/harden.rs`, `crates/nrea-protect/src/pipeline.rs`,
  `crates/nrea-core/src/policy.rs`, `crates/nrea-core/src/fsutil.rs`, `docs/provenance.md`,
  `docs/protection-audit.md`, `docs/support-matrix.md`, `docs/index.md`, `docs/testing.md`,
  `docs/roadmap.md`, `docs/security-review-round51.md`, `docs/NEXUS-LOG.md`,
  `docs/nexus-build-log.md`, `autopilot/journal/core.md`, `TASKS.md`, `STATUS.md`,
  `CHANGELOG.md`, `RELEASE-GATES.md`, `docs/leaderboard.md`, `docs/evidence/COMMITS.md`,
  `docs/evidence/SESSIONS.md`, `docs/evidence/sessions.json`, `docs/SUBMISSION.md`,
  `docs/SUBMISSION-CHECKLIST.md`, the 6 committed provenance envelopes, the 3 committed
  `verify-provenance.json` reports and the 39 committed protect reports.
- `python scripts/check-docs-links.py` -> `docs link check: files=128 local_links=455 anchors=23
  broken=0`, exit 0 (run with committed round-51 doc present; no links/anchors added by this
  document).
- `python tools/secret_scan.py --all` -> `secret scan ok (--all)`, exit 0.
- Committed `scripts/validate-schemas.py` executed in memory against committed `5ce9b17` blobs
  (603 raw JSON paths + 11 schema blobs) -> `schema validation: checked=174 failed=0`, exit 0;
  selected 97 report + 39 protect + 14 harden + 3 AI benchmark + 6 provenance + 3
  provenance-verify + 12 plan = 174.
- Matcher probes with committed schemas -> invalid envelope payload failed under
  `provenance.json`, `provenance-file.json`, `nrea-provenance.json`, `provenance-copy.json` and
  `provenance-verification.json` (envelope branch), and under `provenance-verify.json` /
  `verify-provenance.json` (verify branch); valid verification result passed under
  `provenance-verify.json` / `verify-provenance.json` but failed under
  `provenance-verification.json` with `'schema_version' is a required property`;
  `verify-provenance-copy.json` was skipped (`checked=0 failed=0`).
- Provenance schema probes -> base envelope valid; 6/6 committed envelopes valid; malformed
  metadata/required-field/subject-name probes rejected as listed under R51-2; valid subject
  labels accepted; `generated_utc` out-of-range and all-zero `statement_sha256` accepted
  (shape-only).
- Provenance self-check mutation probes -> 7 covered constraint mutations (subject pattern,
  `invocation_id` pattern, `generated_utc` pattern, required `manifest_sha256`,
  `profile.minLength`, signature uppercase allowance, top-level `additionalProperties`) each
  caused `FAIL schema provenance negative self-check ...` and `checked=174 failed=1`, exit 1;
  `policy_name.minLength`, `tool.version.minLength`, `started_on.minLength` and digest
  `additionalProperties` mutations remained exit 0 (`checked=174 failed=0`).
- Provenance-verify schema probes -> valid result and null-signature result accepted; missing
  `present`/`notes`, extra field, non-string `issues` item, string `signature_valid`, and numeric
  `present` rejected. In-memory schema mutations removing `additionalProperties: false`,
  removing required `present`, or weakening `issues` type all still passed the committed
  validator with `checked=174 failed=0`, exit 0 (R52-3).
- `git diff --check 7a5270f 5ce9b17` -> exit 0; `git diff --shortstat 7a5270f 5ce9b17` -> 23
  files changed, 723 insertions(+), 72 deletions(-); 723 added-line hygiene scan -> 0 emails, 0
  personal/user-home paths, 0 key-like patterns, 0 40+ hex literals, 0 trailing whitespace, 0
  NUL bytes.
- Source-scope check: `git diff --quiet 7a5270f 5ce9b17` over `Cargo.toml`, `Cargo.lock`,
  `.github`, `integrations`, `tools`, `Dockerfile` reported no differences; `crates`, `schemas`
  and `scripts` diffs are limited to `schemas/provenance-verify.schema.json`,
  `schemas/provenance.schema.json` and `scripts/validate-schemas.py`.
- Evidence checks: `sessions.json` 154 rows / 154 unique ids, models
  `{('nexus-fireworks/auto',): 154}`, sums 43,062,853 in / 10,093,985 out, created range
  2026-12-16 13:13 to 2026-12-17 09:38 UTC, last row `Security review round 51` 28 replies /
  152,551 in / 47,042 out; `SESSIONS.md` 154 rows with identical ids/order/models/sums,
  `:3,6-7` generation 2026-12-17 09:45 UTC; `COMMITS.md:3` 208 of 213 at generation point
  `3586b8e` (independently counted 213 commits / 208 CA / 209 AB / 208 both; 208 table rows);
  snapshot `a3f7889` 214/209 both; snapshot `5ce9b17` 215/210 both; cycle-54 commits carry both
  required trailers.
- Not run: `cargo fmt/clippy/test/build` (instruction: no cargo against shared target); full
  `scripts/verify-all.ps1`/`verify-all.sh`; JS/.NET/Java/Python SDK suites; Unity/MSVC e2e
  scripts; Docker/GitHub Actions/live release verification; gitleaks live execution; real Syft
  execution (not installed); paid LLM harness; live protect/attest/verify binary probe (cycle 54
  changed no runtime Rust code).

## Overall verdict

At merged snapshot `5ce9b17`, **R51-2 is remediated and verified**: `schemas/provenance.schema.json`
now requires `manifest_sha256`, enforces `nrea-<32 hex>` invocation ids and UTC timestamp format,
requires non-empty profile/policy/tool version/started_on/subject names, applies a canonical
subject-name pattern, restricts digests to sha256, and adds positive/negative self-checks that
are non-vacuous for the 7 covered constraint mutations; all 6 committed envelopes remain valid.
**R51-1 is remediated at its targeted matcher/self-check points** (broadened envelope matching
covers `provenance-copy.json`, verification results named `verify-provenance.json` /
`provenance-verify.json` route to the result schema, and a matcher self-check exists) but leaves
new Low R52-1: the documented `provenance-verification.json` example is misclassified as an
envelope and the self-check duplicates rather than exercises the real classifier. **R51-3 is
remediated at the targeted `docs/protection-audit.md:229-232` sentence** but leaves new Low
R52-2: `:193-195` and F7 at `:282` still say harden always writes a manifest despite the
`write_manifest` gate. New Low R52-3: the new `schemas/provenance-verify.schema.json` validates
all 3 committed `verify-provenance.json` reports and correctly models the runtime
`ProvenanceVerification` struct, but has no positive/negative self-check in
`scripts/validate-schemas.py`. Committed validator execution returns `checked=174 failed=0`,
docs index/testing/roadmap/support-matrix/provenance/round-51 updates are consistent, evidence
counts (154 sessions / 43,062,853 in / 10,093,985 out at 09:45 UTC), commit trailer counts (208
of 213 at generation point `3586b8e`; 209 of 214 at `a3f7889`; 210 of 215 at `5ce9b17`), link
count 455/23/0, secret scan and changed-line hygiene are consistent, and no production Rust,
Cargo, workflow, tool or integration changes occurred in cycle 54. Three Low findings are
reported (R52-1, R52-2, R52-3); no High or Medium security finding was identified. Residual
limitations are documented above. No commit, push, merge or source edit was performed by this
reviewer; the only file written is `docs/security-review-round52.md`.

## Post-review remediation (cycle 55 development branch)

- **R52-1 fixed:** `scripts/validate-schemas.py` uses one shared `provenance_schema_kind` classifier
  in the real loop and the matcher self-check; `verify-provenance*`, `provenance-verify*` and
  `provenance-verification*` names route to the verification-result schema, while `provenance.json`,
  `provenance-file.json`, `nrea-provenance.json` and other `provenance-*.json` route to the envelope
  schema. Self-check covers `provenance-verification.json` and `verify-provenance-copy.json`.
- **R52-2 fixed:** `docs/protection-audit.md` harden output/F7 wording now states manifest is
  written only when `write_manifest` is true and signing-key enforcement matches the code.
- **R52-3 fixed:** `validate-schemas.py` adds positive/negative provenance-verify self-checks
  (nullable signature fields, missing `present`, wrong types, extra field) and additional
  provenance negative cases (empty policy/tool/started_on, extra digest algorithm).
- **Cycle 55 addition:** protect/harden schemas reject unknown extra fields with negative
  self-checks; all committed reports still validate (`checked=174 failed=0`).
