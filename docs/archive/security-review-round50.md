# Security review round 50 - cycle-52 protect schema, independent path checks and round-49 remediation

Date: 2026-12-17 (UTC)
Reviewer: independent read-only subagent review of merged snapshot `a34f66d` (main, merge
`merge: refresh cycle 52 evidence and submission counts`), branch context
`feat/protection-cycle53`; no commit/push/merge performed
State reviewed: commit `a34f66d` (includes cycle-52 merge `2a000d1` / `66f3b57`: new
`schemas/protect.schema.json`, protect-schema matching/validation and path self-check in
`scripts/validate-schemas.py`, independent harden path-field self-checks, protect stdout/HTML
temp-file caveat assertions in `crates/nrea-cli/tests/integration.rs`, exact assertion attribution
in `benchmarks/raw/README.md`, `docs/security-review-round49.md` and its post-review remediation
section, docs index/testing/roadmap round-49 updates, and evidence refresh `481f256` with 152
sessions / 42,724,861 in / 9,978,417 out at 08:45 UTC; docs link count 453 local links / 23
anchors / 0 broken). Between `7aec0d8` and `a34f66d`, code/test/script changes are limited to
`scripts/validate-schemas.py` (+72 lines), new `schemas/protect.schema.json` (+228 lines) and
`crates/nrea-cli/tests/integration.rs` (+5 lines); no Cargo manifest/lockfile, workflow,
integration, tool or Dockerfile changes and no production Rust changes.
Status: review only; no source/test/evidence/doc edits other than this document. The only file
written by the reviewer is `docs/security-review-round50.md`.

Working-tree note: concurrent cycle-53 working-tree edits appeared while this review was running
(provenance schema validation wiring in `scripts/validate-schemas.py` and updates to
`CHANGELOG.md`, `RELEASE-GATES.md`, `STATUS.md`, `TASKS.md`, `docs/nexus-build-log.md`,
`docs/provenance.md` and `docs/support-matrix.md`). Those edits were not reviewed or modified; all
findings, line numbers and quotes below were verified against committed `a34f66d` blobs via
`git show`, `git grep`, `git diff` and in-memory Python reads. The committed
`scripts/validate-schemas.py` source was executed in memory with its loader redirected to committed
`a34f66d` blobs (all 603 committed raw JSON paths selected, 165 matched by the validator), so the
cycle-53 working-tree script/doc changes did not affect the results. No repository snapshot was
copied. One temporary probe directory under the approved temp location was created for the
existing-binary protect dry-run probe and removed afterward; no temp leftovers remain. No cargo
commands, no full `verify-all`, no web tools, no paid calls and no commit/push were used.

## Scope

1. Cycle-52 addition: `schemas/protect.schema.json`, its matching rule and validation in
   `scripts/validate-schemas.py` (39 committed protect reports; expected `checked=165 failed=0`),
   and the protect path self-check.
2. Cycle-52 remediation of round-49 findings R49-1 (independent harden path-field self-checks for
   `targets`, `changes[].path` and `mapping_archive`, including null/valid `mapping_archive`) and
   R49-2 (exact assertion attribution in `benchmarks/raw/README.md` plus protect stdout/HTML
   temp-file caveat assertions in `crates/nrea-cli/tests/integration.rs`).
3. Cycle-52 documentation metadata updates: `docs/index.md`, `docs/testing.md`,
   `docs/roadmap.md`, `docs/protection-audit.md`, `docs/support-matrix.md`,
   `docs/security-review-round49.md` post-review remediation, changelog/status/task/log/journal
   entries.
4. Refreshed evidence consistency: `docs/evidence/sessions.json` and `docs/evidence/SESSIONS.md`
   counts, token sums, timestamps, model attribution and downstream submission/checklist/
   leaderboard/log/journal figures; `docs/evidence/COMMITS.md` snapshot counts; link count
   453/23/0; changed-line/secret hygiene.
5. Read-only probes: committed-blob schema validation and mutation probes in memory, independent
   validation of committed protect reports and invalid path/path-like values, existing release
   binary protect dry-run probe in a temp directory, `scripts/check-docs-links.py`,
   `tools/secret_scan.py --all`, `git diff --check` and added-line hygiene scanning.

## New findings

| # | Severity | File:line | Issue | Impact / evidence | Fix |
|---|---|---|---|---|---|
| R50-1 | **Low** (documentation accuracy; no runtime security impact) | `docs/protection-audit.md:223-225`; `schemas/protect.schema.json:7-228`; `crates/nrea-core/src/model.rs:259-279` | The new cycle-52 clause says `nrea protect --json` reports validate against `schemas/protect.schema.json`, but the parenthetical field list is the harden report contract, not the protect report contract: `adapter, version, tool command, dry-run flag, targets, per-file before/after SHA-256 and sizes, artifact byte totals, before/after scan summaries, manifest/signing flags, mapping archive label, rollback note, notes`. The protect report has no `adapter`, `adapter_version`, `tool_command`, `targets`, `changes`, `before_sha256`/`after_sha256`, `artifact_bytes_*`, `artifact_files` or `mapping_archive`; it has `source_label`, `output_label`, `profile`, `dry_run`, `actions` (`id`, `kind`, `path`, `status`, `purpose`, `reversible`, `destination`, `detail`), `files_copied`, `files_removed`, `files_archived`, `bytes_copied`, `before_findings`/`after_findings`, `manifest_written`/`manifest_signed`, `private_archive_dir`, `rollback` and `notes`. | The public protection audit overstates which fields the new protect schema validates and attributes harden-only fields to protect reports. A reader cannot tell which schema governs which report fields. No runtime defect, schema bypass or secret exposure; all 39 committed protect reports still validate against the actual schema. | Split the harden and protect output descriptions into separate bullets (or sentences) and list the actual protect report fields from `schemas/protect.schema.json` / `ProtectReport`; keep the harden field list attached only to `nrea-harden.json` / `schemas/harden.schema.json`. |
| R50-2 | **Low** (schema contract/self-check coverage gap; no current report or runtime defect) | `schemas/protect.schema.json:89-92,104-109,212-217`; `scripts/validate-schemas.py:151-186` | The new protect schema applies the canonical relative-path regex only to `actions[].path` (`:89-92`). `actions[].destination` (`:104-109`) and top-level `private_archive_dir` (`:212-217`) are unconstrained `string`/`null` fields with no `pattern` or `minLength`, and the protect self-check (`scripts/validate-schemas.py:151-186`) only passes the path corpus through `actions[0].path` while setting `destination: None` (`:170`) and `private_archive_dir: None` (`:182`). | Independent in-memory probes against committed `a34f66d` blobs confirmed the committed schema accepts a report with `destination: "../escape.txt"`, `destination: "/abs.txt"`, `private_archive_dir: "../escape.txt"` or `private_archive_dir: ""`, and accepts unknown extra fields at top level, action level, `tool` and findings objects. All 39 committed protect reports contain canonical relative destination values and canonical non-empty private archive labels, and a candidate schema adding the same canonical path pattern plus `minLength: 1` to both fields still accepted all 39/39 reports. Thus a future regression that emits an absolute, traversal, backslash/colon, control-character or empty value in `destination` or `private_archive_dir` would not be caught by `checked=165 failed=0`, although the current pipeline constructs these from canonical action paths/labels and no current report is invalid. | Add the same canonical path `pattern` and `minLength: 1` used for `actions[].path` to `actions[].destination` (keeping null allowed) and `private_archive_dir` (keeping null allowed), and extend the protect path self-check with independent cases for `destination` (valid, invalid, null) and `private_archive_dir` (null, valid non-null, invalid, empty). Because the pipeline derives the archive label from the user-supplied private-directory basename without `validate_rel` normalization (`crates/nrea-protect/src/pipeline.rs:568-572,656-658`), normalize or validate that label first if exotic Unix basenames must be rejected. |

No new High or Medium security defect was identified. Two Low findings are reported: R50-1
(`docs/protection-audit.md` attributes harden-only fields to the new protect schema) and R50-2
(protect schema/self-check leaves path-like `actions[].destination` and `private_archive_dir`
unconstrained). R49-1 and R49-2 are remediated and verified; R48-2 and R48-3 remain remediated from
cycle 51.

## Round-49 remediation verification

### R49-1: remediated and verified

- **Independent harden path self-checks:** committed `scripts/validate-schemas.py:187-240` defines
  a `harden_report(target="app.js", change="app.js", mapping=None)` factory and uses it in three
  separate `path_schema_check` calls: `harden.schema.json targets` (`:226-230`, only `targets`
  varies), `harden.schema.json changes` (`:231-235`, only `changes[0].path` varies) and
  `harden.schema.json mapping_archive` (`:236-240`, only `mapping_archive` varies). The factory
  sets a valid default for every other path field, so one field's invalid value can no longer be
  masked by another field's rejection.
- **Null mapping archive explicitly checked:** `:222-225` constructs
  `jsonschema.Draft202012Validator(harden_schema)` and asserts the default `harden_report()` with
  `mapping_archive: null` is valid; a failure prints
  `FAIL schema path self-check harden.schema.json null mapping_archive rejected`. The
  `mapping_archive` `path_schema_check` also exercises non-null valid paths and the invalid corpus
  through the same field.
- **Mutation probes:** executing the committed validator in memory against committed `a34f66d`
  blobs returned `schema validation: checked=165 failed=0` (exit 0). Loosening each individual
  regex to `.*` in turn produced exit 1 and a `FAIL schema path self-check ...: accepted invalid ...`
  failure for all four mutations: protect `actions[].path` (`schemas/protect.schema.json`), harden
  `targets`, harden `changes[].path` and harden `mapping_archive` (`schemas/harden.schema.json`).
  Each run ended `checked=165 failed=1`. The committed schemas themselves accept the valid corpus
  and reject the invalid corpus; the self-check now detects single-regex drift for each harden
  field.
- **Status wording:** `TASKS.md:123` (T115), `docs/NEXUS-LOG.md:65`,
  `docs/security-review-round49.md:358-363` and `autopilot/journal/core.md:657-658` state R49-1 is
  fixed; that is now accurate for the three harden path fields.

### R49-2: remediated and verified

- **Exact attribution in raw-evidence README:** committed `benchmarks/raw/README.md:22-34` lists
  the exact assertion in each test:
  - `crates/nrea-cli/tests/integration.rs::dry_run_writes_nothing` asserts protect dry-run stdout
    contains `zero output/archive writes` and
    `optional external adapters may use OS temp files` (and not `zero filesystem writes`), the JSON
    `rollback` temp-file caveat, and the HTML label `yes (zero output/archive writes)` plus HTML
    rollback caveat (and not `yes (zero writes)`). The committed test matches exactly:
    stdout at `:250-255`, JSON rollback at `:268-275`, HTML at `:277-280`; it also still asserts
    no output/private directory creation and an unchanged source tree at `:256-265`.
  - `crates/nrea-cli/tests/harden.rs::js_harden_dry_run_no_writes_and_missing_tool_fails` asserts
    harden dry-run stdout contains `zero output/mapping writes` and `OS temp files`
    (`crates/nrea-cli/tests/harden.rs:109-114`), matching the README citation.
  - `crates/nrea-cli/tests/harden_security.rs::harden_dry_run_zero_writes_and_input_validation_errors`
    asserts the harden JSON `rollback` caveat `optional external scanner adapters`
    (`crates/nrea-cli/tests/harden_security.rs:289-296`).
  - The HTML dashboard unit test in `crates/nrea-report/src/html.rs` asserts the label
    `yes (zero output/archive writes)` (`:1401-1420`) and rejects `yes (zero writes)`
    (`:1422-1425`), and the README now correctly says it does not assert the temp-file caveat text
    (that is covered by the protect integration HTML assertion).
- **Protect stdout/HTML caveat assertions added:** committed
  `crates/nrea-cli/tests/integration.rs:250-255` adds the stdout temp-file caveat assertion, and
  `:277-280` adds `html.contains("optional external scanner adapters")`. The renderer still emits
  `yes (zero output/archive writes)` at `crates/nrea-report/src/html.rs:505` and escapes/renders
  `p.rollback` at `:512`; the CLI dry-run stdout includes the caveat at
  `crates/nrea-cli/src/main.rs:717-723`, and the dry-run report rollback includes the scanner
  adapter caveat at `crates/nrea-protect/src/pipeline.rs:381-384`.
- **Existing-binary probe:** running the existing `target/release/nrea.exe` (`nrea 0.8.0`) in a
  temp probe directory with `protect fixtures/generic-release --dry-run --json ... --html ...`
  exited 0. Stdout contained `zero output/archive writes` and
  `optional external adapters may use OS temp files` and not `zero filesystem writes`; staged
  `out` and `out-private` directories were absent; the source fixture tree hash was unchanged.
  JSON had `dry_run=true` and `rollback` containing `optional external scanner adapters`; HTML
  contained `yes (zero output/archive writes)`, the scanner-adapter caveat and not
  `yes (zero writes)`. The generated report validated against the committed
  `schemas/protect.schema.json`. Probe directory removed.

## Verified-good controls

- **Protect schema validation works on committed evidence:** committed
  `scripts/validate-schemas.py:31-34,51-57` loads `schemas/protect.schema.json` and maps every
  `protect*.json` basename to it. Executing the committed validator in memory against committed
  `a34f66d` blobs selected all 603 committed raw JSON paths and returned
  `schema validation: checked=165 failed=0` (exit 0). The 39 selected protect reports are exactly
  the committed protect reports under `benchmarks/raw/` (39 matches; no unrelated basename
  selected); independent `jsonschema.Draft202012Validator` validation confirmed 39/39 valid.
- **Committed protect schema is sound for its constrained field:** the schema requires all 19
  top-level `ProtectReport` fields (`schemas/protect.schema.json:7-27`) and all 8
  `ProtectionAction` fields (`:70-79`), requires non-negative integer counts and valid severity
  count objects, and applies the canonical path regex to `actions[].path` (`:89-92`). Independent
  probes showed the committed schema accepts the valid corpus and rejects all 15 invalid path
  corpus entries for `actions[].path` (leading `./`, double slash, trailing slash, embedded
  `/./`, `../`, leading slash, drive letter, backslash, reserved device names with/without
  extension/space, trailing dot/space and C1 control). A live dry-run report from the release
  binary also validates.
- **Protect path self-check:** committed `scripts/validate-schemas.py:151-186` runs the valid and
  invalid path corpus through a complete synthetic protect report. Mutation probe of
  `schemas/protect.schema.json` `actions[].path` to `.*` made the committed validator exit 1 with
  `FAIL schema path self-check protect.schema.json: accepted invalid ...` and
  `checked=165 failed=1`, so the protect path check is not vacuous.
- **R49-1/R49-2 remediated:** independent mutation probes fail all individual harden path-field
  regex regressions, the null `mapping_archive` case is explicitly checked, and the README/test
  attribution now matches the committed assertions. The live protect dry-run probe confirms the
  runtime strings asserted by the tests.
- **Round-49 documentation metadata updated:** committed `docs/index.md:153` links
  `docs/security-review-round49.md`; `docs/testing.md:240` lists protect in the schema family and
  `:298` names round 49 as the latest round; `docs/roadmap.md:69` says forty-nine rounds;
  `docs/protection-audit.md:223` adds protect-schema mention (but see R50-1 for its inaccurate
  field list); `docs/security-review-round49.md:358-367` records the post-review remediation;
  `CHANGELOG.md:9-15`, `STATUS.md:158-160`, `TASKS.md:122-123`,
  `docs/nexus-build-log.md:314-318`, `docs/NEXUS-LOG.md:65` and
  `autopilot/journal/core.md:653-660` describe cycle 52.
- **Evidence counts and sums:** committed `docs/evidence/sessions.json` has 152 rows with 152
  unique ids, all `models` entries `["nexus-fireworks/auto"]`, token sums 42,724,861 input and
  9,978,417 output, and created range 2026-12-16 13:13 UTC to 2026-12-17 08:35 UTC. The last row
  is `Security review round 49` with 23 assistant messages, 143,182 in / 37,791 out at 08:35 UTC.
  Independent in-memory parsing of committed `docs/evidence/SESSIONS.md` found 152 data rows with
  identical ids/order/models and the same sums; `:3,6-7` report generation 2026-12-17 08:45 UTC,
  152 sessions all on `nexus-fireworks/*`, and the same sums.
- **Downstream evidence figures match:** committed `docs/SUBMISSION.md:19,228,232,254,428-429,486`,
  `docs/SUBMISSION-CHECKLIST.md:45-47,163-164,168-169,186`, `docs/leaderboard.md:255`,
  `docs/NEXUS-LOG.md:65` and `autopilot/journal/core.md:653-660` state 152 sessions / 42,724,861 in
  / 9,978,417 out at 08:45 UTC. No stale 151-session / 42,558,391 / 9,928,377 / 08:25 UTC
  references remain as current figures outside historical round-49 documentation and the
  historical cycle-51 journal line (`autopilot/journal/core.md:646-651`).
- **Commit evidence consistency:** committed `docs/evidence/COMMITS.md:3` reports "200 of 205
  commits carry a `Coding-Agent:` trailer" and its table has 200 rows. Independent counting at the
  evidence generation point `2a000d1` (before the evidence commit `481f256`) gives 205 commits,
  200 carrying `Coding-Agent:` and 200 carrying both required trailers, matching exactly.
  Snapshot `481f256` has 206 commits / 201 both; snapshot `a34f66d` has 207 commits / 202 both.
  Cycle-52 commits `66f3b57`, `2a000d1`, `481f256` and `a34f66d` all carry both `Coding-Agent:`
  and `Assisted-by:` trailers. Counts are documented as snapshotted at evidence generation time
  (`docs/leaderboard.md:256`, `docs/SUBMISSION.md:237-239`).
- **Link count:** `python scripts/check-docs-links.py` returned
  `docs link check: files=126 local_links=453 anchors=23 broken=0` (exit 0) before this document
  was added, with the concurrent cycle-53 doc edits present, matching `TASKS.md:41,58`,
  `docs/NEXUS-LOG.md:65` and `autopilot/journal/core.md:658`. This review document contains no
  Markdown links or anchor references, so it adds no links/anchors (it adds one docs file when
  present; post-add check returns files=127, same 453/23/0).
- **Secret scan and changed-line hygiene:** `python tools/secret_scan.py --all` returned
  `secret scan ok (--all)` (exit 0). `git diff --check 7aec0d8 a34f66d` exited 0;
  `git diff --shortstat 7aec0d8 a34f66d` -> 23 files changed, 761 insertions(+), 49 deletions(-).
  Scanning all 761 added lines found 0 email addresses, 0 personal/user-home paths, 0 key-like
  patterns (AWS/GitHub/Slack/OpenAI-style keys or private-key markers), 0 40+ hex literals, 0
  trailing whitespace and 0 NUL bytes.
- **Source scope and defensive-only posture:** between `7aec0d8` and `a34f66d`, code/test/script
  changes are limited to the protect schema, validator path/matching changes and five integration
  test assertion lines; Cargo manifests/lockfile, `.github`, `integrations`, `tools` and
  `Dockerfile` are unchanged (`git diff --quiet` over those paths returned no differences). No
  production Rust source changed, and no concealment, anti-debug/anti-VM, analyzer disruption,
  hidden prompt injection, DRM bypass or kernel component was added; cycle 52 is defensive-only
  schema-validation/test/docs/evidence.

## Residual risks

- **R50-1 protection-audit field list (Low):** `docs/protection-audit.md:223-225` attributes the
  harden report's adapter/targets/changes/SHA-256/artifact-byte/mapping-archive fields to the
  protect schema. The actual protect schema is sound for its own fields, but the public audit
  description is inaccurate until reworded.
- **R50-2 protect path-like fields/self-check (Low):** `actions[].destination` and
  `private_archive_dir` are unconstrained string/null fields in
  `schemas/protect.schema.json:104-109,212-217`, and the protect self-check only exercises
  `actions[].path` (`scripts/validate-schemas.py:151-186`). All 39 committed reports are clean and
  a candidate pattern/minLength schema still accepts 39/39, so this is a future-drift coverage gap
  rather than a current report defect.
- **Inherited schema contract residuals (new protect schema repeats harden pattern):**
  `schemas/protect.schema.json` does not set `additionalProperties: false` on the top-level, `tool`,
  `actions` items or finding-count objects; free-form strings (`source_label`, `output_label`,
  `profile`, `purpose`, `detail`, `rollback`, `notes`, tool name/version) have no maxLength or
  sanitization constraint; the canonical path regex is duplicated verbatim across manifest/assets/
  harden/protect schemas; `generated_utc` only pattern-checks shape, not calendar ranges; before/
  after severity totals are not cross-checked against the individual counts; and U+2028/U+2029
  path characters remain accepted (the invalid corpus covers C0/C1 controls but not Unicode line/
  paragraph separators). The protect pipeline derives the archive label from the user-supplied
  private-directory basename without `validate_rel` normalization
  (`crates/nrea-protect/src/pipeline.rs:568-572,656-658`), so an exotic Unix directory basename
  could emit a destination/private label that a tightened schema would reject unless normalized
  first. The harden schema residuals noted in round 49 remain unchanged.
- **Validator matching breadth:** `scripts/validate-schemas.py:56` uses
  `name.startswith("protect") and name.endswith(".json")`, which is broader than
  `protect.json`/`protect-*.json` and would also classify a future unrelated basename such as
  `protected-*.json` as a protect report. Currently all 39 matches are genuine protect reports and
  there are no false positives among the 603 committed raw JSON paths.
- **Historical dry-run wording:** the five pre-cycle-49 `protect-dryrun.json` snapshots still
  contain the old overbroad wording by design; cycle 52 now validates them against
  `schemas/protect.schema.json`, which checks structure/paths but not rollback wording. They are
  accurately annotated in `benchmarks/raw/README.md:7-20` and `RELEASE-GATES.md:14` G07; no
  runtime impact.
- **Dry-run tool side effects remain (inherited F10):** protect/harden dry-run still calls
  `scan_directory` and harden still calls `tool_version_for` before returning; optional external
  adapters and dotnet version probing can execute tools or create/use OS temp files. Explicit
  `--json`/`--html`/`--sarif` report outputs are written during dry-run by design. The wording and
  report caveat document temp-file behavior but do not prevent tool execution.
- **Validator coverage residuals:** no tracked `nrea-harden.json` exists, so the
  `name == "nrea-harden.json"` branch at `scripts/validate-schemas.py:68-69` is only exercised when
  a path is passed explicitly; no dedicated unit test for `validate-schemas.py` exists beyond its
  built-in path self-checks. `nrea-harden.json` inside generated output directories is not
  validated by the default `benchmarks/raw/` scan.
- **Inherited residuals not re-audited in depth:** Cargo fmt/clippy/test/build and full
  `scripts/verify-all.ps1`/`verify-all.sh` were not run per instruction, so the "verify-all 44
  steps: 43 pass, 1 skip" and "clippy/tests clean" claims in `TASKS.md`, `docs/NEXUS-LOG.md:65`
  and `autopilot/journal/core.md:659` were not independently reproduced; link check 453/23/0,
  secret scan, evidence counts, commit trailers, schema validation 165/0, mutation probes, live
  protect probe and diff hygiene were independently reproduced. Live gitleaks/Syft/paid LLM
  harnesses, Docker/GitHub Actions/release workflows, published v0.8.0 macOS x86_64 runtime, and
  earlier residual lists in `docs/security-review-round27.md` through
  `docs/security-review-round49.md` remain unchanged and were not re-audited in depth here.
- **Concurrent cycle-53 working-tree changes:** the uncommitted provenance-schema validation and
  doc/status/task/changelog edits that appeared during this review were not reviewed or modified;
  all snapshot findings above apply to committed `a34f66d` blobs only.
- **Non-security cosmetic notes:** `docs/protection-audit.md:223` is also a very long line;
  `autopilot/journal/core.md:646,653` and earlier journal lines use `?` where an em dash would be
  expected; `docs/NEXUS-LOG.md:65` records commit `66f3b57` for the cycle-52 task (the evidence
  refresh is `481f256`/`a34f66d`), consistent with recording the task commit rather than the
  evidence merge.

## Checks and test results

Environment: Windows host, Python 3.12.10 with `jsonschema`, existing release binary
`target/release/nrea.exe` reporting `nrea 0.8.0`; committed-blob inspections used
`git show a34f66d:<path>`, `git grep`, `git diff` and in-memory Python reads. No repository
snapshot was copied, no cargo commands were run, no full `verify-all` was run, no web tools/paid
calls were used, and no commit/push occurred. One temporary probe directory under the approved temp
location was created and cleaned up.

- Committed-blob inspection of `a34f66d`: `scripts/validate-schemas.py`,
  `schemas/protect.schema.json`, `schemas/harden.schema.json`,
  `crates/nrea-core/src/model.rs`, `crates/nrea-protect/src/pipeline.rs`,
  `crates/nrea-cli/src/main.rs`, `crates/nrea-cli/tests/integration.rs`,
  `crates/nrea-cli/tests/harden.rs`, `crates/nrea-cli/tests/harden_security.rs`,
  `crates/nrea-report/src/html.rs`, `benchmarks/raw/README.md`, `RELEASE-GATES.md`, `TASKS.md`,
  `STATUS.md`, `CHANGELOG.md`, `docs/protection-audit.md`, `docs/support-matrix.md`,
  `docs/index.md`, `docs/testing.md`, `docs/roadmap.md`, `docs/NEXUS-LOG.md`,
  `docs/nexus-build-log.md`, `docs/security-review-round49.md`, `autopilot/journal/core.md`,
  `docs/leaderboard.md`, `docs/evidence/COMMITS.md`, `docs/evidence/SESSIONS.md`,
  `docs/evidence/sessions.json`, `docs/SUBMISSION.md`, `docs/SUBMISSION-CHECKLIST.md`, and the 39
  committed `benchmarks/raw/*/protect*.json` reports.
- `python scripts/check-docs-links.py` -> `docs link check: files=126 local_links=453 anchors=23
  broken=0`, exit 0 before this document was added (working tree with concurrent cycle-53 docs
  edits; no links/anchors added by this document; post-add check returns files=127, same
  453/23/0).
- `python tools/secret_scan.py --all` -> `secret scan ok (--all)`, exit 0.
- Committed `scripts/validate-schemas.py` executed in memory against committed `a34f66d` blobs
  (schemas and all 603 committed raw JSON paths) -> `schema validation: checked=165 failed=0`,
  exit 0; 39 protect reports selected and valid.
- Mutation probes of committed validator/self-check -> loosening protect `actions[].path` or each
  harden field regex (`targets`, `changes[].path`, `mapping_archive`) individually to `.*` made
  the committed self-check fail with exit 1 and `checked=165 failed=1`; base run was exit 0 /
  `checked=165 failed=0`.
- Independent in-memory validation of committed protect reports and path corpus -> 39/39 valid;
  committed schema accepts valid `actions[].path` corpus and rejects all 15 invalid entries;
  committed schema accepts invalid `destination`/`private_archive_dir` traversal, absolute and
  empty strings and unknown extra fields; candidate schema adding the canonical pattern and
  `minLength: 1` to `destination` and `private_archive_dir` accepted 39/39 committed reports.
- Existing-binary protect dry-run probe with `--json`/`--html` in a temp probe directory -> exit
  0, qualified stdout wording, no old wording, no staged output/private archive dirs, JSON
  `dry_run=true` and rollback caveat present, HTML contains `yes (zero output/archive writes)` and
  the scanner-adapter caveat and not `yes (zero writes)`, source fixture tree hash unchanged,
  generated report validated against committed `schemas/protect.schema.json`; probe directory
  removed.
- `git diff --check 7aec0d8 a34f66d` -> exit 0; `git diff --shortstat 7aec0d8 a34f66d` -> 23
  files changed, 761 insertions(+), 49 deletions(-); 761 added-line hygiene scan -> 0 emails, 0
  personal/user-home paths, 0 key-like patterns, 0 40+ hex literals, 0 trailing whitespace, 0 NUL
  bytes.
- Source-scope check: `git diff --quiet 7aec0d8 a34f66d` over `Cargo.toml`, `Cargo.lock`,
  `.github`, `integrations`, `tools`, `Dockerfile` reported no differences; `crates`, `schemas`
  and `scripts` diffs are limited to the files listed in the header.
- Evidence checks: `sessions.json` 152 rows / 152 unique ids, models
  `{('nexus-fireworks/auto',): 152}`, sums 42,724,861 in / 9,978,417 out, created range
  2026-12-16 13:13 to 2026-12-17 08:35 UTC, last row `Security review round 49` 23 replies /
  143,182 in / 37,791 out; `SESSIONS.md` 152 rows with identical ids/order/models/sums,
  `:3,6-7` generation 2026-12-17 08:45 UTC; `COMMITS.md:3` 200 of 205 at generation point
  `2a000d1` (independently counted 205 commits / 200 trailers / 200 both; 200 table rows);
  snapshot `481f256` 206/201 both; snapshot `a34f66d` 207/202 both; cycle-52 commits carry both
  required trailers.
- Not run: `cargo fmt/clippy/test/build` (instruction: no cargo against shared target); full
  `scripts/verify-all.ps1`/`verify-all.sh`; JS/.NET/Java/Python SDK suites; Unity/MSVC e2e
  scripts; Docker/GitHub Actions/live release verification; gitleaks live execution; real Syft
  execution (not installed); paid LLM harness; `nrea-harden.json` explicit-path validation
  against a generated output file (existing-binary probe validated a `--json` protect report
  instead).

## Overall verdict

At merged snapshot `a34f66d`, **R49-1 and R49-2 are remediated and verified**: the harden schema
self-check tests `targets`, `changes[].path` and `mapping_archive` independently plus the null
`mapping_archive` case, and loosening any one regex now fails with exit 1; the raw-evidence README
accurately attributes each dry-run wording assertion, and the protect integration test now
asserts the stdout temp-file caveat and HTML rollback caveat that the existing release binary
actually emits. The new protect schema validates all 39 committed protect reports as part of
`checked=165 failed=0`, rejects the invalid path corpus on `actions[].path`, and accepts the live
dry-run report; mutation of the protect path regex is detected. Docs index/testing/roadmap,
evidence counts (152 sessions / 42,724,861 in / 9,978,417 out at 08:45 UTC), commit trailer counts
(200 of 205 at generation point `2a000d1`; 201 of 206 at `481f256`; 202 of 207 at `a34f66d`), link
count 453/23/0, secret scan and changed-line hygiene are consistent, and no production Rust,
Cargo/workflow/tool/integration changes occurred in cycle 52. Two Low findings are reported:
R50-1 (`docs/protection-audit.md:223-225` attributes harden-only fields to the protect schema) and
R50-2 (protect `actions[].destination` and `private_archive_dir` are unconstrained and not
covered by the protect path self-check). No High or Medium security finding was identified.
Residual limitations are documented above. No commit, push, merge or source edit was performed by
this reviewer; the only file written is `docs/security-review-round50.md`.

## Post-review remediation (cycle 53 development branch)

- **R50-1 fixed:** `docs/protection-audit.md` now lists the harden report fields only for
  `nrea-harden.json`/`schemas/harden.schema.json` and the actual protect report fields
  (`source_label`, `output_label`, `profile`, `dry_run`, `actions`, counts, findings, manifest/
  signing flags, `private_archive_dir`, `rollback`, `notes`) for `nrea protect --json`/
  `schemas/protect.schema.json`.
- **R50-2 fixed:** `schemas/protect.schema.json` now applies the canonical path pattern and
  `minLength: 1` to `actions[].destination` and `private_archive_dir` (null still allowed);
  `scripts/validate-schemas.py` tests each protect path field independently, plus null and empty
  cases; all 39 committed protect reports still validate (`checked=171 failed=0`).
- **Cycle 53 addition:** `schemas/provenance.schema.json` now validates 6 committed provenance
  envelope reports (`checked=171 failed=0`).
