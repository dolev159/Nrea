# Security review round 49 - cycle-51 harden schema self-check, wording tests and round-48 remediation

Date: 2026-12-17 (UTC)
Reviewer: independent read-only subagent review of merged snapshot `7aec0d8` (main, merge
`merge: refresh cycle 51 evidence and submission counts`), branch context
`feat/protection-cycle52`; no commit/push/merge performed
State reviewed: commit `7aec0d8` (includes cycle-51 merge `bed839d` / `d199bea`: harden-schema
path self-check in `scripts/validate-schemas.py`, HTML/protect/harden dry-run wording regression
assertions, historical raw dry-run annotation in `benchmarks/raw/README.md` and
`RELEASE-GATES.md` G07, `docs/security-review-round48.md`, docs index/testing/roadmap round-48
updates, and evidence refresh `d39fbd9` with 151 sessions / 42,558,391 in / 9,928,377 out at
08:25 UTC; docs link count 452 local links / 23 anchors / 0 broken). Between `41dce6a` and
`7aec0d8`, code/test/script changes are limited to `scripts/validate-schemas.py` (+45 lines),
`crates/nrea-report/src/html.rs` (+6 lines), `crates/nrea-cli/tests/integration.rs` (+14 lines)
and `crates/nrea-cli/tests/harden_security.rs` (+8 lines); no Cargo manifest/lockfile, workflow,
integration, tool or Dockerfile changes.
Status: review only; no source/test/evidence/doc edits other than this document. The only file
written by the reviewer is `docs/security-review-round49.md`.

Working-tree note: concurrent cycle-52 working-tree edits appeared while this review was running:
`scripts/validate-schemas.py` gained protect-schema validation changes, untracked
`schemas/protect.schema.json` appeared, and `CHANGELOG.md`, `RELEASE-GATES.md`, `STATUS.md`,
`TASKS.md`, `docs/nexus-build-log.md`, `docs/protection-audit.md`, `docs/support-matrix.md` and
`docs/testing.md` gained cycle-52 text. Those edits were not reviewed or modified; all findings,
line numbers and quotes below were verified against committed `7aec0d8` blobs via `git show`,
`git grep`, `git diff` and in-memory Python reads. The committed `scripts/validate-schemas.py`
source was executed in memory with its loader redirected to committed `7aec0d8` blobs (all 603
committed raw JSON paths selected, 126 matched by the validator), so the cycle-52 working-tree
script/schema changes did not affect the results. No repository snapshot was copied. One
temporary probe directory under the approved temp location was created for existing-binary
protect/harden dry-run probes and removed afterward; no temp leftovers remain. No cargo commands,
no full `verify-all`, no web tools, no paid calls and no commit/push were used.

## Scope

1. Cycle-51 addition: `scripts/validate-schemas.py` harden-schema path self-check, including
   whether each of the three harden path patterns (`targets`, `changes[].path`,
   `mapping_archive`) is independently exercised.
2. Cycle-51 wording regression assertions in `crates/nrea-report/src/html.rs`,
   `crates/nrea-cli/tests/integration.rs` and `crates/nrea-cli/tests/harden_security.rs`,
   plus the existing harden stdout wording assertion in `crates/nrea-cli/tests/harden.rs`.
3. Round-48 remediation verification: R48-1 harden schema path self-check, R48-2 historical
   dry-run snapshot annotation (`benchmarks/raw/README.md`, `RELEASE-GATES.md` G07), R48-3
   wording regression test breadth.
4. Round-48 documentation metadata updates: `docs/index.md`, `docs/testing.md`,
   `docs/roadmap.md`, `docs/security-review-round48.md`, changelog/status/task/log/journal
   entries.
5. Refreshed evidence consistency: `docs/evidence/sessions.json` and `docs/evidence/SESSIONS.md`
   counts, token sums, timestamps, model attribution and downstream submission/checklist/
   leaderboard/log/journal figures; `docs/evidence/COMMITS.md` snapshot counts; link count
   452/23/0; changed-line/secret hygiene.
6. Read-only probes: committed-blob schema validation in memory, mutation probes of the three
   harden path patterns, independent validation of committed harden reports and path corpus,
   existing release binary protect/harden dry-run probes in a temp directory,
   `scripts/check-docs-links.py`, `tools/secret_scan.py --all`, `git diff --check` and
   added-line hygiene scanning.

## New findings

| # | Severity | File:line | Issue | Impact / evidence | Fix |
|---|---|---|---|---|---|
| R49-1 | **Low** (schema self-check coverage gap; no current schema or runtime defect) | `scripts/validate-schemas.py:148-184` (`targets: [p]` at `:161`, `changes[].path: p` at `:164`, `mapping_archive: None` at `:180`); `schemas/harden.schema.json:80-86,102-106,228-234`; `TASKS.md:121`; `docs/NEXUS-LOG.md:64`; `autopilot/journal/core.md:649` | R48-1 remediation is incomplete. The new harden `path_schema_check` passes the same path `p` into both `targets` and `changes[0].path` simultaneously and always sets `mapping_archive` to `null`. Because a schema validates only when every field accepts the instance, an invalid path is rejected if either `targets` or `changes[].path` still rejects it; loosening one of those two regexes is therefore not detected. The non-null `mapping_archive` pattern is never exercised by the self-check at all. | Independent in-memory mutation probes against the committed `7aec0d8` script and blobs all returned `schema validation: checked=126 failed=0` (exit 0) even after each individual regex was loosened to `.*`: (1) loosening `targets.items.pattern` still passed while a report with `targets: ["../escape.txt"]` and a valid change path was accepted by the mutated schema (rejected by the committed schema); (2) loosening `changes.items.properties.path.pattern` still passed while a report with a valid target and change path `../escape.txt` was accepted by the mutated schema (rejected by committed); (3) loosening `mapping_archive.pattern` still passed while a report with `mapping_archive: "../escape.txt"` was accepted by the mutated schema (rejected by committed). The committed schema itself is currently correct: it accepts `mapping_archive` `dotnet-obfuscated-private/Mapping.txt` and `null`, and rejects `../escape.txt`, `C:/win.txt`, `a\\b`, `con`, `foo.` and a C1-control path. Thus a future edit or typo in any one of the three copied harden path regexes can regress without failing schema validation, while `TASKS.md:120-121`, `docs/NEXUS-LOG.md:64` and the cycle-51 journal entry describe R48-1..R48-3 as fixed. | Extend the harden self-check to test each path field independently, for example separate cases with valid targets and empty changes, invalid targets and a valid change path, valid targets and an invalid change path, plus `mapping_archive` cases for `null`, valid non-null labels and the invalid-path corpus. Alternatively accept an `instance_for` factory or field selector so one test case never masks another field's regression. |
| R49-2 | **Low** (documentation/assertion-attribution accuracy; no runtime security impact) | `benchmarks/raw/README.md:20-24`; `crates/nrea-cli/tests/integration.rs:250-253,266-277`; `crates/nrea-cli/tests/harden_security.rs:289-296`; `crates/nrea-cli/tests/harden.rs:111-114`; `crates/nrea-report/src/html.rs:1252,1272,1406,1423` | The new raw-evidence README says the full current protect wording (`zero output/archive writes; optional external adapters may use OS temp files`) is asserted by `integration.rs::dry_run_writes_nothing`, `harden_security.rs::harden_dry_run_zero_writes_and_input_validation_errors` and the HTML dashboard test. That attribution is inaccurate: the integration test asserts only the stdout substring `zero output/archive writes` (not the stdout temp-file caveat), JSON `rollback` caveat and HTML label/old-label absence; the harden security test asserts only harden JSON `rollback` caveat, not stdout or protect wording; the harden stdout wording is actually asserted in `crates/nrea-cli/tests/harden.rs:111-114` (which the README does not cite); the HTML test builds a synthetic report whose rollback is `<script>alert('rollback')</script>` (`html.rs:1272`), so it asserts the label and absence of `yes (zero writes)` but not the temp-file caveat in HTML. | A regression that dropped the temp-file caveat from protect stdout, harden stdout, or HTML rollback rendering would not be caught by the assertions the README cites (the protect JSON caveat is still asserted, and the existing harden stdout assertion covers harden stdout in a different file). The actual existing-binary probe confirms runtime output, JSON rollback and HTML currently contain the caveat, so this is a documentation/test-breadth gap, not a runtime defect. | Reword `benchmarks/raw/README.md:20-24` to list the exact assertion in each test and cite `crates/nrea-cli/tests/harden.rs::js_harden_dry_run_no_writes_and_missing_tool_fails` for harden stdout. Optionally strengthen `integration.rs::dry_run_writes_nothing` to assert the stdout temp-file caveat and the HTML rollback caveat, and add a caveat-bearing fixture to the HTML dashboard test. |

No new High or Medium security defect was identified. Two Low findings are reported: R49-1
(R48-1 remediation incomplete because the harden path self-check couples two path fields and does
not exercise non-null `mapping_archive`) and R49-2 (new README overstates which dry-run wording
assertions cover which test). R48-2 and R48-3 are remediated and verified; R47-1 remains
remediated from cycle 50.

## Round-48 remediation verification

### R48-1: partially remediated (residual reported as R49-1)

- **Added:** committed `scripts/validate-schemas.py:148-184` adds a third `path_schema_check`
  call for `harden.schema.json`, using the same valid/invalid path corpus as manifest/assets
  (`:77-94`). Executing the committed `7aec0d8` script in memory against all committed raw JSON
  blobs returned `schema validation: checked=126 failed=0` (exit 0); the 14 committed
  `harden-*.json` reports are part of the 126 checked and validate against the committed
  `schemas/harden.schema.json`.
- **Residual coverage gap:** the lambda sets both `targets: [p]` (`:161`) and
  `changes[0].path: p` (`:164`) to the same value and always sets `mapping_archive: None`
  (`:180`). The mutation probes described in R49-1 show that loosening any one of the three
  harden path regexes individually still yields `checked=126 failed=0` while the mutated schema
  accepts invalid values in that field. The committed schema currently rejects those invalid
  values and accepts valid paths, so there is no current schema defect; the self-check does not
  yet provide the per-pattern regression protection claimed for R48-1.
- **Status wording:** `TASKS.md:120-121` (T112/T113) and `docs/NEXUS-LOG.md:64` /
  `autopilot/journal/core.md:649` state R48-1..R48-3 are fixed; that should be narrowed or the
  self-check completed.

### R48-2: remediated by historical annotation and gate note

- **Five snapshots documented:** committed `benchmarks/raw/README.md:9-24` lists exactly the five
  pre-cycle-49 `protect-dryrun.json` reports (`dotnet-demo`, `generic-release`,
  `javascript-demo`, `unity-demo`, `unity-demo-6000.6`) that still contain the old rollback
  string `Dry-run performed zero filesystem writes.` Independent committed-blob inspection
  confirmed all five carry that exact string (at `dotnet-demo:87`, `generic-release:107`,
  `javascript-demo:87`, `unity-demo:47`, `unity-demo-6000.6:47`) and all five report
  `tool.version` `0.2.0`, matching the README's `generated by nrea 0.2.0` annotation.
- **Current-caveat report identified:** committed `benchmarks/raw/java-demo/protect-dryrun.json`
  reports `tool.version` `0.2.0` and rollback
  `Dry-run performed zero output/archive filesystem writes (optional external scanner adapters may still use OS temp files). Re-run without --dry-run to apply.`
  (line 77), matching the README's statement that it carries the qualified caveat.
- **Gate reference:** committed `RELEASE-GATES.md:14` G07 now points to
  `benchmarks/raw/README.md` for historical pre-cycle-49 dry-run snapshots and current wording
  tests. The historical files were not regenerated, so they still contain the old wording by
  design; `scripts/validate-schemas.py:53-54` still skips `protect-dryrun.json` (maps it to
  `None`), so the stale string is documented rather than schema-rejected. No runtime defect or
  boundary bypass is present; the evidence package is now internally annotated as requested by
  R48-2.

### R48-3: remediated for the requested regression assertions

- **HTML dashboard test:** committed `crates/nrea-report/src/html.rs:1406` adds
  `yes (zero output/archive writes)` to the required phrases for a `dry_run: true` protect report
  (`:1252`), and `:1422-1425` asserts `!html.contains("yes (zero writes)")`. The dashboard
  renderer at `:505` still emits `yes (zero output/archive writes)` and at `:510` still escapes
  and renders `p.rollback`.
- **Protect integration test:** committed `crates/nrea-cli/tests/integration.rs:236,245-246` now
  asks the CLI for `--html` alongside `--json`; `:250-253` asserts stdout contains
  `zero output/archive writes` and not `zero filesystem writes`; `:266-273` asserts JSON
  `rollback` contains `optional external scanner adapters`; `:275-277` asserts the rendered HTML
  contains `yes (zero output/archive writes)` and not `yes (zero writes)`. It still asserts no
  output/private directory creation and unchanged source tree (`:254-263`).
- **Harden JSON test:** committed `crates/nrea-cli/tests/harden_security.rs:289-296` asserts the
  dry-run report `rollback` contains `optional external scanner adapters`, alongside the existing
  no output/mapping directory, unchanged source, no process temp dirs and report field checks
  (`:276-288`). The harden stdout wording assertion already exists in
  `crates/nrea-cli/tests/harden.rs:111-114` (`zero output/mapping writes` and `OS temp files`).
- **Read-only existing-binary probe confirmed the assertions match runtime:** running the
  existing `target/release/nrea.exe` (`nrea 0.8.0`) in a temp probe directory with
  `protect fixtures/generic-release --dry-run --json ... --html ...` exited 0; stdout contained
  `zero output/archive writes; optional external adapters may use OS temp files` and not
  `zero filesystem writes`; JSON had `dry_run=true` and the temp-file caveat; HTML contained
  `yes (zero output/archive writes)`, the temp-file caveat, and not `yes (zero writes)`; staged
  `out` and `out-private` directories were absent and the source fixture tree hash was unchanged.
  A harden dry-run probe (`harden fixtures/js-protect-demo/release --adapter js-terser --target
  app.js --tool-dir tools/js-hardening --dry-run --json ...`) exited 0; stdout contained
  `zero output/mapping writes; optional external adapters may use OS temp files`; no output or
  mapping directory was created; the source fixture tree hash was unchanged; JSON `dry_run=true`
  and rollback contained the caveat, and the report validated against the committed
  `schemas/harden.schema.json`. Probe directory removed.
- **Residual test/doc breadth:** see R49-2 for the README assertion attribution and the
  protect stdout/HTML caveat assertions that are not directly covered.

## Verified-good controls

- **Committed schema is currently sound:** independent in-memory validation of committed
  `7aec0d8` blobs showed all 14 committed `harden-*.json` reports valid, and the committed
  `schemas/harden.schema.json` accepts valid path corpus entries (`README.txt`,
  `assets/nested.dat`, `unicode-?.txt`, `console.txt`), accepts valid non-null
  `mapping_archive` (`dotnet-obfuscated-private/Mapping.txt`) and `null`, and rejects the invalid
  corpus (`./README.txt`, `assets//nested.dat`, `assets/nested.dat/`, `assets/./nested.dat`,
  `../escape.txt`, `/abs.txt`, `C:/win.txt`, `assets\\nested.dat`, `assets/con.txt`, `con .txt`,
  `CON .txt`, `assets/COM1 .txt`, `assets/foo.`, `assets/foo `, `a/\u0085b.txt`) including for
  non-null `mapping_archive`. The gap is in the self-check's ability to detect future regex
  drift (R49-1), not in the current schema's acceptance behavior.
- **Validator run on committed blobs:** committed `scripts/validate-schemas.py` executed in
  memory with committed schemas and committed raw reports returned
  `schema validation: checked=126 failed=0`, exit 0, matching the claimed 126/0. The default
  scan selects 603 committed raw JSON files and validates the 126 whose names match a schema
  family; 14 are harden reports.
- **R48-2/R48-3 remediated:** historical dry-run reports are accurately enumerated and annotated
  with `nrea 0.2.0` provenance and G07 reference; HTML/protect/harden regression assertions
  requested by R48-3 are present and match runtime strings confirmed by the existing-binary
  probes. Residuals are R49-1 and R49-2.
- **Evidence counts and sums:** committed `docs/evidence/sessions.json` has 151 rows with 151
  unique ids, all `models` entries `["nexus-fireworks/auto"]`, token sums 42,558,391 input and
  9,928,377 output, and created range 2026-12-16 13:13 UTC to 2026-12-17 08:10 UTC. The last
  row (`docs/evidence/SESSIONS.md:162`) is `Security review round 48` with 25 assistant messages
  and 154,952 in / 47,270 out. The active 13:32 UTC row grew from the 150-session snapshot
  (2,328 replies / 14,137,972 in / 2,059,984 out) to 2,349 replies / 14,175,081 in / 2,073,648
  out: +21 replies, +37,109 in, +13,664 out. Combined with the new round-48 row, that accounts
  for the full delta from the 150-session snapshot (+1 session, +192,061 in, +60,934 out).
  Independent in-memory parsing of committed `docs/evidence/SESSIONS.md` found 151 data rows
  with identical ids, order, models and sums; `:3,6-7` report generation 2026-12-17 08:25 UTC,
  151 sessions all on `nexus-fireworks/*`, and the same sums.
- **Downstream evidence figures match:** committed `docs/SUBMISSION.md:19,228,231-232,254,428-429,486`,
  `docs/SUBMISSION-CHECKLIST.md:45-47,163-164,168-169,186`, `docs/leaderboard.md:255`,
  `docs/NEXUS-LOG.md:64` and `autopilot/journal/core.md:646-651` state 151 sessions /
  42,558,391 in / 9,928,377 out at 08:25 UTC. No stale 150-session / 42,366,330 / 9,867,443 /
  07:55 UTC references remain as current figures outside historical round-48 documentation and
  the historical cycle-50 journal line (`autopilot/journal/core.md:644`); older 16:03 UTC notes
  are explicitly labeled as earlier snapshots.
- **Commit evidence consistency:** committed `docs/evidence/COMMITS.md:3` reports "196 of 201
  commits carry a `Coding-Agent:` trailer" and its table has 196 rows. Independent counting at
  the evidence generation point `bed839d` (before the evidence commit `d39fbd9`) gives 201
  commits, 196 carrying `Coding-Agent:` and 196 carrying both required trailers, matching
  exactly. Snapshot `d39fbd9` has 202 commits / 197 both; snapshot `7aec0d8` has 203 commits /
  198 both. Cycle-51 commits `d199bea`, `bed839d`, `d39fbd9` and `7aec0d8` all carry both
  `Coding-Agent:` and `Assisted-by:` trailers. Counts are documented as snapshotted at evidence
  generation time (`docs/leaderboard.md:256`, `docs/SUBMISSION.md:237-239`).
- **Round-48 documentation metadata updated:** `docs/index.md:152` links round 48;
  `docs/testing.md:298` names round 48 as latest; `docs/roadmap.md:69` says forty-eight rounds;
  `TASKS.md:120-121` records T112/T113; `CHANGELOG.md:9-14`, `STATUS.md:155-157`,
  `docs/nexus-build-log.md:314-319` and `autopilot/journal/core.md:646-651` describe cycle 51.
  The T112/T113 and R48-1-fixed wording is narrowed by R49-1.
- **Link count:** `python scripts/check-docs-links.py` returned `docs link check: files=125
  local_links=452 anchors=23 broken=0` (exit 0) with the concurrent cycle-52 docs text edits
  present and before this document was added, matching `TASKS.md:41,58`, `docs/NEXUS-LOG.md:64`
  and `autopilot/journal/core.md:650`. This review document contains no Markdown links or anchor
  references, so it adds no links/anchors (it adds one docs file when present).
- **Secret scan and changed-line hygiene:** `python tools/secret_scan.py --all` returned
  `secret scan ok (--all)` (exit 0). `git diff --check 41dce6a 7aec0d8` exited 0;
  `git diff --shortstat 41dce6a 7aec0d8` -> 22 files changed, 540 insertions(+), 31
  deletions(-). Scanning all 540 added lines found 0 email addresses, 0 personal/user-home
  paths, 0 key-like patterns (AWS/GitHub/Slack/OpenAI-style keys or private-key markers),
  0 40+ hex literals, 0 trailing whitespace and 0 NUL bytes.
- **Source scope and defensive-only posture:** between `41dce6a` and `7aec0d8`, code/test/script
  changes are limited to the harden schema self-check, four test files' assertion additions and
  the new `benchmarks/raw/README.md`/doc/evidence updates; Cargo manifests/lockfile, `.github`,
  `integrations`, `tools` and `Dockerfile` are unchanged (`git diff --quiet` over those paths
  returned no differences). No concealment, anti-debug/anti-VM, analyzer disruption, hidden
  prompt injection, DRM bypass or kernel component was added; cycle 51 is defensive-only
  schema-validation/wording-tests/docs/evidence.

## Residual risks

- **R49-1 harden path self-check coverage (Low):** `targets` and `changes[].path` are coupled in
  one instance and `mapping_archive` is always `null`, so each of the three harden path regexes
  can regress individually without failing the self-check; `TASKS.md:121` and
  `docs/NEXUS-LOG.md:64` currently overstate R48-1 as fully fixed. The committed schema itself
  currently rejects the invalid corpus and accepts valid paths.
- **R49-2 README/test-breadth accuracy (Low):** `benchmarks/raw/README.md:20-24` misattributes
  which tests assert the full protect/harden wording and temp-file caveat; protect stdout caveat
  and HTML rollback-caveat rendering are not directly asserted in the cited tests. Runtime probe
  confirms the current strings are correct.
- **R48-2 residual historical wording:** five committed raw `protect-dryrun.json` reports still
  contain the old overbroad wording by design; they are annotated in `benchmarks/raw/README.md`
  and `RELEASE-GATES.md:14`, and `protect-dryrun.json` remains skipped by
  `scripts/validate-schemas.py:53-54`. No runtime impact.
- **Inherited schema contract residuals (from round 48):** `schemas/harden.schema.json` does not
  set `additionalProperties: false` on the top-level, `tool`, `changes` items or finding-count
  objects; free-form strings (`tool_command`, `adapter_version`, `rollback`, `notes`, `detail`)
  have no maxLength or path-sanitization constraint; the canonical path regex is duplicated
  verbatim in three harden fields; `mapping_archive`'s `<label>/Mapping.txt` label is derived
  from the user-supplied mapping directory basename without `validate_rel` normalization, so an
  exotic Unix directory basename could emit a report the schema rejects; inherited U+2028/U+2029
  and Windows case-insensitive/Unicode-normalization path residuals noted in round 46 remain
  applicable.
- **Dry-run tool side effects remain (inherited F10):** protect/harden dry-run still calls
  `scan_directory` and harden still calls `tool_version_for` before returning; optional external
  adapters and dotnet version probing can execute tools or create/use OS temp files. Explicit
  `--json`/`--html`/`--sarif` report outputs are written during dry-run by design. The wording
  and report caveat document temp-file behavior but do not prevent tool execution.
- **Validator coverage residuals:** no tracked `nrea-harden.json` exists, so the
  `name == "nrea-harden.json"` branch at `scripts/validate-schemas.py:65` is only exercised when
  a path is passed explicitly; no dedicated unit test for `validate-schemas.py` exists beyond its
  built-in path self-checks. `nrea-harden.json` inside generated output directories is not
  validated by the default `benchmarks/raw/` scan.
- **Inherited residuals not re-audited in depth:** Cargo fmt/clippy/test/build and full
  `scripts/verify-all.ps1`/`verify-all.sh` were not run per instruction, so the "verify-all 44
  steps: 43 pass, 1 skip" and "clippy/tests clean" claims in `TASKS.md`, `docs/NEXUS-LOG.md:64`
  and `autopilot/journal/core.md:650` were not independently reproduced; link check 452/23/0,
  secret scan, evidence counts, commit trailers, schema validation 126/0 and diff hygiene were
  independently reproduced. Live gitleaks/Syft/paid LLM harnesses, Docker/GitHub Actions/release
  workflows, published v0.8.0 macOS x86_64 runtime, and earlier residual lists in
  `docs/security-review-round27.md` through `docs/security-review-round48.md` remain unchanged
  and were not re-audited in depth here.
- **Concurrent cycle-52 working-tree changes:** the uncommitted protect-schema validation edits,
  untracked `schemas/protect.schema.json` and cycle-52 docs/status/task/changelog edits were not
  reviewed or modified; all snapshot findings above apply to committed `7aec0d8` blobs only.
- **Non-security cosmetic notes:** `docs/NEXUS-LOG.md:64`, `TASKS.md:121` and
  `autopilot/journal/core.md:649` claim R48-1..R48-3 fixed while R48-1 is only partially
  remediated (R49-1); `autopilot/journal/core.md:646` and earlier journal lines use `?` where an
  em dash would be expected; `docs/NEXUS-LOG.md:64` records commit `d199bea` for the cycle-51
  task (the evidence refresh is `d39fbd9`/`7aec0d8`), consistent with recording the task commit
  rather than the evidence merge.

## Checks and test results

Environment: Windows host, Python 3.12.10, existing release binary `target/release/nrea.exe`
reporting `nrea 0.8.0`; committed-blob inspections used `git show 7aec0d8:<path>`, `git grep`,
`git diff` and in-memory Python reads. No repository snapshot was copied, no cargo commands were
run, no full `verify-all` was run, no web tools/paid calls were used, and no commit/push
occurred. One temporary probe directory under the approved temp location was created and cleaned
up.

- Committed-blob inspection of `7aec0d8`: `scripts/validate-schemas.py`,
  `schemas/harden.schema.json`, `crates/nrea-cli/src/main.rs`,
  `crates/nrea-cli/tests/harden.rs`, `crates/nrea-cli/tests/harden_security.rs`,
  `crates/nrea-cli/tests/integration.rs`, `crates/nrea-harden/src/harden.rs`,
  `crates/nrea-report/src/html.rs`, `crates/nrea-protect/src/pipeline.rs`,
  `benchmarks/raw/README.md`, `RELEASE-GATES.md`, `TASKS.md`, `STATUS.md`, `CHANGELOG.md`,
  `docs/SUBMISSION.md`, `docs/SUBMISSION-CHECKLIST.md`, `docs/protection-audit.md`,
  `docs/index.md`, `docs/testing.md`, `docs/roadmap.md`, `docs/support-matrix.md`,
  `docs/NEXUS-LOG.md`, `docs/nexus-build-log.md`, `docs/security-review-round48.md`,
  `autopilot/journal/core.md`, `docs/leaderboard.md`, `docs/evidence/COMMITS.md`,
  `docs/evidence/SESSIONS.md`, `docs/evidence/sessions.json`, and the committed
  `benchmarks/raw/*/protect-dryrun.json` and `harden-*.json` reports.
- `python scripts/check-docs-links.py` -> `docs link check: files=125 local_links=452
  anchors=23 broken=0`, exit 0 (working tree with concurrent cycle-52 docs text edits and before
  this document was added; no links/anchors added by this document).
- `python tools/secret_scan.py --all` -> `secret scan ok (--all)`, exit 0.
- Committed `scripts/validate-schemas.py` executed in memory against committed `7aec0d8` blobs
  (schemas and all 603 committed raw JSON paths) -> `schema validation: checked=126 failed=0`,
  exit 0; 14 committed harden reports valid.
- Independent in-memory validation of committed harden reports and path corpus -> 14/14 reports
  valid; committed schema accepts valid paths/null/valid `mapping_archive` and rejects invalid
  path corpus including invalid `mapping_archive`.
- Mutation probes of committed validator/self-check -> three separate regex-loosening mutations
  (`targets`, `changes[].path`, `mapping_archive` each set to `.*`) all still returned
  `schema validation: checked=126 failed=0`, while each mutated schema accepted an invalid value
  in its corresponding field that the committed schema rejects.
- Existing-binary protect dry-run probe with `--json`/`--html` in a temp probe directory -> exit
  0, qualified stdout wording, no old wording, no staged output/private archive dirs, JSON
  `dry_run=true` and rollback caveat present, HTML contains `yes (zero output/archive writes)`
  and the temp-file caveat and not `yes (zero writes)`, source fixture tree hash unchanged;
  probe directory removed.
- Existing-binary harden dry-run probe (`js-terser`, `fixtures/js-protect-demo/release`) with
  `--json` in a temp probe directory -> exit 0, qualified stdout wording with `OS temp files`,
  no output or mapping dirs, source fixture tree hash unchanged, JSON `dry_run=true` and rollback
  caveat present, report validates against committed `schemas/harden.schema.json`; probe
  directory removed.
- `git diff --check 41dce6a 7aec0d8` -> exit 0; `git diff --shortstat 41dce6a 7aec0d8` -> 22
  files changed, 540 insertions(+), 31 deletions(-); 540 added-line hygiene scan -> 0 emails,
  0 personal/user-home paths, 0 key-like patterns, 0 40+ hex literals, 0 trailing whitespace,
  0 NUL bytes.
- Source-scope check: `git diff --quiet 41dce6a 7aec0d8` over `Cargo.toml`, `Cargo.lock`,
  `.github`, `integrations`, `tools`, `Dockerfile` reported no differences; `crates`, `schemas`
  and `scripts` diffs are limited to the files listed in the header.
- Evidence checks: `sessions.json` 151 rows / 151 unique ids, models
  `{('nexus-fireworks/auto',): 151}`, sums 42,558,391 in / 9,928,377 out, last row 2026-12-17
  08:10 UTC; `SESSIONS.md` 151 rows with identical ids/order/models/sums, `:3,6-7,162` matching;
  `COMMITS.md:3` 196 of 201 at generation point `bed839d` (independently counted 201 commits /
  196 trailers / 196 both; 196 table rows); snapshot `d39fbd9` 202/197 both; snapshot `7aec0d8`
  203/198 both; cycle-51 commits carry both required trailers.
- Not run: `cargo fmt/clippy/test/build` (instruction: no cargo against shared target); full
  `scripts/verify-all.ps1`/`verify-all.sh`; JS/.NET/Java/Python SDK suites; Unity/MSVC e2e
  scripts; Docker/GitHub Actions/live release verification; gitleaks live execution; real Syft
  execution (not installed); paid LLM harness; `nrea-harden.json` explicit-path validation
  against a generated output file (existing-binary probe validated a `--json` harden report
  instead).

## Overall verdict

At merged snapshot `7aec0d8`, **R48-2 and R48-3 are remediated and verified**: the five
pre-cycle-49 `protect-dryrun.json` snapshots are accurately enumerated and annotated in
`benchmarks/raw/README.md` with `RELEASE-GATES.md` G07 pointing to that note, and the requested
HTML/protect/harden dry-run wording assertions are present and match the existing release
binary's runtime output (qualified stdout, JSON rollback caveat, HTML label/caveat, no staged
output/private/mapping directories, unchanged fixtures). **R48-1 is only partially remediated:**
the committed validator adds a harden path self-check and returns `checked=126 failed=0`, and the
committed `schemas/harden.schema.json` itself rejects the invalid path corpus including invalid
`mapping_archive`, but the self-check couples `targets` and `changes[].path` and never exercises
non-null `mapping_archive`, so each of the three harden path regexes can individually regress to
accept invalid paths without failing validation. That residual is reported as Low finding R49-1.
Low finding R49-2 records the inaccurate assertion attribution in the new `benchmarks/raw/README.md`
and the resulting minor test-breadth gap. Evidence counts (151 sessions / 42,558,391 in /
9,928,377 out at 08:25 UTC), commit trailer counts (196 of 201 at generation point `bed839d`;
197 of 202 at `d39fbd9`; 198 of 203 at `7aec0d8`), link count 452/23/0, secret scan and
changed-line hygiene are consistent, and no Cargo/workflow/tool/integration changes occurred in
cycle 51. No High or Medium security finding was identified. Residual limitations are documented
above. No commit, push, merge or source edit was performed by this reviewer; the only file
written is `docs/security-review-round49.md`.

## Post-review remediation (cycle 52 development branch)

- **R49-1 fixed:** `scripts/validate-schemas.py` now checks the harden schema path fields
  independently (`targets`, `changes[].path`, `mapping_archive`) and explicitly verifies a null
  `mapping_archive` report remains valid; loosening any one of the three regexes now fails the
  self-check.
- **R49-2 fixed:** `benchmarks/raw/README.md` now lists the exact assertions per test; protect
  integration test additionally asserts the stdout temp-file caveat and HTML rollback caveat.
- **Cycle 52 addition:** `schemas/protect.schema.json` validates 39 committed `protect*.json`
  reports (`checked=165 failed=0`) with a protect path self-check.
