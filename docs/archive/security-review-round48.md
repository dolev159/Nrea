# Security review round 48 - cycle-50 harden report schema and R47-1 dry-run wording remediation

Date: 2026-12-17 (UTC)
Reviewer: independent read-only subagent review of merged snapshot `41dce6a` (main, merge
`merge: refresh cycle 50 evidence and submission counts`), branch context
`feat/protection-cycle51`; no commit/push/merge performed
State reviewed: commit `41dce6a` (includes cycle-50 merge `4c19e31` / `87593e8`: new
`schemas/harden.schema.json`, `scripts/validate-schemas.py` harden-report wiring, R47-1 HTML
dashboard label, harden CLI temp-file wording plus integration assertion, docs/SUBMISSION/
protection-audit/RELEASE-GATES/TASKS/demo wording, `docs/security-review-round47.md`, docs
index/testing/roadmap round-47 updates, and evidence refresh `1b9fe06` with 150 sessions /
42,366,330 in / 9,867,443 out at 07:55 UTC; docs link count 451 local links / 23 anchors /
0 broken). Code/schema/script changes between `ab93136` and `41dce6a` are limited to
`crates/nrea-cli/src/main.rs` (1 line), `crates/nrea-cli/tests/harden.rs` (5 lines),
`crates/nrea-report/src/html.rs` (1 line), new `schemas/harden.schema.json` (245 lines),
`scripts/validate-schemas.py` (3 lines) and `scripts/demo.ps1` (1 line); no Cargo manifest/lockfile,
workflow, integration, tool or Dockerfile changes.
Status: review only; no source/test/evidence/doc edits other than this document. The only file
written by the reviewer is `docs/security-review-round48.md`.

Working-tree note: concurrent cycle-51 working-tree edits appeared while this review was running:
`scripts/validate-schemas.py` gained a harden-schema path self-check, and `CHANGELOG.md`,
`STATUS.md`, `TASKS.md` and `docs/nexus-build-log.md` gained cycle-51/pending-round-48 text. Those
edits were not reviewed or modified; all findings, line numbers and quotes below were verified
against committed `41dce6a` blobs via `git show`, `git grep` and in-memory Python reads. At probe
time `schemas/` and `benchmarks/` in the working tree matched `41dce6a`; the committed
`scripts/validate-schemas.py` source was executed in memory against those unchanged committed
trees. No repository snapshot was copied. One temporary probe directory under the approved temp
location was created for protect/harden dry-run probes and removed afterward; no temp leftovers
remain. No cargo commands, no full `verify-all`, no web tools, no paid calls and no commit/push
were used.

## Scope

1. Cycle-50 addition: `schemas/harden.schema.json`, `scripts/validate-schemas.py` matching and
   validation of `harden-*.json` / `nrea-harden.json`, runtime `HardenReport` field/path alignment,
   committed harden-report coverage, and F13 documentation.
2. R47-1 remediation verification: HTML dashboard dry-run label, harden CLI wording, harden
   integration assertion, and wording updates in `docs/SUBMISSION.md`,
   `docs/protection-audit.md`, `RELEASE-GATES.md`, `TASKS.md` and `scripts/demo.ps1`.
3. Round-47 documentation metadata updates: `docs/index.md`, `docs/testing.md`, `docs/roadmap.md`,
   `docs/security-review-round47.md` post-review note, changelog/status/log/journal entries.
4. Refreshed evidence consistency: `docs/evidence/sessions.json` and `docs/evidence/SESSIONS.md`
   counts, token sums, timestamps, model attribution and downstream submission/checklist/
   leaderboard/journal figures; `docs/evidence/COMMITS.md` snapshot counts; link count 451/23/0;
   changed-line/secret hygiene.
5. Read-only probes: existing release binary protect/harden dry-run behavior in a temp directory,
   committed-script schema validation run in memory, independent in-memory validation of the 14
   committed harden reports against the committed schema, schema edge probes,
   `scripts/check-docs-links.py`, `tools/secret_scan.py --all`, `git diff --check` and added-line
   hygiene scanning.

## New findings

| # | Severity | File:line | Issue | Impact / evidence | Fix |
|---|---|---|---|---|---|
| R48-1 | **Low** (schema test-coverage gap; no runtime security impact) | `schemas/harden.schema.json:85,105,233`; `scripts/validate-schemas.py:75-139`; `benchmarks/raw/dotnet-demo-obfuscated/harden-obfuscar.json` | Cycle 50 adds canonical path regexes to `targets`, `changes[].path` and `mapping_archive`, but `scripts/validate-schemas.py` only runs `path_schema_check` for `manifest.schema.json` and `assets.schema.json` (`:107-139`). All 14 committed harden reports contain only simple top-level target/change paths (`app.js` or `Nrea.Demo.dll`); only one has a non-null `mapping_archive` (`dotnet-obfuscated-private/Mapping.txt`). The regex branches for nested paths, reserved device names, trailing dot/space, backslash/colon, double slash, traversal and control characters are therefore not exercised by `checked=126 failed=0`. | A future edit or typo in any of the three copied harden path patterns (or in `mapping_archive`'s pattern) could regress without failing schema validation, leaving the machine-consumed harden report contract weaker than the manifest/assets contracts. Independent in-memory probes confirmed the committed schema currently accepts valid paths and rejects the manifest/assets invalid-path corpus, so this is a coverage gap rather than a current schema defect. | Extend `path_schema_check` to `harden.schema.json` (targets, changes path and non-null/`null` mapping archive) with the valid/invalid path corpus, as is already done for manifest and assets. Note: the concurrent uncommitted cycle-51 working-tree edit appears to add this check, but it is not part of `41dce6a` and was not relied on or reviewed here. |
| R48-2 | **Low** (evidence/documentation wording consistency; no runtime security impact) | `benchmarks/raw/dotnet-demo/protect-dryrun.json:87`; `benchmarks/raw/generic-release/protect-dryrun.json:107`; `benchmarks/raw/javascript-demo/protect-dryrun.json:87`; `benchmarks/raw/unity-demo/protect-dryrun.json:47`; `benchmarks/raw/unity-demo-6000.6/protect-dryrun.json:47`; `RELEASE-GATES.md:14`; `scripts/validate-schemas.py:53-54` | Five of the six committed `benchmarks/raw/*/protect-dryrun.json` reports still contain the old overbroad rollback string `Dry-run performed zero filesystem writes. Re-run without --dry-run to apply.` Only `benchmarks/raw/java-demo/protect-dryrun.json:77` carries the cycle-49 caveat (`zero output/archive filesystem writes (optional external scanner adapters may still use OS temp files)`). `RELEASE-GATES.md:14` G07 cites `benchmarks/raw/*/protect-dryrun.json` as evidence, and `scripts/validate-schemas.py:53-54` explicitly maps `protect-dryrun.json` to `None` (skipped), so stale wording is not caught by schema validation. | Public committed evidence still asserts an overbroad zero-filesystem-writes claim that cycle 49/50 corrected in the CLI, reports and docs, and contradicts R47-1 remediation intent. The reports are historical snapshots generated by older tool versions, so there is no runtime defect or boundary bypass, but the evidence package is internally inconsistent. | Regenerate the five dry-run evidence reports with the current binary (or annotate them and G07 as historical pre-cycle-49 wording), and consider a wording assertion or a ProtectReport schema check so future dry-run wording drift is detected. |
| R48-3 | **Low** (regression-test breadth for R47-1; no runtime security impact) | `crates/nrea-report/src/html.rs:1252,1400-1419`; `crates/nrea-cli/tests/harden.rs:109-116`; `crates/nrea-cli/tests/integration.rs:245-263` | The HTML dashboard dry-run label fix at `html.rs:505` has no assertion: the HTML test builds a `dry_run: true` protect report (`:1252`) but only checks section names (`:1400-1419`), not the dry-run label or absence of `zero writes`. The new harden dry-run test asserts stdout wording only (`harden.rs:109-114`), not the JSON rollback caveat; `dry_run_writes_nothing` (`integration.rs:245-263`) still does not assert the JSON rollback caveat or HTML wording. | R47-1 wording could silently regress in HTML or JSON reports without a failing test; `docs/security-review-round47.md:49` explicitly suggested asserting HTML wording (for example HTML does not contain `zero writes`) and JSON rollback. Existing harden security tests (`harden_security.rs:247-289`) do verify no output/mapping dirs, unchanged source and key report fields, which limits the gap to wording. | Add assertions that rendered dry-run dashboard HTML contains the qualified label and not `zero writes`, that protect/harden JSON `rollback` contains the temp-file caveat, and that harden dry-run stdout is covered alongside the existing no-directory checks. |

No new High or Medium security defect was identified. Three Low findings are reported: R48-1
(harden schema path-pattern self-check missing from committed validator), R48-2 (stale committed
raw dry-run evidence still using old zero-filesystem-writes wording) and R48-3 (wording regression
test breadth for R47-1). R47-1 is remediated and verified for its reported source/docs locations;
R46-1 remains remediated from cycle 49.

## R47-1 remediation verification

### Status: remediated and verified for the R47-1 locations; residual R48-2/R48-3 noted

- **HTML dashboard label fixed:** committed `crates/nrea-report/src/html.rs:503-510` now renders
  `yes (zero output/archive writes)` for `p.dry_run` (`:505`), with the rollback caveat still
  rendered from `p.rollback` (`:510`). Read-only probe of the existing `nrea 0.8.0` release binary
  (`protect fixtures/generic-release --dry-run --json ... --html ...` in a temp probe directory)
  exited 0: stdout contained `zero output/archive writes; optional external adapters may use OS
  temp files`; the staged `out` and `out-private` directories were not created; the requested JSON
  report had `dry_run=true` and the updated rollback caveat; the requested HTML contained
  `yes (zero output/archive writes)` and the temp-file caveat, and did not contain the old
  `yes (zero writes)` label; `fixtures/generic-release` stayed clean. Probe directory removed.
- **Harden CLI wording fixed:** `crates/nrea-cli/src/main.rs:802` now prints
  `zero output/mapping writes; optional external adapters may use OS temp files`, matching the
  harden report dry-run rollback at `crates/nrea-harden/src/harden.rs:675` and the F10 wording at
  `docs/protection-audit.md:279`. Read-only probe of the existing release binary
  (`harden fixtures/js-protect-demo/release --adapter js-terser --target app.js --tool-dir ... --dry-run --json ...`)
  exited 0: stdout contained `zero output/mapping writes; optional external adapters may use OS
  temp files`; no output or mapping directory was created; JSON `dry_run=true` and rollback
  contained the caveat; the report validated against the committed `schemas/harden.schema.json`;
  the source fixture stayed clean. Probe directory removed.
- **Harden integration test extended:** `crates/nrea-cli/tests/harden.rs:109-116` asserts stdout
  contains both `zero output/mapping writes` and `OS temp files`, and still checks the output
  directory is absent and source `app.js` is unchanged. Existing
  `crates/nrea-cli/tests/harden_security.rs:247-289` also checks the mapping directory is absent,
  source snapshot unchanged, and dry-run report fields (`dry_run`, `manifest_written`,
  `manifest_signed`, `mapping_archive`, `changes`, `targets`, `tool_command`).
- **Docs/gate/task/demo wording aligned:** `docs/SUBMISSION.md:301` now says
  `zero output/archive writes (optional external adapters may use OS temp files); output directory
  is not created`; `docs/protection-audit.md:132` says `Dry-run creates no output/archive
  directories/files (optional external adapters may use OS temp files)` and `:101` carries the
  same caveat; `RELEASE-GATES.md:14` G07 now reads `Dry-run performs zero output/archive writes`
  with the optional-external-adapters temp-file note; `TASKS.md:11` T04 carries the same
  qualification; `scripts/demo.ps1:32` now says `dry-run, zero output/archive writes`.
  `docs/SUBMISSION.md:60` already says `--dry-run no output/archive writes`. No unqualified
  current zero-write claim remains outside historical research/build-log entries and the stale
  committed raw reports reported as R48-2.
- **Round-47 metadata updates verified:** `docs/security-review-round47.md:275-282` post-review
  note matches the cycle-50 changes; `docs/index.md:151` links round 47; `docs/testing.md:298`
  names round 47 as latest; `docs/roadmap.md:69` says forty-seven rounds; `TASKS.md:118-119`
  records T110/T111; `CHANGELOG.md:9-15`, `STATUS.md:152-154`, `docs/NEXUS-LOG.md:63`,
  `docs/nexus-build-log.md:314-318` and `autopilot/journal/core.md:638-644` describe cycle 50.
- **Residual behavior (not a new cycle-50 regression):** protect/harden dry-run still calls
  `scan_directory` before returning and harden still calls `tool_version_for` before its dry-run
  branch, so optional external adapters and dotnet version probing can execute tools or use OS
  temp files; explicit `--json`/`--html` report files are also written during dry-run by design.
  The wording/report caveat documents this; the probe confirmed no staged output/private/mapping
  directories are created.

## Cycle-50 harden schema and validator verification

- **Schema matches runtime report shape:** `schemas/harden.schema.json:7-29` requires the same 21
  fields serialized by `HardenReport` (`crates/nrea-harden/src/harden.rs:37-61`): schema version
  (`const "1.0"` matching `REPORT_SCHEMA_VERSION` at `crates/nrea-core/src/lib.rs:13`), `tool`
  (`ToolInfo` at `crates/nrea-core/src/model.rs:148`), UTC timestamp pattern matching `utc_now`,
  labels, adapter enum (`js-terser`, `js-obfuscator`, `dotnet-obfuscar`, matching `adapter_info`
  at `harden.rs:90-107`), nullable `adapter_version`, `tool_command`, `dry_run`, `targets`,
  `changes` (`HardenChange` fields at `harden.rs:25-35`, including `status` enum
  `rewritten|unchanged|failed`), artifact counters, `before_findings`/`after_findings`
  (`SeverityCounts` at `model.rs:73-80`), manifest flags, nullable `mapping_archive`, `rollback`
  and `notes`.
- **Path patterns align with runtime canonical paths:** the three harden path patterns
  (`schemas/harden.schema.json:85,105,233`) mirror the manifest/assets canonical-path rules and
  the runtime `validate_rel` checks at `crates/nrea-core/src/fsutil.rs:333-391` (no absolute/drive
  prefixes, no backslash/colon/double slash, no `.`/`..`/trailing slash, no trailing dot/space, no
  Windows reserved device names, no C0/C1 control characters). Harden normalizes targets via
  `validate_rel` and replaces backslashes with `/` at `crates/nrea-harden/src/harden.rs:563-572`,
  so emitted target/change paths are forward-slash canonical; `mapping_archive` is either `null`
  or the `<label>/Mapping.txt` label from `harden.rs:518-526`. Independent in-memory probes
  confirmed the committed schema accepts valid paths (`README.txt`, `assets/nested.dat`,
  `unicode-?.txt`, `console.txt`) and rejects traversal, absolute/drive paths, backslashes,
  colons, double slashes, `.`/`..`, trailing slash/dot/space, reserved device names and control
  characters. The schema also accepts `mapping_archive: null` and valid string labels and rejects
  invalid mapping labels.
- **Committed reports validate:** independent in-memory validation of the 14 committed
  `harden-*.json` reports against committed `schemas/harden.schema.json` passed 14/14: one
  `dotnet-obfuscar` report (`benchmarks/raw/dotnet-demo-obfuscated/harden-obfuscar.json`, with
  mapping archive `dotnet-obfuscated-private/Mapping.txt`) and 13 JavaScript adapter reports
  (`harden-terser`/`harden-obfuscator`/`harden-obfuscated`/`harden-strong2`/`harden-default`/
  `harden-strong1..4` under `benchmarks/raw/js-protect-demo/`, `js-protect-demo-large/`,
  `js-hardening-research/` and `regression-benchmarks/`). Executing the committed
  `scripts/validate-schemas.py` source in memory against the unchanged committed schemas/raw tree
  returned `schema validation: checked=126 failed=0` (exit 0), matching the claimed 126/0; the 14
  harden reports account for the delta from the prior 112.
- **Validator wiring:** `scripts/validate-schemas.py:33` loads `harden.schema.json`; `:65-66`
  selects it for `nrea-harden.json` or any filename starting with `harden-`. There are no tracked
  `nrea-harden.json` files in the repository (they live inside generated output directories), so
  the default run exercises only the 14 `harden-*.json` reports; explicit-path validation covers
  `nrea-harden.json`. `scripts/validate-schemas.py:53-54` intentionally skips
  `protect-dryrun.json` (`schema = report_schema if name.startswith("scan-") else None`), leaving
  ProtectReport dry-run files unvalidated (see R48-2).
- **Documentation updated:** `docs/protection-audit.md:223` notes `nrea-harden.json` is validated
  by `schemas/harden.schema.json`; F13 at `:282` is marked fixed cycle 50; `docs/testing.md:240`
  lists harden among schema families; `docs/support-matrix.md:18,60` mention harden report
  validation; `CHANGELOG.md:10-12`, `STATUS.md:152-154`, `TASKS.md:118` T110, `docs/NEXUS-LOG.md:63`
  and `docs/nexus-build-log.md:315-316` record the addition.

## Verified-good controls

- **R47-1 fixed:** HTML dashboard label, harden CLI wording, harden integration assertion and all
  listed docs/gate/task/demo strings now use qualified output/archive or output/mapping wording
  with the optional-external-adapters temp-file caveat; binary probes confirmed both protect and
  harden dry-run output, JSON rollback and HTML dashboard wording, with no staged output/private/
  mapping directories created and source fixtures unchanged. Residuals are R48-2 (stale committed
  raw evidence) and R48-3 (wording regression test breadth).
- **Evidence counts and sums:** committed `docs/evidence/sessions.json` has 150 rows with 150
  unique session ids, all `models` entries `["nexus-fireworks/auto"]`, token sums 42,366,330 input
  and 9,867,443 output, created range 2026-12-16 13:13 UTC to 2026-12-17 07:47 UTC. The last row
  (`sessions.json:1940`; `SESSIONS.md:161`) is "Security review round 47" with 21 assistant
  messages and 170,996 in / 33,513 out. The active 13:32 UTC row (`sessions.json:29`;
  `SESSIONS.md:14`) grew to 2,328 replies / 14,137,972 in / 2,059,984 out; its growth (+22 replies,
  +686,157 in, +17,406 out) plus the new round-47 row (+170,996 in, +33,513 out) accounts for the
  full delta from the 149-session snapshot (+857,153 in / +50,919 out). Independent in-memory
  parsing of committed `docs/evidence/SESSIONS.md` found 150 data rows with the same ids, order,
  models and sums; `:3,6-7` report generation 2026-12-17 07:55 UTC, 150 sessions all on
  `nexus-fireworks/*`, and the same sums.
- **Downstream evidence figures match:** `docs/SUBMISSION.md:19,228-233,254,428-429,486`,
  `docs/SUBMISSION-CHECKLIST.md:45-47,163-164,168-169,186`, `docs/leaderboard.md:255`,
  `docs/NEXUS-LOG.md:63` and `autopilot/journal/core.md:638-644` state 150 sessions / 42,366,330
  in / 9,867,443 out at 07:55 UTC. No stale 149-session / 41,509,177 / 9,816,524 / 07:27 UTC
  references remain outside historical round-46/round-47 documents and the historical cycle-49
  journal line (`autopilot/journal/core.md:636`); older 16:03 UTC notes are explicitly labeled as
  earlier snapshots in SUBMISSION.
- **Commit evidence consistency:** `docs/evidence/COMMITS.md:3` reports "192 of 197 commits carry
  a `Coding-Agent:` trailer" and its table has 192 rows. Independently counting reachable commits
  at the evidence generation point `4c19e31` gives 197 commits with 192 carrying `Coding-Agent:`
  and 192 carrying both required trailers, matching exactly. Snapshot `41dce6a` has 199 reachable
  commits with 194 carrying both trailers; cycle-50 commits `87593e8`, `4c19e31`, `1b9fe06` and
  `41dce6a` all carry both `Coding-Agent:` and `Assisted-by:` trailers. Counts are documented as
  snapshotted at evidence generation time (`docs/leaderboard.md:256`,
  `docs/SUBMISSION.md:237-239`).
- **Link count:** `python scripts/check-docs-links.py` returned `docs link check: files=124
  local_links=451 anchors=23 broken=0` (exit 0) with the concurrent cycle-51 docs edits present
  (those edits add text only, no links or anchors) and before this document was added, matching
  `TASKS.md:41,58`, `docs/NEXUS-LOG.md:63` and `autopilot/journal/core.md:642`. This review
  document contains no Markdown links or anchor references, so it adds no links/anchors (it adds
  one docs file when present).
- **Secret scan and changed-line hygiene:** `python tools/secret_scan.py --all` returned
  `secret scan ok (--all)` (exit 0). `git diff --check ab93136 41dce6a` exited 0;
  `git diff --shortstat ab93136 41dce6a` -> 25 files changed, 626 insertions(+), 44 deletions(-).
  Scanning all 626 added lines found 0 email addresses, 0 personal/user-home paths, 0 key-like
  patterns (AWS/GitHub/Slack/OpenAI-style keys or private-key markers), 0 40+ hex literals,
  0 trailing whitespace and 0 NUL bytes.
- **Source scope and defensive-only posture:** between `ab93136` and `41dce6a`, code/schema/script
  changes are limited to one CLI wording line (`crates/nrea-cli/src/main.rs`), five test assertion
  lines (`crates/nrea-cli/tests/harden.rs`), one HTML label line
  (`crates/nrea-report/src/html.rs`), the new harden JSON schema, three validator lines and one
  demo-script wording line; Cargo manifests/lockfile, `.github`, `integrations`, `tools` and
  `Dockerfile` are unchanged. No concealment, anti-debug/anti-VM, analyzer disruption, hidden
  prompt injection, DRM bypass or kernel component was added; cycle 50 is defensive-only
  schema/validation/wording/tests/docs/evidence.

## Residual risks

- **R48-2 stale raw evidence wording (Low):** five committed `benchmarks/raw/*/protect-dryrun.json`
  reports still say `Dry-run performed zero filesystem writes`, and `protect-dryrun.json` is
  skipped by `scripts/validate-schemas.py:53-54`; G07 cites these files. Regenerate or annotate as
  historical. No runtime impact.
- **R48-3 wording regression test breadth (Low):** HTML dry-run label has no test assertion; harden
  stdout test does not assert JSON rollback; protect `dry_run_writes_nothing` does not assert JSON
  rollback/HTML wording. Add assertions as described in the findings table.
- **Schema contract residuals:** `schemas/harden.schema.json` does not set
  `additionalProperties: false` on the top-level, `tool`, `changes` items or finding-count objects
  (consistent with report/assets/manifest schemas but looser than policy/config/plan/provenance);
  independent probes confirmed an unknown top-level field is accepted. Free-form strings
  (`tool_command`, `adapter_version`, `rollback`, `notes`, `detail`) have no maxLength or path
  sanitization constraint, so schema validation would not catch F5-style path leakage or oversized
  values if runtime sanitization regressed. The path regex is duplicated verbatim in three places
  (`targets`, `changes[].path`, `mapping_archive`), increasing drift risk. `mapping_archive`'s
  `<label>/Mapping.txt` label is derived from the user-supplied mapping directory basename without
  `validate_rel` normalization (`harden.rs:518-526`), so an exotic Unix directory basename
  (control characters, reserved Windows name, trailing dot/space) could emit a report that the new
  schema rejects even though runtime produced it. The inherited U+2028/U+2029 and Windows
  case-insensitive/Unicode-normalization path residuals noted in round 46 remain applicable.
- **Dry-run tool side effects remain (inherited F10):** protect/harden dry-run still calls
  `scan_directory` and harden still calls `tool_version_for` before returning; optional external
  adapters and dotnet version probing can execute tools or create/use OS temp files. Explicit
  `--json`/`--html`/`--sarif` report outputs are written during dry-run by design. The new wording
  and report caveat document temp-file behavior but do not prevent tool execution.
- **Validator coverage residuals:** no tracked `nrea-harden.json` exists, so the
  `name == "nrea-harden.json"` branch at `scripts/validate-schemas.py:65` is only exercised when a
  path is passed explicitly; no dedicated unit test for `validate-schemas.py` exists beyond its
  built-in path self-checks. `nrea-harden.json` inside generated output directories is not
  validated by the default `benchmarks/raw/` scan.
- **Inherited residuals not re-audited in depth:** Cargo fmt/clippy/test/build and full
  `scripts/verify-all.ps1`/`verify-all.sh` were not run per instruction, so the "verify-all 44
  steps: 43 pass, 1 skip" and "clippy/tests clean" claims in `TASKS.md:116`,
  `docs/NEXUS-LOG.md:63` and `autopilot/journal/core.md:643` were not independently reproduced;
  link check 451/23/0, secret scan, evidence counts, commit trailers, schema validation 126/0 and
  diff hygiene were independently reproduced. Live gitleaks/Syft/paid LLM harnesses, Docker/GitHub
  Actions/release workflows, published v0.8.0 macOS x86_64 runtime, and earlier residual lists in
  `docs/security-review-round27.md` through `docs/security-review-round47.md` remain unchanged and
  were not re-audited in depth here.
- **Concurrent cycle-51 working-tree changes:** the uncommitted harden path self-check in
  `scripts/validate-schemas.py` and pending cycle-51 docs/status/task/changelog edits were not
  reviewed or modified; all snapshot findings above apply to committed `41dce6a` blobs only.
- **Non-security cosmetic notes:** `docs/protection-audit.md:282` F13 still cites
  `nrea-protect/src/pipeline.rs:253-280` (the protect `DirCleanup`/`predicted_remaining` lines)
  even though the fixed item concerns `schemas/harden.schema.json` and
  `scripts/validate-schemas.py`; `docs/SUBMISSION-CHECKLIST.md:168-169` attributes the evidence
  commit to `feat/protection-cycle50`/main while `1b9fe06` is on `docs/cycle50-evidence` merged by
  `41dce6a`; `docs/SUBMISSION.md:271` says `no-output-write --dry-run` (less specific than the
  output/archive plus temp-file caveat, though not false); `autopilot/journal/core.md:638` and
  earlier journal lines use `?` where an em dash would be expected; `docs/nexus-build-log.md:29`
  (historical cycle entry) and `docs/research/software-protection-literature.md:170` (research
  recommendation) retain older "zero writes" phrasing outside current product claims.

## Checks and test results

Environment: Windows host, Python 3.12.10, Node v24.14.1, existing release binary
`target/release/nrea.exe` reporting `nrea 0.8.0`; committed-blob inspections used
`git show 41dce6a:<path>`, `git grep`, `git diff` and in-memory Python reads. No repository snapshot
was copied, no cargo commands were run, no full `verify-all` was run, no web tools/paid calls were
used, and no commit/push occurred. One temporary probe directory under the approved temp location
was created and cleaned up.

- Committed-blob inspection of `41dce6a`: `crates/nrea-cli/src/main.rs`,
  `crates/nrea-cli/tests/harden.rs`, `crates/nrea-cli/tests/harden_security.rs`,
  `crates/nrea-cli/tests/integration.rs`, `crates/nrea-harden/src/harden.rs`,
  `crates/nrea-report/src/html.rs`, `crates/nrea-core/src/model.rs`,
  `crates/nrea-core/src/fsutil.rs`, `crates/nrea-core/src/lib.rs`,
  `crates/nrea-protect/src/pipeline.rs`, `schemas/harden.schema.json`,
  `schemas/report.schema.json`, `scripts/validate-schemas.py`, `scripts/demo.ps1`,
  `scripts/check-docs-links.py`, `RELEASE-GATES.md`, `TASKS.md`, `STATUS.md`, `CHANGELOG.md`,
  `docs/SUBMISSION.md`, `docs/SUBMISSION-CHECKLIST.md`, `docs/protection-audit.md`,
  `docs/index.md`, `docs/testing.md`, `docs/roadmap.md`, `docs/support-matrix.md`,
  `docs/NEXUS-LOG.md`, `docs/nexus-build-log.md`, `docs/security-review-round47.md`,
  `autopilot/journal/core.md`, `docs/leaderboard.md`, `docs/evidence/COMMITS.md`,
  `docs/evidence/SESSIONS.md`, `docs/evidence/sessions.json`, and the committed
  `benchmarks/raw/*/protect-dryrun.json` and `harden-*.json` reports.
- `python scripts/check-docs-links.py` -> `docs link check: files=124 local_links=451
  anchors=23 broken=0`, exit 0 (working tree with concurrent cycle-51 docs text edits and before
  this document was added; no links/anchors added by this document).
- `python tools/secret_scan.py --all` -> `secret scan ok (--all)`, exit 0.
- Committed `scripts/validate-schemas.py` executed in memory against unchanged committed
  schemas/raw tree -> `schema validation: checked=126 failed=0`, exit 0.
- Independent in-memory validation of 14 committed `harden-*.json` reports against committed
  `schemas/harden.schema.json` -> 14/14 valid; edge probes -> valid paths accepted, invalid-path
  corpus rejected, `mapping_archive` null/valid/invalid behavior correct, unknown top-level field
  accepted.
- Existing-binary protect dry-run probe with `--json`/`--html` in a temp probe directory -> exit 0,
  new stdout wording, no staged output/private archive dirs, JSON rollback caveat present, HTML
  contains `yes (zero output/archive writes)` and the temp-file caveat and not `yes (zero writes)`,
  source fixture unchanged; probe directory removed.
- Existing-binary harden dry-run probe (`js-terser`, `fixtures/js-protect-demo/release`) with
  `--json` in a temp probe directory -> exit 0, new stdout wording with `OS temp files`, no output
  or mapping dirs, JSON dry-run rollback caveat present, report validates against committed
  `schemas/harden.schema.json`, source fixture unchanged; probe directory removed.
- `git diff --check ab93136 41dce6a` -> exit 0; `git diff --shortstat ab93136 41dce6a` -> 25 files
  changed, 626 insertions(+), 44 deletions(-); 626 added-line hygiene scan -> 0 emails, 0
  personal/user-home paths, 0 key-like patterns, 0 40+ hex literals, 0 trailing whitespace,
  0 NUL bytes.
- Source-scope check: `git diff --quiet ab93136 41dce6a` over `Cargo.toml`, `Cargo.lock`,
  `.github`, `integrations`, `tools`, `Dockerfile` reported no differences; `crates`, `schemas`
  and `scripts` diffs are limited to the files listed in the header.
- Evidence checks: `sessions.json` 150 rows / 150 unique ids, models
  `{('nexus-fireworks/auto',): 150}`, sums 42,366,330 in / 9,867,443 out, last row 2026-12-17
  07:47 UTC; `SESSIONS.md` 150 rows with identical ids/order/models/sums, `:3,6-7,14,161`
  matching; `COMMITS.md:3` 192 of 197 at generation point `4c19e31` (independently counted 197
  commits / 192 trailers / 192 both; 192 table rows); snapshot `41dce6a` 199 commits / 194 both;
  cycle-50 commits carry both required trailers.
- Not run: `cargo fmt/clippy/test/build` (instruction: no cargo against shared target); full
  `scripts/verify-all.ps1`/`verify-all.sh`; JS/.NET/Java/Python SDK suites; Unity/MSVC e2e scripts;
  Docker/GitHub Actions/live release verification; gitleaks live execution; real Syft execution
  (not installed); paid LLM harness; `nrea-harden.json` explicit-path validation against a
  generated output file (existing-binary probe validated a `--json` harden report instead).

## Overall verdict

At merged snapshot `41dce6a`, **R47-1 is remediated and verified for its reported locations**: the
HTML dashboard label now says `yes (zero output/archive writes)` with the rollback caveat, the
harden CLI says `zero output/mapping writes; optional external adapters may use OS temp files`
with an integration assertion, and SUBMISSION/protection-audit/RELEASE-GATES/TASKS/demo wording is
qualified; existing-binary protect/harden dry-run probes confirmed the behavior and no staged
output/private/mapping directories. Cycle-50's `schemas/harden.schema.json` matches the runtime
`HardenReport` contract and validates all 14 committed harden reports; executing the committed
validator source gives `checked=126 failed=0`. Evidence counts (150 sessions / 42,366,330 in /
9,867,443 out at 07:55 UTC), commit trailer counts (192 of 197 at generation point `4c19e31`;
194 of 199 at `41dce6a`), link count 451/23/0, secret scan and changed-line hygiene are consistent,
and no Cargo/workflow/tool/integration changes occurred in cycle 50. Three new Low findings are
reported: R48-1 (harden schema path-pattern self-check missing from committed validator; an
uncommitted cycle-51 working-tree edit appears to address it), R48-2 (five committed raw
`protect-dryrun.json` reports still carry old zero-filesystem-writes wording and are skipped by
the validator), and R48-3 (HTML/JSON dry-run wording regression test breadth). No High or Medium
security finding was identified. Residual limitations are documented above. No commit, push, merge
or source edit was performed by this reviewer; the only file written is
`docs/security-review-round48.md`.

## Post-review remediation (cycle 51 development branch)

- **R48-1 fixed:** `scripts/validate-schemas.py` now runs the canonical-path self-check against
  `harden.schema.json` (targets/changes paths) with the same valid/invalid path corpus; expected
  `checked=126 failed=0`.
- **R48-2 annotated:** `benchmarks/raw/README.md` documents the five pre-cycle-49 historical
  `protect-dryrun.json` snapshots (old wording, retained for historical comparability) and points to
  the current wording assertions; `RELEASE-GATES.md` G07 references that note.
- **R48-3 fixed:** HTML dashboard test asserts `yes (zero output/archive writes)` and rejects the old
  `yes (zero writes)` label; protect and harden dry-run tests assert the JSON `rollback` temp-file
  caveat; protect integration test also asserts HTML wording.
