# Security review round 47 - cycle-49 dry-run wording and evidence refresh

Date: 2026-12-17 (UTC)
Reviewer: independent read-only subagent review of merged snapshot `ab93136` (main, merge
`merge: refresh cycle 49 evidence and submission counts`), branch context
`feat/protection-cycle50`; no commit/push/merge performed
State reviewed: commit `ab93136` (includes cycle-49 merge `b6ecbcc` / `d853f9b`: protect
dry-run CLI wording, integration assertion, docs/SUBMISSION/roadmap/protection-audit updates,
`docs/security-review-round46.md`, R46-1 release-candidate cycle-history fix, and docs
index/testing/roadmap round-46 updates; evidence refresh `fe9be97` with 149 sessions /
41,509,177 in / 9,816,524 out at 07:27 UTC; docs link count 450 local links / 23 anchors /
0 broken). Source changes between `c063f2e` and `ab93136` are limited to
`crates/nrea-cli/src/main.rs` and `crates/nrea-cli/tests/integration.rs`; no schema, script,
tool, integration, Cargo or workflow file changed.
Status: review only; no source/test/evidence/doc edits other than this document. The only file
written by the reviewer is `docs/security-review-round47.md`.

Working-tree note: concurrent cycle-50 working-tree edits (harden report schema plus
`scripts/validate-schemas.py`, later also docs/status/gate edits) appeared while this review was
running; they were not reviewed or modified. All findings, line numbers and quotes below were
verified against committed `ab93136` blobs via `git show`, `git grep` and in-memory Python reads;
no repository snapshot was copied. Repo-script checks ran while the docs tree still matched
`ab93136` (only the concurrent schema script/untracked schema were present). A temporary probe
directory under the approved temp location was created for one dry-run CLI probe and removed
afterward; no temp leftovers remain. No cargo commands, no full `verify-all`, no web tools, no
paid calls and no commit/push were used.

## Scope

1. Cycle-49 protect dry-run CLI wording change in `crates/nrea-cli/src/main.rs` and the
   `dry_run_writes_nothing` integration assertion in `crates/nrea-cli/tests/integration.rs`.
2. Cycle-49 wording updates in `docs/SUBMISSION.md`, `docs/roadmap.md` and
   `docs/protection-audit.md` F10, plus consistency with report/HTML/dashboard wording.
3. Verification of round-46 finding R46-1 remediation and round-46 docs metadata updates in
   `docs/release-candidate.md`, `docs/index.md`, `docs/testing.md`, `docs/roadmap.md`,
   `CHANGELOG.md`, `STATUS.md`, `TASKS.md`, logs and `docs/security-review-round46.md`.
4. Refreshed evidence consistency: `docs/evidence/sessions.json` and
   `docs/evidence/SESSIONS.md` counts, token sums, timestamps, model attribution and downstream
   submission/checklist/leaderboard/journal figures; `docs/evidence/COMMITS.md` snapshot counts;
   link count and changed-line/secret hygiene.
5. Read-only probes: existing release binary dry-run behavior in a temp directory, plus
   `scripts/check-docs-links.py`, `tools/secret_scan.py --all`, `git diff --check` and added-line
   hygiene scanning.

## New findings

| # | Severity | File:line | Issue | Impact / evidence | Fix |
|---|---|---|---|---|---|
| R47-1 | **Low** (documentation/UI wording consistency; no runtime security impact) | `crates/nrea-report/src/html.rs:505`; `docs/SUBMISSION.md:301`; `docs/protection-audit.md:132`; `RELEASE-GATES.md:14`; `TASKS.md:11`; `scripts/demo.ps1:32`; `crates/nrea-cli/src/main.rs:802` vs `docs/protection-audit.md:279` | Cycle-49 dry-run wording remediation is incomplete. The HTML protection dashboard still renders `yes (zero writes)` while also rendering the new rollback caveat; `docs/SUBMISSION.md:301` still says `Dry-run: zero writes; output directory is not created` despite updated lines 60 and 271; `docs/protection-audit.md:132` still says `Dry-run creates no directories/files` despite updated line 101 and F10 at line 279; `RELEASE-GATES.md:14` G07, `TASKS.md:11` T04 and `scripts/demo.ps1:32` still use unqualified zero-write wording. Also, F10 says CLI/report wording notes optional external temp files, but the harden CLI at `crates/nrea-cli/src/main.rs:802` says only `zero output/mapping writes` (the protect CLI at `:719` and both JSON reports at `pipeline.rs:383` and `harden.rs:675` do include the caveat). A read-only probe of the existing `nrea 0.8.0` binary confirmed dry-run with `--json`/`--html` writes those explicitly requested report files, creates no staged output/private archive directories, and emits an HTML dashboard containing both `yes (zero writes)` and the new temp-file caveat. | User-facing HTML report and several current docs/gate/task/demo strings still overstate dry-run no-write behavior and contradict the cycle-49 caveat; no runtime security defect, boundary bypass, data exposure or permission change was found. | Change the HTML label at `crates/nrea-report/src/html.rs:505` to qualified wording (for example `yes (no output/archive writes; optional external adapters may use OS temp files)`), align the stale doc/gate/task/demo strings to say output/archive (and explicitly requested report outputs) rather than all writes, add the temp-file caveat to harden CLI or narrow F10's wording, and extend `dry_run_writes_nothing` or report tests to assert JSON rollback and HTML wording (for example HTML does not contain `zero writes`). |

No new High or Medium security defect was identified. One new Low wording/consistency finding is
reported: R47-1. R46-1 is remediated and verified, and the cycle-49 protect CLI/report caveat itself
is accurate for staged output/archive directories.

## R46-1 remediation verification

### Status: remediated and verified

- `docs/release-candidate.md:80-82` now continues the cycle-history paragraph through cycle 49:
  "cycle 48 records security review round 45 (no new findings); cycle 49 corrects protect dry-run
  CLI wording to zero output/archive writes with the optional external temp-file caveat and adds
  round-46 fixes." This matches the actual cycle-48 docs-only merge (`c063f2e`, round-45 review
  document and docs metadata) and cycle-49 commit (`d853f9b`, CLI wording/test plus round-46
  document and R46-1 cycle-history fix). The stale "history stops at cycle 47" condition reported
  as R46-1 is gone.
- Supporting cycle-49 records are aligned: `CHANGELOG.md:9-14`, `STATUS.md:149-151`,
  `TASKS.md:116-117` (T108 wording task, T109 round-46 review with "R46-1 Low fixed in cycle 49"),
  `docs/NEXUS-LOG.md:62` (commit `d853f9b`), `docs/nexus-build-log.md:314-318`,
  `autopilot/journal/core.md:629-636`, and `docs/security-review-round46.md:227-233`.
- Docs metadata now points at round 46 as the latest review: `docs/index.md:150` links
  `security-review-round46.md`; `docs/testing.md:298` names `docs/security-review-round46.md` as
  the latest round; `docs/roadmap.md:69` records "Forty-six internal security review rounds". No
  stale "latest round 45" reference remains outside historical round-46 document context.
- The added round-46 document itself (`docs/security-review-round46.md`, 233 lines) is present in
  `d853f9b` and its post-review remediation note at `:227-233` matches the committed cycle-49
  changes.

## Cycle-49 protect dry-run wording verification

- `crates/nrea-cli/src/main.rs:717-723` now prints `zero output/archive writes; optional external
  adapters may use OS temp files` for protect dry-run, replacing the old `zero filesystem writes`
  claim. The JSON protect report rollback at `crates/nrea-protect/src/pipeline.rs:382-384` carries
  the matching `zero output/archive filesystem writes (optional external scanner adapters may
  still use OS temp files)` caveat, and dry-run returns at `:356-391` before the output/private
  archive creation path beginning at `:394-460`.
- `crates/nrea-cli/tests/integration.rs:228-264` (`dry_run_writes_nothing`) now asserts stdout
  contains `zero output/archive writes` and does not contain `zero filesystem writes`
  (`:246-250`), while also checking that the staged output directory is absent (`:251`), the
  private archive directory is absent (`:252-255`), the source tree is unchanged (`:256-260`), and
  the JSON report has `dry_run: true` and at least five planned actions (`:261-263`). The test
  itself passes `--json` to a temp path (`:235-244`), so it exercises a dry-run that writes an
  explicitly requested report file; the new wording assertion covers stdout only, not the JSON
  rollback or HTML dashboard text.
- Read-only binary probe: the existing `target/release/nrea.exe` (reported `nrea 0.8.0`, not
  rebuilt by this review) was run against `fixtures/generic-release` with `--dry-run --json` and
  `--html` pointed into a temporary probe directory. Result: exit 0; stdout contained the new
  `zero output/archive writes; optional external adapters may use OS temp files` phrase; the
  staged `out` and `out-private` directories were not created; the requested JSON and HTML report
  files were created; JSON reported `dry_run=true`, `files_copied=0`, `manifest_written=false`
  and the new rollback caveat; HTML contained both `yes (zero writes)` and the temp-file caveat;
  `git status` for `fixtures/generic-release` stayed clean. The probe directory was removed after
  the run.
- Residual behavior (not a new cycle-49 regression): both protect and harden call
  `scan_directory` before their dry-run return (`crates/nrea-protect/src/pipeline.rs:317`;
  `crates/nrea-harden/src/harden.rs:620`), so optional external adapters (for example gitleaks
  temp directory/report, syft, version probes for osv-scanner/trivy/cosign) can still execute or
  create OS temp files during dry-run. Harden also calls `find_adapter_tool` and
  `tool_version_for` before its dry-run branch (`harden.rs:603-604`, `:651-681`), so
  `dotnet-obfuscar --version` still executes during dry-run. The new wording and report caveat
  document temp-file behavior but do not eliminate tool execution side effects. Explicit
  `--json`/`--html`/`--sarif` report files are also written during dry-run by design; the phrase
  "zero output/archive writes" refers to staged output/private archive writes, not requested
  report files.

## Verified-good controls

- **R46-1 fixed:** `docs/release-candidate.md:80-82` includes cycles 48-49 with accurate
  summaries; docs index/testing/roadmap point at round 46; changelog/status/tasks/logs/round-46
  post-review note agree.
- **Evidence counts and sums:** committed `docs/evidence/sessions.json` has 149 rows with 149
  unique session ids, all models `nexus-fireworks/auto`, token sums 41,509,177 input and
  9,816,524 output, first row 2026-12-16 13:13 UTC and last row 2026-12-17 07:20 UTC
  ("Security review round 46", 15 assistant messages, 111,653 in / 24,718 out;
  `:1926-1938`). Independent in-memory parsing of `docs/evidence/SESSIONS.md` found 149 table
  rows with matching unique ids and identical sums; `:3-7` reports generation 2026-12-17 07:27
  UTC, 149 sessions all on `nexus-fireworks/*`, and the same sums; `:160` matches the round-46
  JSON row. The earlier 13:32 UTC session row grew by 16 replies / 47,078 in / 10,149 out
  (`sessions.json:29-39`; `SESSIONS.md:14`), and the new round-46 row adds 111,653 in / 24,718
  out; together these account for the full delta from the 148-session snapshot (+158,731 in /
  +34,867 out), consistent with a still-active session plus the new review session.
- **Downstream evidence figures match:** `docs/SUBMISSION.md:19,228-233,428-429,486`,
  `docs/SUBMISSION-CHECKLIST.md:45-47,163-164,168-169,186`, `docs/leaderboard.md:255` and
  `autopilot/journal/core.md:629-636` all state 149 sessions / 41,509,177 in / 9,816,524 out at
  07:27 UTC. Older 148-session / 07:15 UTC figures appear only in historical round-46 review text
  and the historical cycle-48 journal entry (`autopilot/journal/core.md:624-627`).
- **Commit evidence consistency:** `docs/evidence/COMMITS.md:3` reports "188 of 193 commits carry
  a `Coding-Agent:` trailer" and its table has 188 rows. Independently counting reachable commits
  at generation point `b6ecbcc` gives 193 commits with 188 carrying `Coding-Agent:` and 188
  carrying both required trailers, matching exactly. Snapshot `ab93136` has 195 reachable commits
  with 190 carrying both trailers; cycle-49 commits `d853f9b`, `b6ecbcc`, `fe9be97` and `ab93136`
  all carry both `Coding-Agent:` and `Assisted-by:` trailers. Counts are documented as snapshotted
  at evidence generation time (`docs/leaderboard.md:256`, `docs/SUBMISSION.md:237-239`).
- **Link count:** `python scripts/check-docs-links.py` on the docs tree matching `ab93136`
  (before this document was added) returned `docs link check: files=123 local_links=450
  anchors=23 broken=0` (exit 0), matching `TASKS.md:41,58`, `docs/NEXUS-LOG.md:62` and
  `autopilot/journal/core.md:634`. This review document contains no Markdown links or anchor
  references, so it adds none.
- **Secret scan and changed-line hygiene:** `python tools/secret_scan.py --all` returned
  `secret scan ok (--all)` (exit 0). `git diff --check c063f2e ab93136` exited 0;
  `git diff --shortstat c063f2e ab93136` -> 20 files changed, 324 insertions(+), 37 deletions(-).
  Scanning all 324 added lines found 0 email addresses, 0 personal/user-home paths, 0 key-like
  patterns (AWS/GitHub/Slack/Google/OpenAI-style keys or private-key markers), 0 40+ hex
  literals, 0 trailing whitespace and 0 NUL bytes.
- **Source scope:** between `c063f2e` and `ab93136`, only
  `crates/nrea-cli/src/main.rs` (one CLI wording line) and
  `crates/nrea-cli/tests/integration.rs` (five-line integration assertion) changed among `crates`,
  `schemas`, `scripts`, `tools`, `integrations`, `Dockerfile`, Cargo manifests/lockfile and
  `.github`. The cycle-49 work is defensive-only wording/test/docs/evidence; no concealment,
  anti-debug/anti-VM, analyzer disruption or hidden prompt injection was added.
- **Schema baseline:** at `ab93136`, `schemas/` and `scripts/` are unchanged from `c063f2e`, so
  round-46's `schema validation: checked=112 failed=0` result applies by unchanged-blob argument.
  A fresh working-tree run returned `schema validation: checked=126 failed=0` because the
  concurrent cycle-50 harden schema and `validate-schemas.py` edits were present; that 126/0 result
  is not an `ab93136` snapshot check and was not attributed to cycle 49.

## Residual risks

- **R47-1 stale zero-write wording (Low):** `crates/nrea-report/src/html.rs:505` still renders
  `yes (zero writes)` alongside the caveat; `docs/SUBMISSION.md:301`,
  `docs/protection-audit.md:132`, `RELEASE-GATES.md:14`, `TASKS.md:11` and
  `scripts/demo.ps1:32` still use unqualified zero-write wording; harden CLI at
  `crates/nrea-cli/src/main.rs:802` omits the temp-file caveat referenced by F10 at
  `docs/protection-audit.md:279`. Documentation/UI-only, no runtime impact.
- **Dry-run tool side effects remain (inherited N7/F10):** protect/harden dry-run still calls
  `scan_directory` and harden still calls `tool_version_for` before returning; optional external
  adapters and dotnet version probing can execute tools or create/use OS temp files. The new
  wording/report caveat documents temp files but does not prevent tool execution, and the
  explicit `--json`/`--html`/`--sarif` report outputs are written during dry-run.
- **Test-breadth residuals:** `dry_run_writes_nothing` asserts the new stdout wording and absence
  of staged output/private archive/source mutation, but not the JSON rollback caveat, HTML
  dashboard label, harden wording, external adapter temp behavior, or explicit report outputs.
  Cargo fmt/clippy/test/build and full `scripts/verify-all.ps1`/`verify-all.sh` were not run per
  instruction, so the "clippy/tests clean" note in `TASKS.md:116` and the "verify-all 44 steps:
  43 pass, 1 skip" claims in `docs/NEXUS-LOG.md:62` and `autopilot/journal/core.md:635` were not
  independently reproduced; link check 450/23/0, secret scan, evidence counts and diff hygiene
  were independently reproduced.
- **Inherited round-46 residuals (unchanged and not re-audited in depth):** Syft `specVersion` is
  syntax-validated rather than checked against a CycloneDX allowlist; the 20,000 component cap
  and reported count cover only top-level `components`; SBOM stdout over 4 MiB is truncated and
  reported `unknown`; `syft_output_result` discards parse error detail; live Syft is not installed
  on this host, so real Syft compatibility remains NOT MEASURED. Report schema
  `external_sbom.tool`/`spec_version` still have no `maxLength`/pattern and `component_count` has
  no maximum in `schemas/report.schema.json`; runtime emits bounded values and HTML escapes them.
  Schema path patterns still have the U+2028/U+2029 cross-validator portability residual and
  Windows case-insensitive/Unicode-normalization alias residual; published v0.8.0 macOS x86_64
  runtime was not inspected offline; live gitleaks/paid LLM harnesses were not run; release
  workflow/actionlint were not rerun. Earlier residual lists in
  `docs/security-review-round27.md` through `docs/security-review-round46.md` remain applicable
  and were not re-audited in depth here.
- **Concurrent cycle-50 working-tree changes:** the harden report JSON schema addition and
  `scripts/validate-schemas.py` changes (and later doc/status/gate edits) were not reviewed or
  modified; all snapshot findings above apply to committed `ab93136` blobs only.
- **Non-security cosmetic notes:** `autopilot/journal/core.md:624,629` uses `?` where an em dash
  would be expected; `docs/SUBMISSION-CHECKLIST.md:169` attributes the evidence commit to
  `feat/protection-cycle49`/main, while the evidence commit `fe9be97` is on
  `docs/cycle49-evidence` and merged into main (minor branch-name imprecision, no security
  impact).

## Checks and test results

Environment: Windows host, Python 3.12.10, existing repo scripts and existing release binary;
committed-blob inspections used `git show ab93136:<path>`, `git grep`, `git diff` and in-memory
Python reads. No repository snapshot was copied, no cargo commands were run, no full `verify-all`
was run, no web tools/paid calls were used, and no commit/push occurred. One temporary probe
directory under the approved temp location was created and cleaned up.

- Committed-blob inspection of `ab93136`: `crates/nrea-cli/src/main.rs`,
  `crates/nrea-cli/tests/integration.rs`, `crates/nrea-protect/src/pipeline.rs`,
  `crates/nrea-harden/src/harden.rs`, `crates/nrea-scan/src/external.rs`,
  `crates/nrea-scan/src/scan.rs`, `crates/nrea-report/src/html.rs`,
  `docs/release-candidate.md`, `docs/index.md`, `docs/testing.md`, `docs/roadmap.md`,
  `docs/NEXUS-LOG.md`, `docs/nexus-build-log.md`, `CHANGELOG.md`, `STATUS.md`, `TASKS.md`,
  `RELEASE-GATES.md`, `scripts/demo.ps1`, `docs/SUBMISSION.md`,
  `docs/SUBMISSION-CHECKLIST.md`, `docs/leaderboard.md`, `docs/protection-audit.md`,
  `docs/security-review-round46.md`, `autopilot/journal/core.md`,
  `docs/evidence/COMMITS.md`, `docs/evidence/SESSIONS.md`,
  `docs/evidence/sessions.json`.
- `python scripts/check-docs-links.py` -> `docs link check: files=123 local_links=450
  anchors=23 broken=0`, exit 0 (docs tree matching `ab93136` before this document was added).
- `python tools/secret_scan.py --all` -> `secret scan ok (--all)`, exit 0.
- `python scripts/validate-schemas.py` -> `schema validation: checked=126 failed=0`, exit 0 on
  the working tree with concurrent cycle-50 harden schema/script changes; not an `ab93136`
  snapshot result (see schema baseline note above).
- `git diff --check c063f2e ab93136` -> exit 0; `git diff --shortstat c063f2e ab93136` -> 20
  files changed, 324 insertions(+), 37 deletions(-); 324 added-line hygiene scan -> 0 emails,
  0 personal/user-home paths, 0 key-like patterns, 0 40+ hex literals, 0 trailing whitespace,
  0 NUL bytes.
- Source-scope check: `git diff --quiet c063f2e ab93136` over `schemas`, `scripts`, `tools`,
  `integrations`, `Dockerfile`, `Cargo.toml`, `Cargo.lock`, `.github` reported no differences;
  `crates` diff is limited to `crates/nrea-cli/src/main.rs` and
  `crates/nrea-cli/tests/integration.rs`.
- Evidence checks: `sessions.json` 149 rows / 149 unique ids, models
  `{'nexus-fireworks/auto'}`, sums 41,509,177 in / 9,816,524 out, last row 2026-12-17 07:20 UTC;
  `SESSIONS.md` 149 rows with identical ids and sums, `:3-7,160` matching; `COMMITS.md:3` 188 of
  193 at generation point `b6ecbcc` (independently counted 193 commits / 188 trailers / 188 both;
  188 table rows); snapshot `ab93136` 195 commits / 190 trailers; cycle-49 commits carry both
  required trailers.
- Existing-binary probe: `target/release/nrea.exe` (`nrea 0.8.0`) protect dry-run with
  `--json`/`--html` in a temp probe directory -> exit 0, new stdout wording, no staged output or
  private archive dir, JSON rollback caveat present, HTML contains both `yes (zero writes)` and
  the caveat, source fixture unchanged; probe directory removed.
- Not run: `cargo fmt/clippy/test/build` (instruction: no cargo against shared target); full
  `scripts/verify-all.ps1`/`verify-all.sh`; JS/.NET/Java/Python SDK suites; Unity/MSVC e2e
  scripts; Docker/GitHub Actions/live release verification; gitleaks live execution; real Syft
  execution (not installed); paid LLM harness; schema validation against exact `ab93136` blobs
  (blocked by concurrent cycle-50 working-tree schema/script changes).

## Overall verdict

At merged snapshot `ab93136`, **R46-1 is remediated and verified**: the release-candidate cycle
history now includes cycles 48-49, docs index/testing/roadmap point at round 46, and cycle-49
logs/changelog/status/task/round-46 notes are consistent. The cycle-49 protect dry-run CLI wording
and integration assertion correctly replace the old "zero filesystem writes" claim with "zero
output/archive writes; optional external adapters may use OS temp files", matching the protect
JSON report rollback caveat. Evidence counts (149 sessions / 41,509,177 in / 9,816,524 out at
07:27 UTC), commit trailer counts (188 of 193 at generation point `b6ecbcc`; 190 of 195 at
`ab93136`), link count 450/23/0, secret scan and changed-line hygiene are consistent, and no
schema/script/tool/workflow changes occurred in cycle 49. One new Low finding is reported:
R47-1 (incomplete wording remediation: HTML dashboard and several docs/gate/task/demo strings
still say zero writes / no directories/files, and harden CLI omits the temp-file caveat claimed
by F10). No High or Medium security finding was identified. Residual limitations are documented
above. No commit, push, merge or source edit was performed by this reviewer; the only file
written is `docs/security-review-round47.md`.

## Post-review remediation (cycle 50 development branch)

- **R47-1 fixed:** HTML dashboard dry-run label now says `yes (zero output/archive writes)`;
  harden CLI adds `optional external adapters may use OS temp files` and its integration test
  asserts the wording; SUBMISSION, protection-audit, RELEASE-GATES G07, TASKS T04 and demo script
  wording updated. Protect CLI/report wording already matched.
- **Cycle 50 addition:** `schemas/harden.schema.json` validates committed `harden-*.json` reports
  via `validate-schemas.py` (`checked=126 failed=0`); docs/F13 updated.
