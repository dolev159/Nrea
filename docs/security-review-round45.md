# Security review round 45 - cycle-47 additions and R44 remediation

Date: 2026-12-17 (UTC)
Reviewer: independent read-only subagent review of merged snapshot `ec34573` (main, merge
`merge: refresh cycle 47 evidence and submission counts`), branch context
`feat/protection-cycle48`; no commit/push/merge performed
State reviewed: commit `ec34573` (includes cycle-47 merge `2859c77` / `790587d`:
`syft_output_result` helper and unit test in `crates/nrea-scan/src/external.rs`, R44-1
release-candidate cycle-history remediation, round-44 docs index/testing/roadmap updates, and
refreshed evidence 147 sessions / 41,200,675 in / 9,755,631 out at 07:11 UTC; docs link count
448 local links / 23 anchors / 0 broken)
Status: review only; no source/test/evidence/doc edits other than this document. The only file
written by the reviewer is `docs/security-review-round45.md`.

Working-tree note: the working tree matched committed `ec34573` for the duration of this review
(no concurrent cycle-48 edits were present when checks ran). All findings, line numbers and
quotes below were verified against committed `ec34573` blobs via `git show`/`git grep` and
in-memory Python reads; no repository snapshot was copied. No temporary probe files were created
and no cargo commands, no full `verify-all`, no web tools, no paid calls and no commit/push were
used.

## Scope

1. Cycle-47 `syft_output_result` helper and its `run_syft` call site in
   `crates/nrea-scan/src/external.rs`: behavior preservation, valid-output mapping to
   `supported` + `ExternalSbomSummary`, invalid-output mapping to `unknown` + no summary, and the
   new unit test.
2. Cycle-47 remediation of round-44 finding R44-1: release-candidate cycle history includes
   cycles 46-47; docs index/testing/roadmap round-44 updates; round-44 document post-review
   remediation section.
3. Refreshed evidence consistency: `docs/evidence/sessions.json` and `docs/evidence/SESSIONS.md`
   counts, token sums, timestamps, model attribution and downstream submission/leaderboard/journal
   figures; `docs/evidence/COMMITS.md` snapshot counts; docs link count and changed-file/secret
   hygiene.
4. Read-only checks against committed `ec34573` blobs: `scripts/check-docs-links.py`,
   `scripts/validate-schemas.py`, `tools/secret_scan.py --all`, `git diff --check` and added-line
   hygiene scanning. The existing release binary was not needed for this cycle's scope and was
   not run.

## New findings

| # | Severity | File:line | Issue | Impact / evidence | Fix |
|---|---|---|---|---|---|
| - | None | - | No new High, Medium or Low security findings identified in the reviewed cycle-47 additions or R44-1 remediation. | R44-1 is remediated and verified below; the `syft_output_result` refactor is behavior-preserving and the new unit test covers valid and invalid mappings. | - |

R44-1 is remediated and verified. No High, Medium or Low new security defect was identified.
Residual risks inherited from earlier rounds are listed below.

## R44-1 remediation verification (release-candidate cycle history)

### Status: remediated and verified

- `docs/release-candidate.md:74-80` now extends the cycle-history paragraph through cycle 47.
  Lines 77-80 state: "cycle 46 hardens reserved-name schema paths with spaces before extensions,
  expands the validate-schemas self-check, aligns `external_sbom` summary docs and adds round-43
  fixes; cycle 47 adds a Syft output-to-summary unit test and round-44 fixes." This matches the
  actual cycle-46 commit `45c63c1` (schema reserved-name space hardening, expanded
  `scripts/validate-schemas.py` self-check, `external_sbom` docs alignment, round-43 fixes) and
  cycle-47 commit `790587d` (helper refactor/test, R44-1 cycle-history fix, docs index round 44).
  The stale "stops at cycle 45" condition reported in round 44 is gone.
- Supporting cycle records are aligned: `CHANGELOG.md:9-14` records cycle 47 and R44-1
  remediation; `STATUS.md:145-146` records the cycle-47 development branch entry;
  `TASKS.md:113-114` adds T105 (`syft_output_result` unit test) and T106 (round-44 review,
  "R44-1 Low fixed in cycle 47"); `docs/NEXUS-LOG.md:60` records the cycle-47 task row with
  commit `790587d`; `docs/nexus-build-log.md:314-318` records the cycle-47 branch entry; and
  `docs/security-review-round44.md:303-310` records the post-review remediation accurately
  (R44-1 fixed; cycle-47 helper and unit-test addition).
- Docs metadata now points at round 44 as the latest review: `docs/index.md:148` links
  `security-review-round44.md`; `docs/testing.md:298` names
  `docs/security-review-round44.md` as the latest round; `docs/roadmap.md:69` records
  "Forty-four internal security review rounds". No stale "latest round 43" reference remains in
  the committed tree; older 43-round and 146-session/07:01 UTC figures appear only in historical
  round-44, cycle-46 log or round-44 document context.
- The added round-44 document itself (`docs/security-review-round44.md`, 310 lines) is
  consistent with the reviewed snapshot; its cycle-47 remediation notes at `:303-310` match the
  implementation and docs changes described above.

## Cycle-47 `syft_output_result` helper verification

### Status: behavior-preserving refactor; new unit test covers the requested mapping

- `crates/nrea-scan/src/external.rs:419-452` defines `syft_output_result(stdout: &str, version:
  &str) -> (CapabilityStatus, Option<ExternalSbomSummary>)`. It computes `bytes = stdout.len()`
  (`:423`) and matches `parse_syft_sbom(stdout)` (`:424`). The `Ok(sbom)` branch (`:425-440`)
  returns a capability with id `external-syft` (via `capability`, `:94-101`), status `supported`,
  bounded detail containing byte count, component count and spec version with the explicit
  "SBOM is not embedded in the scan report." statement (`:426-433`), and `Some(ExternalSbomSummary
  { tool: "syft", spec_version, component_count })` (`:434-439`). The `Err(_)` branch (`:441-450`)
  returns status `unknown`, detail containing "result is UNKNOWN, not clean." (`:446`), and `None`
  (`:449`).
- `run_syft` (`crates/nrea-scan/src/external.rs:454-493`) calls the helper only in the
  `Ok((0, stdout, _))` branch at `:464`. Comparing committed `85256b2` and `ec34573` blobs shows
  the old inline `Ok((0, stdout, _))` body was moved verbatim into the helper (same `bytes`
  calculation, same format strings, same summary fields); no logic was changed. Non-zero exit
  (`:465-474`), timeout/spawn/abnormal-exit errors (`:475-491`) and missing tool (`:455-457`)
  still return `unknown` + `None`. `external.rs` is the only source file changed between
  `85256b2` and `ec34573` (`git diff --numstat` shows 61 insertions / 31 deletions in
  `crates/nrea-scan/src/external.rs`; the remaining 17 changed files are docs/evidence).
- Existing Syft validation controls remain intact: `parse_syft_sbom` (`:380-417`) parses with
  duplicate-key-rejecting `parse_unique_json` (`:382`), requires a JSON object root (`:383-385`),
  requires `bomFormat == "CycloneDX"` (`:386-392`), validates dotted numeric `specVersion` via
  `is_valid_spec_version` (`:365-378`, `:393-397`), requires `components` to be an array of JSON
  objects when present (`:398-404`, `:410-412`), and caps the top-level components array at
  `MAX_SYFT_COMPONENTS = 20_000` (`:27`, `:405-409`). Only the component count and spec version
  are retained; the SBOM body is never embedded.
- Bounding controls remain intact: `run_with_timeout` captures at most `MAX_CAPTURE_BYTES = 4 *
  1024 * 1024` bytes per child stream (`crates/nrea-scan/src/tools.rs:13`, `:79-88`) and kills
  timed-out children (`:143-153`); Syft timeout is 60 seconds (`crates/nrea-scan/src/external.rs:
  22-24`). `version` comes from `version_suffix` (`:192-205`), which uses `sanitize_version`
  (`:142-159`: control characters stripped, max 80 chars, path-like/`..` values rejected), so
  the version interpolated into capability details is bounded and sanitized. The root argument
  is canonicalized before building args (`:459-462`), preventing a relative path starting with
  `-` from being parsed as a Syft flag.
- The new unit test `syft_output_maps_to_capability_and_summary_only_when_valid`
  (`crates/nrea-scan/src/external.rs:923-946`) asserts: valid CycloneDX JSON with two component
  objects and version `" 1.0.0"` yields status `supported`, detail containing `2 component(s)`
  and `spec 1.5`, and `Some` summary with `tool == "syft"`, `spec_version == "1.5"`,
  `component_count == 2` (`:925-935`); invalid `specVersion: "..."` yields status `unknown`,
  detail containing `UNKNOWN, not clean`, and `None` (`:937-941`); `"not json"` yields status
  `unknown` and `None` (`:943-945`). The pre-existing disabled-adapter test at `:948-958` still
  asserts `outcome.sbom.is_none()` and skipped/not-clean capabilities when adapters are disabled.
- Test-breadth note (not a finding): the new test does not assert the capability id
  `external-syft`, the version suffix in detail, the byte count in detail, or the non-zero/timeout
  paths; those paths were verified by committed-blob inspection above and existing tests, and
  the test still directly covers the required valid => supported + summary and invalid => unknown
  + none contract.

## Verified-good controls

- **R44-1 fixed and docs metadata aligned:** `docs/release-candidate.md:74-80` includes cycles
  46-47 with accurate summaries; `docs/index.md:148`, `docs/testing.md:298` and
  `docs/roadmap.md:69` reflect round 44; `docs/NEXUS-LOG.md:60`,
  `docs/nexus-build-log.md:314-318`, `CHANGELOG.md:9-14`, `STATUS.md:145-146`,
  `TASKS.md:113-114` and `docs/security-review-round44.md:303-310` record cycle 47 / round 44
  consistently.
- **Evidence counts and sums:** committed `docs/evidence/sessions.json` has 147 rows with 147
  unique session ids, all models `nexus-fireworks/auto`, token sums 41,200,675 input and
  9,755,631 output, first row 2026-12-16 13:13 UTC, last row 2026-12-17 07:04 UTC ("Security
  review round 44", 18 assistant messages, 154,211 in / 42,305 out). `docs/evidence/SESSIONS.md:
  3-7` reports generation 2026-12-17 07:11 UTC, 147 sessions all on `nexus-fireworks/*`, the
  same sums, and `:158` lists the 07:04 round-44 row matching the JSON. These figures match
  `docs/SUBMISSION.md:19,228-238,428-429,486`, `docs/SUBMISSION-CHECKLIST.md:44-48,163-168,
  186`, `docs/leaderboard.md:255` and `autopilot/journal/core.md:616-622`. Older 146-session /
  41,031,822 in / 9,705,107 out / 07:01 UTC figures remain only in historical round-44 and
  cycle-46 text.
- **Commit evidence consistency:** `docs/evidence/COMMITS.md:3` reports "180 of 185 commits
  carry a `Coding-Agent:` trailer" and its table has 180 rows. Independently counting reachable
  commits at generation point `2859c77` (185 commits) gives 180 commits with a `Coding-Agent:`
  trailer, matching exactly. Snapshot `ec34573` has 187 reachable commits with 182 carrying the
  trailer; the two later evidence/merge commits `0b4aa2f` and `ec34573` also carry both
  `Coding-Agent:` and `Assisted-by:` trailers, and cycle-47 commits `790587d` and `2859c77` carry
  both trailers. The docs state counts are snapshotted at generation time
  (`docs/leaderboard.md:256`, `docs/SUBMISSION.md:237-239`).
- **Link count:** `python scripts/check-docs-links.py` on the clean working tree at `ec34573`
  returned `docs link check: files=121 local_links=448 anchors=23 broken=0` (exit 0), matching
  `TASKS.md:41,58` and `docs/NEXUS-LOG.md:60`. This review document contains no Markdown links or
  anchor references, so after it is written the count remains 448 local links / 23 anchors /
  0 broken (file count increases by one).
- **Schema and secret checks:** `python scripts/validate-schemas.py` returned `schema
  validation: checked=112 failed=0` (exit 0); `python tools/secret_scan.py --all` returned
  `secret scan ok (--all)` (exit 0) on the clean tree at `ec34573`.
- **Changed-file and secret hygiene:** `git diff --shortstat 85256b2 ec34573` -> 18 files
  changed, 450 insertions(+), 62 deletions(-); `git diff --check 85256b2 ec34573` exited 0.
  Scanning all 450 added lines found 0 email addresses, 0 personal/user-home paths, 0 key-like
  patterns (AWS/GitHub/Slack/Google/OpenAI-style keys or private-key markers) and 0 40+ hex
  literals. The only added session row contains the title "Security review round 44" and token
  counts, no personal data.
- **No unrelated source changes:** cycle-47 diff touches only `crates/nrea-scan/src/external.rs`
  in source code; schema, report, model and HTML rendering files are unchanged from the
  round-44-verified snapshot, so the previously verified optional `external_sbom` field,
  strict Syft validation and escaped HTML rendering controls remain applicable.

## Residual risks

- **Inherited Syft validation residuals:** `specVersion` is syntax-validated (2-3 dotted numeric
  components of 1-3 digits, length <= 16) rather than checked against a CycloneDX allowlist; the
  20,000 component cap and reported count cover only the top-level `components` array, while
  nested `components` and other CycloneDX sections are parsed (bounded by the 4 MiB stdout
  capture) but not counted/capped; SBOM stdout over 4 MiB is truncated before parsing and
  reported `unknown` even if valid; `syft_output_result` discards the parse error detail with
  `Err(_)` (same as the previous inline code); live Syft is not installed on this host, so real
  Syft flag/output compatibility remains NOT MEASURED (fake-wrapper probes were performed in
  round 43 and not repeated here).
- **Test-breadth residuals:** the new unit test exercises the helper directly, not a live
  `run_syft` process; it asserts the core valid/invalid mapping but not capability id, version
  interpolation, byte count, or non-zero/timeout/spawn paths. Cargo fmt/clippy/test/build and
  full `scripts/verify-all.ps1`/`verify-all.sh` were not run per instruction, so the
  "clippy/tests clean" note in `TASKS.md:113` and the "verify-all 44 steps: 43 pass, 1 skip"
  claim in `docs/NEXUS-LOG.md:60` and `autopilot/journal/core.md:621` were not independently
  reproduced; schema 112/0, link 448/23/0 and secret scan clean were independently reproduced.
- **Report schema structural looseness (unchanged):** `external_sbom.tool`/`spec_version` have no
  `maxLength`/pattern and `component_count` has no maximum in `schemas/report.schema.json`, so
  schema-only validation accepts hostile/unbounded values; runtime emits bounded values and HTML
  escapes them. Summary wording still describes `external_sbom` as optional and invalid =>
  UNKNOWN without repeating "omitted when absent/invalid" as `docs/external-tools.md` does; no
  contradiction found.
- **Schema cross-validator and filesystem residuals (unchanged):** the schema path pattern uses
  `.` and `$`, so JS-based validators reject canonical paths containing U+2028/U+2029 while
  Python accepts them (over-rejection portability residual, not a bypass); Windows
  case-insensitive or Unicode-normalization filesystem aliases are not collapsed by
  `normalize_rel` (manifests fail as missing/unexpected rather than false-clean).
- **Offline/previous residuals:** published v0.8.0 macOS Mach-O architecture was not inspected
  offline, the release workflow was not rerun on a new tag, actionlint was not rerun, live
  gitleaks and paid LLM harnesses were not run, and earlier residual lists in
  `docs/security-review-round27.md` through `docs/security-review-round44.md` remain applicable
  and were not re-audited in depth here.
- **Non-security cosmetic note:** `autopilot/journal/core.md:616` uses `?` in the cycle-47
  heading where an em dash would be expected; the cycle-46 heading at `:606` has the same
  pre-existing encoding artifact. No security or evidence-integrity impact.

## Checks and test results

Environment: Windows host, Python 3.12.10, existing repo scripts; committed-blob inspections used
`git show ec34573:<path>`, `git grep`, `git diff` and in-memory Python reads. No temporary files
or directories were created, so there were no temp leftovers to clean. No cargo commands were
run, no temp repository copy was made, no full `verify-all` was run, no web tools/paid calls were
used, and no commit/push occurred.

- Committed-blob inspection of `ec34573`: `crates/nrea-scan/src/external.rs`,
  `crates/nrea-scan/src/tools.rs`, `docs/release-candidate.md`, `docs/index.md`,
  `docs/testing.md`, `docs/roadmap.md`, `docs/security-review-round44.md`,
  `docs/NEXUS-LOG.md`, `docs/nexus-build-log.md`, `CHANGELOG.md`, `STATUS.md`, `TASKS.md`,
  `docs/SUBMISSION.md`, `docs/SUBMISSION-CHECKLIST.md`, `docs/leaderboard.md`,
  `autopilot/journal/core.md`, `docs/evidence/COMMITS.md`, `docs/evidence/SESSIONS.md`,
  `docs/evidence/sessions.json`.
- `python scripts/check-docs-links.py` -> `docs link check: files=121 local_links=448
  anchors=23 broken=0`, exit 0 (clean tree at `ec34573`; before this document was added).
- `python scripts/validate-schemas.py` -> `schema validation: checked=112 failed=0`, exit 0.
- `python tools/secret_scan.py --all` -> `secret scan ok (--all)`, exit 0.
- `git diff --check 85256b2 ec34573` -> exit 0; `git diff --shortstat 85256b2 ec34573` -> 18
  files changed, 450 insertions(+), 62 deletions(-); 450 added-line hygiene scan -> 0 emails,
  0 personal paths, 0 key-like patterns, 0 40+ hex literals.
- Evidence checks: `sessions.json` 147 rows / 147 unique ids, models
  `{'nexus-fireworks/auto'}`, sums 41,200,675 in / 9,755,631 out, last row 2026-12-17 07:04
  UTC; `SESSIONS.md:3-7,158` matches; `COMMITS.md:3` 180 of 185 at generation point `2859c77`
  (independently counted 185 commits / 180 trailers; 180 table rows); snapshot `ec34573` 187
  commits / 182 trailers; cycle-47 commits carry both required trailers.
- Not run: `cargo fmt/clippy/test/build` (instruction: no cargo against shared target); full
  `scripts/verify-all.ps1`/`scripts/verify-all.sh`; JS/.NET/Java/Python SDK suites; Unity/MSVC
  e2e scripts; Docker/GitHub Actions/live release verification; gitleaks live execution; real
  Syft execution (not installed); paid LLM harness; release-binary probes (not needed for this
  cycle's docs/helper scope).

## Overall verdict

At merged snapshot `ec34573`, **R44-1 is remediated and verified**: the release-candidate cycle
history now includes cycles 46-47 with accurate summaries, the docs index/testing/roadmap point
at round 44, and cycle-47 log/changelog/status/task entries are consistent. The cycle-47
`syft_output_result` extraction is behavior-preserving: valid CycloneDX output maps to
`supported` plus a bounded `ExternalSbomSummary` (SBOM not embedded), invalid output maps to
`unknown` plus no summary, and the new unit test asserts both mappings. No new High, Medium or
Low security finding was identified. Evidence counts (147 sessions / 41,200,675 in / 9,755,631
out at 07:11 UTC), commit trailer counts (180 of 185 at generation point), link count
448/23/0, schema validation (112/0) and secret scan are consistent. Residual limitations are
documented above. No commit, push, merge or source edit was performed by this reviewer; the only
file written is `docs/security-review-round45.md`.
