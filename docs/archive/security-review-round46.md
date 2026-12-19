# Security review round 46 - cycle-48 docs integration and evidence refresh

Date: 2026-12-17 (UTC)
Reviewer: independent read-only subagent review of merged snapshot `c063f2e` (main, merge
`merge: refresh cycle 48 evidence and submission counts`), branch context
`feat/protection-cycle49`; no commit/push/merge performed
State reviewed: commit `c063f2e` (includes cycle-48 merge `d579861` / `39594ad`:
`docs/security-review-round45.md`, docs index/testing/roadmap/log updates, and evidence refresh
`19aba4d` with 148 sessions / 41,350,446 in / 9,781,657 out at 07:15 UTC; docs link count
449 local links / 23 anchors / 0 broken). No source, schema, script or workflow file changed
between `ec34573` and `c063f2e`.
Status: review only; no source/test/evidence/doc edits other than this document. The only file
written by the reviewer is `docs/security-review-round46.md`.

Working-tree note: the working tree matched committed `c063f2e` when the repo-script checks ran.
Concurrent cycle-49 working-tree edits appeared later during this review; they were not reviewed
or modified. All findings, line numbers and quotes below were verified against committed
`c063f2e` blobs via `git show`/`git grep` and in-memory Python reads; no repository snapshot was
copied. No temporary probe files or directories were created, so there were no temp leftovers to
clean. No cargo commands, no full `verify-all`, no web tools, no paid calls and no commit/push
were used.

## Scope

1. Cycle-48 integration of `docs/security-review-round45.md` and the docs-only changes in
   `d579861` / `39594ad`: changelog, status, task queue, docs index/testing/roadmap, task and
   build logs, and journal entries.
2. Verification of round-45 conclusions: R44-1 remediation, docs metadata, the `syft_output_result`
   helper and its unit test, and the historical scope of round-45 evidence figures.
3. Refreshed evidence consistency: `docs/evidence/sessions.json` and `docs/evidence/SESSIONS.md`
   counts, token sums, timestamps, model attribution and downstream submission/checklist/
   leaderboard/journal figures; `docs/evidence/COMMITS.md` snapshot counts; link count and
   changed-file/secret hygiene.
4. Read-only checks against committed `c063f2e` blobs: `scripts/check-docs-links.py`,
   `scripts/validate-schemas.py`, `tools/secret_scan.py --all`, `git diff --check` and added-line
   hygiene scanning. No release-binary probes were needed for this docs/evidence-only cycle.

## New findings

| # | Severity | File:line | Issue | Impact / evidence | Fix |
|---|---|---|---|---|---|
| R46-1 | **Low** (documentation consistency; no runtime security impact) | `docs/release-candidate.md:74-80` | The cycle-history paragraph ends at cycle 47 ("cycle 47 adds a Syft output-to-summary unit test and round-44 fixes.") and omits cycle 48, even though cycle 48 is recorded in `CHANGELOG.md:9-11`, `STATUS.md:147-148`, `TASKS.md:115`, `docs/NEXUS-LOG.md:61`, `docs/nexus-build-log.md:314-316`, `docs/index.md:149`, `docs/testing.md:298` and `docs/roadmap.md:69`. Cycle 48 adds security review round 45 and the docs index round-45 entry, with no source changes. | The release-candidate verification history is stale/incomplete by one docs-only cycle, the same documentation pattern previously reported as Low R44-1 for cycle 46. No false runtime claim or security behavior change was found; documentation-only consistency gap. | Append a cycle-48 sentence to `docs/release-candidate.md:74-80`, for example: "cycle 48 records security review round 45 (no new findings; R44-1 verified fixed) and docs index round 45." |

No new High or Medium security defect was identified. One new Low documentation-consistency
finding is reported: R46-1 (release-candidate cycle history omits cycle 48). R44-1 remains
remediated and verified, and round-45 conclusions hold against the committed snapshot.

## Round-45 conclusion verification

### Status: conclusions verified; snapshot-specific figures remain accurate

- **R44-1 remains remediated:** `docs/release-candidate.md:74-80` includes cycle 46
  (reserved-name schema paths with spaces before extensions, expanded validate-schemas self-check,
  `external_sbom` summary docs alignment, round-43 fixes) and cycle 47 (Syft output-to-summary
  unit test, round-44 fixes). The stale "stops at cycle 45" condition is gone. Round 45 correctly
  reported this at `docs/security-review-round45.md:53-60`.
- **Docs metadata advanced correctly from round 44 to round 45:** at snapshot `ec34573` round 45
  verified `docs/index.md:148`, `docs/testing.md:298` and `docs/roadmap.md:69` pointed at round 44
  (`docs/security-review-round45.md:68-71`). At `c063f2e`, `docs/index.md:149` links
  `security-review-round45.md`, `docs/testing.md:298` names round 45 as the latest round, and
  `docs/roadmap.md:69` records "Forty-five internal security review rounds". No stale "latest
  round 44" or "latest round 43" reference remains outside historical review/log text.
- **Round-45 evidence figures are correctly scoped to `ec34573`:** the 147-session /
  41,200,675 in / 9,755,631 out / 07:11 UTC / 448 links / 180-of-185 commits figures in
  `docs/security-review-round45.md:10-11,137-146,233-237,252-254` describe its reviewed snapshot
  `ec34573`, not current state. The cycle-48 evidence refresh moved current figures to 148
  sessions / 41,350,446 in / 9,781,657 out / 07:15 UTC / 449 links / 184-of-189 commits, and no
  contradiction exists between the historical review document and the refreshed evidence.
- **Round-45 Syft helper conclusion holds unchanged:** cycle 48 made no source changes, so
  `crates/nrea-scan/src/external.rs` is byte-identical to the `ec34573` blob reviewed in round 45.
  `syft_output_result` at `:419-452` still maps valid CycloneDX JSON to status `supported` plus
  `Some(ExternalSbomSummary { tool: "syft", spec_version, component_count })` and invalid output
  to `unknown` plus `None`, with the SBOM body not embedded. The unit test at `:923-946` still
  asserts both valid and invalid mappings. Minor citation note (not a finding): the helper that
  forms capability id `external-syft` is at `crates/nrea-scan/src/external.rs` lines `91-98`
  (id field at `:93`), not `:94-101` as cited in `docs/security-review-round45.md:94-95`; the
  round-45 conclusion itself is accurate.
- **Round-45 document is internally consistent:** `docs/security-review-round45.md` accurately
  records the cycle-47 helper refactor, R44-1 remediation, docs metadata, evidence and residual
  risks. Its statement that the only file it wrote is `docs/security-review-round45.md` matches
  the cycle-48 feature commit `39594ad`, which adds that document plus the expected cycle-48
  docs metadata changes.

## Verified-good controls

- **Cycle-48 docs and metadata are aligned:** `CHANGELOG.md:9-11`, `STATUS.md:147-148`,
  `TASKS.md:115` (T107 round-45 review, depending on T105), `docs/NEXUS-LOG.md:61` (commit
  `39594ad`), `docs/nexus-build-log.md:314-316` and `autopilot/journal/core.md:624-627` all
  describe cycle 48 as security review round 45 with no new findings, R44-1 verified fixed and
  docs index round 45. `docs/index.md:149` links the round-45 document; `docs/testing.md:298`
  names it as latest; `docs/roadmap.md:69` states forty-five review rounds.
- **Evidence counts and sums:** committed `docs/evidence/sessions.json` has 148 rows with 148
  unique session ids, all models `nexus-fireworks/auto`, token sums 41,350,446 input and
  9,781,657 output, first row 2026-12-16 13:13 UTC and last row 2026-12-17 07:14 UTC ("Security
  review round 45", 16 assistant messages, 126,325 in / 20,257 out; `:1913-1925`). Independent
  in-memory parsing of `docs/evidence/SESSIONS.md` found 148 table rows with matching unique ids
  and identical input/output sums; `:3-7` reports generation 2026-12-17 07:15 UTC, 148 sessions
  all on `nexus-fireworks/*`, and the same sums, and `:159` lists the round-45 row matching the
  JSON. The earlier 13:32 UTC session row also grew by 11 replies / 23,446 in / 5,769 out between
  the 07:11 and 07:15 snapshots, accounting for the remainder of the total deltas (149,771 in /
  26,026 out) and consistent with a still-active session. These figures match
  `docs/SUBMISSION.md:19,228-233,428-429,486`, `docs/SUBMISSION-CHECKLIST.md:45-47,163-164,
  168-169,186`, `docs/leaderboard.md:255` and `autopilot/journal/core.md:624-627`. Older
  147-session / 07:11 UTC / 448-link / 180-of-185 figures appear only in historical round-45 and
  cycle-47 log text; the older 49-session snapshot in `docs/nexus-dashboard-note.md` is
  explicitly identified as older at `docs/SUBMISSION.md:252-254`.
- **Commit evidence consistency:** `docs/evidence/COMMITS.md:3` reports "184 of 189 commits
  carry a `Coding-Agent:` trailer" and its table has 184 rows. Independently counting reachable
  commits at generation point `d579861` (189 commits) gives 184 commits with a `Coding-Agent:`
  trailer and 184 with both required trailers, matching exactly. Snapshot `c063f2e` has 191
  reachable commits with 186 carrying both trailers; cycle-48 commits `39594ad`, `d579861`,
  `19aba4d` and `c063f2e` all carry both `Coding-Agent:` and `Assisted-by:` trailers. The docs
  state counts are snapshotted at generation time (`docs/leaderboard.md:256`,
  `docs/SUBMISSION.md:237-239`).
- **Link count:** `python scripts/check-docs-links.py` on the clean working tree at `c063f2e`
  returned `docs link check: files=122 local_links=449 anchors=23 broken=0` (exit 0), matching
  `TASKS.md:41,58`, `docs/NEXUS-LOG.md:61` and `autopilot/journal/core.md:626`. This review
  document contains no Markdown links or anchor references, so after it is written the count
  remains 449 local links / 23 anchors / 0 broken (file count increases by one).
- **Schema and secret checks:** `python scripts/validate-schemas.py` returned `schema
  validation: checked=112 failed=0` (exit 0); `python tools/secret_scan.py --all` returned
  `secret scan ok (--all)` (exit 0) on the clean tree at `c063f2e`.
- **Changed-file and secret hygiene:** `git diff --shortstat ec34573 c063f2e` -> 16 files
  changed, 322 insertions(+), 30 deletions(-); `git diff --check ec34573 c063f2e` exited 0.
  Scanning all 322 added lines found 0 email addresses, 0 personal/user-home paths, 0 key-like
  patterns (AWS/GitHub/Slack/Google/OpenAI-style keys or private-key markers), 0 40+ hex
  literals, 0 trailing whitespace and 0 NUL bytes. The added session row contains only the title
  "Security review round 45" and token/reply counts, no personal data.
- **No runtime or schema changes:** `git diff --quiet ec34573 c063f2e` over `crates`, `schemas`,
  `scripts`, `tools`, `integrations`, `Dockerfile`, Cargo manifests/lockfile and `.github`
  reported no differences. The previously verified strict Syft validation, optional
  `external_sbom` report summary, bounded HTML escaping and schema path checks are unchanged from
  the round-45-verified snapshot and remain applicable.

## Residual risks

- **R46-1 release-candidate cycle history:** `docs/release-candidate.md:74-80` stops at cycle 47
  and omits docs-only cycle 48; documentation-only, no runtime impact.
- **Inherited Syft validation residuals (unchanged):** `specVersion` is syntax-validated
  (2-3 dotted numeric components of 1-3 digits, length <= 16) rather than checked against a
  CycloneDX allowlist; the 20,000 component cap and reported count cover only the top-level
  `components` array, while nested `components` and other CycloneDX sections are parsed (bounded
  by the 4 MiB stdout capture) but not counted/capped; SBOM stdout over 4 MiB is truncated before
  parsing and reported `unknown` even if valid; `syft_output_result` discards parse error detail
  with `Err(_)`; live Syft is not installed on this host, so real Syft flag/output compatibility
  remains NOT MEASURED (fake-wrapper probes were performed in round 43 and not repeated here).
- **Test-breadth residuals (unchanged):** the unit test exercises the helper directly, not a live
  `run_syft` process; it asserts the core valid/invalid mapping but not capability id, version
  interpolation, byte count, or non-zero/timeout/spawn paths. Cargo fmt/clippy/test/build and
  full `scripts/verify-all.ps1`/`verify-all.sh` were not run per instruction, so the
  "clippy/tests clean" note in `TASKS.md:113` and the "verify-all 44 steps: 43 pass, 1 skip"
  claims in `docs/NEXUS-LOG.md:60-61` and `autopilot/journal/core.md:621,626` were not
  independently reproduced; schema 112/0, link 449/23/0 and secret scan clean were independently
  reproduced.
- **Report schema structural looseness (unchanged at `c063f2e`):** `external_sbom.tool` and
  `spec_version` have no `maxLength`/pattern and `component_count` has no maximum in
  `schemas/report.schema.json`, so schema-only validation accepts hostile/unbounded values;
  runtime emits bounded values and HTML escapes them. Summary wording describes `external_sbom`
  as optional and invalid => UNKNOWN without repeating "omitted when absent/invalid" as
  `docs/external-tools.md` does; no contradiction found.
- **Schema cross-validator and filesystem residuals (unchanged):** the schema path pattern uses
  `.` and `$`, so JS-based validators reject canonical paths containing U+2028/U+2029 while
  Python accepts them (over-rejection portability residual, not a bypass); Windows
  case-insensitive or Unicode-normalization filesystem aliases are not collapsed by
  `normalize_rel` (manifests fail as missing/unexpected rather than false-clean).
- **Offline/previous residuals:** published v0.8.0 macOS Mach-O architecture was not inspected
  offline, the release workflow was not rerun on a new tag, actionlint was not rerun, live
  gitleaks and paid LLM harnesses were not run, and earlier residual lists in
  `docs/security-review-round27.md` through `docs/security-review-round45.md` remain applicable
  and were not re-audited in depth here.
- **Non-security cosmetic notes:** `autopilot/journal/core.md:624` (and earlier cycle headings)
  uses `?` where an em dash would be expected; round 45 noted the same encoding artifact. The
  round-45 capability helper line citation is slightly off as noted above. Neither affects
  security or evidence integrity.

## Checks and test results

Environment: Windows host, Python 3.12.10, existing repo scripts; committed-blob inspections used
`git show c063f2e:<path>`, `git grep`, `git diff` and in-memory Python reads. No temporary files
or directories were created, so there were no temp leftovers to clean. No cargo commands were
run, no temp repository copy was made, no full `verify-all` was run, no web tools/paid calls were
used, and no commit/push occurred. Repo-script checks ran while the working tree was clean at
`c063f2e`; later concurrent cycle-49 edits were not touched or reviewed.

- Committed-blob inspection of `c063f2e`: `docs/security-review-round45.md`,
  `docs/release-candidate.md`, `docs/index.md`, `docs/testing.md`, `docs/roadmap.md`,
  `docs/NEXUS-LOG.md`, `docs/nexus-build-log.md`, `CHANGELOG.md`, `STATUS.md`, `TASKS.md`,
  `docs/SUBMISSION.md`, `docs/SUBMISSION-CHECKLIST.md`, `docs/leaderboard.md`,
  `autopilot/journal/core.md`, `docs/nexus-dashboard-note.md`, `docs/evidence/COMMITS.md`,
  `docs/evidence/SESSIONS.md`, `docs/evidence/sessions.json`,
  `crates/nrea-scan/src/external.rs`.
- `python scripts/check-docs-links.py` -> `docs link check: files=122 local_links=449
  anchors=23 broken=0`, exit 0 (clean tree at `c063f2e`; before this document was added).
- `python scripts/validate-schemas.py` -> `schema validation: checked=112 failed=0`, exit 0.
- `python tools/secret_scan.py --all` -> `secret scan ok (--all)`, exit 0.
- `git diff --check ec34573 c063f2e` -> exit 0; `git diff --shortstat ec34573 c063f2e` -> 16
  files changed, 322 insertions(+), 30 deletions(-); 322 added-line hygiene scan -> 0 emails,
  0 personal paths, 0 key-like patterns, 0 40+ hex literals, 0 trailing whitespace, 0 NUL bytes.
- No-source-change check: `git diff --quiet ec34573 c063f2e` over source, schema, script, tool,
  integration, Cargo and workflow paths -> no differences.
- Evidence checks: `sessions.json` 148 rows / 148 unique ids, models
  `{'nexus-fireworks/auto'}`, sums 41,350,446 in / 9,781,657 out, last row 2026-12-17 07:14 UTC;
  `SESSIONS.md` 148 rows with identical ids and sums, `:3-7,159` matching; `COMMITS.md:3` 184 of
  189 at generation point `d579861` (independently counted 189 commits / 184 trailers; 184 table
  rows); snapshot `c063f2e` 191 commits / 186 trailers; cycle-48 commits carry both required
  trailers.
- Not run: `cargo fmt/clippy/test/build` (instruction: no cargo against shared target); full
  `scripts/verify-all.ps1`/`verify-all.sh`; JS/.NET/Java/Python SDK suites; Unity/MSVC e2e
  scripts; Docker/GitHub Actions/live release verification; gitleaks live execution; real Syft
  execution (not installed); paid LLM harness; release-binary probes (not needed for this
  docs/evidence-only cycle).

## Overall verdict

At merged snapshot `c063f2e`, cycle 48 is a docs/evidence-only integration and is consistent
apart from one Low documentation finding. Round-45 conclusions hold: R44-1 remains remediated,
the cycle-47 `syft_output_result` helper and unit test are unchanged, and docs index/testing/
roadmap now point at round 45. Evidence counts (148 sessions / 41,350,446 in / 9,781,657 out at
07:15 UTC), commit trailer counts (184 of 189 at generation point `d579861`), link count
449/23/0, schema validation (112/0), secret scan and changed-file hygiene are consistent, and no
source/schema/script changes occurred in cycle 48. One new Low finding is reported: R46-1
(`docs/release-candidate.md:74-80` cycle history omits cycle 48). No High or Medium security
finding was identified. Residual limitations are documented above. No commit, push, merge or
source edit was performed by this reviewer; the only file written is
`docs/security-review-round46.md`.

## Post-review remediation (cycle 49 development branch)

- **R46-1 fixed:** `docs/release-candidate.md` cycle history now includes docs-only cycle 48 and
  cycle 49 (protect dry-run wording + round-46 fixes).
- **Cycle 49 addition:** protect dry-run CLI output now states "zero output/archive writes;
  optional external adapters may use OS temp files" (matching the report), with an integration
  assertion and updated SUBMISSION/roadmap/protection-audit wording.
