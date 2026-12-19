# Security review round 24 - cycle-25 additions and round-23 remediation verification

Date: 2026-12-16 (UTC)
Reviewer: independent read-only subagent review of merged snapshot `54460a6` (merge
`merge: protection R&D cycle 25 (roadmap refresh, security round 23 fixes)`, branch
`feat/protection-cycle26`); no commit/push/merge performed
State reviewed: commit `54460a6` (tree includes cycle-25 AI HTML title fix, marker-aware AI
recommendation, docs-link checker `Path.stat()`/`stat.S_ISREG` fail-closed changes, tests,
roadmap refresh, docs/evidence updates and round-23 review document)
Status: review only; no source/test/evidence/doc edits other than this document. The only file
written by the reviewer is this document.

Working-tree note: When this review started, `HEAD` was `54460a6` and the working tree was clean;
the full docs-link check, secret scan and schema validation were run at that point against the
snapshot-matching tree. Another session then modified tracked files for cycle 26 while this review
was in progress (observed modified files at the time of writing: `.github/workflows/ci.yml`,
`CHANGELOG.md`, `STATUS.md`, `TASKS.md`, `crates/nrea-cli/src/baseline.rs`,
`docs/cli-reference.md`, `docs/nexus-build-log.md`, `docs/release-candidate.md`,
`docs/testing.md`). Those working-tree changes are not reviewed here. All findings, line numbers
and probe inputs below were verified against committed `54460a6` blobs via `git show` and committed
scripts extracted to temporary directories under the approved temp location; no repository
snapshot was copied. All temporary probe files/directories were removed after use. No cargo
commands, no full `verify-all`, no web tools and no paid calls were used.

## Scope

1. Review cycle-25 additions and fixes (`26a4444..54460a6`, 24 changed files):
   - R23-1: AI Shield HTML title in `crates/nrea-cli/src/main.rs`.
   - R23-2: marker-aware `ai_scan_recommendations` in `crates/nrea-benchmark/src/ai.rs` and
     baseline call site in `crates/nrea-cli/src/main.rs`.
   - R23-3: `scripts/check-docs-links.py` `Path.stat()` + `stat.S_ISREG` checks for listed
     files, anchor targets and `anchors_for`; `scripts/test_check_docs_links.py` 7 tests.
   - Integration test updates in `crates/nrea-cli/tests/baseline.rs`.
   - Docs/index/testing/CLI-reference/roadmap updates, `docs/security-review-round23.md`
     remediation appendix, and refreshed evidence/submission counts.
2. Verify R23-1..R23-3 remediation at `54460a6`.
3. Check docs/evidence consistency and changed-file hygiene at `54460a6`.
4. Identify new Low/Medium/High findings with file:line evidence, residual risks and
   verified-good controls.

## Methodology

- Static reading of the cycle-25 diff (`26a4444..54460a6`) and in-scope files at `54460a6`; all
  line references use committed `54460a6` blobs.
- Committed `scripts/check-docs-links.py` and `scripts/test_check_docs_links.py` blobs were
  extracted into a temporary probe directory (scripts only, not a repository copy) and the test
  suite run there.
- In-memory/temporary-root probes of the committed docs-link checker for missing listed files,
  `Path.stat` `FileNotFoundError`/`PermissionError` on listed files and targets, missing targets,
  `anchors_for` stat/open errors, and non-regular paths.
- Read-only CLI probes with the existing release binary `target/release/nrea.exe` (version
  `0.8.0`, observed to include cycle-25 behavior; not rebuilt by this reviewer) on
  `fixtures/generic-release` with `benchmarks/tasks/generic-release.json`, writing outputs only to
  temporary directories.
- Read-only checks on the snapshot-matching clean tree: `python scripts/check-docs-links.py`,
  `python tools/secret_scan.py --all`, `python scripts/validate-schemas.py`.
- Python evidence/hygiene probes over committed `54460a6` blobs (session JSON sums/rows/models,
  commit/trailer counts at `9b61fca`, changed-file hygiene over the 24 cycle-25 files).
- No cargo commands were run (instruction: lead is building in the shared target), no temp
  repository copy was made, no full `verify-all` was run, no web tools or paid calls were used,
  and no commit/push occurred.

## Round 23 remediation verification (R23-1..R23-3)

| # | Round 23 finding | Status at `54460a6` | Evidence / notes |
|---|---|---|---|
| R23-1 | Low: U+FFFD replacement character in AI Shield HTML title | **Fixed** | `crates/nrea-cli/src/main.rs:1775` now uses `format!("NREA AI Shield scan \u{2014} {}", shield.root_label)`; committed `main.rs` contains 0 literal U+FFFD characters and one `\u{2014}` title escape. `crates/nrea-cli/tests/baseline.rs:292-299` asserts the title contains `NREA AI Shield scan \u{2014} release` and the HTML contains no `\u{fffd}`. Release-binary probe (`nrea ai scan fixtures/generic-release --baseline ... --tasks ... --json ... --html ...`, exit 0) produced `<title>` bytes `NREA AI Shield scan \xe2\x80\x94 generic-release` (valid UTF-8 em dash), no `EF BF BD`, and no `NREA-SRC-001` in HTML. |
| R23-2 | Low: recommendation said "No AI-oriented exposure matched the policy" after baseline suppression while logic markers remained exposed | **Fixed** | `crates/nrea-benchmark/src/ai.rs:350-389` takes `marker_exposed`/`marker_total`; `:380-388` emits the marker-aware recommendation when no finding recommendation exists and `marker_exposed > 0`, otherwise keeps the original no-exposure recommendation. `crates/nrea-cli/src/main.rs:1736-1749` passes the preserved task-derived marker counts when recomputing recommendations after baseline filtering. Integration test `crates/nrea-cli/tests/baseline.rs:224-269` uses a marker task (`level_score`), asserts 0 findings, `logic_markers_total=1`, `logic_markers_exposed=1`, recommendation contains `1/1 logic marker(s) remain exposed`, and not the old no-exposure sentence. Release-binary probe on `fixtures/generic-release` with `benchmarks/tasks/generic-release.json`: baseline scan exit 1 (3 high findings); `ai scan --baseline --tasks --json --html` exit 0, findings 0, markers 8/8, recommendation `No policy finding matched, but 8/8 logic marker(s) remain exposed in the artifact; review runtime logic and move authoritative decisions server-side.`, limitations note records 7 suppressed findings. Fallback probe with an absent marker task: markers 0/1, recommendation is the original `No AI-oriented exposure matched the policy...`. `docs/cli-reference.md:186-192` documents the marker-aware behavior. |
| R23-3 | Low: docs-link checker silently skipped pathlib-absorbed stat errors and missing listed files | **Fixed for the reported stat/missing-file paths (residual non-regular skip noted below)** | `scripts/check-docs-links.py:259-265` uses `path.stat().st_mode` in `try/except (OSError, ValueError)` and reports `cannot stat file` before the `stat.S_ISREG` check; `:301-308` uses `resolved.stat().st_mode`, reporting `missing target` for `FileNotFoundError`/`NotADirectoryError` and `cannot stat target` for other `OSError`/`ValueError`; `:185-192` uses `path.stat()` + `stat.S_ISREG` in `anchors_for`; `:314-323` checks anchors with the target stat mode. `scripts/test_check_docs_links.py:143-197` patches `Path.stat` with `PermissionError` and `FileNotFoundError`, covers a missing listed file and `cannot stat target`, and checks `Path.open` OSError for `anchors_for` (7 tests). Committed script+test blobs extracted to temp: `Ran 7 tests in 0.055s`, OK, exit 0. Committed-script probes: missing listed file -> `docs\missing.md: cannot stat file`; `Path.stat` ENOENT listed -> `docs\a.md: cannot stat file`; `Path.stat` EACCES listed -> `docs\a.md: cannot stat file`; missing target -> `missing target missing-target.md`; target EACCES -> `cannot stat target a.md#a`; `anchors_for` PermissionError -> `set()`; anchor race/stat failure -> `cannot stat target a.md#a`. `docs/testing.md:297` names round 23 as latest at `54460a6`, `docs/index.md:127` links round 23, and `docs/security-review-round23.md:271-286` remediation appendix matches the code/probes. |

No Medium, High or Critical code security defect was identified in the reviewed cycle-25
additions. One new Low documentation-accuracy finding is listed below.

## New findings

| # | Severity | File:line | Issue | Impact / evidence | Fix |
|---|---|---|---|---|---|
| R24-1 | **Low** (documentation accuracy only; no runtime/security/gate impact) | `docs/roadmap.md:12-15`, `docs/roadmap.md:61`, `docs/roadmap.md:70`; `CHANGELOG.md:10-13`; `docs/nexus-build-log.md:315-317` | Cycle-25 roadmap/refresh docs contain count/scope drift: (a) `docs/roadmap.md:61` says "Twenty-three internal security review rounds" and `TASKS.md:71` says 23, but `CHANGELOG.md:12` says "twenty-two security review rounds" and `docs/nexus-build-log.md:316` says "22 security review rounds"; (b) `docs/roadmap.md:70` says "post-release development cycles 13-24 are untagged" although snapshot `54460a6` includes untagged cycle 25 (`docs/release-candidate.md:43` says "Cycle 25 (also untagged)"); (c) `docs/roadmap.md:12-15` lists both `nrea scan --baseline` and `nrea ai scan --baseline` then says "wired through the GitHub Action, pre-commit scripts, and CI smoke test", but at `54460a6` the Action (`integrations/github-actions/action.yml:74-92`), pre-commit script (`scripts/pre-commit-nrea.sh:101`) and CI smoke test (`.github/workflows/ci.yml:31-39`) only use `nrea scan --baseline`; the AI baseline is CLI-only at this snapshot. | Public docs disagree on review-round count and cycle range, and overstate integration wiring for the AI baseline baseline option. No code, gate or security boundary is affected. | Update the count to 23 in `CHANGELOG.md` and `docs/nexus-build-log.md`, change the roadmap range to cycles 13-25 (or "13-25 and later untagged cycles"), and clarify that Action/pre-commit/CI wiring at this snapshot covers `nrea scan --baseline` while `nrea ai scan --baseline` is documented as CLI support. |

## Area assessment and verified-good controls

- **AI Shield HTML title (R23-1):** committed source uses `\u{2014}`, integration test checks
  both the em dash title and absence of U+FFFD, and release-binary HTML title bytes are
  `e2 80 94` with no `ef bf bd`. No other literal U+FFFD remains in `crates/nrea-cli/src/main.rs`.
- **AI baseline recommendation contract (R23-2):** `ai_scan_recommendations`
  (`crates/nrea-benchmark/src/ai.rs:350-389`) is shared by `ai_scan` (`:412-414`) and the CLI
  baseline path (`crates/nrea-cli/src/main.rs:1742-1749`); finding-rule recommendations are
  unchanged, the marker-aware branch applies when recommendations are empty and markers are
  exposed, and the zero-exposed-marker fallback preserves the original message. Baseline
  filtering still uses one-for-one stable-id matching (`crates/nrea-cli/src/baseline.rs:15-32`),
  recomputes the summary/recommendations from filtered findings while preserving marker counts,
  records a basename-only limitation, filters the HTML scan with the same baseline, and gates
  only on remaining findings (`main.rs:1736-1756,1791-1802`). The new integration test also
  confirms a newly introduced `src/extra.c` finding fails the gate (exit 1, 1 high finding).
- **Docs-link checker (R23-3):** direct `Path.stat()` + `stat.S_ISREG` removes pathlib
  `is_file()`/`exists()` error absorption for listed files and anchor targets. Permission and
  missing-file errors now fail closed as `cannot stat file` / `missing target` /
  `cannot stat target`; anchor open/stat failures fail closed when an anchor link is present.
  Existing NUL-byte rejection, UNC/escape checks, linear scanners, Unicode-safe HTML anchor
  handling and `anchors_for` cache behavior remain intact. The snapshot-matching tree check
  reports `docs link check: files=99 local_links=421 anchors=22 broken=0`, exit 0, matching
  `TASKS.md:39,58` (T33/T50) counts.
- **Docs and evidence consistency at `54460a6`:**
  - `docs/testing.md:297` names `docs/security-review-round23.md` as the latest round (accurate
    at this snapshot; round 24 is this document), `docs/index.md:127` links round 23, and
    `docs/cli-reference.md:186-192` matches the implemented marker-aware recommendation.
  - `docs/security-review-round23.md:271-286` remediation appendix matches the code and probes
    for R23-1..R23-3, with the non-regular-path residual noted below.
  - `docs/evidence/SESSIONS.md:3,6,7` and `docs/evidence/sessions.json` are consistent:
    126 sessions/rows, all models `nexus-fireworks/auto`, token sums 31,750,709 input /
    8,354,440 output. `docs/SUBMISSION.md`, `docs/SUBMISSION-CHECKLIST.md`,
    `docs/leaderboard.md` and the 21:49 UTC evidence timestamp match these counts; stale
    125-session/21:41 UTC references remain only in historical round-23 review text.
  - `docs/evidence/COMMITS.md:3` says `98 of 103 commits carry a Coding-Agent trailer`, matching
    commit `9b61fca` (103 commits, 98 trailers); the merge snapshot `54460a6` has 105 reachable
    commits, consistent with expected evidence generation-time snapshot lag.
  - `TASKS.md` T33/T50 counts (421 local links, 7 checker tests) match local probes; T61/T62/T63/T64
    claims match the cycle-24/25 code and tests except the R24-1 roadmap/changelog drift above
    and the unverified live-CI/verify-all claim (not rerun per instruction).
- **CI workflow (unchanged from `26a4444` at `54460a6`):** `.github/workflows/ci.yml` keeps
  top-level `permissions: contents: read`, triggers only on `push`/`pull_request`, pins
  `actions/checkout`, `dtolnay/rust-toolchain` and `actions/setup-python` by full commit SHA,
  sets `persist-credentials: false`, and runs the docs link checker + 7 tests
  (`:49-52`) and the incremental `nrea scan --baseline` smoke test (`:31-39`). No cycle-25
  change weakened these controls.
- **Hygiene and evidence checks at `54460a6`:**
  - Changed-file hygiene probe over the 24 files changed in `26a4444..54460a6`: 0 personal
    paths, 0 Unix user-home paths, 0 private-key/API-key patterns, 0 email addresses, 0 personal
    username mentions.
  - `python tools/secret_scan.py --all` -> `secret scan ok (--all)`, exit 0.
  - `python scripts/validate-schemas.py` -> `schema validation: checked=112 failed=0`, exit 0.

## Residual risks

- **R24-1 docs drift:** `CHANGELOG.md` and `docs/nexus-build-log.md` still say 22 review rounds;
  `docs/roadmap.md` still says cycles 13-24 are untagged and groups AI baseline wiring with the
  Action/pre-commit/CI smoke test. No runtime effect; fix for accuracy.
- **Docs-link non-regular paths / approximations:** `scripts/check-docs-links.py:264-265`
  silently skips a listed path that exists but is not a regular file (for example a directory
  named `README.md` or `docs/x.md`), and `:314` skips anchor checks when a target is not a
  regular `.md` file (directory target). Probe on the committed script: directory listed file ->
  `files_checked=0, broken=[]`; directory anchor target -> `local_links=1, anchors_checked=0,
  broken=[]`. This is pre-existing quality-gate behavior, not a security boundary. Also
  `anchors_for` open/stat OSError yields empty anchors (fail-closed only when an anchor link
  exists), and pre-existing checker approximations remain: 2 MiB anchor read cap, reference-style
  links and unquoted HTML attributes unchecked, slugify GitHub approximation, `--verbose`
  duplication, and stat-to-read race windows.
- **AI baseline/marker residuals (from earlier rounds):** matching is by finding id only and is
  not bound to scan root, profile, policy or tool version beyond `schema_version`; a baseline can
  suppress a changed value/severity that still triggers the same rule and path, and can be reused
  across artifacts/policies with matching relative ids. Docs disclose the id-matching caveat and
  warn that a committed baseline is trusted input that can hide known findings; in CI keep it on
  a trusted branch or pass an explicit controlled path. Logic-marker counts remain task-derived
  and advisory; the gate uses findings only, so exposed markers after baseline suppression warn
  in recommendations but do not fail the gate (documented pre-existing behavior). The
  `logic_markers_*` counts count all tasks in the tasks file (pre-existing semantics), and with
  `--html` the AI scan runs `scan_directory` a second time (`main.rs:1735,1762`), a pre-existing
  TOCTOU pattern where a changing directory can make HTML dashboard scan and AI JSON disagree,
  though both are filtered with the same baseline.
- **Docs follow-ups from this review:** this round-24 document is not linked from
  `docs/index.md` or named in `docs/testing.md` (the reviewer was instructed to write only this
  document). The cycle-26 working-tree changes made by another session were not reviewed.
- **Pre-existing residuals from earlier rounds:** R15-1/R15-2 config symlink-follow and trusted
  auto-discovered config (mitigated by `--no-config`); R15-3 `SafeExceptionMessage`
  quote/newline redaction boundary; R15-4 non-atomic Unity e2e evidence publish and single-scan
  zero-severity gaps; .NET verifier/offline evaluator check-then-open/TOCTOU and path handling;
  earlier review-round residuals (Unix archive permissions, descendant process cleanup, external
  adapter probes, legacy encryption memory cap, server isolation limiter eviction, Node/Python
  TOCTOU, paid-LLM approval provenance, composite action tag-pinned
  `actions/upload-artifact@v4`/`github/codeql-action/upload-sarif@v3` in
  `integrations/github-actions/action.yml`).
- **Evidence snapshot lag and release-state verification limitation:** `docs/evidence/` was
  generated at 21:49 UTC before merge `54460a6` and before this review session; refresh evidence
  after final docs/merge commits. Live GitHub CI/release status was not verified (local-only, no
  web tools). Cargo checks, full `verify-all`, Unity/MSVC e2e scripts and CLI rebuilds were not
  run per instruction; CLI probes used the existing release binary at `target/release/nrea.exe`
  (version `0.8.0`), whose cycle-25 behavior matched the committed source/tests, but it was not
  rebuilt by this reviewer.

## Checks and test results

Environment: Windows host, Python 3.12.10, existing release binary `target/release/nrea.exe`
version `0.8.0`. Temp probes were directed to temporary directories under the approved temp
location and removed after review (no leftovers). No cargo commands were run, no temp repository
copy was made, no full `verify-all` was run, no web tools/paid calls were used, and no
commit/push occurred.

- Committed `54460a6` script+test blobs extracted to a temp probe dir ->
  `Ran 7 tests in 0.055s`, OK, exit 0.
- Committed `54460a6:scripts/check-docs-links.py` probes in temporary roots:
  missing listed file -> `['docs\\missing.md: cannot stat file']`;
  `Path.stat` ENOENT for listed file -> `['docs\\a.md: cannot stat file']`;
  `Path.stat` EACCES for listed file -> `['docs\\a.md: cannot stat file']`;
  missing target -> `['docs\\index.md:1: missing target missing-target.md']`;
  target EACCES -> `cannot stat target a.md#a`;
  `anchors_for` PermissionError -> `set()`;
  anchor race/stat failure -> `cannot stat target a.md#a`;
  directory listed file -> `files_checked=0, broken=[]`;
  directory anchor target -> `local_links=1, anchors_checked=0, broken=[]`.
- Snapshot-matching clean tree checks (before the other session's cycle-26 edits):
  `python scripts/check-docs-links.py` -> `docs link check: files=99 local_links=421
  anchors=22 broken=0`, exit 0; `python tools/secret_scan.py --all` -> `secret scan ok (--all)`,
  exit 0; `python scripts/validate-schemas.py` -> `schema validation: checked=112 failed=0`,
  exit 0.
- Release-binary AI baseline probe on `fixtures/generic-release` with
  `benchmarks/tasks/generic-release.json` (temp dir removed): baseline scan exit 1; `ai scan
  --baseline --tasks --json --html` exit 0, findings 0, markers 8/8, marker-aware recommendation,
  limitations note `Suppressed 7 finding(s) matching baseline report 'baseline.json' (matched by
  finding id).`, HTML title bytes `NREA AI Shield scan \xe2\x80\x94 generic-release`, no
  `EF BF BD`, no `NREA-SRC-001`. Absent-marker tasks probe: markers 0/1 and original
  no-exposure recommendation.
- Evidence/hygiene probes: `sessions.json` 126 entries, sums input 31,750,709 / output
  8,354,440, models `['nexus-fireworks/auto']`; `SESSIONS.md` 126 rows and matching totals;
  commit/trailer count at `9b61fca` 103/98; changed-file hygiene over 24 files in
  `26a4444..54460a6` = 0 personal paths/usernames/emails/keys.
- Not run: `cargo fmt/clippy/test/build` (instruction: no cargo against shared target); full
  `scripts/verify-all.ps1` / `scripts/verify-all.sh`; full Unity/MSVC e2e scripts;
  Docker/GitHub Actions/live GitHub release verification (no web tools); cycle-26 working-tree
  changes.

## Overall verdict

The merged `54460a6` snapshot contains **no High, Medium or Critical code security defect** in the
reviewed cycle-25 additions. R23-1 is fixed (AI HTML title em dash, no U+FFFD, integration test and
release-binary bytes verified). R23-2 is fixed (shared marker-aware recommendation with baseline
marker counts, integration test and release-binary probes verified; absent-marker fallback
preserved). R23-3 is fixed for pathlib-absorbed stat errors and missing listed/target files
(direct `Path.stat()` + `stat.S_ISREG` fail-closed messages, 7 tests and committed-script probes
verified), with pre-existing non-regular path skips and checker approximations remaining as
residual risks. One new Low documentation-accuracy finding (R24-1: review-round count, untagged
cycle range, and AI-baseline wiring wording in cycle-25 roadmap/changelog/build-log docs) was
identified. Docs/index/testing/CLI-reference/round-23 appendix and evidence counts are otherwise
consistent at `54460a6`, with expected snapshot lag and the round-24 index/testing follow-up noted
above. No commit, push, merge or source edit was performed by this reviewer; the only file written
is this document.

## Post-review remediation (cycle 26 development branch)

- **R24-1 fixed:** `docs/roadmap.md` now says twenty-four review rounds, "post-release development
  cycles 13 onward are untagged", and clarifies that GitHub Action/pre-commit wiring covers
  `nrea scan --baseline` while `nrea ai scan --baseline` is CLI support covered by the cycle-26
  CI smoke test. `CHANGELOG.md` and `docs/nexus-build-log.md` cycle-25 entries now say
  twenty-three review rounds. `docs/testing.md` names this round as latest and `docs/index.md`
  links it.
