# Security review round 23 - cycle-24 additions and round-22 remediation verification

Date: 2026-12-16 (UTC)
Reviewer: independent read-only subagent review of merged snapshot `26a4444` (merge
`merge: protection R&D cycle 24 (AI scan baseline, security round 22 fixes)`, branch
`feat/protection-cycle25`); no commit/push/merge performed
State reviewed: commit `26a4444` (tree includes cycle-24 AI scan baseline support, round-22 fixes,
scripts, docs and refreshed evidence)
Status: review only; no source/test/evidence/doc edits other than this document. The only file
written by the reviewer is this document.

Working-tree note: another session began cycle-25 docs changes (roadmap refresh) while this
review was in progress. At the time of writing the working tree differed from `26a4444` in seven
tracked files (`CHANGELOG.md`, `README.md`, `STATUS.md`, `TASKS.md`, `docs/nexus-build-log.md`,
`docs/release-candidate.md`, `docs/roadmap.md`). All findings, line numbers and probe inputs
below were verified against committed `26a4444` blobs (via `git show` and in-memory/extracted
committed scripts); no repository snapshot was copied. Read-only probes used temporary
directories under the approved temp location and the existing release binary/Python; all temp
probes were removed after use. No cargo commands, no full `verify-all`, no web tools and no paid
calls were used.

## Scope

1. Review cycle-24 additions and fixes:
   - `nrea ai scan --baseline <REPORT.json>`:
     `crates/nrea-cli/src/main.rs` (`cmd_ai_scan`, `load_baseline_report`,
     `AiCommands::Scan` baseline arg), `crates/nrea-cli/src/baseline.rs`
     (`filter_findings`, `apply_baseline` capability annotations),
     `crates/nrea-benchmark/src/ai.rs` (`ai_scan_summary`, `ai_scan_recommendations` refactor,
     re-export in `crates/nrea-benchmark/src/lib.rs`),
     `crates/nrea-cli/tests/baseline.rs` (3 integration tests), `docs/cli-reference.md`.
   - Cycle-24 remediation of round-22 findings R22-1..R22-3:
     capability detail annotations for native/gitleaks; docs-link checker OSError fail-closed
     `cannot stat file`/`cannot stat target` with 7 tests including mocks; `docs/testing.md` CI
     mapping and checklist corrections; `docs/index.md` round-22 link;
     `docs/security-review-round22.md` remediation appendix; `CHANGELOG.md` wording.
2. Verify R22-1..R22-3 remediation at `26a4444`.
3. Check docs/evidence consistency and changed-file hygiene at `26a4444`.
4. Identify new Low/Medium/High findings with file:line evidence, residual risks and
   verified-good controls.

## Methodology

- Static reading of the cycle-24 diff (`c33dc69..26a4444`, 24 changed files) and in-scope files
  at `26a4444`; all line references use committed `26a4444` blobs.
- Committed `scripts/check-docs-links.py` and `scripts/test_check_docs_links.py` blobs were
  extracted into a temporary probe directory and the test suite run there.
- In-memory probes of the committed docs-link checker for pathlib-absorbed stat errors
  (`ENOENT`/`EACCES`) and missing listed files in temporary roots.
- Read-only CLI probes with the existing release binary `target/release/nrea.exe` (reports
  version `0.8.0`; observed to include cycle-24 behavior) on `fixtures/generic-release` (with and
  without `benchmarks/tasks/generic-release.json`) and
  `fixtures/native-audit-demo/release/baseline`, writing outputs only to temporary directories.
- `python scripts/check-docs-links.py` and `python scripts/test_check_docs_links.py` on the
  working tree while it still matched `26a4444`; `python tools/secret_scan.py --all`;
  `python scripts/validate-schemas.py`.
- Python evidence/hygiene probes over committed `26a4444` blobs (session JSON sums/rows/models,
  commit trailer counts at `0c38039`/`732ef3f`/`26a4444`, changed-file hygiene over the 24
  cycle-24 files).
- No cargo commands were run (instruction: lead is building in the shared target), no temp
  repository copy was made, no full `verify-all` was run, no web tools or paid calls were used,
  and no commit/push occurred.

## Round 22 remediation verification (R22-1..R22-3)

| # | Round 22 finding | Status at `26a4444` | Evidence / notes |
|---|---|---|---|
| R22-1 | Low: stale pre-baseline finding counts in `native-binary-metadata` and `external-gitleaks` capability details after baseline suppression | **Fixed via the annotation option (residual clarity note)** | `crates/nrea-cli/src/baseline.rs:37-63` keeps the `exposure-scan` in-place update (`:44-54`) and now appends `Baseline suppressed <n> finding(s); <remaining> total findings remain.` to every other capability whose detail contains `finding` case-insensitively (`:55-58`). The unit test (`crates/nrea-cli/src/baseline.rs:120-175`) asserts all three capability styles (`exposure-scan`, `native-binary-metadata`, `external-gitleaks`). `docs/cli-reference.md:180-183` documents the broader update/annotation. Release-binary probe on `fixtures/native-audit-demo/release/baseline` (baseline scan exits 1 with 6 findings; rescan with `--baseline` exits 0 with 0 findings): `exposure-scan` detail `Scanned 4 files (544288 bytes) with 0 findings (6 suppressed by baseline).`; `native-binary-metadata` detail `Inspected 4 native binary/binaries (1 PE, 3 ELF; 0 could not be inspected) with 5 native metadata finding(s). ... Baseline suppressed 6 finding(s); 0 total findings remain.` Residual: the original embedded per-capability count (`with 5 native metadata finding(s)`) is still pre-baseline inside the same detail string; the appended note is global, so the combined sentence is self-contradictory for native/gitleaks scans. The accepted round-22 fix explicitly allowed an appended note; no gate impact (summary/findings/gate are recomputed). |
| R22-2 | Low: docs-link checker silently skipped on `path.is_file()`/`resolved.is_file()` OSError; changelog overstatement | **Fixed for OSError raised by pathlib (e.g. permission errors); residual Low R23-3 for pathlib-absorbed errors and missing listed files** | `scripts/check-docs-links.py:256-260` reports `cannot stat file` on OSError from `path.is_file()`; `:309-314` reports `cannot stat target <target>` on OSError from `resolved.is_file()`; `read_text` still reports `cannot read file` (`:264-268`), and `anchors_for` open OSError still yields empty anchors (fail-closed only when an anchor link exists). Committed script+test blobs: 7 tests pass (`scripts/test_check_docs_links.py:143-180` mocks `Path.is_file`, `Path.read_text`, `Path.open`). Probe on committed blob: `Path.stat` raising `PermissionError` (EACCES) for a listed doc -> `broken=['docs\\a.md: cannot stat file']` (fail-closed). However Python 3.12.10 `Path.is_file()` internally catches OSError for ignored errnos (2/20/9/10062) and Windows winerrors (21/123/1921) and returns `False`, so those stat failures (and missing listed files) still silently skip (R23-3); the mock patches `Path.is_file` directly and bypasses that behavior. `CHANGELOG.md:18-19` and `:27-28` align wording with the new messages, but "cycle 24 extends stat errors to `cannot stat file`/`cannot stat target`" remains broader than the pathlib-absorbed-error behavior. |
| R22-3 | Low: `docs/testing.md` CI mapping claimed `test_check_docs_links.py` ran in `verify-all.ps1` steps 5-7 and listed the wrong command order | **Fixed** | `docs/testing.md:276` now maps `schemas-and-secrets` to `verify-all.ps1` steps 5-7 in the correct order (`python tools/secret_scan.py --all`, `python scripts/validate-schemas.py`, `python scripts/check-docs-links.py`), matching `scripts/verify-all.ps1:337,344,351`, and lists `python scripts/test_check_docs_links.py` as the optional Python test suite step (`scripts/verify-all.ps1:367`; 4th Python test step = step 11 in the default run after steps 1-4 Rust and 5-7 scripts; also registered in `scripts/verify-all.sh` Python tests). `docs/testing.md:278` dogfood wording "steps 8-42" matches the 43-step default run (steps 8-15 Python, 16-40 Node, 41-42 fixture self-tests, 43 skipped e2e). `docs/testing.md:297` now names `docs/security-review-round22.md` as the latest round (accurate at `26a4444`; see residual risks for round 23 follow-up). |

No Medium, High or Critical code security defect was identified in the reviewed cycle-24
additions. Three Low findings are listed below.

## New findings

| # | Severity | File:line | Issue | Impact / evidence | Fix |
|---|---|---|---|---|---|
| R23-1 | **Low** (output encoding regression; no gate/security impact) | `crates/nrea-cli/src/main.rs:1770` | The AI Shield HTML dashboard title contains a U+FFFD replacement character instead of the em dash present at `c33dc69`: committed blob has `format!("NREA AI Shield scan \ufffd {}", shield.root_label)` (bytes `EF BF BD`). | Release-binary probe `nrea ai scan fixtures/generic-release --baseline ... --html ...`: HTML `<title>` bytes are `NREA AI Shield scan \xef\xbf\xbd generic-release`. The title is corrupted in every `nrea ai scan --html` output; JSON and CLI stdout use a different format string and are unaffected. No test asserts the HTML title. | Restore the intended dash (or use a plain ASCII hyphen) in the title and add an HTML title assertion to `crates/nrea-cli/tests/baseline.rs`. |
| R23-2 | **Low** (misleading recommendation text after baseline; no gate bypass) | `crates/nrea-benchmark/src/ai.rs:350-378` (recommendations built from findings only; `:375-377` emits "No AI-oriented exposure matched the policy..." when findings are empty); `crates/nrea-cli/src/main.rs:1737-1744` (recommendations recomputed from filtered findings while `logic_markers_exposed`/`logic_markers_total` are preserved from the unfiltered scan) | After `--baseline` suppresses all findings, the AI report can still show exposed logic markers while recommendations say no exposure matched. | Release-binary probe on `fixtures/generic-release` with `benchmarks/tasks/generic-release.json`: without baseline, exit 1, `findings_total=7`, `logic_markers_exposed=8/8`, recommendations list source/debug/secret/asset actions; with `--baseline`, exit 0, `findings_total=0`, `logic_markers_exposed=8/8`, recommendations are only `No AI-oriented exposure matched the policy. Re-run after each release build and keep a signed manifest for integrity.` `docs/cli-reference.md:186-191` discloses that logic-marker fields are left unchanged, and the gate uses findings only (pre-existing behavior), but the recommendation text contradicts the same report's exposed marker count. | Qualify the "no exposure" recommendation when `logic_markers_exposed > 0` (for example pass marker counts into `ai_scan_recommendations` or append a marker-exposure note in `cmd_ai_scan`), and/or state the marker caveat next to the recommendation in the docs. |
| R23-3 | **Low** (residual docs-check fail-open for pathlib-absorbed stat errors / missing listed files; quality gate only) | `scripts/check-docs-links.py:256-262` (`path.is_file()` returns `False` for ignored stat errors before the new `except OSError` can run) and `:309-315` (same for `resolved.is_file()` on anchor targets); compare `scripts/test_check_docs_links.py:143-180` (mocks `Path.is_file` to raise OSError directly) | The new fail-closed guards only trigger for OSErrors that `pathlib.Path.is_file()` re-raises. On Python 3.12.10, `Path.is_file()` catches OSError via `pathlib._ignore_error` for errno 2/20/9/10062 (ENOENT/ENOTDIR/EBADF/ELOOP) and Windows winerror 21/123/1921 and returns `False`; `check_files` then treats the listed file as non-existent and silently `continue`s. | Probes on the committed script blob: `check_files([a.md, missing.md], root)` -> `files_checked=1, broken=[]`; `Path.stat` raising `FileNotFoundError` (ENOENT) for listed `a.md` -> `files_checked=0, broken=[]`; `Path.stat` raising `PermissionError` (EACCES) -> `files_checked=0, broken=['docs\\a.md: cannot stat file']` (so permission errors do fail closed). A missing/unreachable mandatory doc (`README.md`/`CONTRIBUTING.md`/`SECURITY.md`) or a symlink-loop listed file would therefore be skipped and the check would exit 0. For anchor targets, permission/stat errors generally fail closed as `missing target` via `resolved.exists()` at `:298-303`, but the `cannot stat target` branch is only reachable after `exists()` succeeds. | Check `path.stat()` directly in try/except OSError (using `stat.S_ISREG`) instead of relying on `is_file()`, or explicitly require the mandatory top-level files to exist; add tests that patch `Path.stat` with ENOENT and EACCES so pathlib's error filtering is exercised. |

## Area assessment and verified-good controls

- **`nrea ai scan --baseline` contract and gating (reviewed at `26a4444`):**
  - `load_baseline_report` (`crates/nrea-cli/src/main.rs:535-544`) uses the bounded 64 MiB JSON
    loader (`:520-533`), validates `schema_version` against `REPORT_SCHEMA_VERSION`, and errors
    before scanning/writing in `cmd_ai_scan` (`:1724-1728`); probe with `{"schema_version":"999"}`
    exited 2 and wrote no output file.
  - `filter_findings` (`crates/nrea-cli/src/baseline.rs:15-32`) consumes one baseline occurrence
    per matching stable finding id (duplicate baseline entries cannot over-suppress) and
    preserves finding order; `cmd_ai_scan` filters `shield.findings` (`main.rs:1737`) and
    recomputes the summary and recommendations through the shared helpers
    (`main.rs:1738-1744`, `crates/nrea-benchmark/src/ai.rs:322-378`) with `logic_markers_*`
    preserved from the task-derived scan summary.
  - The gate uses the filtered findings (`main.rs:1786-1797`); JSON output writes the filtered
    shield (`:1753-1755`); with `--html`, the dashboard scan is filtered with the same baseline
    (`:1756-1764`) and the serialized shield is the filtered one. Probe on
    `fixtures/generic-release`: baseline scan exit 1; `ai scan --baseline --json --html` exit 0,
    `findings=[]`, `summary.findings_total=0`, `shipped_source_files=0`, `internal_docs=0`,
    limitations note `Suppressed 7 finding(s) matching baseline report 'baseline.json' (matched
    by finding id).`, HTML does not contain `NREA-SRC-001` and its capability detail shows
    `with 0 findings (7 suppressed by baseline)`. The new integration test
    (`crates/nrea-cli/tests/baseline.rs:211-303`) also covers a newly introduced `src/extra.c`
    failing the gate with one high finding.
  - The baseline label in notes/limitations uses `path_label` (`crates/nrea-core/src/fsutil.rs:73-81`),
    which returns the basename only; no absolute path is embedded.
  - The `ai_scan_summary`/`ai_scan_recommendations` refactor preserves the pre-cycle-24
    `ai_scan` output for non-baseline scans: summary severity/rule counts come from
    `SeverityCounts::from_findings(&scan.findings)` (same as `scan.summary`) and the
    recommendation conditions moved unchanged (`ai.rs:350-378`); helpers are re-exported in
    `crates/nrea-benchmark/src/lib.rs`.
- **Baseline capability annotation (R22-1):** `apply_baseline`
  (`crates/nrea-cli/src/baseline.rs:37-63`) updates `exposure-scan` in place and appends a
  global suppression note to other finding-mentioning capabilities; the unit test covers
  exposure/native/gitleaks styles, and the release-binary native fixture probe confirms the
  annotation appears. Residual clarity note is recorded under R22-1 above.
- **Docs-link checker (R22-2/R23-3):** the R21-2 Unicode-safe original-line HTML anchor scan,
  NUL-byte rejection, UNC/escape checks and linear scanners are intact; committed script+test
  blobs pass 7 tests (`Ran 7 tests in 0.068s`, OK, exit 0). Permission-style OSErrors now fail
  closed with `cannot stat file` (probe above), and repository docs check passes at the
  snapshot-matching tree (`files=98 local_links=420 anchors=22 broken=0`, exit 0). Residual
  fail-open for pathlib-absorbed errors/missing listed files is R23-3; pre-existing checker
  approximations (2 MiB anchor read cap, reference-style links and unquoted HTML attributes
  unchecked, slugify GitHub approximation, `--verbose` duplication) remain unchanged.
- **CI workflow (unchanged from `c33dc69`):** `.github/workflows/ci.yml` keeps top-level
  `permissions: contents: read`, triggers only on `push`/`pull_request`, pins
  `actions/checkout`, `dtolnay/rust-toolchain` and `actions/setup-python` by full commit SHA,
  sets `persist-credentials: false`, and runs the docs link checker + 7 tests and the
  incremental baseline smoke test as before. No cycle-24 change weakened these controls.
- **Docs and evidence consistency at `26a4444`:**
  - `docs/security-review-round22.md:279-294` remediation appendix matches the code and probes
    for R22-1 and R22-3, and matches the implemented behavior for R22-2's raised-OSError paths
    (with the R23-3 residual nuance above). `docs/index.md:126` links round 22.
  - `docs/cli-reference.md:165-202` matches the implemented `scan` and `ai scan` baseline
    contracts, including basename-only labels, 64 MiB bounded loading, fail-closed schema/file
    exit 2, id-matching caveat, trusted-input warning, and the logic-marker note.
  - `docs/testing.md:276,278,297` CI mapping/checklist corrections are accurate (R22-3).
  - `docs/evidence/SESSIONS.md:3,6,7` and `docs/evidence/sessions.json` are consistent:
    125 sessions, 125 rows, all models `nexus-fireworks/auto`, token sums 31,535,588 input /
    8,286,697 output. `docs/SUBMISSION.md`, `docs/SUBMISSION-CHECKLIST.md`,
    `docs/leaderboard.md` and the 21:41 UTC evidence timestamp match these counts; no stale
    124-session current-count references remain outside the historical round-22 review.
  - `docs/evidence/COMMITS.md:3` says `95 of 100 commits carry a Coding-Agent trailer`, matching
    commit `0c38039` (100 commits, 95 trailers); `732ef3f` is 101/96 and merge `26a4444` is
    102/97, the expected generation-time snapshot lag.
  - `TASKS.md` T33/T50 counts (420 local links, 7 checker tests) match local probes; T61/T62
    claims match the cycle-24 code/tests except the R22-2 residual noted in R23-3 and the
    unverified live-CI/verify-all claim (not rerun per instruction).
- **Hygiene and evidence checks at `26a4444`:**
  - Changed-file hygiene probe over the 24 files changed in `c33dc69..26a4444`: 0 personal
    paths, 0 Unix user-home paths, 0 private-key/API-key patterns, 0 email addresses, 0
    personal usernames.
  - `python tools/secret_scan.py --all` -> `secret scan ok (--all)`, exit 0.
  - `python scripts/validate-schemas.py` -> `schema validation: checked=112 failed=0`, exit 0.

## Residual risks

- **R22-1 annotation residual:** after baseline suppression, the original embedded per-capability
  finding count (`native-binary-metadata`, `external-gitleaks`) remains pre-baseline; the
  appended global note gives the remaining/suppressed totals but can contradict the embedded
  count in the same detail string.
- **R23-3 / R22-2 residual:** docs-link checker still silently skips listed files when
  `pathlib.Path.is_file()` converts ignored OSErrors (ENOENT/ENOTDIR/EBADF/ELOOP, Windows
  winerrors 21/123/1921) to `False`; missing top-level mandatory docs or symlink-loop files can
  pass the check. Permission errors (EACCES/EPERM) fail closed. `anchors_for` open OSError yields
  empty anchors (fail-closed only when an anchor link exists). The new tests mock
  `Path.is_file` directly rather than patching `Path.stat`, so this pathlib behavior is not
  exercised.
- **AI baseline trust and scope residuals (from earlier rounds):** matching is by finding id
  only and is not bound to scan root, profile, policy or tool version beyond `schema_version`; a
  baseline can suppress a changed value/severity that still triggers the same rule and path, and
  can be reused across artifacts/policies with matching relative ids. Docs disclose the id
  matching caveat and warn that a committed baseline is trusted input that can hide known
  findings; in CI keep it on a trusted branch or pass an explicit controlled path. Reusing a
  report generated with `--baseline` as the next baseline omits previously suppressed findings
  from the new baseline (they reappear on the next scan; stricter, not a bypass). Logic-marker
  counts are intentionally not filtered by the baseline (documented) and recommendations can
  contradict them (R23-2). With `--html`, the AI scan runs `scan_directory` a second time
  (`main.rs:1735,1757`), a pre-existing TOCTOU pattern: a directory changing between the two
  reads can make the HTML dashboard scan and the AI JSON disagree, though both are filtered
  with the same baseline.
- **Docs follow-ups from this review:** `docs/testing.md:297` names round 22 as the latest
  review and `docs/index.md:126` is the last review link; this round-23 document is not linked
  from the index (the reviewer was instructed to write only this document). `docs/testing.md`
  Test layout table still does not list `crates/nrea-cli/tests/baseline.rs` (pre-existing).
- **Evidence snapshot lag:** `docs/evidence/COMMITS.md` and `docs/evidence/SESSIONS.md` were
  generated at 21:41 UTC before `732ef3f`/merge `26a4444` and before this review session; refresh
  `docs/evidence/` after the final docs/merge commits. Live GitHub CI/release status was not
  verified (local-only, no web tools).
- **Pre-existing residuals from earlier rounds:** R15-1/R15-2 config symlink-follow and trusted
  auto-discovered config (mitigated by `--no-config`); R15-3 `SafeExceptionMessage`
  quote/newline redaction boundary; R15-4 non-atomic Unity e2e evidence publish and single-scan
  zero-severity gaps; .NET verifier/offline evaluator check-then-open/TOCTOU and path handling;
  earlier review-round residuals (Unix archive permissions, descendant process cleanup, external
  adapter probes, legacy encryption memory cap, server isolation limiter eviction, Node/Python
  TOCTOU, paid-LLM approval provenance, composite action tag-pinned
  `actions/upload-artifact@v4`/`github/codeql-action/upload-sarif@v3` in
  `integrations/github-actions/action.yml`).
- **Release-state verification limitation:** cargo checks, full `verify-all`, Unity/MSVC e2e
  scripts and CLI rebuilds were not run per instruction; CLI probes used the existing release
  binary at `target/release/nrea.exe` (version `0.8.0`), whose `--baseline` AI/scan output
  matched the committed source/tests (including the R23-1 title bytes and R22-1 annotation), but
  it was not rebuilt by this reviewer. Cycle-25 working-tree changes were not reviewed.

## Checks and test results

Environment: Windows host, Python 3.12.10, existing release binary `target/release/nrea.exe`
version `0.8.0`. Temp probes were directed to temporary directories under the approved temp
location and removed after review (no leftovers). No cargo commands were run, no temp repository
copy was made, no full `verify-all` was run, no web tools/paid calls were used, and no
commit/push occurred.

- Committed `26a4444` script+test blobs extracted to a temp probe dir ->
  `Ran 7 tests in 0.068s`, OK, exit 0.
- Committed `26a4444:scripts/check-docs-links.py` probes in temporary roots:
  missing listed file -> `files_checked=1, broken=[]`; `Path.stat` ENOENT for listed file ->
  `files_checked=0, broken=[]`; `Path.stat` EACCES -> `broken=['docs\\a.md: cannot stat file']`;
  valid anchor link -> `anchors_checked=1, broken=[]`.
- Working-tree checks while the tree matched `26a4444`:
  `python scripts/check-docs-links.py` -> `docs link check: files=98 local_links=420 anchors=22
  broken=0`, exit 0; `python scripts/test_check_docs_links.py` -> `Ran 7 tests in 0.054s`, OK,
  exit 0; `python tools/secret_scan.py --all` -> `secret scan ok (--all)`, exit 0;
  `python scripts/validate-schemas.py` -> `schema validation: checked=112 failed=0`, exit 0.
- Release-binary AI baseline probe on `fixtures/generic-release` (temp dir removed): baseline
  scan exit 1; `ai scan --baseline --json --html` exit 0, findings 0, total 0, high 0,
  shipped_source_files 0, internal_docs 0, limitations note `Suppressed 7 finding(s) matching
  baseline report 'baseline.json' (matched by finding id).`, recommendation `No AI-oriented
  exposure matched the policy...`; HTML does not contain `NREA-SRC-001`; HTML `<title>` bytes
  `NREA AI Shield scan \xef\xbf\xbd generic-release` (R23-1); invalid schema baseline
  (`{"schema_version":"999"}`) exit 2 with no output file.
- Release-binary AI baseline probe with tasks on `fixtures/generic-release` (temp dir removed):
  no baseline exit 1, `findings_total=7`, `logic_markers_exposed=8/8`, four remediation
  recommendations; with baseline exit 0, `findings_total=0`, `logic_markers_exposed=8/8`,
  recommendation `No AI-oriented exposure matched the policy...` (R23-2).
- Release-binary baseline probe on `fixtures/native-audit-demo/release/baseline` (temp dir
  removed): baseline scan exit 1 (6 findings); rescan with `--baseline` exit 0, `exposure-scan`
  detail `Scanned 4 files (544288 bytes) with 0 findings (6 suppressed by baseline).`,
  `native-binary-metadata` detail appends `Baseline suppressed 6 finding(s); 0 total findings
  remain.` after the pre-baseline `with 5 native metadata finding(s)` text; `ai scan --baseline`
  exit 0 with `findings_total=0`.
- Evidence/hygiene probes: `sessions.json` 125 entries, sum input 31,535,588 / output 8,286,697,
  models `['nexus-fireworks/auto']`; `SESSIONS.md` 125 rows and matching totals; commit/trailer
  counts `0c38039` 100/95, `732ef3f` 101/96, `26a4444` 102/97; changed-file hygiene over 24
  files in `c33dc69..26a4444` = 0 personal paths/usernames/emails/keys.
- Not run: `cargo fmt/clippy/test/build` (instruction: no cargo against shared target); full
  `scripts/verify-all.ps1` / `scripts/verify-all.sh`; full Unity/MSVC e2e scripts;
  Docker/GitHub Actions/live GitHub release verification (no web tools).

## Overall verdict

The merged `26a4444` snapshot contains **no High, Medium or Critical code security defect** in
the reviewed cycle-24 additions. R22-1 is fixed via the round-22-approved annotation option:
`apply_baseline` appends a global suppression note to every finding-mentioning capability
(native/gitleaks included), the unit test covers all three styles, and release-binary probes
confirm the annotation; a residual clarity issue remains because the embedded per-capability
count stays pre-baseline. R22-2 is fixed for OSErrors raised by `pathlib.Path.is_file()`
(permission errors now report `cannot stat file`/`cannot stat target`, 7 tests pass), with a
Low residual (R23-3) where pathlib absorbs ENOENT/ENOTDIR/EBADF/ELOOP and Windows
21/123/1921 into `False`, silently skipping missing/unreachable listed docs. R22-3 is fixed
(CI mapping order, optional Python test step 11, dogfood steps 8-42, latest-round checklist
line). The new `nrea ai scan --baseline` feature is sound on the gate path: bounded fail-closed
baseline loading, one-for-one id suppression, summary/recommendation recomputation, HTML scan
filtering and no suppressed-finding leak into HTML; two Low output issues were found (R23-1
U+FFFD replacement character in the AI HTML title; R23-2 "No AI-oriented exposure matched the
policy" recommendation while logic markers remain exposed 8/8 after baseline suppression).
Docs/evidence counts and hygiene checks are consistent at `26a4444` with only expected snapshot
lag and the round-23 index/testing follow-ups noted above. No commit, push, merge or source edit
was performed by this reviewer; the only file written is this document.

## Post-review remediation (cycle 25 development branch)

- **R23-1 fixed:** `crates/nrea-cli/src/main.rs` AI Shield HTML title now uses
  `NREA AI Shield scan \u{2014} {}` (em dash, no U+FFFD); integration test asserts the title
  contains the em dash and no replacement character.
- **R23-2 fixed:** `nrea-benchmark::ai_scan_recommendations` now takes marker counts; when no
  policy finding remains but `logic_markers_exposed > 0`, it recommends reviewing the exposed
  logic markers instead of saying no exposure matched. AI scan integration test uses a marker
  task, asserts 1/1 exposed markers with 0 findings, and checks the marker recommendation;
  `docs/cli-reference.md` documents the behavior.
- **R23-3 fixed:** `scripts/check-docs-links.py` uses `Path.stat()` + `stat.S_ISREG` for listed
  files, anchor targets, and `anchors_for` instead of `is_file()`/`exists()` absorption, so
  ENOENT/ENOTDIR/EBADF/ELOOP and Windows winerrors fail closed (`cannot stat file` / `missing
  target` / `cannot stat target`); tests patch `Path.stat` with PermissionError and
  FileNotFoundError and cover missing listed files (7 tests pass). `docs/testing.md` names this
  round as latest and `docs/index.md` links it.
