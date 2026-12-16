# Security review round 26 - cycle-27 additions and round-25 remediation verification

Date: 2026-12-16 (UTC)
Reviewer: independent read-only subagent review of merged snapshot `155df72` (merge
`merge: protection R&D cycle 27 (baseline count robustness, docs-link hardening, security round 25 fixes)`,
branch `feat/protection-cycle28`); no commit/push/merge performed
State reviewed: commit `155df72` (tree includes cycle-27 robust embedded baseline count replacement,
docs-link non-regular listed-path rejection and test, FAQ baseline adoption guidance, round-25
remediation appendix, docs/index/testing/roadmap updates, and refreshed evidence)
Status: review only; no source/test/evidence/doc edits other than this document. The only file
written by the reviewer is this document.

Working-tree note: when this review started, `HEAD` was `155df72` and the working tree was clean.
Another session later modified tracked files for cycle 28 while this review was in progress
(observed at the time of writing: `crates/nrea-core/src/policy.rs`,
`schemas/policy.schema.json`, `crates/nrea-cli/tests/config.rs`, `CHANGELOG.md`, `STATUS.md`,
`TASKS.md`, `docs/cli-reference.md`, `docs/nexus-build-log.md`, `docs/release-candidate.md`).
Those cycle-28 changes are not reviewed here. All findings, line numbers and code/doc quotes below
were verified against committed `155df72` blobs via `git show` and in-memory Python reads; no
repository snapshot was copied. The snapshot-matching docs-link check and committed-script test
extraction were run while the in-scope docs/scripts still matched `155df72` (only cycle-28
policy/schema edits were present at that point). Read-only probes used temporary directories under
the approved temp location and the existing release binary `target/release/nrea.exe` (version
`0.8.0`, which exhibited the cycle-27 baseline behavior); all temp probes were removed after use.
No cargo commands, no full `verify-all`, no web tools and no paid calls were used.

## Scope

1. `crates/nrea-cli/src/baseline.rs`: robust embedded-count replacement parsing digits before
   ` native metadata finding(s)`, ` finding(s) reported`, and ` finding(s).` suffixes for
   `native-binary-metadata` and `external-gitleaks` capability details when `scan.ignore_globs`
   pre-filtered findings; unit tests including pre-filtered counts; preservation of existing
   `exposure-scan` precise update, fallback appended note, and precise normal-path behavior.
2. `scripts/check-docs-links.py` and `scripts/test_check_docs_links.py`: non-regular listed
   documentation path reports `not a regular file` (7 tests); prior `Path.stat`/Unicode/NUL/UNC/
   linear-scanner checks preserved.
3. Docs: `docs/FAQ.md` baseline adoption Q/trust caveats; `docs/index.md` round-25 link;
   `docs/testing.md` latest round; `docs/roadmap.md` round count; `docs/security-review-round25.md`
   remediation appendix; cycle-27 changelog/build-log/release-candidate/NEXUS-LOG accuracy.
4. Evidence/submission count refresh and changed-file hygiene in the cycle-27 merge diff
   (21 changed files total).

## Round 25 remediation verification (R25-1)

| # | Round 25 finding | Status at `155df72` | Evidence / notes |
|---|---|---|---|
| R25-1 | Low: baseline embedded capability counts stayed pre-ignore when `scan.ignore_globs` removed native/gitleaks findings | **Fixed** | `crates/nrea-cli/src/baseline.rs:34-50` adds `replace_embedded_count`, which finds the suffix, scans backwards over contiguous ASCII digits, and replaces only that integer with the post-baseline count while preserving surrounding text. `:91-104` applies it to `native-binary-metadata` (` native metadata finding(s)`), and `:105-135` applies it to `external-gitleaks` (` finding(s) reported`, else ` finding(s).`), using `pre_*`/`post_*` counts computed after ignore-glob filtering with `saturating_sub` suppression deltas. `:83-90` keeps the `exposure-scan` exact replacement and `:137-141` keeps the appended fallback note for other finding-count capabilities. The new unit test `embedded_counts_replace_robustly_when_ignore_globs_prefiltered` (`:295-338`) covers embedded native count 5 with 3 current native findings and embedded gitleaks count 4 with 2 current gitleaks findings, asserting `0 native metadata finding(s) (3 suppressed by baseline)` and `0 finding(s) reported (2 suppressed by baseline)`. Existing precise test (`:253-293`) and updated fallback/annotation expectations (`:195-251`) remain consistent. Release-binary probe on `fixtures/native-audit-demo/release/baseline` with temporary policy `scan.ignore_globs=["linux/native-audit-debug.elf"]`: baseline scan exit 1, 4 findings (3 native), detail `... with 5 native metadata finding(s)...`, completeness note `2 finding(s) suppressed by policy scan.ignore_globs`; `--baseline` exit 0, 0 findings, detail `... with 0 native metadata finding(s) (3 suppressed by baseline)...`, exposure detail `... with 0 findings (4 suppressed by baseline).` Normal path without ignore globs: baseline exit 1, 6 findings, detail `5 native metadata finding(s)`; `--baseline` exit 0, detail `0 native metadata finding(s) (5 suppressed by baseline)`. Gitleaks exit-code-1 branch is covered by the unit tests; exit-code-0 `report contained {n} finding(s).` branch is source-verified (`crates/nrea-scan/src/external.rs:285-298`, `baseline.rs:120-135`) but not live-probed because gitleaks is not installed on `PATH`. |

No residual R25-1 discrepancy was found in the committed snapshot. Expected docs follow-up after
this review and test-coverage residuals are noted below.

## New findings

No new Medium, High or Critical code security defect was identified in the reviewed cycle-27
additions. No new Low finding was identified.

## Area assessment and verified-good controls

- **Baseline embedded-count replacement (`crates/nrea-cli/src/baseline.rs:34-145`):**
  - `filter_findings` (`:15-32`) still performs one-for-one stable-id suppression and returns the
    suppressed count; `report.summary` is recomputed from remaining findings (`:79`); when
    `suppressed == 0` capability details are untouched (`:80`).
  - `replace_embedded_count` operates on byte offsets returned by `str::find` and only walks over
    ASCII digit bytes, so slicing remains on UTF-8 character boundaries. Replacement strings
    contain only fixed suffix text, numeric counts, and fixed baseline-suppression text; no
    baseline-controlled text is interpolated. `saturating_sub` prevents underflow.
  - Suffix strings match the actual generator formats: native detail `with {native_findings}
    native metadata finding(s)` (`crates/nrea-scan/src/scan.rs:781-797`); gitleaks exit-code-1
    `{n} finding(s) reported` (`crates/nrea-scan/src/external.rs:310-317`) and exit-code-0
    `report contained {n} finding(s).` (`external.rs:285-298`). The gitleaks exit-code-0
    no-findings detail `... (0 findings).` does not match ` finding(s).`, so it keeps its accurate
    zero count and may receive the appended fallback note only if other findings were suppressed.
  - Existing `exposure-scan` exact update (`baseline.rs:83-90`), fallback appended note for other
    finding-count capabilities (`:137-141`), duplicate-id one-for-one test (`:340-352`), empty
    baseline test (`:354-361`), and precise native/gitleaks test (`:253-293`) remain intact.
    Unit tests at `:195-251` now expect native/gitleaks details to be rewritten to `0` without a
    global note when their baseline-suppressed delta is zero while other findings were suppressed,
    matching the new count-replacement behavior.
  - Release-binary probes confirmed normal native baseline precision (`5 -> 0`, `(5 suppressed by
    baseline)`), ignore-glob pre-filtered native correction (`5 -> 0`, `(3 suppressed by baseline)`),
    and unchanged generic-release `scan --baseline` / `ai scan --baseline --tasks` behavior
    (findings 0, markers 8/8, marker-aware recommendation, 7 suppressed findings).
- **Docs-link checker non-regular listed paths (`scripts/check-docs-links.py:253-266`,
  `scripts/test_check_docs_links.py:199-204`):**
  - After `path.stat()` (which fails closed as `cannot stat file` on `OSError`/`ValueError`), the
    new `if not stat.S_ISREG(file_mode)` branch appends `f"{label}: not a regular file"` and skips
    reading (`:264-266`); `main()` returns exit `1` whenever `broken` is non-empty. The test creates
    a directory named `docs/dir.md`, calls `check_files([directory_md], root)`, and asserts
    `files_checked == 0`, one broken entry, and the `not a regular file` message (`:199-204`).
  - Committed script and test blobs were extracted to a temporary probe directory (scripts only,
    not a repository copy) and run: `Ran 7 tests in 0.057s`, OK, exit `0`. Committed-script probes:
    listed directory -> `files_checked=0`, `broken=['docs\\dir.md: not a regular file']`; missing
    listed file -> `cannot stat file`; regular listed file -> `files_checked=1`, `broken=[]`.
    `Path.rglob("*.md")` includes directories named `*.md` (verified in a temp root), so the new
    check applies to main discovery as well as direct `check_files` calls.
  - Prior controls remain in place and are exercised by the 7 passing tests: `Path.stat()` ENOENT/
    EACCES/read errors fail closed, `Path.open` anchor errors yield empty anchors (fail-closed when
    an anchor link exists), missing/escape/UNC/NUL targets are reported, Unicode-prefix HTML anchor
    detection is intact, and linear scanners handle hostile long lines.
- **Docs and cycle-27 documentation accuracy at `155df72`:**
  - `docs/FAQ.md:124-141` adds the baseline adoption Q with `nrea scan` baseline/current commands,
    `nrea ai scan --baseline`, stable-id matching, updated summaries/capability details, JSON/SARIF/
    HTML remaining-findings statement, GitHub Action/pre-commit wiring limited to `nrea scan`, and
    trusted-baseline/changed-value caveats; its CLI-reference anchor resolves in the docs link
    check. Wiring matches `integrations/github-actions/action.yml:16,67,75-76` (`baseline` input
    forwarded as `--baseline`) and `scripts/pre-commit-nrea.sh:11,21,101` /
    `scripts/pre-commit-nrea.ps1:12,31`.
  - `docs/index.md:129` links round 25; `docs/testing.md:297` names round 25 latest at snapshot;
    `docs/roadmap.md:63` says twenty-five internal security review rounds, matching the snapshot's
    25 review documents (`docs/security-review.md` plus rounds 2-25); `docs/roadmap.md:12-17`
    accurately separates `nrea scan --baseline` Action/pre-commit/CI wiring from CLI `ai scan
    --baseline` CI coverage, and `:72` says cycles 13 onward are untagged.
  - `docs/security-review-round25.md:218-228` remediation appendix matches the code, unit test,
    docs-link hardening, FAQ, and docs index state. `CHANGELOG.md:9-18`,
    `docs/nexus-build-log.md:314-320`, `docs/release-candidate.md:46-47`, and
    `docs/NEXUS-LOG.md:39` describe cycle 27, R25-1 remediation, docs-link hardening, FAQ guidance,
    and round-25 link/count updates accurately. `docs/cli-reference.md:165-203` accurately describes
    baseline matching, outputs, capability detail updates/fallback, schema/size fail-closed
    loading, and trusted-baseline/id-matching caveats, now including the fixed ignore-glob case.
  - Snapshot-matching tree check `python scripts/check-docs-links.py` ->
    `docs link check: files=101 local_links=425 anchors=23 broken=0`, exit `0`, matching the
    `425/23/0` claim in `docs/NEXUS-LOG.md:39` and `TASKS.md` T33/T50/T67.
- **Evidence and hygiene at `155df72`:**
  - `docs/evidence/sessions.json` has 128 rows; all models are `nexus-fireworks/auto` (from each
    row's `models` list); token sums are 32,057,181 input / 8,466,304 output, matching
    `docs/evidence/SESSIONS.md:3-7`, `docs/SUBMISSION.md`, `docs/SUBMISSION-CHECKLIST.md`, and
    `docs/leaderboard.md` (generated 2026-12-16 22:02 UTC).
  - `docs/evidence/COMMITS.md:3` reports 104 of 109 commits with the trailer, matching commit
    `c04b244` (109 commits, 104 trailers) at evidence generation; `f2128a2` has 110 commits/105
    trailers and merge `155df72` has 111/106, the expected post-evidence commit/merge lag.
  - Changed-file hygiene over the 21 files in `155df72^1..155df72`: 0 user-home/personal paths,
    0 private/API-key patterns; the only email-like match is the pre-existing reserved
    `example.invalid` mailto placeholder in the docs-link test fixture. `git diff --check` exit 0.

## Residual risks

- **Docs follow-up after this review:** at `155df72` `docs/roadmap.md:63` says 25 rounds,
  `docs/testing.md:297` names round 25 latest, and `docs/index.md:129` is the last round link; this
  round-26 document is not yet linked or counted. Update the roadmap count to 26, name round 26 as
  latest in `docs/testing.md`, and link it from `docs/index.md` in the next cycle; the reviewer was
  instructed to write only this document.
- **Cycle-27 test coverage gaps:** the ignore-glob pre-filtered test is a unit test with synthetic
  report/capability data; there is no Rust integration test combining `scan.ignore_globs` with
  `--baseline`. The gitleaks exit-code-0 `report contained {n} finding(s).` branch is source-verified
  but not unit-tested or live-probed (gitleaks is not installed on `PATH`). The new docs-link test
  covers a directory named `dir.md`; other non-regular listed types (FIFO/device/socket/symlink)
  are handled by the same `S_ISREG` branch but are not separately tested.
- **Parser assumption in `replace_embedded_count`:** it uses the first occurrence of the selected
  suffix and requires digits immediately before it; if a future generator adds an earlier
  non-count occurrence of the same suffix, replacement returns `None` and the code falls back to
  the appended global note (still safe, but the embedded count would not be rewritten). Current
  native/gitleaks detail generators contain a single count suffix per detail.
- **Docs-link checker residuals:** `Path.stat()` follows symlinks, so a listed symlink to a regular
  file is accepted (pre-existing checker behavior; no write boundary). A link whose target is a
  non-regular path still skips anchor checking at `scripts/check-docs-links.py:315` rather than
  reporting broken (the cycle-27 fix covers listed paths only, matching the stated residual scope).
  Pre-existing approximations remain: stat-to-read race windows, 2 MiB anchor read cap,
  reference-style links and unquoted HTML attributes unchecked, slugify GitHub approximation, and
  `--verbose` duplication.
- **Pre-existing residuals from earlier rounds:** R15-1/R15-2 config symlink-follow and trusted
  auto-discovered config (mitigated by `--no-config`); R15-3 `SafeExceptionMessage`
  quote/newline redaction boundary; R15-4 non-atomic Unity e2e evidence publish and single-scan
  zero-severity gaps; .NET verifier/offline evaluator check-then-open/TOCTOU and path handling;
  baseline id-only matching/trusted-baseline semantics (documented in `docs/cli-reference.md`);
  AI logic markers advisory and task-derived; HTML `--html` second `scan_directory` TOCTOU
  (`crates/nrea-cli/src/main.rs:1735,1762`); Unix archive permissions, descendant process cleanup,
  external adapter probes, legacy encryption memory cap, server isolation limiter eviction,
  Node/Python TOCTOU, paid-LLM approval provenance, and tag-pinned composite action upload actions.
- **Cycle-28 working-tree changes not reviewed:** policy/schema/config tests and docs changes
  observed during this review (including strict unknown-field rejection/policy schema tightening
  mentioned in the brief) are outside `155df72` and not reviewed here.
- **Verification limitations:** cargo fmt/clippy/test/build, full `verify-all`, Unity/MSVC e2e,
  Docker/GitHub Actions/live GitHub release verification, gitleaks live execution, and the paid
  LLM harness were not run per instruction. The existing release binary was not rebuilt by this
  reviewer; source behavior was verified by committed-blob reads, committed-script tests/probes,
  and release-binary probes.

## Checks and test results

Environment: Windows host, Python 3.12.10, existing release binary `target/release/nrea.exe`
version `0.8.0`. Temp probes were directed to temporary directories under the approved temp
location and removed after review (no `nrea-r26-*` leftovers). No cargo commands were run, no temp
repository copy was made, no full `verify-all` was run, no web tools/paid calls were used, and no
commit/push occurred.

- Committed-blob inspection (`git show`/`git grep`/in-memory Python) of `155df72`:
  `baseline.rs`, `scan.rs`, `external.rs`, `main.rs`, `tools.rs`, `.github/workflows/ci.yml`,
  `integrations/github-actions/action.yml`, pre-commit scripts, `scripts/check-docs-links.py`,
  `scripts/test_check_docs_links.py`, `docs/FAQ.md`, `docs/index.md`, `docs/testing.md`,
  `docs/roadmap.md`, `docs/security-review-round25.md`, `CHANGELOG.md`, `docs/nexus-build-log.md`,
  `docs/release-candidate.md`, `docs/cli-reference.md`, `docs/NEXUS-LOG.md`, `docs/evidence/*`,
  and the `crates/nrea-cli/tests/` tree (17 files).
- Committed `155df72:scripts/check-docs-links.py` and
  `155df72:scripts/test_check_docs_links.py` extracted to a temp scripts-only directory:
  `Ran 7 tests in 0.057s`, OK, exit 0. Committed-script probes: directory listed ->
  `docs\\dir.md: not a regular file`; missing listed -> `docs\\missing.md: cannot stat file`;
  regular listed -> clean.
- Snapshot-matching tree: `python scripts/check-docs-links.py` -> `files=101 local_links=425
  anchors=23 broken=0`, exit 0; `python scripts/test_check_docs_links.py` -> `Ran 7 tests`, OK,
  exit 0 (working tree in-scope files matched `155df72` at run time).
- Release-binary probes (temp dirs removed):
  - `fixtures/native-audit-demo/release/baseline` with temp policy
    `scan.ignore_globs=["linux/native-audit-debug.elf"]`: baseline exit 1, 4 findings (3 native),
    detail `... with 5 native metadata finding(s)...`, note 2 ignored; `--baseline` exit 0, 0
    findings, detail `... with 0 native metadata finding(s) (3 suppressed by baseline)...`,
    exposure detail `... with 0 findings (4 suppressed by baseline).`
  - `fixtures/native-audit-demo/release/baseline` without ignore globs: baseline exit 1, 6
    findings; `--baseline` exit 0, 0 findings, detail `... with 0 native metadata finding(s)
    (5 suppressed by baseline)...`, exposure detail `... with 0 findings (6 suppressed by
    baseline).`
  - `fixtures/generic-release` with `benchmarks/tasks/generic-release.json`: baseline exit 1,
    7 findings; `scan --baseline` exit 0, summary total 0, exposure detail `Scanned 11 files
    (2605 bytes) with 0 findings (7 suppressed by baseline).`; `ai scan --baseline --tasks` exit 0,
    `findings_total=0`, `logic_markers_exposed=8`, `logic_markers_total=8`, recommendation
    `No policy finding matched, but 8/8 logic marker(s) remain exposed in the artifact; review
    runtime logic and move authoritative decisions server-side.`
- Evidence/hygiene checks: `sessions.json` 128 entries, models `['nexus-fireworks/auto']`, sums
  32,057,181 in / 8,466,304 out; `SESSIONS.md` header matches; commit/trailer counts
  `c04b244=109/104`, `f2128a2=110/105`, `155df72=111/106`; changed-file hygiene over 21 files =
  0 personal paths/keys (one reserved `example.invalid` test placeholder); `git diff --check` clean.
- Not run: `cargo fmt/clippy/test/build` (instruction: no cargo against shared target); full
  `scripts/verify-all.ps1` / `scripts/verify-all.sh`; full Unity/MSVC e2e scripts;
  Docker/GitHub Actions/live GitHub release verification (no web tools); gitleaks live probe
  (not installed on `PATH`); cycle-28 working-tree changes.

## Overall verdict

The merged `155df72` snapshot contains **no High, Medium, Critical or new Low code security
defect** in the reviewed cycle-27 additions. R25-1 is fixed: `replace_embedded_count` now parses and
rewrites the embedded native/gitleaks capability counts, including when `scan.ignore_globs`
pre-filtered findings; the unit test and release-binary probes confirm the pre-filtered native
count is corrected (`5 -> 0`, `3 suppressed by baseline`) and normal precise/fallback behavior is
preserved. The docs-link checker now fails closed with `not a regular file` for non-regular listed
documentation paths (committed script+test blobs pass 7 tests; directory/missing/regular probes
verified), with pre-existing checker approximations and non-regular target residuals noted. Cycle-27
docs (FAQ baseline guidance/trust caveats, round-25 index link, testing latest round, roadmap count,
round-25 remediation appendix, changelog/build-log/release-candidate/NEXUS-LOG) are accurate at
`155df72`; evidence counts match with expected commit/trailer snapshot lag; changed-file hygiene is
clean. Docs follow-up for round 26 (roadmap count, testing latest, index link) remains for the next
cycle, and cycle-28 working-tree edits were not reviewed. No commit, push, merge or source edit was
performed by this reviewer; the only file written is this document.

## Post-review note (cycle 28 development branch)

No findings to remediate. Cycle 28 adds separate fail-closed policy unknown-field rejection and
tightens `schemas/policy.schema.json`; `docs/testing.md` names this round as latest and
`docs/index.md` links it.
