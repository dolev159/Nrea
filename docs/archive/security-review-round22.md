# Security review round 22 - cycle-23 additions and round-21 remediation verification

Date: 2026-12-16 (UTC)
Reviewer: independent read-only subagent review of merged snapshot `c33dc69` (merge
`merge: protection R&D cycle 23 (CI link/baseline checks, security round 21 fixes)`, branch
`feat/protection-cycle24` working tree based on that commit); no commit/push/merge performed
State reviewed: commit `c33dc69` (tree includes cycle-23 CI workflow changes, round-21 fixes,
scripts, docs and evidence)
Status: review only; no source/test/evidence/doc edits other than this document. The only file
written by the reviewer is this document.

Working-tree note: another session modified tracked files for cycle 24 while this review was in
progress (the working tree differed from `c33dc69` in eleven files by the end of the review:
`CHANGELOG.md`, `STATUS.md`, `TASKS.md`, `crates/nrea-benchmark/src/ai.rs`,
`crates/nrea-benchmark/src/lib.rs`, `crates/nrea-cli/src/baseline.rs`,
`crates/nrea-cli/src/main.rs`, `crates/nrea-cli/tests/baseline.rs`, `docs/cli-reference.md`,
`docs/nexus-build-log.md`, `docs/release-candidate.md`). All findings, line numbers and probe
inputs below were verified against committed `c33dc69` blobs (via `git show` and
in-memory/extracted committed scripts); no repository snapshot was copied. Read-only probes used
temporary directories under the approved temp location and the existing release binary/Python;
all temp probes were removed after use. No cargo commands, no full `verify-all`, no web tools and
no paid calls were used.

## Scope

1. Review cycle-23 additions and fixes:
   - `.github/workflows/ci.yml`: new `Docs link check` step (runs `scripts/check-docs-links.py`
     and `scripts/test_check_docs_links.py`) in `schemas-and-secrets`, and new
     `Incremental baseline smoke test` in `rust` running the release `nrea scan --baseline` twice
     on `fixtures/generic-release`; updated `docs/testing.md` CI mapping.
   - Cycle-23 remediation of round-21 findings R21-1 and R21-2:
     `crates/nrea-cli/src/baseline.rs` capability detail update after suppression,
     `crates/nrea-cli/tests/baseline.rs` JSON/HTML assertions,
     `scripts/check-docs-links.py` original-line HTML anchor scanning and OSError guards,
     `scripts/test_check_docs_links.py` 6 tests including the Unicode prefix regression,
     `docs/security-review-round20.md` CI residual note, `docs/security-review-round21.md`
     remediation appendix, `docs/cli-reference.md` capability wording, `docs/index.md` round-21
     link.
2. Verify R21-1 and R21-2 remediation and CI workflow security/robustness at `c33dc69`.
3. Check `docs/security-review-round21.md` accuracy and docs/evidence consistency.
4. Identify new Low/Medium/High findings with file:line evidence, residual risks and
   verified-good controls.

## Methodology

- Static reading of the cycle-23 diff (`a0140df..c33dc69`, 23 changed files) and in-scope files
  at `c33dc69`; all line references use committed `c33dc69` blobs.
- The committed `scripts/check-docs-links.py` and `scripts/test_check_docs_links.py` blobs were
  extracted into a temporary probe directory and the test suite run there.
- In-memory probes of the committed script for anchor variants, Unicode prefixes, hostile-line
  timings, and monkeypatched `Path.is_file`/`Path.read_text` OSError behavior in temporary roots.
- Read-only CLI probes with the existing release binary `target/release/nrea.exe` (reports
  version `0.8.0`; built after the cycle-23 source change and observed to include the
  capability-detail update) on `fixtures/generic-release` and
  `fixtures/native-audit-demo/release/baseline`, writing outputs only to temporary directories.
  The exact Python assertion from the committed CI baseline smoke step was run against the
  probe output.
- `python scripts/check-docs-links.py` on the working tree (the committed script is unchanged
  in the working tree; the cycle-24 tracked edits do not add or remove local Markdown links);
  `python tools/secret_scan.py --all`; `python scripts/validate-schemas.py`.
- Python evidence/hygiene probes over committed `c33dc69` blobs (session JSON sums/rows/models,
  commit trailer counts at `46b6a2d`/`92db821`/`c33dc69`, changed-file hygiene over the 23
  cycle-23 files).
- No cargo commands were run (instruction: lead is building in the shared target), no temp
  repository copy was made, no full `verify-all` was run, no web tools or paid calls were used,
  and no commit/push occurred.

## Round 21 remediation verification (R21-1..R21-2)

| # | Round 21 finding | Status at `c33dc69` | Evidence / notes |
|---|---|---|---|
| R21-1 | Low: stale pre-baseline finding count retained in the `exposure-scan` capability detail after baseline suppression | **Fixed for `exposure-scan` (residual Low R22-1 in other finding-count capabilities)** | At `c33dc69` `crates/nrea-cli/src/baseline.rs:33-48` updates capabilities with `id == "exposure-scan"`: it replaces `with <pre> findings.` with `with <post> findings (<suppressed> suppressed by baseline).` (`:37-41`) and appends a baseline note if the format differs (`:42-46`). The unit test (`crates/nrea-cli/src/baseline.rs:127-130`) asserts `Scanned 2 files (96 bytes) with 1 findings (2 suppressed by baseline).`; the integration test (`crates/nrea-cli/tests/baseline.rs:127-146`) asserts JSON and HTML capability detail contain `with 0 findings (3 suppressed by baseline)` and that HTML does not contain `NREA-SRC-001`. Release-binary probe on `fixtures/generic-release`: first scan exits 1 with 7 findings; rescan with `--baseline` exits 0 with `summary.total=0`, `findings=[]`, note `Suppressed 7 finding(s) matching baseline report 'baseline.json' (matched by finding id).`, JSON `exposure-scan` detail `Scanned 11 files (2605 bytes) with 0 findings (7 suppressed by baseline).`, and HTML contains the same updated detail with no `NREA-SRC-001`. Residual: other capabilities that report finding counts (`native-binary-metadata`, `external-gitleaks`) are not updated (R22-1). |
| R21-2 | Low: Unicode length-changing lowercase index shift in `extract_html_anchor_ids` | **Fixed** | At `c33dc69` `scripts/check-docs-links.py:82-101` no longer lowercases the line; it searches the original line for `<` (`:87`) and checks `line[start + 1] in ("a", "A")` plus `line[after].isspace()` (`:91`), keeping offsets aligned. OSError guards were added for `is_file`/`open` in `anchors_for` (`:186-195`), `is_file`/`read_text` in `check_files` (`:252-267`), and `resolved.is_file()` (`:308-312`). Committed-blob probes: `extract_html_anchor_ids('\u0130 <a id="x"></a>')` = `['x']`; `extract_html_anchor_ids('abc \u0130 <a id="x"></a>')` = `['x']`; uppercase/multi-attribute `<A ID="Upper" name="Legacy"></A>` = `['Upper', 'Legacy']`; nested `<<a id="x"></a>` = `['x']`. Hostile timings: `<a ` x8000 = 0.00001 s, `<a` x100000 = 0.03718 s, `<` x100000 = 0.03946 s, `<a ` x8000 + `>` = 0.00129 s (linear, no regression concern). `scripts/test_check_docs_links.py` has 6 tests (`:27,68,98,110,127,142`) including direct U+0130 coverage at `:121` and the `check_files` Unicode-prefix test at `:127-139`; committed script+test blobs run `Ran 6 tests in 0.065s`, OK, exit 0. OSError probe: mocked `read_text` OSError reports `docs\a.md: cannot read file`; mocked `path.is_file()` OSError silently skips the file (R22-2). |
| CI residual | Round-20 residual: docs link checker not invoked by CI | **Closed** | `.github/workflows/ci.yml:49-52` runs `python scripts/check-docs-links.py` and `python scripts/test_check_docs_links.py` in `schemas-and-secrets`; `:31-39` runs the incremental baseline smoke test in `rust`. `docs/security-review-round20.md:242-245` and `docs/security-review-round21.md:296-309` accurately record the remediation (6 tests pass; CI residual closed; see R22-3 for the `docs/testing.md` step-mapping inaccuracy). |

No Medium, High or Critical code security defect was identified in the reviewed cycle-23
additions. Three Low findings are listed below.

## New findings

| # | Severity | File:line | Issue | Impact / evidence | Fix |
|---|---|---|---|---|---|
| R22-1 | **Low** (output consistency residual of R21-1; no gate bypass) | `crates/nrea-cli/src/baseline.rs:33-48` (only `capability.id == "exposure-scan"` is updated); `crates/nrea-scan/src/scan.rs:781-798` (`native-binary-metadata` detail embeds `{native_findings}` at `:789` and `:794`); `crates/nrea-scan/src/external.rs:286-316` (`external-gitleaks` detail embeds `{n} finding(s)` at `:294` and `:314`); compare `docs/cli-reference.md:178-183` (documents only the `exposure-scan` detail update) | After `--baseline` suppresses findings, other capability details that include finding counts still show pre-baseline counts. Release-binary probe on `fixtures/native-audit-demo/release/baseline` (4 native binaries, 6 findings): baseline scan exits 1 with 6 findings; rescan with `--baseline` exits 0 with `summary.total=0`, `findings=[]`, note `Suppressed 6 finding(s) matching baseline report 'base.json' (matched by finding id).`, and JSON `exposure-scan` detail `Scanned 4 files (544288 bytes) with 0 findings (6 suppressed by baseline).`, but `native-binary-metadata` detail still reads `Inspected 4 native binary/binaries (1 PE, 3 ELF; 0 could not be inspected) with 5 native metadata finding(s). ...`. The same stale-count pattern applies to the `external-gitleaks` capability detail when gitleaks findings are suppressed. The gate is not bypassed (it uses the recomputed summary) and the docs scope the update to `exposure-scan`, but the JSON/HTML capability table still contradicts the 0-finding summary for native/external scans. | After suppression, update or annotate every capability detail that reports finding counts (at minimum `native-binary-metadata` and `external-gitleaks`, or append a baseline-suppression note to all capability details mentioning findings); add a unit or integration assertion using a native/gitleaks-style capability detail. |
| R22-2 | **Low** (docs-check fail-open on stat errors; documentation overstatement; no runtime/network impact) | `scripts/check-docs-links.py:252-257` (OSError from `path.is_file()` sets `is_file = False` and silently `continue`s without adding a broken entry); `:308-312` (OSError from `resolved.is_file()` sets `resolved_is_file = False`, silently skipping anchor validation); compare `:263-267` (`read_text` OSError reports `cannot read file`) and `:186-195` (`anchors_for` open failure yields empty anchors); `CHANGELOG.md:14-15` claims the `is_file`/`read_text`/`open` OSError guards "report a clean broken-link failure instead of a traceback" | Probe on the committed script with `Path.is_file` monkeypatched to raise OSError for one of two listed Markdown files: `check_files` returned `files_checked=1`, `broken=[]` (the unreadable file was silently skipped, so the mandatory docs link check would exit 0 without checking it). With `Path.read_text` raising OSError, the result was `broken=['docs\\a.md: cannot read file']`. Thus a stat/permission failure on a listed doc file (or on an anchor target at `:309`) fails open rather than reporting a broken-link failure, and the changelog claim is broader than the implemented behavior. Current repository docs are readable and the docs check passes (`broken=0`); this is a quality-gate robustness/accuracy issue. | Report a broken entry (for example `cannot stat file` / `cannot stat target`) on OSError instead of silently skipping, keep the fail-closed behavior for anchor reads, align `CHANGELOG.md:14-15`, and add regression tests that mock OSError for `is_file`, `read_text`, and `open`. |
| R22-3 | **Low** (documentation accuracy in the cycle-23 CI mapping update) | `docs/testing.md:276` (new row maps the CI `schemas-and-secrets` Docs link check + unit tests, Secret scan, jsonschema install and schema validation to `verify-all.ps1` steps 5-7 listing `check-docs-links.py`, `test_check_docs_links.py`, `secret_scan.py`, `validate-schemas.py`); compare `scripts/verify-all.ps1:337,344,351` (steps 5-7 are secret scan, schema validation, docs link check in that order) and `scripts/verify-all.ps1:362-387` (Python test suites; `test_check_docs_links.py` is registered at `:367` as an optional Python test step, step 11 in the default run); `scripts/verify-all.sh:225` (same optional registration in the Python test suites) | The mapping claims `scripts/test_check_docs_links.py` is covered by `verify-all.ps1` steps 5-7, but it is not one of those steps; it runs in the Python test suites section (step 11 in the default step numbering), and the command order in the row differs from steps 5-7. No gate impact: the script is still mandatory/optional as documented in the Python tests table at `docs/testing.md:79`, and CI runs it directly. | Reword the row to map `secret_scan.py`, `validate-schemas.py` and `check-docs-links.py` to `verify-all.ps1` steps 5-7 and list `test_check_docs_links.py` as the optional Python test suite step (step 11 in the default run, also `verify-all.sh` Python test suites). |

## Area assessment and verified-good controls

- **CI workflow security and robustness (reviewed at `c33dc69`):**
  - `.github/workflows/ci.yml:5-6` keeps top-level `permissions: contents: read`; the workflow
    triggers on `push` and `pull_request` with no `pull_request_target` or write permissions.
    Checkout steps at `:11-13` and `:43-45` pin `actions/checkout` by full commit SHA and set
    `persist-credentials: false`; `dtolnay/rust-toolchain` (`:14`) and `actions/setup-python`
    (`:46-48`) are also pinned by full SHA. Running untrusted pull-request scripts/tests is the
    pre-existing CI model (same as `cargo test`, secret scan and schema validation), with a
    read-only token and no secrets exposed to the steps.
  - `Docs link check` (`:49-52`) runs `python scripts/check-docs-links.py` and
    `python scripts/test_check_docs_links.py` under Python 3.12; either non-zero exit fails the
    step. Local probe of the committed script/test blobs: 6 tests pass, and the repository docs
    check reports `files=97 local_links=419 anchors=22 broken=0`, exit 0.
  - `Incremental baseline smoke test` (`:31-39`): the first scan's exit code is captured with
    `set +e`/`set -e`, then `test "$baseline_status" -eq 1` requires the policy gate to have
    failed (the fixture has findings; an error exit 2 or clean exit 0 fails the test). The second
    scan runs under the default GitHub Actions `bash -eo pipefail` shell, so it must exit 0, and
    the Python assertion requires `summary.total == 0` and a completeness note containing
    `Suppressed`. Probe with the existing release binary on `fixtures/generic-release`:
    `exit1=1`, `exit2=0`, `summary.total=0`, `findings=[]`, note
    `Suppressed 7 finding(s) matching baseline report 'baseline.json' (matched by finding id).`;
    the exact CI Python assertion passed. The test relies on the pre-existing CLI smoke step
    asserting the same fixture produces findings, so the `Suppressed` substring check (which
    would also match a zero count) is backed by the non-empty baseline; adding explicit
    `findings == []` and suppression-count > 0 assertions would harden it further.
  - The smoke steps write fixed `/tmp/...` filenames on an ephemeral GitHub-hosted runner; this
    matches the pre-existing CLI smoke test (`:29-30`) and `write_atomic` uses a unique
    `create_new` temp file plus rename (`crates/nrea-core/src/fsutil.rs:544` and
    `write_atomic_mode`), so a pre-existing file/symlink at the target is replaced rather than
    followed. For a self-hosted runner, using `$RUNNER_TEMP` or `mktemp -d` would be preferable
    defense-in-depth (residual note, not a finding).
- **R21-2 anchor scanner fix and OSError guards:** `extract_html_anchor_ids` now scans the
  original line, handles uppercase `<A>` and multiple `name`/`id` attributes, and no longer
  shifts indices on length-changing Unicode characters; the U+0130 regression is covered both
  directly (`scripts/test_check_docs_links.py:121`) and through `check_files` (`:127-139`).
  `read_text` and `open` OSError paths are fail-closed (unreadable anchor files yield no
  anchors, so anchor links fail; unreadable source files produce a broken entry). The
  `is_file` OSError paths are the remaining fail-open gap (R22-2).
- **Baseline capability detail and tests:** the R21-1 update is correctly scoped to
  `exposure-scan`, has a format-match replacement plus append fallback, and is covered by a unit
  test and JSON/HTML integration assertions. Release-binary probes confirm the JSON and HTML
  outputs agree with the recomputed summary for `exposure-scan` and leak no suppressed rule ID
  into HTML. The stale-count residual for other finding-count capabilities is R22-1.
- **Docs and evidence consistency at `c33dc69`:**
  - `docs/index.md:125` links `security-review-round21.md`; `docs/security-review-round20.md:242-245`
    accurately notes the CI residual closure; `docs/security-review-round21.md:296-309` remediation
    appendix claims match the code, tests and probes (R21-1 fixed for `exposure-scan`, R21-2
    fixed, 6 tests pass, CI residual closed). The historical sections of round 21 remain
    consistent with the `a0140df` snapshot they reviewed.
  - `docs/cli-reference.md:165-196` matches the implemented baseline contract, including the
    updated wording at `:178-183` that specifically scopes the capability-detail update to
    `exposure-scan`; `:185-196` match the 64 MiB bounded loader, fail-closed schema/file exit 2,
    id-matching caveat, trusted-input warning and action/pre-commit forwarding.
  - `docs/evidence/SESSIONS.md` and `docs/evidence/sessions.json` are consistent: 124 sessions,
    124 rows, all models `nexus-fireworks/auto`, token sums 31,297,891 input / 8,211,750 output.
    `docs/SUBMISSION.md:232,425`, `docs/SUBMISSION-CHECKLIST.md:47,164,186`,
    `docs/leaderboard.md:255` and the 21:34 UTC generated timestamp match the evidence.
  - `docs/evidence/COMMITS.md` says `92 of 97 commits carry a Coding-Agent trailer`, matching
    commit `46b6a2d` (97 commits, 92 trailers); the evidence snapshot predates `92db821`
    (98 commits, 93 trailers) and the merge `c33dc69` (99 commits, 94 trailers), which is the
    expected generation-time snapshot lag. `docs/NEXUS-LOG.md:35` cycle-23 row
    (`verify-all 43 steps 42 pass 1 skip; schema 112/0; link check 419/22/0; secret scan clean`)
    matches the local probes; `TASKS.md:41,58,63,67,68` counts (419 links, 6 tests) match;
    `T59`/`T60` claims are accurate except the R22-1 residual scope and live-CI not verified.
  - `CHANGELOG.md:9-19` cycle-23 entries are accurate for CI integration and the R21 fixes,
    except the OSError-guard wording noted in R22-2. `docs/testing.md:276` CI mapping has the
    step-number inaccuracy R22-3; `docs/testing.md:297` still names
    `docs/security-review-round6.md` as the latest round (pre-existing stale checklist line;
    see residual risks).
- **Hygiene and evidence checks at `c33dc69`:**
  - Changed-file hygiene probe over the 23 files changed in `a0140df..c33dc69`: 0 personal
    paths, 0 Unix user-home paths, 0 private-key/API-key patterns, 0 personal usernames; one
    `mailto:` test target using the reserved `.invalid` placeholder domain in
    `scripts/test_check_docs_links.py` (not a real address; `secret_scan.py` passes).
  - `python tools/secret_scan.py --all` -> `secret scan ok (--all)`, exit 0.
  - `python scripts/validate-schemas.py` -> `schema validation: checked=112 failed=0`, exit 0.

## Residual risks

- **R22-1 residual:** after baseline suppression, `native-binary-metadata` and
  `external-gitleaks` capability details can retain pre-baseline finding counts while summary,
  findings, SARIF and gate are consistent; docs scope the update to `exposure-scan`.
- **R22-2 residual:** `check-docs-links.py` OSError guards on `path.is_file()` and
  `resolved.is_file()` silently skip checking instead of reporting a broken entry; `anchors_for`
  returns empty anchors on open OSError (fail-closed only when an anchor link exists); no
  regression tests cover OSError behavior.
- **Docs-check approximation residuals (pre-existing):** anchor read remains a
  2,097,152-character text-mode bound (`MAX_ANCHOR_FILE_BYTES` at `scripts/check-docs-links.py:36`,
  read at `:193`) with silent truncation beyond the cap; `HTML_ATTR_RE` can match `name`/`id`
  substrings inside quoted attribute values; reference-style Markdown links/definitions and
  unquoted HTML attributes are unchecked; slugify is a GitHub approximation for nested
  links/emoji/HTML; raw control characters in echoed targets remain; `--verbose` duplicates
  output. The checker is now invoked by CI, closing the prior CI residual.
- **Pre-existing documentation drift:** `docs/testing.md:297` still says
  `docs/security-review-round6.md` is the latest round (stale since cycle 6; round 21 is the
  latest review before this document); `docs/testing.md:278` says dogfood-related fixture tests
  are in "step 8" (Node tests are section 8, not step 8); the `Test layout` table does not list
  `crates/nrea-cli/tests/baseline.rs`. None affect gates or security behavior.
- **Baseline trust and scope residuals (from round 21):** matching is by finding id only and is
  not bound to scan root, profile, policy or tool version beyond `schema_version`; a baseline
  can suppress a changed value/severity that still triggers the same rule and path, and can be
  reused across artifacts/policies with matching relative paths/ids. The docs disclose the id
  matching caveat and warn that a committed baseline is trusted input that can hide known
  findings; in CI keep it on a trusted branch or pass an explicit controlled path. Reusing a
  report generated with `--baseline` as the next baseline omits previously suppressed findings
  from the new baseline (they reappear on the next scan; stricter, not a bypass).
- **Evidence snapshot lag:** `docs/evidence/COMMITS.md` and `docs/evidence/SESSIONS.md` were
  generated at 21:34 UTC before `92db821`/merge `c33dc69` and before this review session; refresh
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
  `integrations/github-actions/action.yml`). CI baseline smoke test does not explicitly assert
  `findings == []`/suppressed count > 0 beyond the first-scan exit-1 check.
- **Release-state verification limitation:** cargo checks, full `verify-all`, Unity/MSVC e2e
  scripts and CLI rebuilds were not run per instruction; CLI probes used the existing release
  binary at `target/release/nrea.exe` (version `0.8.0`), whose `--baseline` output matched the
  committed source/tests and included the cycle-23 capability-detail update, but it was not
  rebuilt by this reviewer. Cycle-24 working-tree changes were not reviewed.

## Checks and test results

Environment: Windows host, Python 3.12.10, existing release binary `target/release/nrea.exe`
version `0.8.0`. Temp probes were directed to temporary directories under the approved temp
location and removed after review (no leftovers). No cargo commands were run, no temp repository
copy was made, no full `verify-all` was run, no web tools/paid calls were used, and no
commit/push occurred.

- Committed `c33dc69` script+test blobs extracted to a temp probe dir ->
  `Ran 6 tests in 0.065s`, OK, exit 0.
- `python scripts/check-docs-links.py` on the working tree (committed script) -> `docs link
  check: files=97 local_links=419 anchors=22 broken=0`, exit 0 before this document; `files=98
  local_links=419 anchors=22 broken=0`, exit 0 after adding this document (no local Markdown
  links added).
- Committed `c33dc69:scripts/check-docs-links.py` in-memory probes:
  `extract_html_anchor_ids('<A ID="Upper" name="Legacy"></A>')` = `['Upper', 'Legacy']`;
  `extract_html_anchor_ids('\u0130 <a id="x"></a>')` = `['x']`;
  `extract_html_anchor_ids('abc \u0130 <a id="x"></a>')` = `['x']`;
  `extract_html_anchor_ids('<<a id="x"></a>')` = `['x']`; timings `<a ` x8000 = 0.00001 s,
  `<a` x100000 = 0.03718 s, `<a ` x8000 + `>` = 0.00129 s, `<` x100000 = 0.03946 s.
- OSError monkeypatch probe: `Path.is_file` OSError for one of two docs files ->
  `files_checked=1, local_links=0, anchors_checked=0, broken=[]` (R22-2);
  `Path.read_text` OSError -> `broken=['docs\\a.md: cannot read file']`.
- Release-binary baseline probe on `fixtures/generic-release` (temp dir removed): first scan
  exit 1 (7 findings); rescan with `--baseline` exit 0, `summary.total=0`, `findings=[]`, note
  `Suppressed 7 finding(s) matching baseline report 'baseline.json' (matched by finding id).`,
  JSON `exposure-scan` detail `Scanned 11 files (2605 bytes) with 0 findings (7 suppressed by
  baseline).`, HTML contains the same detail and no `NREA-SRC-001`; exact CI Python assertion
  passed.
- Release-binary baseline probe on `fixtures/native-audit-demo/release/baseline` (temp dir
  removed): first scan exit 1 (6 findings); rescan with `--baseline` exit 0, `summary.total=0`,
  `findings=[]`, `exposure-scan` detail updated to `with 0 findings (6 suppressed by baseline)`,
  `native-binary-metadata` detail still `... with 5 native metadata finding(s). ...` (R22-1).
- Evidence/hygiene probes: `sessions.json` 124 entries, sum input 31,297,891 / output 8,211,750,
  models `['nexus-fireworks/auto']`; `SESSIONS.md` 124 rows and matching totals; commit/trailer
  counts `46b6a2d` 97/92, `92db821` 98/93, `c33dc69` 99/94; changed-file hygiene over 23 files
  in `a0140df..c33dc69` = 0 personal paths/usernames/keys and one reserved `.invalid` mailto
  target; `python tools/secret_scan.py --all` -> `secret scan ok (--all)`, exit 0;
  `python scripts/validate-schemas.py` -> `schema validation: checked=112 failed=0`, exit 0.
- Not run: `cargo fmt/clippy/test/build` (instruction: no cargo against shared target); full
  `scripts/verify-all.ps1` / `scripts/verify-all.sh`; full Unity/MSVC e2e scripts; Docker/GitHub
  Actions/live GitHub release verification (no web tools).

## Overall verdict

The merged `c33dc69` snapshot contains **no High, Medium or Critical code security defect** in
the reviewed cycle-23 additions. R21-1 is fixed for the reported `exposure-scan` capability:
`apply_baseline` updates its detail to remaining/suppressed counts, unit and integration
JSON/HTML assertions were added, and release-binary probes confirm the JSON/HTML outputs agree
with the recomputed summary and leak no suppressed findings into HTML; one Low residual (R22-1)
remains for the `native-binary-metadata` and `external-gitleaks` capability details that also
embed finding counts. R21-2 is fixed: `extract_html_anchor_ids` scans the original line without
whole-line lowercasing, the U+0130 regression is covered directly and through `check_files`,
6 tests pass, and hostile-line behavior remains linear; the new OSError guards are fail-closed
for `read_text`/`open` but silently skip on `is_file` OSError (Low R22-2, with changelog wording
overstatement). The CI workflow security posture is sound (read-only token, pinned action SHAs,
`persist-credentials: false`, pinned Python setup); the docs link check and tests run as
intended (97 files, 419 local links, 22 anchors, 0 broken; 6 tests pass), and the incremental
baseline smoke test passes on the existing release binary with the committed assertion. The
new `docs/testing.md:276` CI mapping has a Low documentation accuracy error (R22-3); round-21
remediation appendix, round-20 CI residual note, CLI reference, index link and session/token
evidence are accurate, with only expected evidence snapshot lag and pre-existing stale
`docs/testing.md:297`/`:278` wording noted as residuals. No commit, push, merge or source edit
was performed by this reviewer; the only file written is this document.

## Post-review remediation (cycle 24 development branch)

- **R22-1 fixed:** `crates/nrea-cli/src/baseline.rs` `apply_baseline` now updates
  `exposure-scan` as before and appends `Baseline suppressed <n> finding(s); <remaining>
  total findings remain.` to every other capability detail that mentions findings (including
  `native-binary-metadata` and `external-gitleaks`); unit test covers all three capability
  styles. `docs/cli-reference.md` now describes the broader capability-detail update.
- **R22-2 fixed:** `scripts/check-docs-links.py` now reports `cannot stat file` when
  `path.is_file()` raises OSError and `cannot stat target <target>` when `resolved.is_file()`
  raises OSError (instead of silently skipping), while keeping `cannot read file` and empty-anchor
  behavior; tests mock OSError for `is_file`, `read_text`, and `open` (7 tests pass).
  `CHANGELOG.md` wording aligned with the fail-closed behavior.
- **R22-3 fixed:** `docs/testing.md` CI mapping now matches `verify-all.ps1` steps 5-7 (secret
  scan, schema validation, docs link check) and lists `test_check_docs_links.py` as optional
  Python test step 11 / `verify-all.sh` Python tests; stale "round6 is latest" checklist line
  updated to round 22 and dogfood fixture-test wording updated to steps 8-42.
