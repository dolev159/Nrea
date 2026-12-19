# Security review round 21 - cycle-22 additions and round-20 remediation verification

Date: 2026-12-16 (UTC)
Reviewer: independent read-only subagent review of merged snapshot `a0140df` (merge
`merge: protection R&D cycle 22 (incremental scan baselines, security round 20 fixes)`, branch
`feat/protection-cycle23` working tree based on that commit); no commit/push/merge performed
State reviewed: commit `a0140df` (tree includes cycle-22 baseline feature, round-20 fixes,
scripts, docs and evidence)
Status: review only; no source/test/evidence/doc edits other than this document. The only file
written by the reviewer is this document.

Working-tree note: another session modified tracked files for cycle 23 while this review was in
progress (the working tree differed from `a0140df` in nine files by the end of the review). All
findings, line numbers and probe inputs below were verified against committed `a0140df` blobs
(via `git show` and in-memory/extracted committed scripts); no repository snapshot was copied.
Read-only probes used temporary directories under the approved temp location and existing repo
binaries/Python/Node; all temp probes were removed after use. No cargo commands, no full
`verify-all`, no web tools and no paid calls were used.

## Scope

1. Review cycle-22 additions and fixes:
   - Incremental scan baselines: `crates/nrea-cli/src/baseline.rs`,
     `crates/nrea-cli/tests/baseline.rs`, `crates/nrea-cli/src/main.rs` (`--baseline` on
     `nrea scan`), `crates/nrea-cli/tests/completions.rs`, GitHub Action
     `integrations/github-actions/action.yml` `baseline` input, pre-commit scripts
     `scripts/pre-commit-nrea.ps1` and `scripts/pre-commit-nrea.sh` (`--baseline` /
     `NREA_PRECOMMIT_BASELINE`), and docs (`docs/cli-reference.md`, `docs/ci-integration.md`,
     `README.md`, `integrations/github-actions/README.md`).
   - Cycle-22 remediation of round-20 findings R20-1 and R20-2:
     `scripts/check-docs-links.py` case-insensitive `<A>` and multi-attribute anchor scanning,
     early exit in `strip_markdown_links` for unclosed `[`, `scripts/test_check_docs_links.py`
     (5 tests plus hostile-line scanner tests), `docs/testing.md` optional-test prose,
     `docs/index.md` round-20 link, and the remediation appendix in
     `docs/security-review-round20.md`.
2. Verify R20-1 and R20-2 remediation at `a0140df`.
3. Identify new Low/Medium/High findings with file:line evidence, residual risks and
   verified-good controls.

## Methodology

- Static reading of the cycle-22 diff (`7d08224..a0140df`, 29 changed files) and in-scope files
  at `a0140df`; all line references use committed `a0140df` blobs.
- Read-only CLI probes with the existing release binary `target/release/nrea.exe` (reports
  version `0.8.0` and exposes `--baseline` on `scan`; source behavior cross-checked) in temporary
  directories under the approved temp location, removed afterwards.
- Read-only pre-commit script probes: Windows PowerShell script against the real binary and a
  fake executable; bash script (Git Bash/WSL bash 5.2) against a fake `nrea` argument logger to
  inspect exact quoting/forwarding. The committed `action.yml` "Run nrea scan" shell block was
  extracted from the `a0140df` blob and run in bash with a fake `nrea` to verify empty-baseline
  array handling and quoting.
- In-memory execution of the committed `a0140df:scripts/check-docs-links.py` blob for anchor
  variants, hostile-line timings and synthetic `check_files` roots; the committed
  `scripts/check-docs-links.py` and `scripts/test_check_docs_links.py` blobs were extracted into
  a temporary probe directory and the 5 tests run there.
- Python hygiene probes over all 29 files changed in `7d08224..a0140df` (committed blobs);
  `python tools/secret_scan.py --all`; `python scripts/validate-schemas.py`;
  `python scripts/check-docs-links.py`.
- No cargo commands were run (instruction: lead is building in the shared target), no temp
  repository copy was made, no full `verify-all` was run, no web tools or paid calls were used,
  and no commit/push occurred.

## Round 20 remediation verification (R20-1..R20-2)

| # | Round 20 finding | Status at `a0140df` | Evidence / notes |
|---|---|---|---|
| R20-1 | Low: docs-link checker anchor scanner lost case-insensitive `<A>` matching and multi-attribute anchors | **Fixed (residual Low R21-2 Unicode index shift)** | At `a0140df` `scripts/check-docs-links.py:82-102` now scans a lower-cased copy (`:84`) with `lower.find("<a", i)` (`:88`) and collects every `name`/`id` attribute with `HTML_ATTR_RE.finditer(tag)` (`:97`). Committed-blob probes: `extract_html_anchor_ids('<A ID="Upper" name="Legacy"></A>')` returns `['Upper', 'Legacy']`; `<A id="upper"></A>` returns `['upper']`; synthetic `check_files` with `<A id="upper"></A>` and `<a id="first" name="second"></a>` resolves links to `#upper`, `#first`, `#second` (3 anchors checked, 0 broken). `strip_markdown_links` early exit at `:117-119` removes the unclosed-`[` quadratic residual: `strip_markdown_links("[" * 100000)` = 0.000088 s (result unchanged), `slugify("[" * 100000)` = 0.000461 s. Hostile timings on committed blob: `<a ` x8000 = 0.000025 s, `<a` x100000 = 0.0169 s, `<a ` x8000 + `>` = 0.000588 s. `scripts/test_check_docs_links.py:110-121` adds direct hostile-line scanner tests and uppercase/multi-attribute anchor coverage (`:117-118`); committed script+test blobs run `Ran 5 tests in 0.056s`, OK. Docs check at `a0140df` = `files=96 local_links=418 anchors=22 broken=0` (418 after the round-20 index link; 417 before, matching the appendix claim at `docs/security-review-round20.md:237`). Residual Unicode edge case is R21-2 below. |
| R20-2 | Low: `docs/testing.md` prose still described optional tests as mandatory | **Fixed** | `docs/testing.md:85-87` now lists `scripts/test_summarize_ai_runs.py`, `scripts/test_offline_eval.py`, `scripts/test_check_docs_links.py` and `scripts/test_java_reconstruct_prep.py` as skipped if not present; this matches the optional registrations in both verify-all harnesses (`scripts/verify-all.ps1` `Optional = $true` for the same four; `scripts/verify-all.sh` optional flag `1` for the same four), and the table rows at `docs/testing.md:79,81` match. `docs/index.md:124` links `security-review-round20.md` and the docs check reports 0 broken links. `docs/security-review-round20.md:230-241` remediation claims match probes (5 tests pass, 96/417/22/0 before index link, uppercase/multi-attribute anchors and hostile scanners fixed, optional prose fixed); only the R20-1 residual noted in R21-2 remains. |

No Medium, High or Critical code security defect was identified in the reviewed cycle-22
additions. Two Low findings are listed below.

## New findings

| # | Severity | File:line | Issue | Impact / evidence | Fix |
|---|---|---|---|---|---|
| R21-1 | **Low** (report/output consistency after baseline suppression; no gate bypass) | `crates/nrea-scan/src/scan.rs:734-742` (`capabilities[id="exposure-scan"].detail` is formatted as `"Scanned {} files ({} bytes) with {} findings."` using pre-suppression `findings.len()` at `:741`); `crates/nrea-cli/src/baseline.rs:15-32` (removes findings and recomputes only `report.summary` at `:31`); `crates/nrea-cli/src/main.rs:554-566` (writes the filtered report with preserved capabilities); `crates/nrea-report/src/html.rs:383` (Findings card uses recomputed `scan.summary.total`) and `:735-745` (capability detail rendered verbatim); compare `docs/cli-reference.md:178-180` ("outputs contain only the remaining (new) findings, the summary is recomputed from them, assets and capability metadata are preserved") | After `--baseline` suppresses findings, the JSON report and HTML dashboard show the recomputed summary/findings as 0 new findings while the `exposure-scan` capability detail still states the pre-baseline finding count. Probe with the release binary on a temp release (`src/main.c` + `docs/dev-notes.md`, 3 findings): baseline scan exits 1 with 3 findings; rescan with `--baseline baseline.json --json current.json --html current.html --sarif current.sarif` exits 0 with `summary.total=0`, `findings=[]`, completeness note `Suppressed 3 finding(s) matching baseline report 'baseline.json' (matched by finding id).`, SARIF `results=0`/`rules=0`, HTML `Findings` card 0 and `No findings matched the configured policy...`, and HTML contains the suppressed note with no `NREA-SRC-001`; however both JSON and HTML `exposure-scan` detail read `Scanned 2 files (96 bytes) with 3 findings.` This contradicts the dashboard's "No findings" message and could confuse an operator reviewing baseline adoption. The gate itself is not bypassed: `report.findings_at_or_above` (`crates/nrea-core/src/model.rs:176`) uses the recomputed summary (`crates/nrea-cli/src/main.rs:595`), and the findings arrays are filtered. | After `apply_baseline`, update or append to the `exposure-scan` capability detail to reflect the remaining findings (or explicitly state both pre- and post-baseline counts), or document that capability detail retains the pre-baseline count; add an integration assertion that capability detail agrees with `summary.total` after suppression. |
| R21-2 | **Low** (fail-closed docs-check quality edge case; no runtime/gate/network impact) | `scripts/check-docs-links.py:84` (`lower = line.lower()`), `:88` (`start = lower.find("<a", i)`), `:92` (`line[after].isspace()`), `:96` (`tag = line[after:end]`) | `extract_html_anchor_ids` derives search offsets from a lower-cased copy of the line but indexes the original line with those offsets. Python `str.lower()` can change string length (for example U+0130 LATIN CAPITAL LETTER I WITH DOT ABOVE lowercases to two code points), so any such character before `<a ...>` shifts all subsequent indices: `line[after]` points at the wrong character and anchors on that line are missed. Committed-blob probe: `extract_html_anchor_ids('\u0130 <a id="x"></a>')` returns `[]` (and `extract_html_anchor_ids('abc \u0130 <a id="x"></a>')` returns `[]`); synthetic `check_files` on a Markdown file containing `abc \u0130 <a id="x"></a>` with link `[link](u.md#x)` reports `missing anchor #x` even though the explicit anchor exists. The R20-1 uppercase/multi-attribute fix itself works on ASCII inputs, and current repository docs are ASCII (no current impact). This is a false missing-anchor failure (fail-closed), not a gate bypass or injection. | Avoid whole-line lowercasing for index search; scan the original line for `<` followed by `a`/`A` and whitespace (or use an ASCII case-insensitive regex/finditer over the original line so offsets stay aligned). Add a regression test with a length-changing lowercase character (U+0130) before an `<a id=...>` anchor. |

## Area assessment and verified-good controls

- **Incremental baseline fail-closed file/schema handling (reviewed at `a0140df`):**
  - `nrea scan --baseline` is wired through `Commands::Scan` (`crates/nrea-cli/src/main.rs:109`)
    and `cmd_scan` (`:533-600`). The baseline is loaded with the shared bounded `load_json`
    loader (`:515-527`, `MAX_JSON_INPUT_BYTES = 64 * 1024 * 1024` at `:516`, `take(MAX + 1)` at
    `:519`, size rejection at `:522-526`), matching the documented 64 MiB bound.
  - Schema validation occurs immediately after load and before `apply_baseline` and before any
    output write (`:546-554`); unsupported `schema_version` returns exit 2 with the offending
    value in stderr (`:548-553`), and missing/unreadable/malformed files return exit 2 from
    `load_json` before outputs are written (`:547`).
  - Binary probes (temp dirs removed): missing baseline with `--json` exits 2 and does not create
    the output; malformed JSON exits 2 and does not create output; `schema_version` `999` exits
    2 and leaves a pre-existing output sentinel untouched; baseline path that is a directory,
    a JSON array, or an empty `--baseline ''` argument all exit 2 without creating output. The
    integration test at `crates/nrea-cli/tests/baseline.rs:156-191` covers unsupported schema and
    missing file (exit 2, no JSON output). `scan_directory` runs before baseline load, but the
    scan is read-only and no output is written until after baseline validation.
- **Suppression semantics, duplicate handling and gate behavior:**
  - `apply_baseline` (`crates/nrea-cli/src/baseline.rs:15-32`) counts baseline occurrences by
    `finding.id` in a `BTreeMap` (`:16-19`) and consumes one occurrence per suppressed current
    finding (`:21-30`), so one historical entry cannot suppress more than one current finding.
    Summary is recomputed from remaining findings (`:31`) and the gate uses
    `report.findings_at_or_above` (`crates/nrea-cli/src/main.rs:595`), which reads the
    recomputed `summary` (`crates/nrea-core/src/model.rs:176`).
  - Unit tests (`crates/nrea-cli/src/baseline.rs:83-124`) cover suppression by id plus summary
    recomputation (`:84`), duplicate baseline entries consumed one-for-one (`:104`), and empty
    baseline preserving findings (`:118`). Integration tests
    (`crates/nrea-cli/tests/baseline.rs:75-153`) cover the full flow: initial scan 3 findings
    exit 1, rescan with baseline exit 0 with 0 findings, completeness note and stdout message,
    HTML not containing `NREA-SRC-001`, then a new source file producing 1 high finding exit 1.
  - Binary probe confirmed: baseline suppresses all 3 known findings and exits 0; completeness
    note records the suppressed count and basename; JSON/HTML/SARIF contain no known findings
    (SARIF results=0, rules=0, executionSuccessful=true; HTML no `NREA-SRC-001`); gate fails
    when a new high finding appears. Changing a baseline finding's severity while keeping the
    same id still suppresses by id (exit 0, remaining 0), matching the explicit documentation
    caveat at `docs/cli-reference.md:188-191`.
- **Path/label hygiene:**
  - The completeness note and stdout use `path_label` (`crates/nrea-cli/src/main.rs:555-562`),
    which returns only the basename (`crates/nrea-core/src/fsutil.rs:73-80`, canonicalized
    basename with fallback and `"artifact"` fallback). Binary probe with a baseline filename
    containing a space (`base line.json`) recorded `Suppressed 2 finding(s) matching baseline
    report 'base line.json' (matched by finding id).` and the JSON report contained no temp
    directory path. Error messages from `load_json` still print the full path to stderr
    (pre-existing loader behavior); the documented basename guarantee applies to the report
    note, not CLI errors.
- **Pre-commit scripts (PowerShell and bash):**
  - `scripts/pre-commit-nrea.ps1:12` accepts `-Baseline` or `NREA_PRECOMMIT_BASELINE`, and
    `:29-33` builds an argument array and splats it to the native command (`& $Nrea @scanArgs`),
    adding `--baseline` only when non-empty. Probes: pass with baseline path containing spaces
    exits 0 and prints PASS; without baseline on the fixture exits 1 and prints FAIL; missing
    baseline exits 2 and prints ERROR; `NREA_PRECOMMIT_BASELINE` env value passes and exits 0;
    whitespace-only baseline exits 2; the scanned release tree was unchanged after all runs.
  - `scripts/pre-commit-nrea.sh:11,21` documents and reads `--baseline` /
    `NREA_PRECOMMIT_BASELINE`; `:63-71` parses `--baseline` and `--baseline=` with missing-value
    usage error exit 2; `:100-105` forwards `--baseline "$BASELINE"` only when non-empty and
    propagates the CLI status. Fake-`nrea` probes (bash 5.2) confirmed: paths with spaces are
    passed as single quoted arguments, env baseline is forwarded, `--baseline=` empty omits the
    flag (stricter scan), missing value exits 2 with "requires a value", unknown argument exits
    2, CLI exit 1 becomes script exit 1 with FAIL, CLI exit 2 becomes ERROR exit 2. Both scripts
    remain read-only (no `--json`/`--sarif`/`--html`; no protect/harden).
- **GitHub Action `baseline` input:**
  - `integrations/github-actions/action.yml:16-19` defines `baseline` default empty; `:67` passes
    it through an environment variable (not direct expression interpolation into `run`), and
    `:74-90` builds a bash array `baseline_args=(--baseline "$NREA_BASELINE")` only when
    non-empty, expanding `"${baseline_args[@]}"` quoted in both SARIF and JSON branches.
  - The committed "Run nrea scan" shell block extracted from `a0140df` was run under bash 5.2
    with a fake `nrea`: with `NREA_BASELINE` empty and `set -u`, the empty array expansion
    succeeds and `--baseline` is absent; with a baseline path containing spaces and
    `NREA_SARIF=true`, the exact baseline path is passed as one argument along with `--sarif`,
    and output/SARIF directories are created. No shell injection path was found. The scan step
    still fails the job on CLI exit 2 (missing/invalid baseline), and JSON/SARIF upload steps
    remain `if: always()` with the pre-existing caveat documented in
    `docs/ci-integration.md:143-147`.
  - Minor doc consistency note (not a finding): the `baseline` input description at
    `action.yml:17` and the action input row at `docs/ci-integration.md:141` omit the explicit
    "Treat as trusted input" phrase that is present in `integrations/github-actions/README.md:12`
    and the CLI reference trust paragraph (`docs/cli-reference.md:191-193`).
- **Completions and CLI surface:**
  - `crates/nrea-cli/tests/completions.rs:64` adds `--baseline` to the 48-entry long-flag list;
    the release binary's `completions bash` and `completions fish` output includes `--baseline`
    on `scan` with the documented suppression description. `nrea scan --help` lists `--baseline`
    as an optional value. No completion regression observed.
- **Docs claims:**
  - `docs/cli-reference.md:165-195` matches the implemented contract: id-based matching with
    one baseline occurrence per suppressed current finding (`:175-178`), recomputed summary and
    preserved metadata (`:178-182`; see R21-1 for the stale capability count consequence),
    `schema_version` `1.0` (`:184-186`, matching `REPORT_SCHEMA_VERSION` in
    `crates/nrea-core/src/lib.rs`), 64 MiB bounded loader (`:185`, matching
    `main.rs:515-527`), exit 2 without outputs on unsupported schema/missing file (`:186`),
    same-id changed-value caveat and trusted-input warning (`:188-194`), and forwarding through
    the action and pre-commit options (`:194-195`).
  - `docs/ci-integration.md:60,97,141-147`, `README.md:72`, and
    `integrations/github-actions/README.md:12,28-29` agree with the scripts/action behavior.
    `docs/testing.md:79-88`, `docs/index.md:124`, and
    `docs/security-review-round20.md:230-241` agree with probes except R21-2 residual in the
    R20-1 remediation claim.
- **Hygiene and evidence checks at `a0140df`:**
  - `python tools/secret_scan.py --all` -> `secret scan ok (--all)`, exit 0.
  - `python scripts/validate-schemas.py` -> `schema validation: checked=112 failed=0`, exit 0.
  - `python scripts/test_check_docs_links.py` -> `Ran 5 tests`, OK, exit 0 (also verified by
    running committed `a0140df` script+test blobs extracted to a temporary probe directory:
    `Ran 5 tests in 0.056s`, OK).
  - `python scripts/check-docs-links.py` at snapshot -> `docs link check: files=96
    local_links=418 anchors=22 broken=0`, exit 0.
  - Changed-file hygiene probe over the 29 files changed in `7d08224..a0140df` at committed
    `a0140df`: 0 drive-user paths, 0 Unix user-home paths, 0 private-key/API-key patterns, 0
    personal-username matches; one `mailto:` test target using the reserved `.invalid`
    placeholder domain in `scripts/test_check_docs_links.py` (not a real address;
    `secret_scan.py` passes).

## Residual risks

- **R21-1 residual:** `capabilities[id="exposure-scan"].detail` keeps the pre-baseline finding
  count after suppression in JSON and HTML; summary/findings/SARIF/gate are consistent. No
  current test asserts the capability detail after suppression.
- **R21-2 residual:** `extract_html_anchor_ids` misaligns indices when a length-changing
  lowercase character (such as U+0130) precedes `<a ...>` on the same line; fail-closed docs
  check only, no current repository docs affected (ASCII).
- **Baseline trust and scope residuals:** matching is by finding id only and is not bound to
  scan root, profile, policy or tool version beyond `schema_version`; a baseline can suppress a
  changed value/severity that still triggers the same rule and path, and can be reused across
  artifacts/policies with matching relative paths/ids. The docs explicitly disclose the id
  matching caveat and warn that a committed baseline is trusted input that can hide known
  findings; in CI keep it on a trusted branch or pass an explicit controlled path, and note that
  a baseline file modifiable by a pull request can hide findings introduced by that pull request.
  Reusing a report generated with `--baseline` as the next baseline omits previously suppressed
  findings from the new baseline (they reappear on the next scan; stricter, not a bypass).
- **Baseline output-label residuals:** `path_label` canonicalizes the path, so a symlink
  baseline is labeled with the target file's basename (still a basename, never absolute);
  control characters in a local filename can appear in the completeness note/stdout (JSON and
  HTML escape them); CLI error messages include the full baseline path on stderr (pre-existing
  loader behavior). Baseline schema errors echo the untrusted `schema_version` string to stderr
  (trusted-input file).
- **Test coverage gaps:** baseline integration tests do not cover malformed JSON, a baseline
  filename with spaces/basename label, SARIF output filtering, or the stale capability detail
  (R21-1); `scripts/test_check_docs_links.py` has no Unicode index-shift test (R21-2). Add
  targeted tests with the fixes.
- **Pre-existing residuals from earlier rounds:** R15-1/R15-2 config symlink-follow and trusted
  auto-discovered config (mitigated by `--no-config`); R15-3 `SafeExceptionMessage`
  quote/newline redaction boundary; R15-4 non-atomic Unity e2e evidence publish and single-scan
  zero-severity gaps; .NET verifier/offline evaluator check-then-open/TOCTOU and path handling;
  earlier review-round residuals (Unix archive permissions, descendant process cleanup, external
  adapter probes, legacy encryption memory cap, server isolation limiter eviction, Node/Python
  TOCTOU, paid-LLM approval provenance, CI mutable tags). At committed `a0140df`,
  `.github/workflows/ci.yml` still does not invoke `scripts/check-docs-links.py` or
  `scripts/test_check_docs_links.py` (the checker is wired into local verify-all harnesses;
  pre-existing residual); the composite action continues to reference
  `actions/upload-artifact@v4` and `github/codeql-action/upload-sarif@v3` by tag (pre-existing
  residual, also noted in `integrations/github-actions/README.md` Limitations). A stale SARIF
  file from an earlier step could be uploaded when a scan exits 2 before writing a new SARIF
  file (pre-existing behavior; the docs describe the missing-file failure case).
- **Release-state verification limitation:** live GitHub release/workflow/asset-hash claims were
  not independently verified live (local-only, no web tools); cargo checks, full `verify-all`,
  Unity/MSVC e2e scripts and CLI rebuilds were not run per instruction. CLI probes used the
  existing release binary at `target/release/nrea.exe`; its `--baseline` behavior matched the
  committed source and tests, but it was not rebuilt by this reviewer.

## Checks and test results

Environment: Windows host, Python 3.12.10, bash 5.2.21 (WSL/Git Bash path), existing release
binary `target/release/nrea.exe` version `0.8.0`. Temp probes were directed to temporary
directories under the approved temp location and removed after review (no leftovers). No cargo
commands were run, no temp repository copy was made, no full `verify-all` was run, no web
tools/paid calls were used, and no commit/push occurred.

- `python scripts/test_check_docs_links.py` -> `Ran 5 tests`, OK, exit 0; committed `a0140df`
  script+test blobs extracted to a temp probe dir -> `Ran 5 tests in 0.056s`, OK, exit 0.
- `python scripts/check-docs-links.py` at snapshot -> `docs link check: files=96
  local_links=418 anchors=22 broken=0`, exit 0.
- Committed `a0140df:scripts/check-docs-links.py` in-memory probes: uppercase/multi-attribute
  anchors return `['Upper', 'Legacy']` / `['upper']`; synthetic `check_files` resolves
  `#upper`, `#first`, `#second` (0 broken, 3 anchors checked); hostile timings `<a ` x8000 =
  0.000025 s, `<a` x100000 = 0.0169 s, `<a ` x8000 + `>` = 0.000588 s, `strip_markdown_links("[" *
  100000)` = 0.000088 s (unchanged), `slugify("[" * 100000)` = 0.000461 s; Unicode probe
  `extract_html_anchor_ids('\u0130 <a id="x"></a>')` = `[]` and synthetic `check_files` reports
  `missing anchor #x`.
- Release-binary baseline probes (temp dirs removed): full flow exit 1 -> baseline suppress all
  3 -> exit 0 with `summary.total=0`, findings empty, SARIF results=0/rules=0, HTML no
  `NREA-SRC-001`; stale capability detail `Scanned 2 files (96 bytes) with 3 findings.` in JSON
  and HTML (R21-1); missing/malformed/schema-999/directory/array/empty-arg baseline all exit 2
  with no new output, pre-existing sentinel preserved, spaced baseline filename label
  `base line.json` with no temp path in JSON; same-id changed-severity baseline suppresses
  (documented).
- Pre-commit probes: PowerShell pass/no-baseline/missing-baseline/env-baseline/space-baseline
  exit codes 0/1/2/0/2 and release tree unchanged; bash script fake-`nrea` argument probes
  confirmed quoting, env forwarding, `--baseline=` omission, missing-value/unknown-arg exit 2,
  and status propagation; committed `action.yml` run block fake-`nrea` probes confirmed
  empty-array handling under `set -u`, spaced baseline/SARIF arguments and directory creation.
- Hygiene: changed-file probe over 29 files in `7d08224..a0140df` = 0 personal paths/usernames/
  keys and one reserved `.invalid` mailto target; `python tools/secret_scan.py --all` ->
  `secret scan ok (--all)`, exit 0; `python scripts/validate-schemas.py` -> `schema validation:
  checked=112 failed=0`, exit 0.
- Not run: `cargo fmt/clippy/test/build` (instruction: no cargo against shared target); full
  `scripts/verify-all.ps1` / `scripts/verify-all.sh`; full Unity/MSVC e2e scripts; Docker/GitHub
  Actions/live GitHub release verification (no web tools).

## Overall verdict

The merged `a0140df` snapshot contains **no High, Medium or Critical code security defect** in
the reviewed cycle-22 additions. R20-1 is fixed: `extract_html_anchor_ids` recognizes uppercase
`<A>` and all `name`/`id` attributes, `strip_markdown_links` exits early on unclosed `[`, 5 unit
tests pass, hostile-line scanner tests were added, and the docs check is clean (96 files, 418
local links, 22 anchors, 0 broken), with one new Low Unicode index-shift edge case (R21-2). R20-2
is fixed: `docs/testing.md` optional-test prose matches both verify-all harnesses, and
`docs/index.md` links the round-20 review. The incremental baseline feature is fail-closed on
missing/malformed/unsupported-schema files (exit 2, no outputs written), enforces one-for-one
id suppression with duplicate handling and recomputed summary/gate, filters JSON/SARIF/HTML
findings, records the suppressed count and basename only, and is wired safely through the
pre-commit scripts, composite action and completions. Two new Low findings are reported: R21-1
(stale pre-baseline finding count retained in the `exposure-scan` capability detail in JSON/HTML
after suppression, an output-consistency issue with no gate bypass) and R21-2 (Unicode
length-changing lowercase index shift in `extract_html_anchor_ids`, fail-closed docs-check only).
Residual risks and verified-good controls are listed above. No commit, push, merge or source
edit was performed by this reviewer; the only file written is this document.

## Post-review remediation (cycle 23 development branch)

- **R21-1 fixed:** `crates/nrea-cli/src/baseline.rs` `apply_baseline` now updates the
  `exposure-scan` capability detail after suppression, replacing `with <pre> findings.` with
  `with <post> findings (<suppressed> suppressed by baseline).` (with an append fallback if the
  detail format differs). Unit test asserts `Scanned 2 files (96 bytes) with 1 findings (2
  suppressed by baseline).`; integration test asserts JSON and HTML capability detail read
  `with 0 findings (3 suppressed by baseline)` after suppressing all known findings.
- **R21-2 fixed:** `scripts/check-docs-links.py` `extract_html_anchor_ids` no longer lowercases
  the whole line (which could shift indices for length-changing Unicode characters such as
  U+0130); it scans the original line for `<` followed by `a`/`A` and whitespace. Regression
  tests cover `\u0130 <a id="x"></a>` directly and through `check_files`; tests now 6 pass.
- **CI residual closed (cycle 23):** `.github/workflows/ci.yml` now runs the docs link checker,
  its tests, and an incremental baseline smoke test.
