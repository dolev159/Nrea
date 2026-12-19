# Security review round 44 - cycle-46 additions and R43 remediation

Date: 2026-12-17 (UTC)
Reviewer: independent read-only subagent review of merged snapshot `85256b2` (main, merge
`merge: refresh cycle 46 evidence and submission counts`), branch context
`feat/protection-cycle47`; no commit/push/merge performed
State reviewed: commit `85256b2` (includes cycle-46 merge `db3ca60` / `45c63c1`: schema
reserved-name hardening, expanded path self-check, optional `external_sbom` docs alignment,
external adapter disabled-SBOM assertion, R43-1/R43-2 remediation, round-43 docs index/testing/
roadmap updates; refreshed evidence 146 sessions / 41,031,822 in / 9,705,107 out at 07:01 UTC;
docs link count 447 local links / 23 anchors / 0 broken)
Status: review only; no source/test/evidence/doc edits other than this document. The only file
written by the reviewer is `docs/security-review-round44.md`.

Working-tree note: while this review ran, another session began uncommitted cycle-47 working-tree
changes (observed in `crates/nrea-scan/src/external.rs`, `CHANGELOG.md`, `STATUS.md`, `TASKS.md`
and `docs/nexus-build-log.md`; including a Syft output helper refactor/test). Those changes were
not reviewed. All findings, line numbers and quotes below were verified against committed
`85256b2` blobs via `git show`/`git grep` and in-memory Python/Node reads; no repository snapshot
was copied. Probes used temporary directories under the approved temp location and were removed
after use (0 leftovers). No cargo commands, no full `verify-all`, no web tools, no paid calls and
no commit/push were used.

## Scope

1. Cycle-46 schema canonical path hardening: reserved Windows device names with ASCII spaces
   before an extension in `schemas/assets.schema.json` and `schemas/manifest.schema.json`, and
   the expanded `scripts/validate-schemas.py` path self-check.
2. Cycle-46 documentation alignment for the optional `external_sbom` report field in
   `README.md`, `docs/protection-audit.md`, `docs/roadmap.md` and `docs/release-candidate.md`,
   plus docs index/testing/round-43 metadata and cycle-46 log entries.
3. Cycle-46 external adapter test asserting no SBOM summary when adapters are disabled
   (`crates/nrea-scan/src/external.rs`), and verification of R43-1/R43-2 remediation from
   `docs/security-review-round43.md`.
4. Read-only probes against committed `85256b2` blobs, Python `jsonschema` Draft 2020-12,
   Node v24.14.1 `RegExp`, and the existing release binary (`target/release/nrea.exe`, version
   `0.8.0`, not rebuilt by the reviewer).

## New findings

| # | Severity | File:line | Issue | Impact / evidence | Fix |
|---|---|---|---|---|---|
| R44-1 | **Low** (documentation consistency; no runtime security impact) | `docs/release-candidate.md:74-77` | The cycle-history paragraph ends at cycle 45 ("cycle 45 adds optional `external_sbom` report summary and round-42 fixes") and omits cycle 46, even though cycle 46 modified this same file at `docs/release-candidate.md:182-185` and is recorded in `CHANGELOG.md:9-15`, `STATUS.md:142-144`, `docs/NEXUS-LOG.md:59` and `docs/nexus-build-log.md:314-319`. Cycle 45 added cycles 44-45 to this paragraph in `6db4550`; cycle 46 did not append its own entry. | The release-candidate verification history is stale/incomplete for cycle 46 (schema reserved-name hardening and self-check, `external_sbom` docs alignment, round-43 fixes). No false runtime claim was found and no security behavior changes; documentation-only consistency gap. | Append a cycle-46 sentence to `docs/release-candidate.md:74-77`, for example: "cycle 46 hardens reserved-name schema paths with spaces before extensions, expands the validate-schemas self-check, aligns `external_sbom` summary docs and adds round-43 fixes." |

No High or Medium new security defect was identified in the reviewed cycle-46 additions. One
Low finding is reported: R44-1 (release-candidate cycle history omits cycle 46). R43-1 and R43-2
are both remediated and verified.

## R43-1 remediation verification (schema reserved-name space forms)

### Status: remediated and verified

- `schemas/assets.schema.json:43` and `schemas/manifest.schema.json:19` now carry the same
  278-character path pattern (verified byte-identical in memory). The reserved-name lookahead
  changed from an optional extension immediately after the device name to
  `(?:[Cc][Oo][Nn]|...|[Ll][Pp][Tt][1-9])(?: *)(?:\.[^/]*)?(?:/|$)`, allowing zero or more ASCII
  spaces between the reserved device name and the optional extension.
- This matches runtime `is_windows_reserved_name` (`crates/nrea-core/src/fsutil.rs:363-376`):
  split at the first `.` (`:364`), `trim_end_matches(' ')` then ASCII uppercase (`:365`), then
  match `CON`/`PRN`/`AUX`/`NUL` or 4-byte `COM`/`LPT` + ASCII digit `1`-`9` (`:366-375`).
  Runtime rejects such paths through `validate_rel_component` (`:333-361`) and `validate_rel`
  (`:377-397`).
- In-memory `jsonschema` Draft 2020-12 validation against the committed `85256b2` schemas
  rejected all 12 R43-1 forms in both `assets.schema.json` and `manifest.schema.json`:
  `con .txt`, `CON .txt`, `CON  .txt`, `COM1 .txt`, `assets/COM1 .txt`, `a/aux .txt`,
  `a/nul .txt`, `a/prn .txt`, `a/lpt9 .txt`, `a/CON .txt`, `a/CON  .txt` and `a/con .txt/b`.
  The previous pattern (simulated in memory by removing `(?: *)`) accepted all 12, confirming
  the change is discriminating.
- Valid controls remained accepted in both schemas: `README.txt`, `assets/nested.dat`,
  `unicode-?.txt`, `console.txt`, `console`, `con file.txt`, `COM0 .txt`, `LPT0 .txt`,
  `con0.txt` and `a/.hidden`. The `console.txt` control guards against over-rejecting
  non-reserved names with a reserved prefix, while `COM0 .txt`/`LPT0 .txt` match runtime's
  `COM0`/`LPT0` allowance.
- A 989-case comparison across reserved bases (mixed case, `COM1`-`COM9`, `LPT1`-`LPT9`,
  `COM0`/`LPT0`, `COM10`, `console`, `conin$`/`conout$`, etc.), suffixes (no extension, plain
  extension, one to three spaces before extension, multi-dot extensions, trailing space/dot,
  space-without-extension) and nested paths (`a/<name>/b.txt`) matched runtime component rules
  with zero reserved-space mismatches. The only two differences were `assets//nested.dat` and
  `assets/nested.dat/`, where the schema intentionally rejects non-canonical forms that the
  asset/integrity canonical-path checks also reject (`crates/nrea-assets/src/lib.rs:629-641`,
  `crates/nrea-integrity/src/manifest.rs:64-80`; confirmed by release-binary probes below).
  Twenty additional nested adversarial paths (1-100 parent segments) had parity, and long-path
  validation sanity checks (10,000-20,001 characters) completed in 0.001-0.003 seconds.
- Node v24.14.1 `RegExp` probe on the committed pattern rejected all R43-1 forms and accepted
  the valid controls, matching Python on all ASCII/control cases. The only Python/Node
  difference is the existing U+2028/U+2029 line-separator nuance (residual below), unchanged
  by cycle 46.
- `scripts/validate-schemas.py:72-128` expanded its self-check: `valid_paths` at `:74` includes
  `console.txt`; `invalid_paths` at `:75-90` adds `con .txt` (`:85`), `CON .txt` (`:86`) and
  `assets/COM1 .txt` (`:87`). `python scripts/validate-schemas.py` returned
  `schema validation: checked=112 failed=0` (exit 0). Simulating the old pattern in memory
  caused the self-check's invalid list to be accepted, so the new cases are discriminating.
- Existing release binary probes (version `0.8.0`, not rebuilt; temporary directories removed):
  canonical `console.txt` asset and integrity manifests returned exit 0 with no
  `manifest_invalid`; asset and integrity manifests with `con .txt`, `COM1 .txt` or
  `assets/COM1 .txt` returned exit 1 with `Windows reserved device name in path`; and
  `assets//nested.dat` / `assets/nested.dat/` returned exit 1 with `not canonical`. Runtime
  verification remains fail-closed and unchanged by the schema edits.

## R43-2 remediation verification (`external_sbom` summary docs)

### Status: remediated and verified; one separate cycle-history gap reported as R44-1

- `README.md:213` now describes Syft strict CycloneDX JSON validation with bounded
  component-count/spec summary in capability detail and optional `external_sbom` report field
  (SBOM not embedded; invalid => UNKNOWN).
- `docs/protection-audit.md:78-80` now states the bounded component-count/spec summary in
  capability detail and optional `external_sbom` report field, SBOM not embedded, invalid
  output => `unknown`.
- `docs/roadmap.md:28-31` now mentions the bounded summary in capability detail and optional
  `external_sbom` report field (SBOM not embedded; invalid output => UNKNOWN); the detailed
  roadmap item at `:104-106` already described the optional scan-report field.
- `docs/release-candidate.md:182-185` now mentions the bounded component-count/spec summary in
  capability detail and optional `external_sbom` report field (SBOM not embedded; invalid =>
  UNKNOWN), while keeping osv-scanner/trivy/cosign as availability/version detection only.
- The wording matches runtime behavior: `ExternalSbomSummary` (`crates/nrea-core/src/model.rs:
  154-158`), optional `ScanReport.external_sbom` with
  `#[serde(default, skip_serializing_if = "Option::is_none")]` (`:177-178`), adapter outcome
  defaulting to `None` (`crates/nrea-scan/src/external.rs:41-45`), early return with skipped
  capabilities and no SBOM when disabled (`:66-89`), summary set only on validated Syft output
  (`:419-447`), scan integration (`crates/nrea-scan/src/scan.rs:1015`), report schema
  (`schemas/report.schema.json:100-108`) and escaped HTML rendering (`crates/nrea-report/src/
  html.rs:646-652`, test at `:1156-1168`).
- Detailed feature docs remain aligned: `docs/external-tools.md:84-88` states the optional
  `external_sbom` object is omitted when absent/invalid and the SBOM is not embedded;
  `docs/architecture.md:105-107` and `docs/support-matrix.md:57` match. The four summary lines
  above do not repeat the explicit "omitted when absent/invalid" clause, but they describe the
  field as optional and do not contradict `docs/external-tools.md`; this is a residual wording
  nuance, not a finding.
- The cycle-46 commit updated `docs/release-candidate.md` external-tools wording but did not
  append cycle 46 to the cycle-history paragraph at `docs/release-candidate.md:74-77`; this is
  reported as Low R44-1 above.

## Cycle-46 disabled-adapter test verification

- Committed `85256b2` blob of `crates/nrea-scan/src/external.rs:919-928` contains
  `disabled_adapters_are_skipped_not_clean`, which calls
  `run_external_adapters(Path::new("."), false)` and asserts empty findings, `outcome.sbom.is_none()`
  (`:922`), five capabilities, and every capability status `skipped` with detail containing
  `SKIPPED, not clean` (`:923-927`).
- `run_external_adapters` returns the default `ExternalScanOutcome` (`sbom: None` from
  `:41-45`) at `:68-76` before any external process is started when `enabled` is false, so the
  test asserts the disabled path cannot emit an `external_sbom` summary. In the enabled path,
  `outcome.sbom` is assigned only from `run_syft` (`:82-84`), which returns `Some` only in the
  `Ok((0, stdout, _))` branch where `parse_syft_sbom` succeeds (`:419-447`); invalid JSON,
  duplicate keys, wrong `bomFormat`, invalid `specVersion`, non-object components, over-cap
  components, non-zero exit, timeout and spawn failure return `None`. Cargo tests were not run
  per instruction; this verification is by committed-blob inspection.

## Verified-good controls

- **Schema hardening and self-check:** patterns byte-identical at 278 characters; all R43-1
  forms rejected in both schemas and in Node `RegExp`; old pattern accepts them; valid controls
  including `console.txt` accepted; `validate-schemas.py` reports `checked=112 failed=0`.
- **Runtime fail-closed path checks:** `validate_rel_component` / `is_windows_reserved_name`
  (`crates/nrea-core/src/fsutil.rs:333-397`), asset manifest verification
  (`crates/nrea-assets/src/lib.rs:629-641,684`) and integrity manifest verification
  (`crates/nrea-integrity/src/manifest.rs:64-80`) reject reserved-space forms and non-canonical
  paths; release-binary probes confirmed exit 1 for those forms and exit 0 for canonical
  `console.txt` manifests.
- **Optional `external_sbom` safety unchanged:** cycle 46 modified `crates/nrea-scan/src/
  external.rs` only by adding the `sbom.is_none()` test assertion (runtime code unchanged from
  cycle 45). Strict `parse_unique_json` duplicate-key rejection, `bomFormat == "CycloneDX"`,
  dotted numeric `specVersion` validation (`:366-378`), top-level components array capped at
  `MAX_SYFT_COMPONENTS = 20_000` (`:27`, `:380-417`), bounded HTML escaping and optional schema
  field remain intact; the SBOM itself is never embedded.
- **Docs metadata and cycle records:** `docs/index.md:147` links round 43,
  `docs/testing.md:298` names round 43 as latest, `docs/roadmap.md:69` records forty-three
  rounds, `docs/security-review-round43.md:295-306` accurately records cycle-46 remediation,
  and `docs/NEXUS-LOG.md:59`, `docs/nexus-build-log.md:314-319`, `CHANGELOG.md:9-15`,
  `STATUS.md:142-144` and `TASKS.md:112` record cycle 46 / round 43.
- **Evidence consistency:** committed `docs/evidence/sessions.json` has 146 rows, all models
  `nexus-fireworks/auto`, sums 41,031,822 input / 9,705,107 output, last row at 2026-12-17
  06:54. `docs/evidence/SESSIONS.md:3-7` reports 146 sessions, the same sums and generation
  time 07:01 UTC. These match `docs/SUBMISSION.md`, `docs/SUBMISSION-CHECKLIST.md`,
  `docs/leaderboard.md` and `autopilot/journal/core.md`; old 145-session figures appear only in
  historical text. `docs/evidence/COMMITS.md:3` reports 176 of 181 commits with a
  `Coding-Agent:` trailer at generation point `db3ca60` (181 commits); snapshot `85256b2` has
  183 commits, consistent with the two later evidence-refresh/merge commits.
- **Link count:** `python scripts/check-docs-links.py` returned `files=121 local_links=447
  anchors=23 broken=0` (exit 0) with this document present; before this document the snapshot
  was `files=120` with the same 447/23/0 counts, matching `docs/NEXUS-LOG.md:59` and
  `TASKS.md:33,58`. This document adds no Markdown links or anchor references, so link counts
  remain 447/23/0.
- **Changed-file and secret hygiene:** `git diff --shortstat 11ecb46 85256b2` -> 23 files
  changed, 402 insertions(+), 42 deletions(-); `git diff --check 11ecb46 85256b2` exit 0;
  scanning all 402 added lines found 0 email addresses, 0 personal/user-home paths, 0 key-like
  patterns and 0 40+ hex literals. `python tools/secret_scan.py --all` returned
  `secret scan ok (--all)` (exit 0; ran on the working tree, which included concurrent cycle-47
  changes, so the committed added-line scan is the snapshot-specific hygiene check).

## Residual risks

- **R44-1 release-candidate cycle history:** `docs/release-candidate.md:74-77` stops at cycle
  45 and omits cycle 46; documentation-only, no runtime impact.
- **Schema cross-validator nuance:** the path pattern uses `.` and `$`; in ECMA-262 (Node
  v24.14.1 `RegExp` probe) `.` does not match U+2028/U+2029 line separators, so JS-based schema
  validators reject canonical paths containing U+2028/U+2029, while Python `jsonschema` accepts
  them and runtime `validate_rel` does not classify them as controls. This remains an
  over-rejection portability residual in JS validators, not a bypass, and was not introduced by
  cycle 46.
- **Summary wording nuance:** the four aligned summary lines describe `external_sbom` as
  optional and state invalid output => UNKNOWN, but do not repeat "omitted when absent/invalid"
  as `docs/external-tools.md:86` does. No contradiction found; optional-field omission is
  documented in the detailed reference.
- **Report schema structural looseness:** `external_sbom.tool`/`spec_version` have no
  `maxLength`/pattern and `component_count` has no maximum, so schema-only validation accepts
  hostile/unbounded values; runtime emits bounded values and HTML escapes them.
- **Syft validation residuals inherited from earlier rounds:** `specVersion` is syntax-validated
  (dotted numeric 2-3 components of 1-3 digits, not a CycloneDX allowlist); the 20,000 component
  cap and reported count cover the top-level `components` array only, while nested `components`
  and other CycloneDX sections are parsed (bounded by the 4 MiB stdout capture) but not
  counted/capped; SBOM output over 4 MiB is truncated before parsing and reported `unknown` even
  if valid; live Syft is not installed on this host, so real Syft flag/output compatibility
  remains NOT MEASURED (fake-wrapper probes were performed in round 43, not repeated here).
- **Filesystem alias residuals:** Windows case-insensitive or Unicode-normalization aliases are
  not collapsed by `normalize_rel`; such manifests fail as missing/unexpected because
  `present_files` is keyed by walked relative names, so no false-clean result was found.
- **Offline/previous residuals:** published v0.8.0 macOS Mach-O architecture was not inspected
  offline, the release workflow was not rerun on a new tag, actionlint was not rerun, and earlier
  residual lists in `docs/security-review-round27.md` through `docs/security-review-round43.md`
  remain applicable and were not re-audited in depth here.
- **Test-breadth residuals:** cargo fmt/clippy/test/build, full `scripts/verify-all.*`, JS/.NET/
  Java/Python SDK suites, Unity/MSVC e2e, Docker/GitHub Actions live verification, live gitleaks
  and paid LLM harnesses were not run per instruction; concurrent cycle-47 working-tree changes
  were not reviewed; no committed report fixture exercises `external_sbom` against
  `report.schema.json` (schema probes are in-memory).

## Checks and test results

Environment: Windows host, Python 3.12.10 with `jsonschema`, Node v24.14.1, existing release
binary `target/release/nrea.exe` (version `0.8.0`, not rebuilt by this reviewer). Temp probes used
temporary directories under the approved temp location and were removed after review (0
leftovers). No cargo commands were run, no temp repository copy was made, no full `verify-all`
was run, no web tools/paid calls were used, and no commit/push occurred. Committed-blob
inspections used `git show 85256b2:<path>`/`git grep` and in-memory Python/Node reads.

- Committed-blob inspection of `85256b2`: `schemas/assets.schema.json`,
  `schemas/manifest.schema.json`, `schemas/report.schema.json`, `scripts/validate-schemas.py`,
  `crates/nrea-scan/src/external.rs`, `crates/nrea-scan/src/scan.rs`,
  `crates/nrea-core/src/model.rs`, `crates/nrea-core/src/fsutil.rs`,
  `crates/nrea-assets/src/lib.rs`, `crates/nrea-integrity/src/manifest.rs`,
  `crates/nrea-report/src/html.rs`, `crates/nrea-cli/src/baseline.rs`,
  `crates/nrea-cli/src/main.rs`, `crates/nrea-cli/tests/fuzz_like.rs`, `README.md`,
  `docs/protection-audit.md`, `docs/roadmap.md`, `docs/release-candidate.md`,
  `docs/architecture.md`, `docs/external-tools.md`, `docs/support-matrix.md`, `docs/index.md`,
  `docs/testing.md`, `docs/security-review-round43.md`, `docs/NEXUS-LOG.md`,
  `docs/nexus-build-log.md`, `CHANGELOG.md`, `STATUS.md`, `TASKS.md`, `docs/SUBMISSION.md`,
  `docs/SUBMISSION-CHECKLIST.md`, `docs/leaderboard.md`, `autopilot/journal/core.md`,
  `docs/evidence/*`.
- `python scripts/validate-schemas.py` -> `schema validation: checked=112 failed=0`, exit 0.
- `python scripts/check-docs-links.py` -> `docs link check: files=121 local_links=447
  anchors=23 broken=0`, exit 0 (with this document present; snapshot before this doc was
  `files=120` and unchanged 447/23/0).
- `python tools/secret_scan.py --all` -> `secret scan ok (--all)`, exit 0.
- `git diff --shortstat 11ecb46 85256b2` -> 23 files changed, 402 insertions(+), 42
  deletions(-); `git diff --check 11ecb46 85256b2` exit 0; 402 added-line hygiene scan -> 0
  emails, 0 personal paths, 0 key-like patterns, 0 40+ hex literals.
- Schema pattern probe (in-memory `jsonschema` Draft 2020-12 against committed schemas):
  patterns identical (278 chars); rejected all 12 R43-1 reserved-space forms in both schemas;
  old pattern accepted all 12; valid controls accepted; 989-case component/path comparison had
  zero reserved-space mismatches (only schema-stricter canonical forms `assets//nested.dat` and
  `assets/nested.dat/`, also rejected by runtime canonical checks); 20 nested adversarial cases
  parity; long-path checks 0.001-0.003 s.
- Node v24.14.1 `RegExp` probe: rejected all R43-1 forms and accepted valid controls; agreed
  with Python except U+2028/U+2029 paths (Python accepts, Node rejects).
- Self-check discrimination probe (in-memory old pattern): old pattern accepted all R43-1 forms
  including `con .txt`, `CON .txt`, `assets/COM1 .txt`, which would fail the expanded self-check;
  committed pattern passes `checked=112 failed=0`.
- Release-binary manifest probes (temp dirs removed): canonical `console.txt` asset and
  integrity manifests exit 0 with no `manifest_invalid`; `con .txt`, `COM1 .txt` and
  `assets/COM1 .txt` asset/integrity manifests exit 1 with `Windows reserved device name in
  path`; `assets//nested.dat` and `assets/nested.dat/` exit 1 with `not canonical`.
- Evidence checks: `sessions.json` 146 rows, models `{'nexus-fireworks/auto'}`, sums 41,031,822
  in / 9,705,107 out, last row 06:54 UTC; `SESSIONS.md:3-7` 146 sessions, same sums, generated
  07:01 UTC; `SUBMISSION.md`, `SUBMISSION-CHECKLIST.md`, `leaderboard.md` and
  `autopilot/journal/core.md` match; `COMMITS.md:3` 176/181 at generation point `db3ca60`
  (181 commits), snapshot `85256b2` 183 commits.
- Not run: `cargo fmt/clippy/test/build` (instruction: no cargo against shared target); full
  `scripts/verify-all.ps1`/`scripts/verify-all.sh`; JS/.NET/Java/Python SDK suites; Unity/MSVC
  e2e scripts; Docker/GitHub Actions/live release verification; gitleaks live execution; real
  Syft execution (not installed); paid LLM harness; concurrent cycle-47 working-tree changes.

## Overall verdict

At merged snapshot `85256b2`, **R43-1 is remediated and verified**: both schema path patterns
reject Windows reserved device names with ASCII spaces before extensions (`con .txt`, `CON .txt`,
`CON  .txt`, `COM1 .txt`, `assets/COM1 .txt`, `aux .txt`, `nul .txt`, `prn .txt`, `lpt9 .txt`),
the expanded self-check covers those forms plus a `console.txt` valid control, old-pattern
simulation confirms the self-check is discriminating, and runtime verification remains
fail-closed and consistent with the schema. **R43-2 is remediated and verified**: README,
protection-audit, roadmap and release-candidate summary lines now mention the optional
`external_sbom` report field alongside capability-detail summary, matching the implementation
and detailed docs. The cycle-46 disabled-adapter test asserts `sbom` is absent when adapters are
disabled, and the optional `external_sbom` runtime path remains bounded and unchanged. No High
or Medium new security defect was identified. One Low finding is reported: R44-1
(`docs/release-candidate.md:74-77` cycle history stops at cycle 45 and omits cycle 46).
Evidence counts (146 sessions / 41,031,822 in / 9,705,107 out at 07:01 UTC), link count
447/23/0, docs metadata and changed-file/secret hygiene are consistent. Residual limitations
are documented above. No commit, push, merge or source edit was performed by this reviewer; the
only file written is `docs/security-review-round44.md`.

## Post-review remediation (cycle 47 development branch)

- **R44-1 fixed:** `docs/release-candidate.md` cycle history now includes cycle 46 (reserved-name
  schema path hardening, expanded validate-schemas self-check, `external_sbom` docs alignment,
  round-43 fixes) and cycle 47 (Syft output-to-summary unit test, round-44 fixes).
- **Cycle 47 addition:** `syft_output_result` helper isolates Syft stdout mapping; unit test asserts
  valid CycloneDX output yields `supported` + `ExternalSbomSummary` and invalid output yields
  `unknown` + no summary.
