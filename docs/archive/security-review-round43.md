# Security review round 43 - cycle-45 additions and R42 remediation

Date: 2026-12-17 (UTC)
Reviewer: independent read-only subagent review of merged snapshot `11ecb46` (main, merge
`merge: refresh cycle 45 evidence and submission counts`), branch context
`feat/protection-cycle46`; no commit/push/merge performed
State reviewed: commit `11ecb46` (includes cycle-45 optional `external_sbom` scan-report summary,
schema canonical-path hardening for assets and integrity manifests, R42-1/R42-2 remediation,
docs index/testing/roadmap round-42 updates, refreshed evidence 145 sessions / 40,820,368 in /
9,634,184 out at 06:50 UTC; docs link count 446 local links / 23 anchors / 0 broken)
Status: review only; no source/test/evidence/doc edits other than this document. The only file
written by the reviewer is `docs/security-review-round43.md`.

Working-tree note: while this review ran, another session began uncommitted cycle-46 working-tree
changes (observed in `README.md`, `crates/nrea-scan/src/external.rs` and
`docs/protection-audit.md`; 4 insertions, 3 deletions). Those changes were not reviewed. All
findings, line numbers and quotes below were verified against committed `11ecb46` blobs via
`git show`/`git grep` and in-memory Python/Node reads; no repository snapshot was copied. Probes
used temporary directories under the approved temp location and were removed after use (0
leftovers). No cargo commands, no full `verify-all`, no web tools, no paid calls and no
commit/push were used.

## Scope

1. Cycle-45 optional `external_sbom` scan-report field: `crates/nrea-core/src/model.rs`,
   `crates/nrea-scan/src/external.rs` (`ExternalScanOutcome.sbom`, `run_syft` tuple and summary),
   `crates/nrea-scan/src/scan.rs`, `crates/nrea-cli/src/baseline.rs`/`main.rs`,
   `crates/nrea-report/src/html.rs` escaped rendering and test, `schemas/report.schema.json`, and
   `docs/external-tools.md`, `docs/support-matrix.md`, `docs/roadmap.md`,
   `docs/architecture.md`.
2. Cycle-45 remediation of round-42 findings R42-1/R42-2: `docs/release-candidate.md` Syft
   wording and cycle history; canonical path patterns in `schemas/assets.schema.json` and
   `schemas/manifest.schema.json`; `scripts/validate-schemas.py` path self-check; docs
   index/testing/roadmap round-42 updates; refreshed evidence and docs link count; changed-file
   and secret hygiene over `aff8c7b..11ecb46`.
3. Read-only probes against the existing release binary (`target/release/nrea.exe`, version
   `0.8.0`, not rebuilt by the reviewer), Python `jsonschema` Draft 2020-12 and Node RegExp.

## New findings

| # | Severity | File:line | Issue | Impact / evidence | Fix |
|---|---|---|---|---|---|
| R43-1 | **Low** (schema/validation consistency; runtime fails closed, no runtime bypass found) | `schemas/assets.schema.json:43`, `schemas/manifest.schema.json:19`, self-check `scripts/validate-schemas.py:75-88`; runtime rule `crates/nrea-core/src/fsutil.rs:363-365` | The new path pattern accepts Windows reserved device names with ASCII spaces before the extension, for example `con .txt`, `CON  .txt`, `COM1 .txt`, `aux .txt`. Runtime `is_windows_reserved_name` splits at the first `.` and trims trailing ASCII spaces before uppercasing (`fsutil.rs:364-365`), so it treats those names as reserved device names and rejects them. The schema reserved-name lookahead only allows an optional extension immediately after the device name, so those forms pass schema validation. | In-memory `jsonschema` Draft 2020-12 validation against committed `11ecb46` schemas accepted `a/con .txt`, `a/CON .txt`, `a/CON  .txt`, `a/COM1 .txt`, `a/aux .txt`, `a/nul .txt`, `a/prn .txt` and `a/lpt9 .txt` as valid in both `assets.schema.json` and `manifest.schema.json`. Existing release binary probes: canonical asset/integrity manifests returned exit 0 (`valid: true` / no issues), while an asset manifest with path `con .txt` returned exit 1 with `[manifest_invalid] con .txt: unsafe asset path: Windows reserved device name in path: con .txt`, and an integrity manifest with path `con .txt` returned exit 1 with `manifest_invalid ... manifest contains unsafe path 'con .txt': Windows reserved device name in path: con .txt`. The path self-check (`scripts/validate-schemas.py:72-128`) passes (`checked=112 failed=0`) because it does not include this reserved-name-with-space form; old pattern accepted 8 of the 12 current invalid cases, so the new pattern is otherwise discriminating. Impact is schema-only/third-party validation accepting manifests that `nrea assets verify`/`nrea verify` reject; runtime remains fail-closed. | Make the reserved-name lookahead allow ASCII spaces between the device name and optional extension (consistent with `trim_end_matches(' ')` in `fsutil.rs:365`), and add cases such as `assets/con .txt`, `assets/CON .txt`, `assets/COM1 .txt` to `invalid_paths` in `scripts/validate-schemas.py`. |
| R43-2 | **Low** (documentation consistency; no runtime security impact) | `README.md:213`; `docs/protection-audit.md:78-79`; `docs/roadmap.md:28-30`; also `docs/release-candidate.md:182-184` | Cycle 45 added the optional `external_sbom` scan-report field and updated `docs/architecture.md:105-107`, `docs/external-tools.md:84-88`, `docs/support-matrix.md:57`, `docs/roadmap.md:103-106` and the `docs/release-candidate.md:76-77` cycle history. These summary lines still describe Syft's bounded component-count/spec summary only in capability detail (or generically in `release-candidate.md`), omitting the new optional report field. The statements are incomplete rather than false; no contradiction of runtime behavior was found. | Add wording such as "and optional `external_sbom` report field (SBOM not embedded; omitted when absent/invalid)" to the Syft summary lines above. |

No High or Medium new security defect was identified in the reviewed cycle-45 additions. Two Low
findings are reported: R43-1 (schema reserved-name space form accepted while runtime rejects) and
R43-2 (summary docs omit the new optional `external_sbom` report field).

## R42-1 and R42-2 remediation verification

### R42-1 (release-candidate Syft wording/cycle history) - remediated and verified

- `docs/release-candidate.md:182-184` now separates Syft strict CycloneDX JSON validation and
  bounded component-count/spec summary (SBOM not embedded; invalid => UNKNOWN) from
  availability/version detection only for osv-scanner/trivy/cosign, and states absent tools are
  UNKNOWN/SKIPPED.
- `docs/release-candidate.md:74-77` cycle history now records cycle 44 (canonical asset paths and
  round-41 fixes) and cycle 45 (optional `external_sbom` report summary and round-42 fixes).
- The appended post-review section in `docs/security-review-round42.md:274-287` accurately
  records the R42-1 and R42-2 remediation and the cycle-45 addition.
- A committed-tree search for stale Syft "detection only" wording found only accurate
  availability wording for OSV-Scanner/Trivy/Cosign and historical environment statements
  (`docs/release-candidate.md:93`, `docs/SUBMISSION.md:386`, `TASKS.md:24`). The remaining
  summary-line omission of the new report field is reported as Low R43-2.

### R42-2 (canonical schema path patterns and self-check) - remediated in substance, residual Low R43-1

- `schemas/assets.schema.json:43` and `schemas/manifest.schema.json:19` now carry the same
  272-character path pattern (verified byte-identical in memory) plus `minLength: 1` in
  `manifest.schema.json`. The pattern enforces: no leading `/`; no drive-letter prefix; no
  backslash or colon anywhere; no `//`; no `.` or `..` segments; no trailing `/`; no component
  ending in `.` or space; Windows reserved device names (CON/PRN/AUX/NUL/COM1-9/LPT1-9,
  case-insensitive, optional extension); and no C0/DEL/C1 controls (`\x00-\x1f`,
  `\x7f-\x9f`). This aligns with runtime `validate_rel`/`validate_rel_component` and canonical
  path checks in `crates/nrea-core/src/fsutil.rs:333-397`, `crates/nrea-assets/src/lib.rs:629-641`
  and `crates/nrea-integrity/src/manifest.rs:64-80`, except for the R43-1 reserved-space form.
- In-memory `jsonschema` Draft 2020-12 validation against committed `11ecb46` schemas rejected
  all 12 self-check invalid forms (`./README.txt`, `assets//nested.dat`, `assets/nested.dat/`,
  `assets/./nested.dat`, `../escape.txt`, `/abs.txt`, `C:/win.txt`, `assets\\nested.dat`,
  `assets/con.txt`, `assets/foo.`, `assets/foo `, `a/\u0085b.txt`) and accepted the valid forms
  (`README.txt`, `assets/nested.dat`, `unicode-?.txt`). The previous pattern accepted 8 of those
  12 invalid forms, so the new pattern and self-check are discriminating.
- `scripts/validate-schemas.py:32` loads `assets.schema.json`; `:72-100` defines
  `path_schema_check` using `jsonschema.Draft202012Validator`; `:101-128` runs it for both
  `manifest.schema.json` and `assets.schema.json` and increments `failed` on any mismatch. Running
  `python scripts/validate-schemas.py` returned `schema validation: checked=112 failed=0` (exit
  0). The self-check does not count its extra path instances in `checked`, and misses the R43-1
  reserved-space form.
- Runtime verification remains fail-closed and unchanged by the schema edits: asset manifest
  verification calls `validate_rel(&entry.path)` (`crates/nrea-assets/src/lib.rs:629`) and rejects
  non-canonical paths at `:635-641`, with normalized duplicate detection at `:684`; integrity
  manifest verification does the same at `crates/nrea-integrity/src/manifest.rs:64-80`. The
  release-binary probes confirmed canonical manifests pass (exit 0) and the `con .txt` form fails
  (exit 1) in both paths.

## Verified-good controls

- **Optional field serialization and backward compatibility:** `ExternalSbomSummary`
  (`crates/nrea-core/src/model.rs:154-158`) has `tool`, `spec_version`, `component_count`; the
  `ScanReport` field at `:177-178` uses `#[serde(default, skip_serializing_if = "Option::is_none")]`.
  An old report JSON without `external_sbom` loaded and rendered via the existing release binary
  (`nrea report --format html` and `--format json`, both exit 0; no External SBOM note; JSON
  round-trip omits the key). New reports omit the key when Syft is absent/invalid.
- **Adapter gating and bounded summary:** `ExternalScanOutcome.sbom` defaults to `None`
  (`crates/nrea-scan/src/external.rs:41-45`); when `policy.scan.secret_scan` is false,
  `run_external_adapters` returns early with skipped capabilities and `sbom: None` (`:66-79`);
  when enabled it stores the tuple result at `:84`. `run_syft` (`:419-447`) returns `Some` only in
  the `Ok((0, ...))` branch where `parse_syft_sbom` succeeds, with `tool` hardcoded to `"syft"`,
  `spec_version` validated by `is_valid_spec_version` (`:366-378`: non-empty, <=16 chars, 2-3
  dot-separated parts of 1-3 ASCII digits) and `component_count` from the top-level components
  array capped at `MAX_SYFT_COMPONENTS = 20_000` (`:27`, `parse_syft_sbom` `:380-417`). Invalid
  JSON, duplicate keys, wrong `bomFormat`, missing/invalid `specVersion`, non-object root,
  non-object components, over-cap components, non-zero exit, timeout and spawn failure all return
  `None` and an `unknown` capability with a generic message; the SBOM itself is never embedded.
- **Scan integration and constructors:** `crates/nrea-scan/src/scan.rs:1015` assigns
  `external_sbom: external.sbom`; `crates/nrea-cli/src/baseline.rs:186` and
  `crates/nrea-cli/src/main.rs:1891` initialize `external_sbom: None` for test/minimal reports.
  `git grep` over `11ecb46` found no other `ScanReport` constructor missing the field.
- **HTML escaping:** `esc` (`crates/nrea-report/src/html.rs:7-18`) escapes `&`, `<`, `>`, `"`,
  `'`; the External SBOM note (`:646-652`) passes `sbom.tool` and `sbom.spec_version` through
  `esc` and formats `component_count` as an integer. Unit test
  `renders_external_sbom_summary_with_escaping` (`:1156-1168`) asserts escaped tool output. The
  release-binary `nrea report --input` probe with crafted `tool` =
  `syft<script>alert('tool')</script>` and `spec_version` =
  `1.5"><script>alert('spec')</script>` returned exit 0, rendered the note with escaped tool and
  spec fragments, and contained neither raw payload.
- **Report schema:** `schemas/report.schema.json:100-108` defines optional `external_sbom` with
  required `tool` (string), `spec_version` (string) and `component_count` (integer, minimum 0).
  Generated reports from the fake-Syft probe validated with 0 `jsonschema` errors with and
  without the field; missing fields and negative `component_count` were rejected. The schema is
  structural like the rest of `report.schema.json` (no `maxLength`/pattern/maximum), so arbitrary
  tool/spec strings and large counts pass schema-only validation; runtime emits only bounded
  values and HTML escapes them, so no exposure was found (residual below).
- **End-to-end fake-Syft probe (existing release binary, temp removed):** with a fake `syft.cmd`
  wrapper (`--version` returns `syft 9.9.9`): valid 2-component CycloneDX `1.5` produced
  `external_sbom = {tool: "syft", spec_version: "1.5", component_count: 2}` and capability
  `supported`; valid zero-component `1.6` produced `{...1.6, 0}`; invalid `specVersion` `"..."`,
  duplicate `bomFormat` key, non-object root `[]` and 20,001 components each omitted the
  `external_sbom` key and reported `unknown` with `result is UNKNOWN, not clean.`; absent `syft`
  omitted the key and reported `unknown` ("Not installed on PATH..."). The generated report JSON
  validated against `schemas/report.schema.json` with 0 errors.
- **Feature docs:** `docs/external-tools.md:71-90` (command, strict validation, optional
  `external_sbom` object, omitted when absent/invalid, SBOM not embedded), `docs/support-matrix.md:57`,
  `docs/architecture.md:103-108`, `docs/roadmap.md:103-106` and `docs/release-candidate.md:76-77`
  match the implementation. `docs/index.md:146`, `docs/testing.md:298` and
  `docs/roadmap.md:68` reflect round 42 as the latest review at the snapshot (this round-43
  document is not indexed by design because the reviewer writes only this file).
- **Evidence consistency:** committed `docs/evidence/sessions.json` has 145 rows, all models
  `nexus-fireworks/auto`, sums 40,820,368 input / 9,634,184 output, last row
  `ses_d7d427eccffe3ftx3UmUhkioYK` at 2026-12-17 06:43 with 144,244 in / 43,648 out.
  `docs/evidence/SESSIONS.md` has 145 data rows with the same sums and generated time 06:50 UTC
  (`:3-7`). These match `docs/SUBMISSION.md:19,228-232,428-429,486`,
  `docs/SUBMISSION-CHECKLIST.md:45-49,163-168,186`, `docs/leaderboard.md:255` and
  `autopilot/journal/core.md:596-604`. The old 144 / 40,618,012 / 9,563,248 figures appear only in
  historical cycle-44 journal and round-42 review text. `docs/evidence/COMMITS.md:3` reports 172
  of 177 commits with 172 table rows, matching generation-point `b8d89d9` (177 commits / 172
  trailers); snapshot `11ecb46` has 179 commits / 174 trailers (+2/+2 for `7ac14c5` and merge
  `11ecb46`), consistent.
- **Link count:** `python scripts/check-docs-links.py` returned
  `files=119 local_links=446 anchors=23 broken=0` (exit 0) on the snapshot docs (working-tree
  cycle-46 edits to `README.md` and `docs/protection-audit.md` add/remove no Markdown links).
  This matches `TASKS.md:41,58` and `docs/NEXUS-LOG.md:58` (446 local links / 23 anchors / 0
  broken). This round-43 document adds no Markdown links or anchor references, so the checked
  link/anchor counts remain 446/23/0 (with this document present: `files=120 local_links=446
  anchors=23 broken=0`).
- **Changed-file and secret hygiene:** `git diff --shortstat aff8c7b 11ecb46` -> 30 files
  changed, 542 insertions(+), 67 deletions(-); `git diff --check aff8c7b 11ecb46` exit 0;
  scanning all 542 added lines found 0 email addresses, 0 personal/user-home paths, 0 key-like
  patterns and no 40+ hex literals. `python tools/secret_scan.py --all` returned
  `secret scan ok (--all)` (exit 0; ran on the working tree, which included the concurrent
  cycle-46 edits to three files, so the committed added-line scan is the snapshot-specific
  hygiene check).

## Residual risks

- **R43-1 schema reserved-name space form:** `schemas/assets.schema.json:43` and
  `schemas/manifest.schema.json:19` accept reserved device names with spaces before the
  extension (for example `con .txt`); runtime rejects them, so runtime verification is
  fail-closed and the gap affects schema-only/third-party consumers and the self-check coverage.
- **R43-2 summary wording:** `README.md:213`, `docs/protection-audit.md:78-79`,
  `docs/roadmap.md:28-30` and `docs/release-candidate.md:182-184` do not mention the new optional
  `external_sbom` report field, although the detailed feature docs do.
- **Schema cross-validator nuance:** the pattern uses `.` and `$`; in ECMA-262 (Node v24.14.1
  `RegExp` probe) `.` does not match U+2028/U+2029 line separators, so JS-based schema validators
  reject canonical paths containing U+2028/U+2029, while Python `jsonschema` accepts them and
  runtime `validate_rel` does not classify them as controls (code inspection). This is an
  over-rejection portability residual in JS validators, not a bypass.
- **Report schema structural looseness:** `external_sbom.tool`/`spec_version` have no
  `maxLength`/pattern and `component_count` has no maximum, so schema-only validation accepts
  hostile/unbounded values; runtime emits bounded values and HTML escapes them.
- **Syft validation residuals inherited from round 42:** `specVersion` is syntax-validated
  (dotted numeric 2-3 components of 1-3 digits, not a CycloneDX allowlist); the 20,000 component
  cap and reported count cover the top-level `components` array only, while nested `components`
  and other CycloneDX sections are parsed (bounded by the 4 MiB stdout capture) but not
  counted/capped; SBOM output over 4 MiB is truncated before parsing and reported `unknown` even
  if valid; live Syft is not installed on this host, so validation was probed with a fake
  `syft.cmd` wrapper and real Syft flag/output compatibility remains NOT MEASURED (not measured).
- **Filesystem alias residuals:** Windows case-insensitive or Unicode-normalization aliases are
  not collapsed by `normalize_rel`; such manifests fail as missing/unexpected because
  `present_files` is keyed by walked relative names, so no false-clean result was found.
- **Offline/previous residuals:** published v0.8.0 macOS Mach-O architecture was not inspected
  offline, the release workflow was not rerun on a new tag, actionlint was not rerun, and earlier
  residual lists in `docs/security-review-round27.md` through `docs/security-review-round42.md`
  remain applicable and were not re-audited in depth here.
- **Test-breadth residuals:** cargo fmt/clippy/test/build, full `scripts/verify-all.*`, JS/.NET/
  Java/Python SDK suites (cycle 45 touched no integration SDK files; not rerun this round),
  Unity/MSVC e2e, Docker/GitHub Actions live verification, live gitleaks and paid LLM harnesses
  were not run per instruction; the concurrent cycle-46 working-tree changes were not reviewed;
  no committed report fixture exercises `external_sbom` against `report.schema.json` (the schema
  probe was in-memory).

## Checks and test results

Environment: Windows host, Python 3.12.10 with `jsonschema`, Node v24.14.1, existing release
binary `target/release/nrea.exe` (version `0.8.0`, not rebuilt by this reviewer; binary contains
the cycle-45 `External SBOM` string). Temp probes used temporary directories under the approved
temp location and were removed after review (0 leftovers). No cargo commands were run, no temp
repository copy was made, no full `verify-all` was run, no web tools/paid calls were used, and no
commit/push occurred. Committed-blob inspections used `git show 11ecb46:<path>`/`git grep` and
in-memory Python/Node reads.

- Committed-blob inspection of `11ecb46`: `crates/nrea-core/src/model.rs`,
  `crates/nrea-scan/src/external.rs`, `crates/nrea-scan/src/scan.rs`,
  `crates/nrea-cli/src/baseline.rs`, `crates/nrea-cli/src/main.rs`,
  `crates/nrea-report/src/html.rs`, `crates/nrea-core/src/fsutil.rs`,
  `crates/nrea-assets/src/lib.rs`, `crates/nrea-integrity/src/manifest.rs`,
  `schemas/report.schema.json`, `schemas/assets.schema.json`,
  `schemas/manifest.schema.json`, `scripts/validate-schemas.py`,
  `crates/nrea-cli/tests/integration.rs`, `docs/release-candidate.md`,
  `docs/external-tools.md`, `docs/support-matrix.md`, `docs/roadmap.md`,
  `docs/architecture.md`, `docs/protection-audit.md`, `docs/index.md`, `docs/testing.md`,
  `docs/security-review-round42.md`, `docs/evidence/*`, `docs/NEXUS-LOG.md`,
  `docs/nexus-build-log.md`, `autopilot/journal/core.md`, `README.md`, `CHANGELOG.md`,
  `STATUS.md`, `TASKS.md`, `docs/SUBMISSION.md`, `docs/SUBMISSION-CHECKLIST.md`,
  `docs/leaderboard.md`.
- `python scripts/validate-schemas.py` -> `schema validation: checked=112 failed=0`, exit 0.
- `python scripts/check-docs-links.py` -> `docs link check: files=120 local_links=446 anchors=23
  broken=0`, exit 0 (with this document present; snapshot before this doc was `files=119` and
  unchanged 446/23/0).
- `python tools/secret_scan.py --all` -> `secret scan ok (--all)`, exit 0.
- `git diff --shortstat aff8c7b 11ecb46` -> 30 files changed, 542 insertions(+), 67
  deletions(-); `git diff --check aff8c7b 11ecb46` exit 0; 542 added-line hygiene scan -> 0
  emails, 0 personal paths, 0 key-like patterns, 0 40+ hex literals.
- Schema pattern probe (in-memory `jsonschema` Draft 2020-12 against committed schemas):
  accepted valid paths and rejected all 12 self-check invalid forms; accepted the R43-1
  reserved-space forms (`a/con .txt`, `a/CON .txt`, `a/CON  .txt`, `a/COM1 .txt`, etc.); old
  pattern accepted 8 of 12 invalid forms; schema patterns identical (272 chars); Node RegExp
  probe accepted reserved-space forms and rejected U+2028/U+2029 paths.
- Report schema probe (in-memory): generated report with `external_sbom` valid with 0 errors,
  absent field valid, missing required field and negative `component_count` rejected, hostile
  strings accepted as valid schema-only input.
- End-to-end fake-Syft probe (6 payloads plus absent-Syft run, temp removed): 2 supported cases
  with expected `external_sbom` objects and capability detail; 4 invalid cases plus absent tool
  omitted the `external_sbom` key and reported `unknown`; generated reports validated against
  `schemas/report.schema.json` with 0 errors.
- HTML escaping probe via `nrea report --input` crafted scan JSON (temp removed): exit 0, note
  present, raw tool/spec payloads absent, escaped tool/spec fragments present; old report
  without `external_sbom` rendered and JSON round-tripped exit 0 without the key.
- Asset/integrity manifest probes (existing release binary, temp removed): canonical asset
  manifest `assets verify` exit 0 / `valid: true`; asset manifest with `con .txt` exit 1 /
  `valid: false` with `Windows reserved device name`; canonical integrity manifest `verify`
  exit 0; integrity manifest with `con .txt` exit 1 with `manifest_invalid` /
  `Windows reserved device name`.
- Evidence checks: `sessions.json` 145 rows, models `{'nexus-fireworks/auto'}`, sums 40,820,368
  in / 9,634,184 out; `SESSIONS.md` 145 rows, same sums, generated 2026-12-17 06:50 UTC;
  `COMMITS.md` 172/177 with 172 rows, generation-point `b8d89d9` 177 commits / 172 trailers,
  snapshot `11ecb46` 179 commits / 174 trailers; `TASKS.md:41,58` and `docs/NEXUS-LOG.md:58`
  record 446/23/0 matching the link check; old counts only in historical text.
- Not run: `cargo fmt/clippy/test/build` (instruction: no cargo against shared target); full
  `scripts/verify-all.ps1`/`scripts/verify-all.sh`; JS/.NET/Java/Python SDK suites; Unity/MSVC
  e2e scripts; Docker/GitHub Actions/live release verification; gitleaks live execution; real
  Syft execution (not installed); paid LLM harness; concurrent cycle-46 working-tree changes.

## Overall verdict

At merged snapshot `11ecb46`, **R42-1 is remediated and verified**: the release-candidate Syft
limitations wording distinguishes strict CycloneDX validation/summary from detection-only
OSV-Scanner/Trivy/Cosign, and the cycle history includes cycles 44-45. **R42-2 is remediated in
substance**: the assets and integrity manifest schemas now enforce canonical relative paths with
identical patterns, the `validate-schemas.py` self-check is discriminating (rejects all 12
invalid forms and passes with `checked=112 failed=0`), and runtime verification remains
fail-closed; one residual Low finding R43-1 remains for reserved device names with spaces before
the extension (`con .txt`), which the schemas/self-check accept while runtime rejects. The
cycle-45 `external_sbom` addition is safely bounded and optional: it is set only for validated
Syft CycloneDX output, omitted when Syft is absent/invalid, schema-valid, HTML-escaped for both
`tool` and `spec_version`, and never embeds the SBOM; old reports without the field remain
compatible. No High or Medium new security defect was identified. Two Low findings are reported:
R43-1 (schema reserved-space form) and R43-2 (summary docs omit the new optional report field).
Evidence counts (145 sessions / 40,820,368 in / 9,634,184 out at 06:50 UTC), link count
446/23/0, round-42 docs updates and changed-file/secret hygiene are consistent. Residual
limitations are documented above. No commit, push, merge or source edit was performed by this
reviewer; the only file written is `docs/security-review-round43.md`.

## Post-review remediation (cycle 46 development branch)

- **R43-1 fixed:** canonical path patterns in `schemas/assets.schema.json` and
  `schemas/manifest.schema.json` now also reject Windows reserved device names followed by spaces
  before an extension (`con .txt`, `CON .txt`, `COM1 .txt`), matching runtime `validate_rel` /
  asset verification. `scripts/validate-schemas.py` self-check adds these invalid forms and a
  `console.txt` valid control; `checked=112 failed=0`.
- **R43-2 fixed:** README, `docs/protection-audit.md`, `docs/roadmap.md` and
  `docs/release-candidate.md` now mention the optional `external_sbom` report field alongside
  capability-detail summary.
- **Cycle 46 addition:** external adapter tests assert `sbom` is absent when adapters are disabled;
  docs remain aligned with optional summary behavior.
