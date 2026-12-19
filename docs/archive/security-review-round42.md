# Security review round 42 - cycle-44 additions and R41 remediation

Date: 2026-12-17 (UTC)
Reviewer: independent read-only subagent review of merged snapshot `aff8c7b` (main, merge
`merge: refresh cycle 44 evidence and submission counts`), branch context
`feat/protection-cycle45`; no commit/push/merge performed
State reviewed: commit `aff8c7b` (includes cycle-44 asset manifest canonical path validation and
normalized duplicate detection in `crates/nrea-assets/src/lib.rs`, Syft `specVersion` dotted
numeric validation and malformed-input tests in `crates/nrea-scan/src/external.rs`, R41-1/R41-2
remediation, docs index/testing/roadmap round-41 updates; refreshed evidence 144 sessions /
40,618,012 in / 9,563,248 out at 06:38 UTC; docs link count 445 local links / 23 anchors / 0
broken)
Status: review only; no source/test/evidence/doc edits other than this document. The only file
written by the reviewer is `docs/security-review-round42.md`.

Working-tree note: while this review ran, another session began uncommitted cycle-45 working-tree
changes (including `crates/nrea-cli/src/baseline.rs`, `crates/nrea-cli/src/main.rs`,
`crates/nrea-core/src/model.rs`, `crates/nrea-report/src/html.rs`,
`crates/nrea-scan/src/external.rs`, `crates/nrea-scan/src/scan.rs`,
`schemas/report.schema.json`, and later cycle-45 edits to `CHANGELOG.md`, `STATUS.md`,
`TASKS.md`, `docs/architecture.md`, `docs/external-tools.md`, `docs/nexus-build-log.md`,
`docs/roadmap.md` and `docs/support-matrix.md`). Those changes were not reviewed. All findings,
line numbers and quotes below were verified against committed `aff8c7b` blobs via
`git show`/`git grep` and in-memory Python reads; no repository snapshot was copied. Snapshot
checks ran while the docs matched `aff8c7b`; the concurrent cycle-45 source/schema edits were
present or arrived during the review (cycle 44 changed no `schemas/` or `scripts/` files), and the
later cycle-45 doc edits left the link count unchanged. Probes used temporary directories
under the approved temp location and were removed after use (0 leftovers). No cargo commands, no
full `verify-all`, no web tools, no paid calls and no commit/push were used.

## Scope

1. Cycle-44 asset manifest canonical path validation and normalized duplicate detection:
   `verify_asset_manifest` in `crates/nrea-assets/src/lib.rs`, `normalize_rel`/`validate_rel` in
   `crates/nrea-core/src/fsutil.rs`, unit test
   `asset_manifest_signature_and_stream_header_reject_strict_json_errors` in
   `crates/nrea-assets/src/lib.rs`, `docs/asset-protection.md`, and `schemas/assets.schema.json`.
2. Cycle-44 Syft `specVersion` hardening: `is_valid_spec_version`, `parse_syft_sbom` and `run_syft`
   in `crates/nrea-scan/src/external.rs`, expanded tests in
   `parse_syft_sbom_validates_cyclonedx_and_bounds_components`, and `docs/external-tools.md`,
   `README.md`, `docs/roadmap.md`, `docs/architecture.md`, `docs/protection-audit.md`.
3. Cycle-44 remediation of round-41 findings R41-1/R41-2, docs index/testing/roadmap round-41
   updates, and merged cycle-44 evidence/submission refresh (`aff8c7b`): 144 sessions /
   40,618,012 in / 9,563,248 out at 06:38 UTC, link count 445/23/0, and changed-file hygiene over
   `6ef4f56..aff8c7b` (23 files, 466 insertions, 48 deletions).

## New findings

| # | Severity | File:line | Issue | Impact / evidence | Fix |
|---|---|---|---|---|---|
| R42-1 | **Low** (documentation consistency; no runtime security impact) | `docs/release-candidate.md:181` (still says "syft/osv-scanner/trivy/cosign are detection only or UNKNOWN/SKIPPED when absent"); cycle list `docs/release-candidate.md:74-76` stops at cycle 43 | R41-2 fixed the named summary lines (`README.md:213`, `docs/roadmap.md:28-31`, `docs/architecture.md:104-107`, `docs/protection-audit.md:78-80`), but this older limitations line still describes Syft as "detection only". Since cycle 43/44 Syft is not detection-only: when present it runs CycloneDX JSON generation, strictly validates it, and reports bounded component-count/spec summary in capability detail (invalid => `unknown`). `docs/ci-integration.md:13`, `docs/installation.md:5` and `docs/FAQ.md:104` only say optional tools are detected when present on PATH, which is accurate availability wording; line 181 is the remaining explicit "detection only" claim for Syft. | Update `docs/release-candidate.md:181` to separate Syft strict CycloneDX validation/summary from detection-only OSV-Scanner/Trivy/Cosign (and optionally add cycle 44 to the cycle history at `:74-76`). |
| R42-2 | **Low** (schema/validation consistency; no runtime bypass, runtime fails closed) | `schemas/assets.schema.json:40-43` (`assetEntry.path` pattern); runtime check `crates/nrea-assets/src/lib.rs:635-641`; docs `docs/asset-protection.md:96-98` | Cycle 44 made runtime verification reject non-canonical asset paths, but the JSON schema pattern was not tightened. In-memory `jsonschema` Draft 2020-12 probe against the committed `aff8c7b` schema accepted `./README.txt`, `assets//nested.dat`, `assets/nested.dat/` and `assets/./nested.dat` as VALID, while the release binary returned exit 1 with `asset path is not canonical (expected ...)` for the same manifests. The pattern also still accepts trailing dot/space and Windows reserved names (pre-existing looseness; round 6 documented a narrower `.`-segment residual when runtime accepted `a/./b`). Schema validation alone or third-party schema consumers can therefore accept manifests that `nrea assets verify` rejects; runtime verification remains fail-closed. | Tighten the `assetEntry.path` schema pattern to the canonical relative path rules (no `.`/empty segments, no trailing slash/backslash aliases, trailing dot/space or reserved names) or explicitly document that schema validation is necessary but not sufficient; add schema fixtures/tests for non-canonical paths. |

No High or Medium new security defect was identified in the reviewed cycle-44 additions. Two Low
findings are reported: R42-1 (residual Syft "detection only" wording in
`docs/release-candidate.md:181`) and R42-2 (`schemas/assets.schema.json:40-43` still accepts
non-canonical asset paths rejected at runtime).

## R41-1 and R41-2 remediation verification

### R41-1 (Syft `specVersion` dotted numeric validation and malformed-input tests) - remediated and verified

- **Implementation:** `is_valid_spec_version` (`crates/nrea-scan/src/external.rs:363-375`) requires
  a non-empty string of at most 16 characters split on `.` into 2-3 non-empty parts, each 1-3 ASCII
  digits (`part.len() <= 3 && part.chars().all(|c| c.is_ascii_digit())`). `parse_syft_sbom`
  (`:390-394`) filters `specVersion` through this helper and rejects missing/non-string values.
  Non-version tokens (`"..."`, `"zzz"`, `"1."`, `"1"`, `"1.5.0.0"`, `"1111.5"`, `"1.5/evil"`,
  non-ASCII digits) are rejected; bounded syntax means the value embedded in capability detail is
  only digits/dots and at most 11 characters in practice.
- **Tests:** `parse_syft_sbom_validates_cyclonedx_and_bounds_components`
  (`crates/nrea-scan/src/external.rs:841-895`) adds negative cases at `:865-880` for `"..."`,
  `"zzz"`, `"1."`, `"1"`, `"1.5.0.0"`, `"1111.5"`, trailing input, non-object root `[]`, missing
  `bomFormat`, missing `specVersion`, and a nested duplicate key in `metadata`; `:881-887` add a
  valid BOM-prefixed payload and a valid `"1.5.0"` dotted version. These assertions fail if the old
  alphanumeric-token filter is restored.
- **End-to-end fake-syft probe (existing release binary, temp removed):** 20 distinct payloads
  through a fake `syft.cmd` wrapper (`syft --version` returns `syft 9.9.9`; scan invocation emits
  the payload). `supported` with expected detail for valid 2-component `1.5`, valid `1.5.0`,
  BOM-prefixed `1.5`, `01.02` (syntax-valid dotted numeric), and exactly 20,000 components;
  `unknown` with `result is UNKNOWN, not clean.` for `"..."`, `"zzz"`, `"1."`, `"1"`,
  `"1.5.0.0"`, `"1111.5"`, `"1.5/evil"`, `"1..5"`, non-ASCII digits `"١.٥"`, non-object root,
  missing `bomFormat`, missing `specVersion`, nested duplicate key, trailing garbage, and 20,001
  components. The release binary reports `nrea 0.8.0`; the reviewer did not rebuild it, and its
  observed behavior matches committed `aff8c7b` code.
- **Docs:** `docs/external-tools.md:80-86` now states dotted numeric version (2-3 numeric
  components, 1-3 digits each), matching the helper. `CHANGELOG.md:13-15`, `STATUS.md:134-137`,
  `TASKS.md:109` and `docs/NEXUS-LOG.md:57` record the fix.
- **Residual precision:** this is a syntax contract, not a CycloneDX allowlist; values such as
  `"01.02"` or `"999.999"` are accepted. No injection or report-content exposure results, and the
  docs do not claim an allowlist.

### R41-2 (residual Syft summary wording) - named lines remediated; one residual Low reported as R42-1

- `README.md:213` now distinguishes Syft strict CycloneDX JSON validation with bounded
  component-count/spec summary in capability detail (SBOM not embedded; invalid => UNKNOWN) from
  availability detection for OSV-Scanner, Trivy and Cosign.
- `docs/roadmap.md:28-31` uses the same strict-validation/summary wording; `:68` updates the count
  to forty-one internal security review rounds; `:103-105` keeps the SBOM adapter summary accurate.
- `docs/architecture.md:104-107` and `docs/protection-audit.md:78-80` now describe strict CycloneDX
  JSON validation, bounded component-count/spec summary in capability detail, SBOM not embedded,
  and invalid output => `unknown`.
- `docs/external-tools.md:80-86` matches the dotted numeric `specVersion` rule.
- `docs/index.md:145` links round 41; `docs/testing.md:298` names `docs/security-review-round41.md`
  as the latest round; `docs/security-review-round41.md:265-275` records the cycle-44 remediation
  accurately.
- Residual: `docs/release-candidate.md:181` still says Syft is "detection only" (R42-1 above).

## Verified-good controls

- **Asset manifest canonical path validation:** `verify_asset_manifest`
  (`crates/nrea-assets/src/lib.rs:635-641`) computes `normalize_rel(Path::new(&entry.path))`
  (`crates/nrea-core/src/fsutil.rs:normalize_rel`, normal components joined with `/`) and emits
  `[manifest_invalid] ... asset path is not canonical (expected '...')` when `entry.path` differs.
  `validate_rel` (`fsutil.rs:validate_rel`/`validate_rel_component`) continues to reject empty
  paths, absolute/prefix/parent components, NUL/control characters, backslashes/colons, trailing
  dots/spaces and Windows reserved names on every platform. Generated manifests remain canonical:
  `build_asset_manifest` (`lib.rs:build_asset_manifest`) validates each walked relative path and
  sorts raw paths; canonical bytes and signatures bind the manifest as written.
- **Normalized duplicate detection:** `expected.insert(normalized, entry)` (`lib.rs:682-687`)
  reports `[manifest_invalid] ... duplicate asset path in manifest` on normalized collisions, so
  `README.txt` plus `./README.txt` (or another alias) is rejected even when `asset_count` and
  `total_bytes` are made consistent. `valid` requires `!walked.truncated && issues.is_empty() &&
  !sig_failure` (`lib.rs:796`), so non-canonical/duplicate/signature issues cannot be bypassed by a
  valid signature. Invalid entries inserted under normalized keys do not create a false-clean
  result; they only affect diagnostics on an already-invalid manifest.
- **Asset unit tests discriminate:** `asset_manifest_signature_and_stream_header_reject_strict_json_errors`
  (`crates/nrea-assets/src/lib.rs:3871-3911`) changes the path to `./README.txt` and asserts
  `!result.valid` plus a `not canonical` issue (`:3878-3884`); it then appends an alias duplicate
  with `asset_count = 2` and doubled `total_bytes` (`:3886-3900`) and asserts a `duplicate asset
  path` issue (`:3901-3910`). Reverting the canonical check removes the `not canonical` message;
  reverting the normalized key removes the duplicate message.
- **Asset manifest CLI probe (existing release binary, temp removed):** manifest generated for a
  two-file release (`README.txt`, `assets/nested.dat`), baseline verify exit 0 with `valid: true`
  and no issues; manifests with `./README.txt`, `assets//nested.dat`, `assets/nested.dat/`,
  `assets/./nested.dat` and `assets\\nested.dat` each returned exit 1 with `valid: false` and
  `not canonical` (`./README.txt` also reported `unsafe path component`); an alias duplicate
  (`./README.txt` appended with consistent `asset_count`/`total_bytes`) returned exit 1 with
  `duplicate asset path in manifest` (plus unsafe/not-canonical issues). No signature or
  verification bypass was found.
- **Syft strict validation core (unchanged, verified good):** `parse_syft_sbom`
  (`crates/nrea-scan/src/external.rs:377-414`) strips a leading BOM/whitespace, uses
  `parse_unique_json` (duplicate object keys at any depth rejected; trailing input rejected),
  requires an object root, requires `bomFormat == "CycloneDX"`, requires a valid dotted numeric
  `specVersion`, requires `components` to be absent or an array of JSON objects, and caps the
  top-level array at `MAX_SYFT_COMPONENTS = 20_000` (`:27`, `:402-409`). `run_syft` (`:416-465`)
  canonicalizes the root before passing it as a positional argument, reports non-zero/timeout/spawn
  failure and invalid JSON as `unknown` with generic messages that do not include parse errors or
  SBOM content, and embeds only sanitized version, captured byte count, component count and
  constrained spec token; the SBOM itself is not embedded. `run_with_timeout`
  (`crates/nrea-scan/src/tools.rs:15`, `:64-77`) still bounds each captured stream at 4 MiB.
- **Other asset verification controls (unchanged, verified good):** strict UTF-8/duplicate-key
  JSON parsing for manifest/signature (`parse_unique_json_bytes`), checked `u64` totals with
  overflow rejection (`lib.rs:599-622`), metadata-file exclusion, walk symlink/reparse rejection,
  and signature envelope schema/Ed25519 verification are unchanged by cycle 44; cycle-44 diff
  touches only the canonical/duplicate logic and its tests in `crates/nrea-assets/src/lib.rs`.
- **Docs and evidence consistency:** committed `docs/evidence/sessions.json` has 144 rows, all
  models `['nexus-fireworks/auto']`, sums 40,618,012 input / 9,563,248 output; this matches
  `docs/evidence/SESSIONS.md:3-8` (generated 2026-12-17 06:38 UTC), `docs/SUBMISSION.md:19,228-232,428-429,486`,
  `docs/SUBMISSION-CHECKLIST.md:45-49,163-168,186`, `docs/leaderboard.md:255` and
  `autopilot/journal/core.md` cycle-44 entry. `docs/evidence/COMMITS.md:3` records 168 of 173
  commits at generation point; generation commit `36b5625` has 173 commits / 168 trailers, and
  snapshot `aff8c7b` has 175 commits / 170 trailers (+2/+2 for `f9bd208` and merge `aff8c7b`),
  consistent. `docs/evidence/COMMITS.md:7-8` lists the cycle-44 commits.
- **Link count and doc index:** `python scripts/check-docs-links.py` on the `aff8c7b` docs tree
  returned `files=118 local_links=445 anchors=23 broken=0`, matching `TASKS.md:41,58` and
  `docs/NEXUS-LOG.md:57`; round 41 is listed in `docs/index.md:145` and named in
  `docs/testing.md:298`.
- **Changed-file and secret hygiene:** `git diff --shortstat 6ef4f56 aff8c7b` -> 23 files changed,
  466 insertions(+), 48 deletions(-); `git diff --check 6ef4f56 aff8c7b` exit 0;
  `python tools/secret_scan.py --all` -> `secret scan ok (--all)`; added-line scan over all 466
  added lines found 0 email addresses, 0 personal/user-home paths, 0 key-like patterns and no
  40+ hex literals. Cycle 44 changed no workflow, integration SDK or schema files.

## Residual risks

- **R42-1 wording drift:** `docs/release-candidate.md:181` still calls Syft "detection only" and
  the cycle history at `:74-76` stops at cycle 43; documentation-only.
- **R42-2 schema looseness:** `schemas/assets.schema.json:40-43` accepts non-canonical asset paths
  (`./x`, `a//b`, `a/`, `a/./b`, and still trailing dot/space/reserved-name forms) that runtime
  verification rejects; runtime is fail-closed, so this affects schema-only/third-party validation.
- **`specVersion` is syntax-validated only:** dotted numeric 2-3 components of 1-3 digits, not an
  allowlist of CycloneDX `1.0`-`1.6`; unusual values such as `01.02` are labeled validated but
  remain bounded and safely escaped.
- **Top-level component cap scope:** the 20,000 cap and reported count apply to the top-level
  `components` array only; nested `components` and other CycloneDX sections are parsed by
  `parse_unique_json` but not counted/capped. Memory remains bounded by the 4 MiB stdout capture
  cap, so this is a counting/validation precision residual (inherited from round 41).
- **Large SBOM availability:** Syft output larger than the 4 MiB capture cap is truncated before
  parsing and reported `unknown` even if valid; fail-closed and documented at
  `docs/external-tools.md:21-23`.
- **Live Syft not executed:** `syft` is not installed on this host; validation was probed with a
  fake `syft.cmd` wrapper around the existing release binary, not a real Syft run. Real Syft
  output/flag compatibility remains NOT MEASURED.
- **Filesystem alias residuals:** Windows case-insensitive or Unicode-normalization aliases are not
  collapsed by `normalize_rel`; such manifests fail as `missing`/`unexpected` because
  `present_files` is keyed by walked relative names, so no false-clean result was found.
- **Offline/previous residuals:** published v0.8.0 macOS Mach-O architecture not inspected
  offline, release workflow not rerun on a new tag, actionlint not rerun, and earlier residual
  lists in `docs/security-review-round27.md` through `docs/security-review-round41.md` remain
  applicable and were not re-audited in depth here.
- **Test-breadth residuals:** cargo fmt/clippy/test/build, full `scripts/verify-all.*`, SDK
  suites (cycle 44 touched no integrations; not rerun this round), Unity/MSVC e2e,
  Docker/GitHub Actions live verification, live gitleaks and paid LLM harnesses were not run per
  instruction; the concurrent cycle-45 working-tree changes were not reviewed.

## Checks and test results

Environment: Windows host, Python 3.12.10, existing release binary `target/release/nrea.exe`
(version `0.8.0`, not rebuilt by this reviewer). Temp probes were directed to temporary
directories under the approved temp location and removed after review (0 leftovers). No cargo
commands were run, no temp repository copy was made, no full `verify-all` was run, no web
tools/paid calls were used, and no commit/push occurred. Committed-blob inspections used
`git show aff8c7b:<path>`/`git grep` and in-memory Python reads.

- Committed-blob inspection of `aff8c7b`: `crates/nrea-assets/src/lib.rs`,
  `crates/nrea-core/src/fsutil.rs`, `crates/nrea-scan/src/external.rs`,
  `crates/nrea-scan/src/tools.rs`, `crates/nrea-core/src/json.rs`, `schemas/assets.schema.json`,
  `crates/nrea-cli/src/main.rs`, `crates/nrea-cli/tests/assets.rs`, `README.md`,
  `CHANGELOG.md`, `STATUS.md`, `TASKS.md`, `docs/asset-protection.md`,
  `docs/external-tools.md`, `docs/architecture.md`, `docs/protection-audit.md`,
  `docs/roadmap.md`, `docs/index.md`, `docs/testing.md`, `docs/release-candidate.md`,
  `docs/ci-integration.md`, `docs/installation.md`, `docs/FAQ.md`, `docs/security-review-round41.md`,
  `docs/evidence/*`, `docs/NEXUS-LOG.md`, `docs/nexus-build-log.md`,
  `autopilot/journal/core.md`, `docs/SUBMISSION.md`, `docs/SUBMISSION-CHECKLIST.md`,
  `docs/leaderboard.md`.
- End-to-end fake-syft probe (20 distinct payloads, temp removed): 5 supported cases with expected
  component/spec detail (valid 2-component `1.5`, valid `1.5.0`, BOM-prefixed `1.5`, `01.02`,
  20,000 components); 15 unknown cases with `result is UNKNOWN, not clean.` (`...`, `zzz`, `1.`,
  `1`, `1.5.0.0`, `1111.5`, `1.5/evil`, `1..5`, non-ASCII digits, non-object root, missing
  `bomFormat`, missing `specVersion`, nested duplicate key, trailing garbage, 20,001 components).
- Asset manifest probe (existing release binary, temp removed): canonical two-asset manifest
  verify exit 0 / `valid: true`; five non-canonical path cases (`./README.txt`,
  `assets//nested.dat`, `assets/nested.dat/`, `assets/./nested.dat`, `assets\\nested.dat`) exit 1
  / `valid: false` with `not canonical`; alias duplicate exit 1 with `duplicate asset path in
  manifest`; in-memory `jsonschema` Draft 2020-12 validation against committed schema accepted
  canonical baseline and the four non-canonical path forms (`./README.txt`,
  `assets//nested.dat`, `assets/nested.dat/`, `assets/./nested.dat`) as VALID (R42-2 evidence).
- Snapshot checks: `check-docs-links.py` -> `files=118 local_links=445 anchors=23 broken=0`
  (snapshot before this review doc; adding this doc with no local links leaves `local_links=445`
  and `anchors=23`), exit 0; `validate-schemas.py` -> `checked=112 failed=0` (working tree; cycle 44
  changed no schema files, and the concurrent cycle-45 schema edit was present in the working
  tree); `secret_scan.py --all` -> `secret scan ok (--all)`, exit 0; `git diff --check 6ef4f56
  aff8c7b` exit 0; `git diff --shortstat 6ef4f56 aff8c7b` -> 23 files changed, 466 insertions(+),
  48 deletions(-); 466 added-line hygiene -> 0 emails/personal paths/key-like patterns.
- Evidence checks: `sessions.json` 144 rows, models `{'nexus-fireworks/auto'}`, sums 40,618,012 in
  / 9,563,248 out matching docs; `COMMITS.md` 168/173 at generation point, generation commit
  `36b5625` 173/168, snapshot `aff8c7b` 175 commits / 170 trailers; `TASKS.md` 445/23/0 and
  `NEXUS-LOG.md` 445/23/0 match link check.
- Not run: `cargo fmt/clippy/test/build` (instruction: no cargo against shared target); full
  `scripts/verify-all.ps1` / `scripts/verify-all.sh`; JS/.NET/Java/Python SDK suites (cycle 44
  changed no integration files); full `scripts/verifier-sdk-tests.ps1` (writes evidence); Unity/MSVC
  e2e scripts; Docker/GitHub Actions/live release verification (no web tools); gitleaks live
  execution; real Syft execution (not installed); paid LLM harness; cycle-45 working-tree changes.

## Overall verdict

At merged snapshot `aff8c7b`, **R41-1 is remediated and verified**: Syft `specVersion` requires a
dotted numeric version (2-3 numeric components, 1-3 digits each), the expanded unit tests cover the
previously missing malformed cases, docs match, and the release-binary fake-syft probe rejects all
15 malformed payloads as `unknown` while accepting valid/boundary payloads. **R41-2 is remediated
for all named lines** (`README.md:213`, `docs/roadmap.md:28-31`, `docs/architecture.md:104-107`,
`docs/protection-audit.md:78-80`, `docs/external-tools.md:80-86`), with one residual summary line
at `docs/release-candidate.md:181` reported as Low R42-1. Cycle 44's asset manifest canonical path
and normalized duplicate validation is fail-closed and verified by code inspection, discriminating
unit tests and release-binary probes; the JSON schema still accepts non-canonical paths runtime
rejects (Low R42-2). Evidence counts (144 sessions / 40,618,012 in / 9,563,248 out at 06:38 UTC),
link count 445/23/0, docs index/testing/roadmap round-41 updates, and changed-file hygiene are
consistent. **No High or Medium new security defect was identified.** Residual limitations
(syntax-only `specVersion`, top-level-only component cap, >4 MiB SBOMs reported unknown, real Syft
not installed, schema looseness, cargo/verify-all/SDK not rerun, cycle-45 working tree not
reviewed) are documented above. No commit, push, merge or source edit was performed by this
reviewer; the only file written is `docs/security-review-round42.md`.

## Post-review remediation (cycle 45 development branch)

- **R42-1 fixed:** `docs/release-candidate.md` now separates Syft strict CycloneDX validation +
  bounded summary from detection-only OSV-Scanner/Trivy/Cosign and records cycles 44-45 in the
  cycle history.
- **R42-2 fixed:** `schemas/assets.schema.json` and `schemas/manifest.schema.json` path patterns now
  enforce canonical relative paths (no leading slash/drive/colon/backslash, no `.`/`..`/empty
  segments, no trailing slash, no trailing dot/space, Windows reserved names, no C0/DEL/C1
  controls). `scripts/validate-schemas.py` loads the assets schema and runs a path self-check for
  valid and non-canonical paths on both schemas (failures increment `failed`); expected result
  remains `checked=112 failed=0`.
- **Cycle 45 addition:** optional `external_sbom` scan-report summary (`tool`, `spec_version`,
  `component_count`) set only for validated Syft CycloneDX output, rendered escaped in HTML, and
  covered by schema/report tests; SBOM itself not embedded.
