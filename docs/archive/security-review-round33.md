# Security review round 33 - cycle-34 additions and R32-1..R32-2 remediation

Date: 2026-12-17 (UTC)
Reviewer: independent read-only subagent review of merged snapshot `13a1c62` (main, merge
`merge: protection R&D cycle 34 (remaining JSON hardening, ancestor link checks, security round 32 fixes)`,
branch `feat/protection-cycle35`); no commit/push/merge performed
State reviewed: commit `13a1c62` (tree includes cycle-34 strict UTF-8/duplicate-key JSON handling
for asset/scanner loaders, `parse_unique_json_bytes`, integrity ancestor link checks, round-32
remediation tests, docs updates, and refreshed evidence)
Status: review only; no source/test/evidence/doc edits other than this document. The only file
written by the reviewer is `docs/security-review-round33.md`.

Working-tree note: when this review started, `HEAD` was `13a1c62` on branch
`feat/protection-cycle35` with a clean working tree. Another session modified tracked files for
cycle 35 while this review was in progress (observed during review: `CHANGELOG.md`, `STATUS.md`,
`TASKS.md`, `crates/nrea-scan/src/godot.rs`, `docs/nexus-build-log.md`,
`docs/release-candidate.md`). Those cycle-35 changes (including Godot source-map JSON parsing) are
not reviewed here. All findings, line numbers and code/doc quotes below were verified against
committed `13a1c62` blobs via `git show`/`git grep` and in-memory Python reads; no repository
snapshot was copied. Read-only probes used temporary directories under the approved temp location
and the existing release binary `target/release/nrea.exe` (version `0.8.0`; not rebuilt by this
reviewer; observed mtime 2026-12-17 01:45 local, immediately before the cycle-34 merge; probes
confirmed cycle-34 behavior including integrity ancestor-junction rejection, asset strict-JSON
rejection and source-map duplicate-key behavior), plus Python 3.12.10; all temp probes, junctions
and generated keys were removed after use (0 leftovers). No cargo commands, no full `verify-all`,
no web tools, no paid calls and no commit/push were used.

## Scope

1. `crates/nrea-core/src/json.rs`: new `parse_unique_json_bytes<T>` helper (strict UTF-8, duplicate
   object key rejection at any depth, trailing-input rejection, then typed `from_value`), plus unit
   test.
2. `crates/nrea-assets/src/lib.rs`: asset manifest, asset signature envelope, asset key, legacy
   encrypted envelope (`decrypt_bytes`, `decrypt_legacy_file`, `rotate_legacy_file`) and streaming
   header (`decrypt_stream_after_magic`, `decrypt_file_with_keyring`, `rotate_stream_after_magic`)
   loaders switched to strict parsing.
3. `crates/nrea-scan/src/external.rs`: gitleaks report reader strict UTF-8 and
   `parse_gitleaks_findings` strict duplicate-key parsing, plus duplicate-key unit assertion.
4. `crates/nrea-scan/src/scan.rs`: directory source-map JSON detection switched to
   `parse_unique_json`.
5. Round-32 remediation R32-1..R32-2: `reject_link_components` in
   `crates/nrea-integrity/src/manifest.rs` and `crates/nrea-integrity/src/provenance.rs`;
   integration tests `strict_integrity_json_inputs_fail_closed` and
   `key_paths_through_parent_junction_are_rejected_when_supported` in
   `crates/nrea-cli/tests/provenance.rs`.
6. Docs/evidence accuracy: `docs/cli-reference.md` strict local-file wording, round-32
   post-review appendix, `docs/index.md`, `docs/testing.md`, `docs/roadmap.md`,
   `CHANGELOG.md`, `docs/nexus-build-log.md`, `docs/release-candidate.md`, `STATUS.md`,
   `TASKS.md`, `docs/NEXUS-LOG.md`, evidence/submission/leaderboard counts.
7. Changed-file hygiene in `13a1c62^1..13a1c62` (25 files, 613 added lines).

## New findings

| # | Severity | File:line | Issue | Impact / evidence | Fix |
|---|---|---|---|---|---|
| R33-1 | **Medium** (source-map exposure detection bypass; fail-open classification) | `crates/nrea-scan/src/scan.rs:318-372` (strict parse at `:321`; finding only on `Ok(v)` and source-map shape at `:322-326`; push at `:370-372`); compare `crates/nrea-core/src/json.rs:16-21` (duplicate key error) and pre-cycle-34 plain `serde_json::from_str` behavior; existing tests `crates/nrea-cli/tests/integration.rs:647-676` cover only valid JSON and XML `.map` files | Switching source-map detection to `parse_unique_json` makes any `.map` JSON containing a duplicate object key fail the parse, so the `if let Ok(v)` branch is skipped and **no `NREA-MAP-001` finding is emitted**. RFC 8259 duplicate keys are accepted by common JavaScript runtimes (`JSON.parse` uses last-wins), and a source map with an extra duplicate key still exposes sources/sourcesContent to browsers/tooling. This is a new cycle-34 detection regression: previously the plain parser accepted the document (last-wins) and flagged it. | Release-binary probe on the existing `nrea 0.8.0` binary (temp dirs removed): valid `app.js.map` with embedded `sourcesContent` -> exit `1`, `NREA-MAP-001` High (`Source map exposing embedded original source`) plus low `NREA-INT-001`; the same map with a duplicated top-level `"version":3,"version":3` -> exit `0`, no `NREA-MAP-001` (only low `NREA-INT-001`); duplicating a nested key (`"x":{"a":1,"a":2}`) also -> exit `0`, no `NREA-MAP-001`. Default high gate is therefore bypassed and the high-severity source-map finding disappears. | Do not silently treat duplicate-key JSON as "not a source map" for source-map extensions. After strict parse fails with a duplicate-key error, fall back to a lenient shape check (or otherwise classify JSON source-map candidates) and emit `NREA-MAP-001` (with a note about duplicate-key ambiguity), while keeping XML/non-source-map `.map` files unflagging. Add regression tests for duplicate-key top-level/nested maps and keep the valid/XML tests. |
| R33-2 | **Low** (hardening coverage inconsistency and docs scope overstatement; no verification bypass) | `crates/nrea-assets/src/lib.rs:404-427` (`read_regular_bounded` checks only final-component `symlink_metadata` at `:405`; no `reject_link_components`), used by asset manifest `:501-503`, asset signature `:707-713`, asset key `:866-867`, encrypted envelope/stream inputs `:1495-1502,1996-1998`; `load_keyring` `:1008-1016` checks only final directory; contrast integrity `crates/nrea-integrity/src/manifest.rs:23-47` and `crates/nrea-integrity/src/provenance.rs:22-45` which now call `reject_link_components`; docs claim at `docs/cli-reference.md:182-185`; gitleaks report reader `crates/nrea-scan/src/external.rs:408-427` also checks final component only (but its report path is created in a private temp dir by `create_private_report_path` `:104-136`, so it is not a user-supplied path) | Cycle 34 extended strict JSON parsing to the asset loaders and added a docs sentence saying "Signing keys, trusted public keys, manifests, signatures, and provenance files follow the same strict local-file rules: regular files only, all existing path components must be free of symlinks/reparse points ...". The integrity readers touched in round 33 received the R32-1 ancestor-component fix in cycle 34, but the asset readers touched in cycle 34 still only reject a link/reparse point on the final path component. Asset manifests/signatures (and asset keys/keyring/encrypted inputs) reached through an ancestor junction are therefore followed, unlike integrity manifests/signatures/keys. Verification still runs correctly on the resolved files, so this is the same Low local-input hardening class as R32-1, plus an overbroad docs sentence if "manifests, signatures" includes asset manifests/signatures. | Release-binary probes (temp dirs/junctions removed): with directory junction `linked-parent -> real-parent`, `nrea assets verify <junction>\assets --public-key <pub> --require-signature` exited `0` (signed asset manifest/signature accepted through the ancestor junction), and `nrea assets encrypt <src> --output <out> --key-file <junction>\keys\asset.key` exited `0` (asset key accepted through the ancestor junction). By contrast `nrea verify <junction>\out --public-key <pub>` exited `1` with `[manifest_invalid] ... contains a symlink or reparse point at '<junction>'`, and `protect --sign-key`/`verify --public-key` through a key-directory junction exited `2`/`1` with the symlink/reparse message. `assets verify` with the junction as the final root component is rejected earlier by the shared root check (`refusing to scan a symlink or reparse point root`), which is why the ancestor-junction form is the meaningful probe. | Call `reject_link_components` in `nrea-assets` `read_regular_bounded` (covering asset manifest/signature/key/envelope/encrypted inputs) and on the keyring directory/root where appropriate, or explicitly narrow `docs/cli-reference.md:182-185` to integrity manifests/signatures (`nrea-manifest.json`/`nrea-manifest.sig.json`) and Ed25519 keys. Add a parent-junction integration test for asset manifest/signature/key paths. |
| R33-3 | **Low** (documentation/test-coverage precision; no additional runtime bypass beyond R33-1) | `TASKS.md:89` (T81 says source-map JSON detection rejects invalid UTF-8/duplicate keys); `STATUS.md:95-96`, `docs/nexus-build-log.md:315-317`, `docs/release-candidate.md:60-61` (strict UTF-8/duplicate-key handling extended to scanner/source-map surfaces); `CHANGELOG.md:15-18` (R32-2 "duplicate-key/invalid-UTF-8 regression tests for manifest, signature, provenance and signing key"); `docs/security-review-round32.md:322-326` (cycle-34 wording "strict UTF-8/duplicate-key parsing ... source-map JSON detection"); test evidence `crates/nrea-cli/tests/provenance.rs:239-312`; source-map reader `crates/nrea-scan/src/scan.rs:320-321` + `crates/nrea-core/src/fsutil.rs:64-71` | Source-map detection does **not** reject invalid UTF-8: it reads through `read_text_bounded`, which uses `String::from_utf8_lossy`, then calls `parse_unique_json`; invalid bytes inside JSON strings are replaced and the map can still be flagged, while invalid bytes outside strings simply make the JSON unparseable and skip the finding. The T81/STATUS/build-log/release-candidate wording therefore overstates strict UTF-8 for source-map detection. Also the new R32-2 test covers duplicate top-level `schema_version` for manifest/signature/provenance and invalid UTF-8 only for the signing key; it does not commit invalid-UTF-8 manifest/signature/provenance/public-key cases or nested duplicate-key cases. Cycle 34 added no committed regression tests in `crates/nrea-assets/src/lib.rs` for its new manifest/signature/key/envelope/stream-header strict parsing, no source-map duplicate-key test, and the gitleaks test covers only a duplicate-key array element (no invalid-UTF-8 report test); the changelog's combined "duplicate-key/invalid-UTF-8 regression tests for manifest, signature, provenance and signing key" phrasing is broader than the committed test. | Release-binary probe (temp dir removed): a `.map` file containing an invalid UTF-8 byte inside `sourcesContent` was read lossily and still produced exit `1` with `NREA-MAP-001` High, confirming invalid UTF-8 is not rejected; valid XML `.map` remains unflagged per existing test. Source diff `13a1c62^1..13a1c62 -- crates/nrea-assets/src/lib.rs` shows only production loader edits (no test module changes). | Reword T81/STATUS/build-log/release-candidate and the round-32 appendix to say source-map detection uses the duplicate-key parser (and note lossy text reading), and narrow the changelog sentence to match the committed test matrix. Add committed tests for duplicate-key and invalid-UTF-8 asset manifest/signature/key/legacy-envelope/stream-header inputs, duplicate-key source-map behavior (after R33-1 fix), gitleaks invalid UTF-8, and the remaining R32-2 invalid-UTF-8 manifest/signature/provenance/public-key cases. |

No High or Critical new security defect was identified in the reviewed cycle-34 additions. One
Medium finding (R33-1: duplicate-key source maps silently bypass `NREA-MAP-001`) and two Low
findings (R33-2 ancestor link coverage/docs scope; R33-3 docs/test precision) are listed.

## Area assessment and verified-good controls

- **R32-1 remediation verification (fixed):**
  - `crates/nrea-integrity/src/manifest.rs:23-24` now calls
    `reject_link_components(path)` before the final `symlink_metadata`/regular-file/open checks;
    the helper is shared by `load_signing_key` (`:92-108`), `load_public_key` (`:111-138`),
    manifest verification (`:319-333`) and signature verification (`:441-453`).
  - `crates/nrea-integrity/src/provenance.rs:22-23` calls `reject_link_components(path)` before
    its final metadata/open checks; used by `create_statement` manifest read (`:160-174`),
    `read_provenance` (`:251-258`) and `verify_provenance` (`:301-307`).
  - Committed integration test
    `key_paths_through_parent_junction_are_rejected_when_supported`
    (`crates/nrea-cli/tests/provenance.rs:489-541`) creates a Unix directory symlink or Windows
    `mklink /J` junction, asserts `protect --sign-key` through it exits `2` with
    `symlink or reparse point`, and asserts `verify --public-key` through it fails closed with the
    same message. It silently skips if link creation is unsupported (known residual).
  - Release-binary probes (temp dirs/junctions removed): `keygen`, `protect --sign-key`, `verify
    --public-key`, `attest --sign-key` and `verify --provenance` control lifecycle all exit `0`.
    With junction `linked-keys -> real-keys`: `protect --sign-key <junction>\key.json` exits `2`
    with `key file: path ... contains a symlink or reparse point at '<junction>'`; `verify
    --public-key <junction>\pub.json` exits `1` with `[signature_invalid] ... cannot load trusted
    public key ... contains a symlink or reparse point at '<junction>'`. With ancestor junction
    `linked-parent -> real-parent`, `verify <junction>\out --public-key <pub>` exits `1` with
    `[manifest_invalid] ... contains a symlink or reparse point at '<junction>'`. Passing the
    junction itself as the release root is rejected earlier by the shared root check (`exit 2`,
    `refusing to scan a symlink or reparse point root`).
  - Scope note (not a defect): `reject_link_components` rejects symlinked ancestors by design,
    including system symlinked temp paths on hosts where `/tmp` or `/var` are symlinks; use
    canonical paths on such hosts. Not probed on macOS.
- **R32-2 remediation verification (fixed; residual test-coverage caveats in R33-3):**
  - `strict_integrity_json_inputs_fail_closed`
    (`crates/nrea-cli/tests/provenance.rs:239-312`) duplicates the top-level `schema_version` in
    the integrity manifest, signature envelope and provenance envelope and asserts verification
    exits `1` with `duplicate JSON object key` (provenance with `--provenance`), then writes an
    invalid-UTF-8 signing key and asserts `protect --sign-key` exits `2` with `not valid UTF-8`.
  - Release-binary probes (temp dirs removed): manifest duplicate key -> exit `1`
    `[manifest_invalid] nrea-manifest.json: cannot parse manifest: duplicate JSON object key
    'schema_version'`; signature duplicate key -> exit `1` `[signature_invalid]
    nrea-manifest.sig.json: parse signature: duplicate JSON object key 'schema_version'`;
    provenance duplicate key with `--provenance` -> exit `1` `[provenance_invalid]
    nrea-provenance.json: parse provenance: duplicate JSON object key 'schema_version'`;
    invalid-UTF-8 signing key -> exit `2` `key file ... is not valid UTF-8`.
  - Test-coverage residual: invalid UTF-8 is not committed for manifest/signature/provenance/public
    key files, duplicate keys are only top-level in the committed test, and asset strict loaders
    have no committed regression tests (R33-3).
- **New strict JSON helper and integrity loaders (verified good):**
  - `parse_unique_json_bytes<T>` (`crates/nrea-core/src/json.rs:25-32`) rejects invalid UTF-8 with
    `input is not valid UTF-8`, calls `parse_unique_json` (duplicate keys at any nesting depth,
    trailing input via `de.end()`, serde_json recursion/number handling) and then
    `serde_json::from_value`. `UniqueVisitor::visit_map` checks decoded keys with
    `Map::contains_key`, so escaped-equivalent duplicate keys are also rejected. Unit test
    `parse_unique_json_bytes_rejects_invalid_utf8_and_duplicate_keys` (`:154-166`) covers valid
    bytes, invalid UTF-8 and duplicate keys; existing tests cover nested duplicates and trailing
    input.
  - Integrity manifest/signature/provenance/key paths all use strict UTF-8 + duplicate-key
    parsing; no non-strict production JSON parse remains in `crates/nrea-integrity` (the only
    `serde_json::from_slice` left at `13a1c62` is test code at
    `crates/nrea-integrity/src/provenance.rs:607`).
- **Asset strict JSON loaders (verified good; ancestor-link gap R33-2, test gap R33-3):**
  - Manifest verification (`crates/nrea-assets/src/lib.rs:539-561`) parses with
    `parse_unique_json_bytes`; parse failure pushes `[manifest_invalid]` and returns `valid:false`
    before signature verification. Signature envelope parsing (`:707-755`) uses
    `parse_unique_json_bytes::<AssetSignatureEnvelope>`; failure sets `signature_ok=Some(false)`
    and adds `[signature_invalid]`, so `sig_failure`/`valid` fail closed.
  - `load_asset_key` (`:866-871`) uses strict UTF-8 + `parse_unique_json`; error messages never
    include key material. `decrypt_bytes` (`:1170-1177`), `decrypt_legacy_file` (`:1495-1504`),
    `decrypt_stream_after_magic` (`:1608-1618`), `decrypt_file_with_keyring` (`:1824-1833`),
    `rotate_stream_after_magic` (`:1854-1865`) and `rotate_legacy_file` (`:1989-1999`) all use
    `parse_unique_json_bytes`; duplicate/invalid-UTF-8 headers/envelopes fail before
    decryption/rotation output. `git grep` at `13a1c62` finds no remaining non-strict production
    JSON parse in `crates/nrea-assets/src/lib.rs` (remaining `serde_json::from_*` matches at
    `:2277,2292,2479,2541,3144` are test code).
  - Release-binary probes (temp dirs removed): asset `manifest --sign-key` + `assets verify
    --public-key --require-signature` control exits `0`; asset manifest duplicate key -> exit `1`
    `[manifest_invalid] ... duplicate JSON object key 'schema_version'`; asset manifest appended
    invalid UTF-8 -> exit `1` `[manifest_invalid] ... input is not valid UTF-8`; asset signature
    duplicate key -> exit `1` `[signature_invalid] ... duplicate JSON object key
    'schema_version'`; asset signature invalid UTF-8 -> exit `1` `[signature_invalid] ... input
    is not valid UTF-8`; asset key duplicate key -> exit `2` `parse asset key ... duplicate JSON
    object key 'schema_version'`; asset key invalid UTF-8 -> exit `2` `asset key file ... is not
    valid UTF-8`; legacy encrypted envelope duplicate key -> exit `1` `invalid encrypted asset:
    cannot parse envelope JSON: duplicate JSON object key 'magic'`; legacy envelope invalid UTF-8
    -> exit `1` `... input is not valid UTF-8`; streaming header duplicate key -> exit `1`
    `invalid encrypted asset: cannot parse stream header JSON: duplicate JSON object key
    'schema_version'`. Minor cosmetic issue observed: asset manifest parse failures print the
    phrase twice (`cannot parse asset manifest: cannot parse asset manifest: ...`) because
    `crates/nrea-assets/src/lib.rs:539-545` maps the error to that prefix and then adds it again
    in the issue format; no security impact.
- **Gitleaks report strict handling (verified good by source; live gitleaks not installed):**
  - `read_gitleaks_report` (`crates/nrea-scan/src/external.rs:408-427`) checks final-component
    regular-file/size, reads bounded, and now requires strict UTF-8 (`report file is not valid
    UTF-8`); `parse_gitleaks_findings` (`:432-442`) trims a leading BOM, parses with
    `parse_unique_json`, then `from_value::<Vec<GitleaksRawFinding>>`; errors are mapped to
    generic `invalid gitleaks JSON report` so report contents/secret values are not echoed.
    `run_gitleaks` (`:259-263`) reads then removes the private temp report dir; report read/parse
    failure yields `status: "unknown"` with `"result is UNKNOWN, not clean"` for both exit `0`
    (`:300-309`) and exit `1` (`:329-338`), so duplicate-key/invalid-UTF-8 reports cannot be
    reported as clean. Unit test `parse_gitleaks_rejects_invalid_json` (`:752-761`) now asserts
    duplicate keys in an array item are rejected. Residual: `read_gitleaks_report` does not
    re-check opened-handle metadata and checks only the final path component, but the report path
    is internally generated inside a private temp directory (`create_private_report_path`
    `:104-136`), not a user-supplied path; no live gitleaks execution was possible on this host.
- **Source-map JSON detection (change reviewed; R33-1 bypass found):**
  - `inspect_file` (`crates/nrea-scan/src/scan.rs:226`, source-map block `:318-372`) reads with
    `read_text_bounded` (`crates/nrea-core/src/fsutil.rs:64-71`, lossy UTF-8) and now calls
    `parse_unique_json` at `:321`. Valid JSON source maps with `sources`/`mappings`/`sections`
    are still flagged High when `sourcesContent` is present, Medium otherwise, and XML/non-JSON
    `.map` files remain unflagged (`xml_map_files_are_not_flagged_as_source_maps` at
    `crates/nrea-cli/tests/integration.rs:648-676`). However, duplicate-key JSON is treated as
    unparseable and silently skipped (R33-1), and invalid UTF-8 is lossy-normalized rather than
    rejected (R33-3). Pre-existing note: `read_text_bounded` truncates at
    `max_file_read_bytes` without an explicit oversize error, so an oversized `.map` can also
    become unparseable and skipped; not introduced by cycle 34.
- **Docs accuracy at `13a1c62`:**
  - Round-32 post-review appendix (`docs/security-review-round32.md:314-326`) accurately records
    the R32-1/R32-2 fixes and test coverage at a high level; its final sentence
    "strict UTF-8/duplicate-key parsing ... source-map JSON detection" is overbroad for
    source-map UTF-8 handling (R33-3).
  - `docs/index.md:136` links `security-review-round32.md`; `docs/testing.md:297` names round 32
    as latest; `docs/roadmap.md:63` says "Thirty-two internal security review rounds", matching
    32 committed security-review documents at `13a1c62` (`docs/security-review.md` plus rounds
    2-32, verified via `git ls-tree`). `docs/cli-reference.md:182-185` adds strict local-file
    wording; it matches integrity manifests/signatures/keys/provenance and probes, but is
    overbroad for asset manifests/signatures/keys unless read as integrity-only (R33-2).
  - `CHANGELOG.md` cycle-34 entry (`:9-18`), `docs/nexus-build-log.md` cycle-34 entry
    (`:314-320`), `docs/release-candidate.md:60-61`, `STATUS.md:95-98`, `TASKS.md` T81/T82
    (`:89-90`) and `docs/NEXUS-LOG.md` cycle-34 row accurately describe the asset/integrity
    strict loaders, gitleaks duplicate-key rejection, R32 fixes and docs index round 32, with
    the R33-2/R33-3 precision caveats above. The NEXUS-LOG verify-all/secret-scan claims were
    not independently re-run (see limitations).
  - Evidence refresh: `docs/evidence/sessions.json` has 135 rows, all models
    `nexus-fireworks/auto`, token sums 37,481,551 input / 8,886,515 output, matching
    `docs/evidence/SESSIONS.md:6-7`, `docs/SUBMISSION.md`, `docs/SUBMISSION-CHECKLIST.md` and
    `docs/leaderboard.md:255` (generated 2026-12-16 23:46 UTC). `docs/evidence/COMMITS.md:3`
    states 125 of 130 commits with a `Coding-Agent` trailer at the evidence generation point
    (commit `1ca535b`: 130 commits / 125 trailers); snapshot `13a1c62` has 132 commits / 127
    trailers after the docs refresh and merge commits (consistent: +2 commits, +2 trailers).
- **Hygiene at `13a1c62`:** `git diff --check 13a1c62^1 13a1c62` exit `0`; `git diff --shortstat
  13a1c62^1 13a1c62` -> `25 files changed, 613 insertions(+), 50 deletions(-)`; added-line scan
  over all 613 added lines found 0 user-home/personal paths, 0 email addresses, 0 long hex/key
  patterns and 0 key-like patterns. No secrets were staged or committed by this reviewer.

## Residual risks

- **R33-1 follow-up:** duplicate-key JSON source maps bypass `NREA-MAP-001` (Medium); add
  duplicate-key fallback classification/flagging and regression tests.
- **R33-2 follow-up:** extend `reject_link_components` to the asset manifest/signature/key/
  keyring/envelope readers touched in cycle 34 (or narrow the CLI-reference sentence to integrity
  manifests/signatures/keys), and add parent-junction asset coverage.
- **R33-3 follow-up:** align T81/STATUS/build-log/release-candidate/round-32-appendix/changelog
  wording with lossy source-map reading and actual committed test coverage; add asset strict-JSON,
  source-map duplicate-key, gitleaks invalid-UTF-8 and remaining R32-2 invalid-UTF-8 tests.
- **Check-then-open timing (R31-1 residual, unchanged):** `reject_link_components` and pre-open
  `symlink_metadata` checks precede `File::open`; opened-handle checks verify `is_file`/size but
  cannot detect a link swapped between check and open (on Windows the opened handle metadata
  describes the target). Exploiting this needs a local attacker racing a writable path against a
  CLI invocation; impact is bounded by signature/manifest verification and trusted-input nature.
  No-follow opens would close this further.
- **Pre-existing opt-in provenance gating (unchanged; observed in round 32):** an invalid
  provenance envelope prints `provenance: FAILED` and a `[provenance_invalid]` issue but `nrea
  verify` exits `0` unless `--provenance` is passed; `--provenance` gates exit `1` (confirmed in
  R32-2 probes). `docs/cli-reference.md` still does not document the provenance options.
- **Pre-existing manifest semantics (unchanged):** duplicate `files` array entries for the same
  path remain last-wins in the integrity verifier's `BTreeMap` (`manifest.rs` `expected.insert`);
  manifests are normally signed, but duplicate-path rejection would be stricter.
- **Pre-existing/out-of-scope JSON loaders:** `crates/nrea-scan/src/godot.rs:269`
  (`looks_like_source_map`) still uses plain `serde_json::from_str` at `13a1c62`; another session
  was editing Godot source-map parsing for cycle 35 during this review and that work is not
  assessed here. `read_gitleaks_report` does not re-check opened-handle metadata/ancestor links
  (internal temp path). Source-map detection uses lossy/truncated `read_text_bounded`, so invalid
  UTF-8/oversized `.map` handling is not fail-closed (R33-1/R33-3).
- **Platform path note (not a new defect):** `reject_link_components` rejects symlinked ancestor
  components by design; on hosts where system temp paths contain symlinks (for example macOS
  `/tmp` -> `/private/tmp` and `/var` -> `/private/var`), config/policy and now integrity key/
  manifest/signature/provenance paths under those aliases are rejected fail-closed. Use canonical
  paths. Not probed on macOS.
- **Test-coverage residuals:** the parent-junction integration test silently skips when link
  creation is not permitted (Windows file symlinks need privilege); asset strict loaders and
  source-map duplicate behavior lack committed tests; R32-2 invalid-UTF-8 cases are only covered
  for the signing key; gitleaks invalid-UTF-8 report parsing has no unit test.
- **Pre-existing residuals from earlier rounds:** residual lists in
  `docs/security-review-round27.md` through `docs/security-review-round32.md` remain applicable
  and were not re-audited in depth here.
- **Verification limitations:** cargo fmt/clippy/test/build, full `verify-all`, Unity/MSVC e2e,
  Docker/GitHub Actions/live release verification, live gitleaks execution and paid LLM harnesses
  were not run per instruction. The existing release binary was not rebuilt by this reviewer; its
  probes matched cycle-34 source behavior but do not replace cargo test/clippy. `TASKS.md`
  T81/T82 "cargo tests/clippy clean"/VERIFIED claims and the verify-all/secret-scan claims in
  `docs/NEXUS-LOG.md` were not independently verified.

## Checks and test results

Environment: Windows host, Python 3.12.10, existing release binary `target/release/nrea.exe`
version `0.8.0` (observed mtime 2026-12-17 01:45 local, not rebuilt by this reviewer; probes
confirmed cycle-34 behavior). Temp probes were directed to temporary directories under the
approved temp location and removed after review (0 leftovers). No cargo commands were run, no
temp repository copy was made, no full `verify-all` was run, no web tools/paid calls were used,
and no commit/push occurred.

- Committed-blob inspection (`git show`/`git grep`/in-memory Python) of `13a1c62`:
  `crates/nrea-core/src/json.rs`, `crates/nrea-core/src/fsutil.rs`,
  `crates/nrea-assets/src/lib.rs`, `crates/nrea-scan/src/external.rs`,
  `crates/nrea-scan/src/scan.rs`, `crates/nrea-scan/src/godot.rs`,
  `crates/nrea-integrity/src/manifest.rs`, `crates/nrea-integrity/src/provenance.rs`,
  `crates/nrea-cli/tests/provenance.rs`, `crates/nrea-cli/tests/integration.rs`,
  `crates/nrea-cli/tests/assets.rs`, `crates/nrea-cli/src/main.rs`,
  `docs/cli-reference.md`, `docs/security-review-round32.md`, `docs/index.md`,
  `docs/testing.md`, `docs/roadmap.md`, `CHANGELOG.md`, `docs/nexus-build-log.md`,
  `docs/release-candidate.md`, `STATUS.md`, `TASKS.md`, `docs/NEXUS-LOG.md`,
  `docs/evidence/*`, `docs/SUBMISSION.md`, `docs/SUBMISSION-CHECKLIST.md`,
  `docs/leaderboard.md`.
- Release-binary probes (43 invocations total across probe scripts, including controls/setup; all
  temp dirs, junctions and generated keys removed; no key material included in this document):
  - Source-map probes: valid map with `sourcesContent` -> exit `1`, `NREA-MAP-001` High plus low
    `NREA-INT-001`; duplicate top-level key map -> exit `0`, no `NREA-MAP-001` (only low
    `NREA-INT-001`); duplicate nested key map -> exit `0`, no `NREA-MAP-001`; invalid UTF-8 byte
    inside a JSON string in a map -> exit `1`, `NREA-MAP-001` High (lossy read; not rejected).
  - Integrity controls: `keygen`, `protect --sign-key`, `verify --public-key`,
    `attest --sign-key`, `verify --public-key --provenance` all exit `0`.
  - Integrity strict JSON: manifest duplicate key exit `1`; signature duplicate key exit `1`;
    provenance duplicate key with `--provenance` exit `1`; invalid-UTF-8 signing key exit `2`.
  - Integrity link probes: signing key via parent junction exit `2` symlink/reparse message;
    trusted public key via parent junction exit `1` signature_invalid symlink/reparse message;
    release through ancestor junction exit `1` manifest_invalid symlink/reparse message; junction
    as final release root exit `2` refusing-to-scan-root message.
  - Asset controls/strict JSON: asset manifest + verify control exit `0`; asset manifest duplicate
    key exit `1`; asset manifest invalid UTF-8 exit `1`; asset signature duplicate key exit `1`;
    asset signature invalid UTF-8 exit `1`; asset key duplicate key exit `2`; asset key invalid
    UTF-8 exit `2`; legacy envelope duplicate key exit `1`; legacy envelope invalid UTF-8 exit
    `1`; stream header duplicate key exit `1`.
  - Asset link probes: signed asset manifest/signature via ancestor junction exit `0` (R33-2);
    asset key via ancestor junction exit `0` (R33-2); asset root junction as final component
    rejected by shared root check exit `2`.
- Snapshot-matching checks: `python scripts/check-docs-links.py` -> `files=108 local_links=433
  anchors=23 broken=0`, exit `0` (matches the 433/23/0 counts in `TASKS.md` T33/T50/T67 and
  `docs/NEXUS-LOG.md`; run while the working tree already had the other session's uncommitted
  cycle-35 edits, which did not change those counts); `python scripts/validate-schemas.py` ->
  `checked=112 failed=0`; `git diff --check 13a1c62^1 13a1c62` exit `0`; `git diff --shortstat
  13a1c62^1 13a1c62` -> `25 files changed, 613 insertions(+), 50 deletions(-)`; 32 committed
  security-review documents at `13a1c62`; added-line hygiene over 613 lines -> 0 personal paths/
  emails/long hex/key-like patterns.
- Evidence checks: `sessions.json` 135 rows, models `{'nexus-fireworks/auto'}`, sums 37,481,551
  in / 8,886,515 out, matching `SESSIONS.md:6-7`; `COMMITS.md:3` 125/130 trailer count at the
  generation point (`1ca535b`); `13a1c62` has 132 commits / 127 with `Coding-Agent:` trailer
  (consistent).
- Not run: `cargo fmt/clippy/test/build` (instruction: no cargo against shared target); full
  `scripts/verify-all.ps1` / `scripts/verify-all.sh`; full Unity/MSVC e2e scripts;
  Docker/GitHub Actions/live release verification (no web tools); gitleaks live execution (not
  installed on this host); paid LLM harness; cycle-35 working-tree changes.

## Overall verdict

At merged snapshot `13a1c62`, **R32-1 and R32-2 are fixed**: integrity manifest, signature,
provenance and Ed25519 key readers reject symlink/reparse points in every existing ancestor via
`reject_link_components` (committed parent-junction test; probes reject signing/public keys and
ancestor-junction releases), and the committed strict-JSON integration test rejects duplicate
manifest/signature/provenance keys and invalid-UTF-8 signing keys. **The new strict JSON handling
works as documented for the asset loaders and gitleaks reports**: asset manifest/signature/key/
legacy-envelope/stream-header loaders and gitleaks report parsing require valid UTF-8 and reject
duplicate object keys fail-closed (confirmed by release-binary probes and committed source/test
inspection), with no remaining non-strict production JSON parses in `crates/nrea-integrity` or
`crates/nrea-assets`. However, **one new Medium finding** was identified: **R33-1**, switching
directory source-map detection to the duplicate-key parser makes duplicate-key JSON source maps
silently skip `NREA-MAP-001`, allowing a High source-map exposure finding (and default high gate)
to be bypassed (valid map exit `1`; duplicate-key map exit `0`, no map finding). Two new **Low**
findings: **R33-2** (cycle-34 asset readers still lack ancestor link/reparse rejection while the
new CLI-reference sentence reads broadly; probes accept asset manifest/signature/key through an
ancestor junction) and **R33-3** (T81/STATUS/build-log/release-candidate/changelog wording
overstates strict UTF-8/source-map and R32-2 test coverage; asset/source-map/gitleaks-invalid-UTF8
tests missing). No High or Critical new security defect was found. Docs index/testing/roadmap,
round-32 appendix, cycle-34 changelog/build-log/release-candidate/STATUS/TASKS/NEXUS-LOG,
evidence/submission/leaderboard counts, docs-link (`108/433/23/0`), schema (`112/0`) and
changed-file hygiene are accurate/clean at `13a1c62` with the R33-2/R33-3 precision caveats. No
commit, push, merge or source edit was performed by this reviewer; the only file written is
`docs/security-review-round33.md`.

## Post-review remediation (cycle 35 development branch)

- **R33-1 fixed:** source-map detection no longer skips duplicate-key JSON. `scan.rs` falls back
  to lenient shape inspection for duplicate-key documents (flagging `NREA-MAP-001` High when
  `sourcesContent` is present, Medium otherwise with a duplicate-key note) and flags JSON-like
  unparseable `.map` files as Medium source-map candidates fail-closed; XML `.map` remains
  unflagged. Integration test covers top-level duplicate (High), nested duplicate and malformed
  JSON maps plus XML control; Godot PCK source-map detection also uses `parse_unique_json` with a
  duplicate-key unit test.
- **R33-2 fixed:** `nrea-assets` `read_regular_bounded` and `load_keyring` now call
  `reject_link_components`, covering asset manifest/signature/key/keyring/envelope/stream paths;
  `docs/cli-reference.md` states the same rules for asset files/directories.
- **R33-3 fixed:** docs/status/TASKS wording now says source-map text reading remains bounded
  lossy while duplicate keys/unparseable JSON maps fail closed; committed tests add nested
  duplicate manifest, invalid-UTF-8 manifest/signature/provenance/public-key cases and asset
  key/envelope duplicate/invalid-UTF-8 cases. `docs/testing.md` names this round as latest and
  `docs/index.md` links it.

Follow-up (cycle 36): round 34 found and cycle 36 fixed remaining regressions in Godot PCK and
BOM-prefixed source-map detection (R34-1/R34-2), asset stream-input ancestor links (R34-3), and
docs/test precision (R34-4); see `docs/security-review-round34.md`.
