# Security review round 35 - cycle-36 additions and R34-1..R34-4 remediation

Date: 2026-12-17 (UTC)
Reviewer: independent read-only subagent review of merged snapshot `81a0a2c` (main, merge
`merge: protection R&D cycle 36 (source-map BOM/PCK fail-closed, manifest duplicate paths, security round 34 fixes)`,
branch `feat/protection-cycle37`); no commit/push/merge performed
State reviewed: commit `81a0a2c` (tree includes cycle-36 manifest duplicate file-path rejection,
source-map BOM/Godot PCK fail-closed classification, asset stream/plain input ancestor link
checks, gitleaks invalid-UTF-8 test, R34-1..R34-4 remediation docs/tests, provenance CLI
reference section, and refreshed evidence)
Status: review only; no source/test/evidence/doc edits other than this document. The only file
written by the reviewer is `docs/security-review-round35.md`.

Working-tree note: when this review started, `HEAD` was `81a0a2c` on branch
`feat/protection-cycle37` with a clean working tree. Another session then modified
`crates/nrea-cli/tests/provenance.rs` and `crates/nrea-integrity/src/provenance.rs` for cycle-37
(attest manifest validation for schema/algorithm/duplicate paths; not reviewed here). All
findings, line numbers and code/doc quotes below were verified against committed `81a0a2c`
blobs via `git show`/`git grep` and in-memory Python reads; no repository snapshot was copied.
Read-only probes used temporary directories under the approved temp location and the existing
release binary `target/release/nrea.exe` (version `0.8.0`; not rebuilt by this reviewer; observed
mtime 2026-12-17 06:58:56 local, immediately before the cycle-36 merge at 07:00 local; probes
matched cycle-36 source behavior including manifest duplicate-path rejection, BOM source-map High
classification, Godot PCK BOM/duplicate/malformed map flagging, and asset stream/plain input
ancestor-junction rejection), plus Python 3.12.10. All temp probes, junctions and generated keys
were removed after use (0 leftovers). No cargo commands, no full `verify-all`, no web tools, no
paid calls and no commit/push were used.

## Scope

1. `crates/nrea-integrity/src/manifest.rs`: duplicate `manifest.files` path rejection in
   `verify_directory`, and integration test in `crates/nrea-cli/tests/provenance.rs`.
2. `crates/nrea-scan/src/scan.rs`: UTF-8 BOM/whitespace stripping before strict/lenient source-map
   parsing and JSON-like classification; integration test in `crates/nrea-cli/tests/integration.rs`.
3. `crates/nrea-scan/src/godot.rs`: `looks_like_source_map` fail-closed JSON-like classification,
   helper/PCK unit tests.
4. `crates/nrea-assets/src/lib.rs`: `open_regular_input` ancestor link-component check and
   streaming/key parent-junction unit test; `crates/nrea-scan/src/external.rs` gitleaks
   invalid-UTF-8 report test.
5. Cycle-36 remediation of round 34 findings R34-1..R34-4; `docs/cli-reference.md` provenance
   attestation section; `docs/security-review-round34.md` post-review appendix; accuracy of
   `docs/index.md`, `docs/testing.md`, `docs/roadmap.md`, `CHANGELOG.md`, `STATUS.md`,
   `TASKS.md`, `docs/nexus-build-log.md`, `docs/release-candidate.md`, `docs/NEXUS-LOG.md` and
   refreshed evidence/submission counts.
6. Docs/evidence and changed-file hygiene in `90eb79e..81a0a2c` (26 files, 611 added lines).

## New findings

| # | Severity | File:line | Issue | Impact / evidence | Fix |
|---|---|---|---|---|---|
| R35-1 | **Low** (attestation validation gap and provenance/CLI-reference overstatement; no verification bypass because `verify` still rejects the invalid manifest) | `crates/nrea-integrity/src/provenance.rs:155-223` (`create_statement` reads/parses the manifest strictly at `:167-174`, then only validates each path with `validate_rel` and counts non-metadata entries at `:176-183`; no `schema_version`, `algorithm` or duplicate-path validation), `crates/nrea-cli/src/main.rs:839-881` (`cmd_attest` calls `create_statement`/`sign_statement` and writes `nrea-provenance.json` unconditionally), `crates/nrea-integrity/src/provenance.rs:268-472` (`verify_provenance` checks envelope/statement fields, statement hash, manifest-byte digest binding and signature only; `valid` at `:469-472` does not inspect manifest semantics), compare `crates/nrea-integrity/src/manifest.rs:335-374` (`verify_directory` checks schema_version, algorithm and duplicate paths and emits `manifest_invalid`), docs `docs/cli-reference.md:244-251` ("Manifest files must not list duplicate paths (`manifest_invalid` fail-closed)" in the provenance section), `CHANGELOG.md:9-13`, `STATUS.md:103-106`, `TASKS.md:93-94`, `docs/nexus-build-log.md:314-321`, `docs/security-review-round34.md:333-337` | `nrea attest` accepts and signs a manifest that `nrea verify` rejects as `manifest_invalid` (duplicate `manifest.files` paths, unsupported `schema_version`, unsupported `algorithm`). The signed statement's `external_parameters.file_count` also counts duplicate entries (2 distinct files with one duplicated entry reported as `files 3`). Release-binary probes (temp dirs/keys removed; no key material or personal paths included): 2-file prepared release; duplicate first manifest entry -> `verify --public-key` exit `1` with `[manifest_invalid] nrea-manifest.json: manifest lists duplicate file path(s): a.txt`; `attest --sign-key` exit `0` and wrote `nrea-provenance.json`; `verify --public-key --provenance --provenance-json` exit `1` (manifest failure) while stdout printed `provenance: OK` and the provenance JSON reported `valid: true`. With `schema_version` set to `9.9` and with `algorithm` set to `md5`, `attest` exited `0`; `verify --provenance` exited `1` with `[manifest_invalid] ... unsupported manifest schema_version 9.9` / `unsupported manifest algorithm md5` while also printing `provenance: OK`. The provenance binding is cryptographically correct over the raw manifest bytes, so this is not a signature bypass and `nrea verify --provenance` still exits `1`; however `attest` fails open relative to the documented duplicate-path fail-closed rule and can produce a signed provenance file that external consumers of `--provenance-json` may read as valid for a malformed manifest. | Validate the manifest in `create_statement` (or a shared manifest validator) before signing: require `schema_version == MANIFEST_SCHEMA_VERSION`, `algorithm == "sha256"`, and reject duplicate `manifest.files` paths (same fail-closed rule as `verify_directory`); ideally reuse one validation routine so attest/verify cannot drift. Add integration tests asserting `attest` exits non-zero for duplicate paths, unsupported schema_version and unsupported algorithm, and that no provenance file is written. If attestation is intentionally allowed to bind arbitrary manifest bytes, narrow `docs/cli-reference.md:249-250` and the changelog/TASKS wording to say only `verify` enforces duplicate-path rejection, and document that provenance validity does not imply manifest validity. |
| R35-2 | **Low** (test/documentation precision residual from R34-4; no runtime bypass) | `crates/nrea-assets/src/lib.rs:3678-3699` (asset key duplicate/invalid UTF-8 and `decrypt_bytes` duplicate-key only; no invalid-UTF-8 envelope/stream-header test and no asset manifest/signature duplicate/invalid-UTF-8 tests despite strict loaders at `:540-562`, `:710-714`, `:1177-1178`, `:1503-1505`, `:1618-1620`, `:1833-1836`, `:1865-1867`, `:1998-2000` and duplicate asset path check at `:658-663`), `crates/nrea-assets/src/lib.rs:3700-3731` (parent-junction unit test covers only `encrypt_file` plaintext input and `load_asset_key`; no decrypt/rotate input, asset manifest/signature or keyring-directory parent-junction cases; test body is skipped silently when junction creation fails), `crates/nrea-cli/tests/integration.rs:970-1021` (BOM maps added to the expected path list only; no severity/evidence assertions for `bom.js.map` or `bomdup.js.map`, and no BOM+malformed JSON-like map case), `crates/nrea-scan/src/godot.rs:650-694` (PCK map test is a unit test, not a CLI integration test as described at `docs/security-review-round34.md:326`), docs claims `CHANGELOG.md:14-18`, `STATUS.md:103-106`, `TASKS.md:94` (T86 "R34-1..R34-2 Medium + R34-3..R34-4 Low fixed in cycle 36"), `docs/nexus-build-log.md:318-321`, `docs/release-candidate.md:64-65`, `docs/security-review-round34.md:322-337` (post-review remediation says "R34-4 fixed") | Cycle 36 did add the gitleaks invalid-UTF-8/duplicate test (`crates/nrea-scan/src/external.rs:763-774`), the PCK-level map test, BOM map cases, and a parent-junction unit test, and corrected the changelog's earlier "remaining production `serde_json::from_str` scan surface closed" wording (`CHANGELOG.md:21-23`). However the R34-4 recommendation also asked for asset manifest/signature/stream-header duplicate and invalid-UTF-8 regression tests and broader asset parent-junction coverage; those remain absent, and the new BOM integration test would still pass if BOM maps regressed from High to Medium because only `top.js.map` severity/evidence is asserted. Release-binary probes confirmed current runtime behavior is correct (BOM valid and BOM duplicate maps are High, duplicate evidence present; asset strict loaders reject malformed inputs; parent-junction inputs rejected), so this finding is documentation/test precision rather than a current bypass. | Add the remaining asset strict-JSON tests (manifest/signature/envelope/stream-header duplicate and invalid UTF-8; duplicate asset path), extend the parent-junction test to manifest/signature/keyring/decrypt/rotate (or add a CLI integration test covering those paths), assert `bom.js.map`/`bomdup.js.map` severity High and the duplicate-key evidence note plus a BOM+malformed map case, and align the R34-4 "fixed" wording in STATUS/TASKS/build-log/release-candidate/round-34 appendix with the actual test matrix. |

No High or Medium new security defect was identified in the reviewed cycle-36 additions. One
Low finding (R35-1: `nrea attest` signs manifests that `verify` rejects, and the new provenance
CLI-reference sentence overstates the fail-closed rule for attestation) and one Low
documentation/test-precision finding (R35-2: remaining R34-4 test gaps and "fixed" overstatement)
are listed.

## R34-1..R34-4 remediation verification

- **R34-1 (Godot PCK duplicate-key/malformed/BOM source-map suppression): fixed.**
  - `crates/nrea-scan/src/godot.rs:269-280` strips leading whitespace and U+FEFF BOM, calls
    `parse_unique_json` on the cleaned text, accepts valid source-map objects, and returns
    `cleaned.starts_with('{')` for any parse error, so duplicate-key/malformed/BOM JSON-like
    `.map` entries are treated as source maps fail-closed while XML/non-`{` entries remain
    unflagged. Caller `:459,512-513,558-561` marks `map_known_non_source_map` only when
    `looks_like_source_map` returns false, so `NREA-PCK-002` is emitted for the fail-closed
    cases. Unit tests `:633-648` (helper) and `:650-694` (PCK-level `audit_bytes` test covering
    valid, duplicate top-level, malformed, BOM and XML `settings.map`) assert the behavior.
  - Release-binary probe (synthetic PCK v2 in a temp dir, removed): scan exit `0`; `NREA-PCK-002`
    Medium findings for `test.pck!valid.map`, `test.pck!dup.map`, `test.pck!bad.map` and
    `test.pck!bom.map`; no finding for XML `test.pck!settings.map`. This matches the intended
    fail-closed fix (previously duplicate/malformed/BOM were unflagged).
  - Residual notes: content inspection of encrypted/unknown-flag/oversize/budget-skipped entries
    still leaves `map_known_non_source_map` false, so such `.map` entries are flagged fail-closed;
    UTF-16-encoded or otherwise non-UTF-8 `.map` content becomes lossy replacement text and is
    not `{`-like (pre-existing lossy UTF-8 reader limitation, see residual risks). The PCK test is
    a unit test inside `godot.rs`, not a CLI integration test (minor wording caveat in R35-2).
- **R34-2 (directory source-map BOM fail-open): fixed for the tested UTF-8 BOM cases.**
  - `crates/nrea-scan/src/scan.rs:321-333` computes `cleaned = text.trim_start_matches(|c|
    c.is_whitespace() || c == '\u{feff}')` and uses it for strict `parse_unique_json`, the guarded
    lenient duplicate-key fallback, and `:387-407` JSON-like fail-closed classification
    (`cleaned.starts_with('{')`). BOM-prefixed valid maps, BOM+duplicate maps and BOM+malformed
    JSON-like maps therefore reach the same classification paths as unprefixed maps; XML
    `.map` files remain unflagged.
  - Integration test `crates/nrea-cli/tests/integration.rs:954-1021` adds `bom.js.map` and
    `bomdup.js.map` to the expected `NREA-MAP-001` path list alongside top-level duplicate,
    nested duplicate, malformed and XML controls. Probe (temp dir removed): scan exit `1`;
    `bom.js.map` High, `bomdup.js.map` High with `Duplicate JSON object keys` evidence,
    `malformed.js.map` Medium, XML `settings.map` absent. This confirms the intended fix.
  - Residual notes: the integration test asserts paths only for the BOM maps (only `top.js.map`
    is checked for High/evidence), so a BOM severity regression would not fail the test; no
    BOM+malformed test case is committed (R35-2). `parse_unique_json` duplicate detection still
    depends on the error substring `"duplicate JSON object key"` (`scan.rs:325`); if that message
    changes, a duplicate-key map still becomes Medium via `json_like` but could lose High
    severity.
- **R34-3 (asset stream/plain input ancestor-link gap): fixed in source and verified by probes.**
  - `crates/nrea-assets/src/lib.rs:1248-1262` `open_regular_input` now calls
    `reject_link_components(path)` at `:1249` before `symlink_metadata` and `File::open`,
    covering all callers: `encrypt_file_stream` `:1494` (and `encrypt_file` via it), `decrypt_file_stream`
    `:1733`, `decrypt_file` `:1770`, `decrypt_file_with_keyring` `:1827`, and `rotate_file`
    `:2043`. Fixed readers `read_regular_bounded` `:404-405` and `load_keyring` `:1010` remain in
    place, and `docs/cli-reference.md:182-186` is now consistent with the implemented asset
    manifest/signature/key/keyring/envelope/stream-header rule.
  - Unit test `crates/nrea-assets/src/lib.rs:3700-3731` creates a directory junction when
    supported and checks `encrypt_file` plaintext input and `load_asset_key` through it; the test
    silently passes if junction creation is unavailable.
  - Release-binary probes (temp dirs/junction/keys removed): controls `assets encrypt`,
    `assets decrypt` (plaintext matched) and `assets rotate` exited `0`; through an ancestor
    directory junction `encrypt` plaintext input, `decrypt` encrypted input, `rotate` encrypted
    input and asset key all exited `2` with `path ... contains a symlink or reparse point at
    '<junction>'`; `assets verify` of a signed asset manifest through an ancestor junction exited
    `1` with `[manifest_invalid] nrea-assets.json: ... contains a symlink or reparse point at
    '<junction>'`. This closes the streaming/plain gap found in R34-3.
- **R34-4 (docs/test precision): partially fixed; wording improvements and several tests
  verified, remaining asset strict-JSON tests and assertion precision still missing (R35-2).**
  - Wording fixes verified at `81a0a2c`: `CHANGELOG.md:20-23` replaces the earlier false
    "remaining production `serde_json::from_str` scan surface closed" sentence with the guarded
    lenient duplicate-key fallback description; `CHANGELOG.md:9-18`, `STATUS.md:103-106`,
    `TASKS.md:91,93-94`, `docs/nexus-build-log.md:314-321`, `docs/release-candidate.md:64-65`
    and `docs/security-review-round34.md:322-337` document cycle-36 scope; `docs/testing.md:297`
    names round 34 latest and `docs/index.md:138` links round 34; `docs/roadmap.md:63` says
    thirty-four rounds, matching the 34 committed security-review documents at `81a0a2c`
    (`docs/security-review.md` plus rounds 2-34).
  - New committed tests verified: gitleaks `read_gitleaks_report_rejects_invalid_utf8_and_duplicate_keys`
    (`crates/nrea-scan/src/external.rs:763-774`, invalid UTF-8 error and duplicate-key rejection);
    PCK map unit test (`godot.rs:650-694`); BOM map integration cases (`integration.rs:970-1021`);
    asset parent-junction unit test (`assets/lib.rs:3700-3731`); manifest duplicate-path
    integration test (`provenance.rs:274-293`).
  - Remaining gaps: no committed asset manifest/signature/stream-header duplicate or
    invalid-UTF-8 tests (the asset test name still says "envelope ... invalid_utf8" while only
    the key gets an invalid-UTF-8 case and `decrypt_bytes` gets a duplicate-key case); no asset
    manifest/signature/keyring parent-junction integration test; BOM map severity/duplicate
    evidence not asserted in the integration test and no BOM+malformed case; gitleaks duplicate
    test checks only `is_err()`; the R34-4 "fixed" claims in `STATUS.md`, `TASKS.md` T86,
    `docs/nexus-build-log.md`, `docs/release-candidate.md` and the round-34 post-review appendix
    overstate the delivered test matrix (R35-2).

## Area assessment and verified-good controls

- **Manifest duplicate file-path rejection (verified good):**
  `crates/nrea-integrity/src/manifest.rs:355-374` builds the expected `BTreeMap` while collecting
  duplicate `rec.path` values, sorts/dedups them, and pushes a `manifest_invalid` issue with
  `manifest lists duplicate file path(s): ...`; `manifest_ok` at `:435` becomes false, signature
  verification is skipped at `:436+`, and overall `ok` at `:529-536` requires no
  `manifest_invalid` issue. Integration test `crates/nrea-cli/tests/provenance.rs:274-293` adds a
  duplicate first file entry and asserts exit `1` with the duplicate-path message. Probe
  confirmed exit `1` and the exact issue text. Exact-string duplicate detection cannot be bypassed
  by path aliases (`./a`, case or separator variants) because aliases fail the subsequent
  missing/unexpected checks against walked relative paths; no runtime bypass found. Note the new
  issue detail joins manifest-controlled path strings (same output-safety class as existing
  per-path manifest issues; no new terminal/report injection control beyond existing handling).
- **Directory source-map BOM/duplicate/unparseable classification (verified good for tested
  cases):** `scan.rs:321-333,387-407` strips leading whitespace/U+FEFF, parses strictly, falls
  back to lenient `serde_json::from_str` only when the strict error contains the duplicate-key
  marker, and flags JSON-like unparseable `.map` files Medium; probe and committed integration
  test confirm BOM valid/duplicate High (duplicate note on BOM+duplicate), malformed Medium, XML
  unflagged. See residual notes for test assertion precision and lossy UTF-8 limitations.
- **Godot PCK source-map classification (verified good):** `godot.rs:269-280,459-561` fails
  closed for any parse failure of cleaned `{`-prefixed text while leaving XML/non-JSON `.map`
  entries unflagged; PCK-level unit test and release-binary probe confirm valid, duplicate,
  malformed and BOM maps flagged, XML not flagged. Content-skipped entries stay flagged because
  `map_known_non_source_map` defaults false.
- **Asset ancestor link checks (verified good):** `open_regular_input`
  (`crates/nrea-assets/src/lib.rs:1248-1262`), `read_regular_bounded` (`:404-427`) and
  `load_keyring` (`:1009-1040`) reject symlink/reparse points on all existing path components
  before final metadata checks; probes reject streaming/plain encrypt/decrypt/rotate inputs,
  asset keys and asset manifest/signature via ancestor junction, while controls exit `0`.
  `docs/cli-reference.md:182-186` accurately describes this scope after the fix.
- **Strict JSON and gitleaks report (verified good):** `external.rs:408-426` rejects invalid
  UTF-8 (`report file is not valid UTF-8`) and `:432-436` uses `parse_unique_json` after
  stripping a leading U+FEFF; new test `:763-774` covers both invalid UTF-8 and duplicate keys.
  Asset strict loaders and manifest/signature/provenance/key readers remain strict UTF-8 +
  duplicate-key rejecting as verified in earlier rounds.
- **Provenance CLI reference (mostly accurate; attestation caveat R35-1):**
  `docs/cli-reference.md:237-251` correctly documents `attest` inputs/outputs, `verify`
  `--provenance` opt-in gating (without it, missing/invalid provenance is reported but does not
  by itself fail `verify`; with it, missing/invalid provenance makes exit code fail), and
  `--provenance-json`; probe confirmed valid control `attest` + `verify --provenance` exit `0`
  and duplicate manifest `verify --provenance` exit `1`. The sentence "Manifest files must not
  list duplicate paths (`manifest_invalid` fail-closed)" is true for `verify` but not enforced by
  `attest` (R35-1). `docs/provenance.md` remains accurate on envelope format, trust model and
  limitations.
- **Docs/evidence accuracy and hygiene (verified at `81a0a2c`):**
  - `docs/index.md:138` links round 34; `docs/testing.md:297` names round 34 latest;
    `docs/roadmap.md:63` says thirty-four internal security review rounds, matching 34 committed
    security-review documents at `81a0a2c` (`docs/security-review.md` plus rounds 2-34). After
    this round-35 document is added, index/testing/roadmap will need the usual next-cycle update.
  - `CHANGELOG.md:20-23` accurately replaces the cycle-35 `serde_json::from_str` claim;
    `CHANGELOG.md:9-18`, `STATUS.md:103-106`, `TASKS.md:91,93-94`,
    `docs/nexus-build-log.md:314-321`, `docs/release-candidate.md:64-65` describe cycle-36 scope
    with the R35-1/R35-2 caveats above.
  - `python scripts/check-docs-links.py` on the current working tree (docs unchanged from
    `81a0a2c` during this check) -> `files=110 local_links=436 anchors=23 broken=0`, exit `0`,
    matching `docs/NEXUS-LOG.md:48` link check `436/23/0`.
  - `python scripts/validate-schemas.py` -> `checked=112 failed=0`, exit `0`.
  - `python tools/secret_scan.py --all` -> `secret scan ok (--all)`, exit `0`.
  - Evidence refresh: `docs/evidence/sessions.json` has 137 rows, all models
    `nexus-fireworks/auto`, sums 38,811,119 input / 9,042,369 output, matching
    `docs/evidence/SESSIONS.md:6-7`, `docs/SUBMISSION.md`, `docs/SUBMISSION-CHECKLIST.md` and
    `docs/leaderboard.md:255` (generated 2026-12-17 05:00 UTC). `docs/evidence/COMMITS.md:3`
    states 131 of 136 commits with a `Coding-Agent:` trailer at the evidence generation point
    (commit `5f840cf`: 136 commits / 131 trailers); snapshot `81a0a2c` has 138 commits / 133
    trailers after the evidence refresh and merge commits (consistent: +2 commits, +2 trailers).
  - Hygiene at `81a0a2c`: `git diff --check 90eb79e 81a0a2c` exit `0`; `git diff --shortstat
    90eb79e 81a0a2c` -> `26 files changed, 611 insertions(+), 40 deletions(-)`; added-line scan
    over all 611 added lines found 0 user-home/personal paths, 0 email addresses, 0 long hex/key
    patterns and 0 key-like patterns. No secrets were staged or committed by this reviewer.

## Residual risks

- **R35-1 follow-up:** validate manifest schema_version/algorithm/duplicate paths in
  `create_statement`/`nrea attest` (or align docs if intentionally out of scope); note the
  cycle-37 working tree already modifies `provenance.rs` and `tests/provenance.rs` for this, but
  those uncommitted changes were not reviewed here.
- **R35-2 follow-up:** add remaining asset manifest/signature/stream-header strict-JSON and
  parent-junction tests, strengthen BOM map severity/evidence assertions and add BOM+malformed
  case, and align R34-4 "fixed" wording with delivered coverage.
- **Check-then-open timing (R31-1/R32-1/R33-2/R34-3 residual, unchanged):**
  `reject_link_components` and pre-open `symlink_metadata` checks precede `File::open`;
  opened-handle metadata checks verify `is_file`/size but cannot detect a link swapped between
  check and open (on Windows opened handle metadata describes the target). Exploiting this needs
  a local attacker racing a writable path against a CLI invocation; impact is bounded by
  signature/manifest verification and trusted-input nature. No-follow opens would close this
  further.
- **Source-map reader limitations (partially documented):** `read_text_bounded` is lossy UTF-8
  and truncates at `max_file_read_bytes` without an explicit oversize error; unreadable files are
  silently skipped because the block is inside `if let Ok(text)`. Only leading whitespace/U+FEFF
  is stripped; UTF-16-encoded or other non-UTF-8 `.map` content can become replacement text that
  is not `{`-like and thus not classified as a source map. These are pre-existing reader
  limitations, not new cycle-36 strictness claims; BOM+malformed and BOM severity assertions are
  test gaps in R35-2.
- **`parse_unique_json` error-message coupling:** duplicate-key classification in
  `scan.rs:325` depends on the substring `"duplicate JSON object key"`; a future parser message
  change could downgrade a duplicate-key map with JSON-like `{` from High to Medium while still
  flagging Medium. Keep message/test coupled.
- **Pre-existing opt-in provenance gating (now documented):** without `--provenance`, an invalid
  provenance envelope prints `provenance: FAILED` and `[provenance_invalid]` issues but `nrea
  verify` exits `0` if the manifest is otherwise valid; `--provenance` gates exit `1`.
  `docs/cli-reference.md:244-249` now documents this opt-in behavior accurately.
- **Manifest duplicate-path semantics:** the new check rejects exact duplicate path strings;
  path aliases are caught later as missing/unexpected rather than as duplicate paths, and
  `manifest_invalid` suppresses signature verification (reported signature may show `none` on
  invalid manifest). Both are fail-closed and not bypasses.
- **Platform path note (not a new defect):** `reject_link_components` rejects symlinked ancestor
  components by design; on hosts where system temp paths contain symlinks (for example macOS
  `/tmp` -> `/private/tmp` and `/var` -> `/private/var`), config/policy, integrity and asset paths
  under those aliases are rejected fail-closed. Use canonical paths. Not probed on macOS.
- **Test-coverage residuals:** parent-junction tests silently skip when link creation is not
  permitted (Windows file symlinks need privilege; directory junctions used here work without
  elevation); R35-2 lists missing asset strict-JSON and parent-junction integration cases;
  gitleaks duplicate-key test asserts only `is_err()`; PCK map test is unit-level.
- **Pre-existing residuals from earlier rounds:** residual lists in
  `docs/security-review-round27.md` through `docs/security-review-round34.md` remain applicable
  and were not re-audited in depth here.
- **Verification limitations:** cargo fmt/clippy/test/build, full `verify-all`, Unity/MSVC e2e,
  Docker/GitHub Actions/live release verification, live gitleaks execution and paid LLM harnesses
  were not run per instruction. The existing release binary was not rebuilt by this reviewer; its
  probes matched cycle-36 source behavior but do not replace cargo test/clippy. `TASKS.md` T83/T85/T86
  "clippy/tests clean"/VERIFIED claims and the verify-all/secret-scan claims in
  `docs/NEXUS-LOG.md:48` were not independently verified beyond the checks listed below. Cycle-37
  working-tree edits were not reviewed.

## Checks and test results

Environment: Windows host, Python 3.12.10, existing release binary `target/release/nrea.exe`
version `0.8.0` (observed mtime 2026-12-17 06:58:56 local, not rebuilt by this reviewer; probes
confirmed cycle-36 behavior). Temp probes were directed to temporary directories under the
approved temp location and removed after review (0 leftovers). No cargo commands were run, no
temp repository copy was made, no full `verify-all` was run, no web tools/paid calls were used,
and no commit/push occurred.

- Committed-blob inspection (`git show`/`git grep`/in-memory Python) of `81a0a2c`:
  `crates/nrea-integrity/src/manifest.rs`, `crates/nrea-integrity/src/provenance.rs`,
  `crates/nrea-core/src/json.rs`, `crates/nrea-core/src/fsutil.rs`,
  `crates/nrea-core/src/policy.rs`, `crates/nrea-scan/src/scan.rs`,
  `crates/nrea-scan/src/godot.rs`, `crates/nrea-scan/src/external.rs`,
  `crates/nrea-assets/src/lib.rs`, `crates/nrea-cli/src/main.rs`,
  `crates/nrea-cli/tests/integration.rs`, `crates/nrea-cli/tests/provenance.rs`,
  `crates/nrea-cli/tests/assets.rs`, `CHANGELOG.md`, `STATUS.md`, `TASKS.md`,
  `docs/cli-reference.md`, `docs/provenance.md`, `docs/security-review-round33.md`,
  `docs/security-review-round34.md`, `docs/index.md`, `docs/testing.md`, `docs/roadmap.md`,
  `docs/nexus-build-log.md`, `docs/release-candidate.md`, `docs/NEXUS-LOG.md`,
  `docs/evidence/*`, `docs/SUBMISSION.md`, `docs/SUBMISSION-CHECKLIST.md`,
  `docs/leaderboard.md`.
- Release-binary probes (all temp dirs, junctions and generated keys removed; no key material,
  secrets or personal paths included in this document):
  - Manifest/provenance probes: valid control `verify` exit `0`, `attest` exit `0`,
    `verify --provenance` exit `0`; duplicate manifest path `verify` exit `1` with
    `[manifest_invalid] ... manifest lists duplicate file path(s): a.txt`; `attest` on that
    manifest exit `0` and wrote provenance; `verify --provenance --provenance-json` exit `1` with
    `provenance: OK` and provenance JSON `valid: true`; `attest` on manifest with
    `schema_version: "9.9"` and with `algorithm: "md5"` both exit `0`, while
    `verify --provenance` exit `1` with `manifest_invalid` unsupported schema/algorithm and
    `provenance: OK` (R35-1).
  - Directory source-map probes: `bom.js.map` High, `bomdup.js.map` High with duplicate-key
    evidence, `malformed.js.map` Medium, XML `settings.map` absent; scan exit `1`.
  - Godot PCK probe (synthetic PCK v2 with valid, duplicate top-level, malformed, BOM and XML
    `settings.map` entries): scan exit `0`; `NREA-PCK-002` Medium for `valid.map`, `dup.map`,
    `bad.map`, `bom.map`; no finding for `settings.map`.
  - Asset link probes: controls `assets encrypt`, `assets decrypt` (plaintext matched), `assets
    rotate` exit `0`; ancestor-junction plaintext encrypt input, encrypted decrypt input,
    encrypted rotate input and asset key exit `2` with `symlink or reparse point`; signed asset
    manifest verify through ancestor junction exit `1` with `[manifest_invalid] ... symlink or
    reparse point`.
- Snapshot-matching checks: `python scripts/check-docs-links.py` -> `files=110 local_links=436
  anchors=23 broken=0`, exit `0`; `python scripts/validate-schemas.py` -> `checked=112 failed=0`,
  exit `0`; `python tools/secret_scan.py --all` -> `secret scan ok (--all)`, exit `0`;
  `git diff --check 90eb79e 81a0a2c` exit `0`; `git diff --shortstat 90eb79e 81a0a2c` -> `26
  files changed, 611 insertions(+), 40 deletions(-)`; 34 committed security-review documents at
  `81a0a2c`; added-line hygiene over 611 lines -> 0 personal paths/emails/long hex/key-like
  patterns.
- Evidence checks: `sessions.json` 137 rows, models `{'nexus-fireworks/auto'}`, sums 38,811,119
  in / 9,042,369 out, matching `SESSIONS.md:6-7`; `COMMITS.md:3` 131/136 trailer count at the
  generation point (`5f840cf`); `81a0a2c` has 138 commits / 133 with `Coding-Agent:` trailer
  (consistent).
- Not run: `cargo fmt/clippy/test/build` (instruction: no cargo against shared target); full
  `scripts/verify-all.ps1` / `scripts/verify-all.sh`; full Unity/MSVC e2e scripts;
  Docker/GitHub Actions/live release verification (no web tools); gitleaks live execution (not
  installed on this host); paid LLM harness; cycle-37 working-tree changes.

## Overall verdict

At merged snapshot `81a0a2c`, **R34-1 is fixed** (Godot PCK `looks_like_source_map` fails closed
for duplicate/malformed/BOM JSON-like `.map` entries; PCK-level unit test and probe confirm
valid/duplicate/malformed/BOM flagged and XML unflagged), **R34-2 is fixed for tested UTF-8 BOM
cases** (`scan.rs` strips leading whitespace/U+FEFF before strict/lenient parse and JSON-like
classification; integration test and probe confirm BOM valid/duplicate High, malformed Medium,
XML unflagged), **R34-3 is fixed** (`open_regular_input` calls `reject_link_components`, covering
streaming/plain encrypt/decrypt/rotate inputs; probes reject ancestor-junction inputs and asset
key while controls pass; CLI reference asset rule now accurate), and **R34-4 is partially fixed**
(wording corrections, gitleaks invalid-UTF-8 test, BOM map cases, PCK test and asset
parent-junction unit test are committed and verified, but asset manifest/signature/stream-header
strict-JSON tests and broader parent-junction coverage remain missing and docs overstate R34-4
"fixed" -> **R35-2 Low**). **One new Low finding** was identified: **R35-1**, `nrea attest` does
not validate manifest schema_version/algorithm/duplicate paths, so it signs manifests that
`verify` rejects as `manifest_invalid`, counts duplicate entries in `file_count`, and produces
provenance that `verify_provenance` reports `valid: true` / `provenance: OK` while
`verify --provenance` exits `1`; the new provenance CLI-reference sentence also overstates the
fail-closed duplicate-path rule for attestation. No High or Medium new security defect was found.
Manifest duplicate-path rejection, directory/PCK source-map fail-closed classification, asset
ancestor link checks, strict JSON/gitleaks controls, docs index/testing/roadmap/changelog/
build-log/release-candidate wording (with R35-1/R35-2 caveats), evidence/submission/leaderboard
counts (137 sessions, 38,811,119 in / 9,042,369 out), link check (`436/23/0`), schema (`112/0`),
secret scan and changed-file hygiene are accurate/clean at `81a0a2c`. No commit, push, merge or
source edit was performed by this reviewer; the only file written is
`docs/security-review-round35.md`.

## Post-review remediation (cycle 37 development branch)

- **R35-1 fixed:** `create_statement` now validates manifest schema_version
  (`MANIFEST_SCHEMA_VERSION`), algorithm (`sha256`), safe relative paths and rejects duplicate
  `manifest.files` paths before signing; integration test covers duplicate path, schema `9.9`,
  algorithm `md5` and asserts no provenance file is written on failure. CLI reference updated.
- **R35-2 fixed:** added asset manifest/signature/stream-header duplicate-key and invalid-UTF-8
  tests (including duplicate asset path coverage via existing verifier), extended asset
  parent-junction test coverage, and strengthened source-map integration test with BOM valid /
  BOM duplicate severity+evidence assertions and BOM malformed map case. R34-4 wording is
  corrected by cycle-37 changelog/TASKS/STATUS/build-log/round-34 notes; docs index links this
  round.

Cycle 38 follow-up: R35-2 test gaps were completed (asset envelope invalid UTF-8, duplicate asset
path, extended asset parent-junction coverage, repeated no-provenance assertions); see round 36
R36-1 remediation.
