# Security review round 34 - cycle-35 additions and R33-1..R33-3 remediation

Date: 2026-12-17 (UTC)
Reviewer: independent read-only subagent review of merged snapshot `90eb79e` (main, merge
`merge: protection R&D cycle 35 (source-map fail-closed, asset link checks, security round 33 fixes)`,
branch `feat/protection-cycle36`); no commit/push/merge performed
State reviewed: commit `90eb79e` (tree includes cycle-35 source-map fail-closed classification,
Godot PCK duplicate-key parsing change, asset ancestor link checks, R33-1..R33-3 remediation
tests/docs, and refreshed evidence)
Status: review only; no source/test/evidence/doc edits other than this document. The only file
written by the reviewer is `docs/security-review-round34.md`.

Working-tree note: when this review started, `HEAD` was `90eb79e` on branch
`feat/protection-cycle36` with a clean working tree. Another session modified tracked files for
cycle 36 while this review was in progress (observed during review: `CHANGELOG.md`, `STATUS.md`,
`TASKS.md`, `crates/nrea-cli/tests/provenance.rs`, `crates/nrea-integrity/src/manifest.rs`,
`docs/cli-reference.md`, `docs/nexus-build-log.md`, `docs/release-candidate.md`). Those cycle-36
changes (duplicate manifest file-path rejection and provenance CLI docs) are not reviewed here.
All findings, line numbers and code/doc quotes below were verified against committed `90eb79e`
blobs via `git show`/`git grep` and in-memory Python reads; no repository snapshot was copied.
Read-only probes used temporary directories under the approved temp location and the existing
release binary `target/release/nrea.exe` (version `0.8.0`; not rebuilt by this reviewer; observed
mtime 2026-12-17 06:39 local, immediately before the cycle-35 merge at 06:40; probes matched
cycle-35 source behavior including directory source-map duplicate-key flagging, BOM skipping,
Godot PCK duplicate-key suppression and asset ancestor-junction behavior), plus Python 3.12.10;
all temp probes, junctions and generated keys were removed after use (0 leftovers). No cargo
commands, no full `verify-all`, no web tools, no paid calls and no commit/push were used.

## Scope

1. `crates/nrea-scan/src/scan.rs`: directory source-map classification after `parse_unique_json`
   failure (duplicate-key lenient shape fallback, JSON-like unparseable `.map` Medium candidate,
   XML/non-JSON control).
2. `crates/nrea-scan/src/godot.rs`: `looks_like_source_map` switched from `serde_json::from_str`
   to `parse_unique_json`, plus unit test.
3. `crates/nrea-assets/src/lib.rs`: `reject_link_components` in `read_regular_bounded` and
   `load_keyring`, plus asset key/envelope strict-JSON unit test.
4. Cycle-35 remediation of round 33 findings R33-1..R33-3: source-map integration test,
   invalid-UTF-8 manifest/signature/provenance/public-key tests, nested duplicate manifest test,
   asset key/envelope test, and docs wording updates (`docs/cli-reference.md`, `TASKS.md`,
   `STATUS.md`, `docs/nexus-build-log.md`, `docs/release-candidate.md`,
   `docs/security-review-round32.md`, `docs/security-review-round33.md` post-review appendix,
   `docs/index.md`, `docs/testing.md`, `docs/roadmap.md`, `CHANGELOG.md`).
5. Docs/evidence accuracy and changed-file hygiene in `13a1c62..90eb79e` (24 files, 638 added
   lines).

## New findings

| # | Severity | File:line | Issue | Impact / evidence | Fix |
|---|---|---|---|---|---|
| R34-1 | **Medium** (cycle-35 detection regression / fail-open for duplicate-key JSON source maps inside Godot PCK; Medium rule hidden, default high gate unaffected) | `crates/nrea-scan/src/godot.rs:269-278` (`looks_like_source_map` returns `false` on any strict parse error, including duplicate keys), caller `:458,511-513` (`map_known_non_source_map = !looks_like_source_map(&text)`), finding condition `:559-560` (`source_map_extensions && !map_known_non_source_map`); unit test `:632-640` asserts `!looks_like_source_map` for a duplicate-key map; compare pre-cycle-35 plain `serde_json::from_str` behavior and directory fix in `crates/nrea-scan/src/scan.rs:321-405`; docs claims `CHANGELOG.md:10-12`, `TASKS.md:91` (T83), `STATUS.md:99-100`, `docs/nexus-build-log.md:315`, `docs/release-candidate.md:62-63`, `docs/security-review-round33.md:347-348` | Switching Godot PCK source-map detection to `parse_unique_json` makes any duplicate-key `.map` entry fail the strict parse, so `looks_like_source_map` returns `false`, the caller marks the entry `map_known_non_source_map = true`, and `NREA-PCK-002` is suppressed. Before cycle 35, `serde_json::from_str` accepted duplicate keys last-wins and the entry was flagged. Malformed JSON `.map` entries also remain classified as known non-source-map (pre-existing behavior). The cycle-35 unit test encodes the wrong helper result instead of testing caller classification, so it passes while the detection regression exists. | Release-binary probe (temp PCK v2 built with valid `.map`, duplicate top-level `.map`, duplicate nested `.map`, malformed `.map`, XML `settings.map`; temp dir removed): scan exit `0`; only `test.pck!valid.map` emitted `NREA-PCK-002` Medium (`Debug symbol or source map shipped inside Godot PCK`); `dup.map`, `nesteddup.map`, `malformed.map` and XML `settings.map` emitted no `NREA-PCK-002`. A source map with a duplicate key is still readable by last-wins JavaScript tooling, so the Medium source-map exposure finding disappears from the PCK audit report (and from `--fail-on medium`). This contradicts the changelog "duplicate keys fail closed instead of last-wins" claim. | Replace the boolean helper with a tri-state/fail-closed classification analogous to directory scan: strip leading BOM, parse strictly; on duplicate-key error inspect the document leniently for source-map shape and flag it (with duplicate-key note); flag JSON-like unparseable `.map` candidates fail-closed; keep XML/non-JSON `.map` entries unflagged. Update the unit test to assert duplicate-key maps are classified/flagged, and add a PCK integration test covering valid, duplicate-key, malformed and XML `.map` entries. |
| R34-2 | **Medium** (directory source-map High-rule / default high-gate bypass; incomplete R33-1 fail-closed classification) | `crates/nrea-scan/src/scan.rs:320-331` (reads lossy bounded text and calls `parse_unique_json`), `:386-405` (`json_like = text.trim_start().starts_with('{')`; finding only if `duplicate_keys || json_like`); `crates/nrea-core/src/fsutil.rs:64-71` (`String::from_utf8_lossy`, BOM preserved); `crates/nrea-core/src/json.rs:16-21` (`serde_json::Deserializer::from_str` rejects leading UTF-8 BOM); integration test `crates/nrea-cli/tests/integration.rs:954-1006` covers top-level/nested duplicate and malformed maps but no BOM-prefixed input | A valid UTF-8 JSON source map prefixed with a UTF-8 BOM (`EF BB BF`) fails `parse_unique_json` (BOM is not JSON whitespace to serde_json). `read_text_bounded` preserves the BOM as U+FEFF; `text.trim_start()` does not strip U+FEFF, so `json_like` is `false` and no `NREA-MAP-001` finding is emitted. The same happens for BOM-prefixed duplicate-key maps because the strict error is a BOM syntax error, not a duplicate-key error, so `duplicate_keys` is `false`. Common UTF-8 decoders/tooling strip a BOM by default, so the map remains consumable while the High source-map exposure finding and default high gate are bypassed. | Release-binary probes (temp dirs removed): directory containing only `bom.js.map` = UTF-8 BOM + valid source map with `sourcesContent` -> exit `0`, no `NREA-MAP-001`; whitespace then BOM + valid map -> exit `0`, no finding; BOM + duplicate-key map in the mixed probe -> also no finding, while the same maps without BOM emitted `NREA-MAP-001` High/Medium. | Strip a leading UTF-8 BOM before strict parsing and before the JSON-like check (for example `text.strip_prefix('\u{feff}')` or byte-prefix handling), or make the JSON-like check tolerate BOM/leading whitespace consistently. Add regression tests for BOM-prefixed valid High map, BOM + duplicate-key map, and BOM + malformed JSON-like map, while keeping XML `.map` unflagged. |
| R34-3 | **Low** (asset ancestor-link remediation incomplete for streaming/plaintext inputs and CLI-reference docs overstatement; no verification bypass) | `crates/nrea-assets/src/lib.rs:1248-1261` (`open_regular_input` checks only final-component `symlink_metadata`, no `reject_link_components`), used by `encrypt_file_stream` `:1493`, `decrypt_file_stream` `:1732`, `decrypt_file` `:1769`, `decrypt_file_with_keyring` `:1826` and `rotate_file` `:2042`; fixed readers `read_regular_bounded` `:404-405` and `load_keyring` `:1009-1010`; docs claim `docs/cli-reference.md:182-186` ("asset manifests/signatures/keys, keyring directories, and encrypted asset envelopes/stream headers ... all existing path components must be free of symlinks/reparse points") | Cycle 35 added `reject_link_components` to `read_regular_bounded` and `load_keyring`, fixing asset manifest/signature/key/keyring and legacy-envelope readers, but the separate `open_regular_input` helper used for streaming encrypted inputs, stream rotation and plaintext encrypt inputs still follows an ancestor junction. The docs sentence explicitly includes encrypted asset stream headers, so it is broader than the implementation. Cryptography still authenticates the resolved files; this is the same local-input hardening class as R33-2/R32-1, not a verification bypass. | Release-binary probes (temp dirs/junctions removed): with ancestor junction `linked-parent -> real-parent`, controls `assets verify --require-signature`, `assets encrypt` and `assets decrypt` exited `0`; manifest/signature verify through the junction exited `1` with `[manifest_invalid] ... contains a symlink or reparse point at '<junction>'`; asset key encrypt through the junction exited `2` with the same class of message; keyring directory decrypt through the junction exited `2`; however streaming decrypt input through the junction exited `0` and produced matching plaintext, plaintext encrypt input through the junction exited `0`, and stream rotate input through the junction exited `0`. | Call `reject_link_components` at the start of `open_regular_input` as well (covering stream decrypt/rotate and encrypt input), and add a committed parent-junction integration test covering asset manifest/signature, key, keyring directory and stream input paths. If stream-input ancestor checks are intentionally out of scope, narrow `docs/cli-reference.md:182-186` to the readers that enforce the rule. |
| R34-4 | **Low** (documentation/test-coverage precision; no additional runtime bypass beyond R34-1..R34-3) | `CHANGELOG.md:10-12` ("remaining production `serde_json::from_str` scan surface closed" while guarded fallback at `crates/nrea-scan/src/scan.rs:326` is still a production `serde_json::from_str`; Godot "fail closed" claim contradicted by R34-1); `CHANGELOG.md:13-18`, `STATUS.md:99-102`, `TASKS.md:89,91-92` (T81/T83/T84), `docs/nexus-build-log.md:314-320`, `docs/release-candidate.md:62-63`, `docs/security-review-round33.md:342-356` (all say R33-1..R33-3 fixed, with caveats above); tests `crates/nrea-assets/src/lib.rs:3678-3697` (asset key duplicate/invalid UTF-8 and `decrypt_bytes` duplicate only; no invalid-UTF-8 envelope/stream-header/asset manifest/signature tests), `crates/nrea-cli/tests/provenance.rs:239-359` and `:536-588` (integrity strict-JSON and integrity key-junction tests only; no asset parent-junction test), `crates/nrea-cli/tests/integration.rs:954-1006` (no BOM map test), `crates/nrea-scan/src/godot.rs:632-640` (helper test only; no PCK caller test), `crates/nrea-scan/src/external.rs:752-761` (gitleaks duplicate-key test only; no invalid-UTF-8 report test) | The R33-3 wording update correctly documents lossy bounded source-map reading, and the committed tests add the previously missing nested duplicate manifest, invalid-UTF-8 manifest/signature/provenance/public-key and asset key/envelope cases. However the docs still state R33-1/R33-2/R33-3 are fully fixed and repeat the Godot fail-closed claim; the asset test name says "envelope ... invalid_utf8" but only tests invalid UTF-8 for the key and duplicate keys for `decrypt_bytes`; R33-2's recommended asset parent-junction integration test and R33-3's recommended asset manifest/signature/stream-header and gitleaks invalid-UTF-8 tests are still not committed; and the changelog's "remaining production `serde_json::from_str` scan surface closed" is literally false because the R33-1 fallback at `scan.rs:326` is a production `serde_json::from_str` call (intentional and guarded, but not "closed"). | Narrow the changelog/TASKS/STATUS/build-log/release-candidate/round-33 post-review claims to match the verified scope (directory duplicate/malformed maps fixed; Godot PCK regression tracked as R34-1; stream-input link checks tracked as R34-3; test gaps listed), reword the `serde_json::from_str` sentence to describe the guarded lenient duplicate-key fallback, and add the remaining regression tests: asset manifest/signature/stream-header duplicate and invalid-UTF-8 cases, asset parent-junction paths, BOM source maps, Godot PCK duplicate-key caller behavior and gitleaks invalid UTF-8. |

No High or Critical new security defect was identified in the reviewed cycle-35 additions. Two
Medium findings (R34-1: Godot PCK duplicate-key source maps suppressed; R34-2: BOM-prefixed
JSON-like `.map` files still bypass directory `NREA-MAP-001`) and two Low findings (R34-3:
asset stream/plaintext input ancestor-link gap and docs overclaim; R34-4: docs/test precision)
are listed.

## R33-1..R33-3 remediation verification

- **R33-1 (directory source-map fail-closed): fixed for the committed test matrix; residual BOM
  gap R34-2 and Godot PCK regression R34-1.**
  - `crates/nrea-scan/src/scan.rs:321-331` falls back to lenient `serde_json::from_str` only when
    the strict error contains `duplicate JSON object key`; `:334-384` classifies the lenient value
    with the existing source-map shape checks (High when `sources` + `sourcesContent`, Medium
    otherwise) and appends a duplicate-key evidence note at `:361-363`. `:386-405` emits a Medium
    `Ambiguous or unparseable JSON source map candidate` for JSON-like `.map` files that still
    fail to parse, while XML/non-`{` `.map` files remain unflagged.
  - Committed integration test `duplicate_key_and_unparseable_json_maps_are_flagged_as_source_maps`
    (`crates/nrea-cli/tests/integration.rs:954-1006`) covers top-level duplicate (High with
    duplicate note), nested duplicate (Medium), malformed JSON (Medium) and XML control.
  - Release-binary probe (temp dir removed): `valid.js.map` High; `dup_top.js.map` High with
    `Duplicate JSON object keys`; `dup_nested.js.map` Medium; `malformed.js.map` Medium; XML
    `settings.map` absent; scan exit `1` due High findings. This matches the intended R33-1 fix.
  - New caveats: BOM-prefixed valid/duplicate JSON maps still emit no finding (R34-2), and the
    Godot PCK change suppresses duplicate-key maps (R34-1).
- **R33-2 (asset ancestor link checks): partially fixed; named readers fixed, streaming inputs
  still accept ancestor junctions (R34-3), no asset parent-junction test (R34-4).**
  - `crates/nrea-assets/src/lib.rs:404-405` now calls `reject_link_components(path)` in
    `read_regular_bounded`, covering asset manifest (`:503`), signature (`:710`), key (`:868`),
    legacy envelope (`:1503`, `:1998`) reads. `load_keyring` calls `reject_link_components(dir)`
    at `:1010` and still checks each entry's final `symlink_metadata` at `:1026-1039`.
  - Release-binary probes (temp dirs/junctions removed): signed asset `manifest --sign-key` +
    `assets verify --public-key --require-signature` control exit `0`; ancestor-junction manifest/
    signature verify exit `1` (`[manifest_invalid] ... contains a symlink or reparse point at
    '<junction>'`); asset key via ancestor junction exit `2`; keyring directory via ancestor
    junction exit `2`. These confirm the R33-2 production fix for those paths.
  - Streaming/plaintext asset inputs go through `open_regular_input`
    (`crates/nrea-assets/src/lib.rs:1248-1261`), which has no `reject_link_components`; probes
    accepted streaming decrypt, stream rotate and plaintext encrypt inputs through an ancestor
    junction (exit `0`). `docs/cli-reference.md:182-186` claims all encrypted asset envelopes/stream
    headers follow the all-components rule, so that sentence overstates coverage (R34-3).
- **R33-3 (docs/test precision): partially fixed; new tests and wording improvements verified,
  remaining test gaps and overclaims (R34-4).**
  - Docs wording now explicitly says source-map text reading remains bounded lossy while
    duplicate-key/JSON-like unparseable maps fail closed (`TASKS.md:89`,
    `docs/security-review-round32.md:328-330`); `docs/index.md:137` links round 33,
    `docs/testing.md:297-298` names round 33 latest, `docs/roadmap.md:63` says thirty-three rounds
    (matching 33 committed security-review documents at `90eb79e`).
  - Committed tests added:
    - `crates/nrea-cli/tests/provenance.rs:257-265`: nested duplicate manifest key fails
      verification with `duplicate JSON object key`; `:266-273`: invalid-UTF-8 manifest fails with
      `manifest is not valid UTF-8`; `:292-299`: invalid-UTF-8 signature fails with `signature is
      not valid UTF-8`; `:325-332`: invalid-UTF-8 provenance with `--provenance` fails with
      `provenance is not valid UTF-8`; `:335-344`: invalid-UTF-8 public key fails with `not valid
      UTF-8`; `:346-358`: invalid-UTF-8 signing key exits `2`.
    - `crates/nrea-assets/src/lib.rs:3678-3697`: asset key duplicate key and invalid UTF-8 rejected;
      `decrypt_bytes` duplicate-key envelope rejected. This is narrower than the test name: it does
      not cover invalid UTF-8 for the envelope or stream header, nor asset manifest/signature.
  - Release-binary probes (temp dir removed): integrity nested duplicate manifest exit `1`
    (`duplicate JSON object key 'path'`), invalid-UTF-8 manifest/signature/provenance/public key
    exit `1`, invalid-UTF-8 signing key exit `2`; asset manifest duplicate/invalid UTF-8 exit `1`,
    asset signature duplicate/invalid UTF-8 exit `1`, asset key duplicate/invalid UTF-8 exit `2`
    (asset manifest parse failure still prints `cannot parse asset manifest:` twice; cosmetic,
    no security impact).
  - Residual gaps: no committed asset manifest/signature/stream-header duplicate/invalid-UTF-8
    tests, no gitleaks invalid-UTF-8 report test (`crates/nrea-scan/src/external.rs:752-761` remains
    duplicate-key only), no asset parent-junction integration test, no BOM source-map test, no
    Godot PCK caller test; `CHANGELOG.md:10-12`, `STATUS.md:99-102`, `TASKS.md:91-92`,
    `docs/nexus-build-log.md:314-320`, `docs/release-candidate.md:62-63` and
    `docs/security-review-round33.md:342-356` overstate "fixed" and repeat the Godot fail-closed
    claim (R34-4).

## Area assessment and verified-good controls

- **Directory source-map duplicate/unparseable classification (verified good for tested cases;
  BOM gap R34-2):** `scan.rs:321-331` uses strict parse first, lenient shape fallback only on
  duplicate-key errors, and `:386-405` flags JSON-like unparseable `.map` files as Medium. Probe
  and committed test confirm top-level duplicate with `sourcesContent` is High with a duplicate
  note, nested duplicate and malformed maps are Medium, and XML `.map` remains unflagged. The
  `duplicate_keys` classification depends on the error substring `"duplicate JSON object key"`; if
  that message changes, a duplicate-key map with JSON-like `{` would still become Medium via the
  fallback, but could lose High severity, so keep the message/test coupled.
- **Godot PCK duplicate-key helper (regression found, R34-1):** `parse_unique_json` at
  `godot.rs:270` itself rejects duplicate keys, but `looks_like_source_map` returns `false` on
  error and the caller treats `false` as known non-source-map (`:511-513`, `:559-560`). The
  committed unit test `:632-640` only checks the helper boolean and therefore does not catch the
  caller fail-open behavior. XML `.map` remains correctly unflagged.
- **Asset ancestor link checks (verified good for fixed readers; stream gap R34-3):**
  `reject_link_components` at `crates/nrea-assets/src/lib.rs:405` and `:1010` rejects
  symlink/reparse ancestors before final metadata checks; probes reject asset manifest/signature,
  asset key and keyring directory through an ancestor junction with clear messages, while control
  signed verify/encrypt/decrypt exit `0`. `read_regular_bounded` still performs final
  `symlink_metadata`, `File::open`, opened-handle `is_file` and size-bound checks (`:406-427`).
- **Integrity strict JSON and keys (verified good):** `crates/nrea-integrity/src/manifest.rs:92-97`
  (signing key), `:117-130` (public key), `:319-327` (manifest), `:447-452` (signature) and
  `crates/nrea-integrity/src/provenance.rs:254-257`, `:301-307` use strict UTF-8 and
  `parse_unique_json`; probes confirmed nested duplicate manifest and invalid-UTF-8 manifest/
  signature/provenance/public key/signing key fail closed with the expected messages.
- **Asset strict JSON loaders (verified good by source and probes):**
  `crates/nrea-assets/src/lib.rs:540-546` (manifest), `:710-718` (signature), `:867-872` (key),
  `:1177-1178` (`decrypt_bytes`), `:1503-1505` (legacy decrypt), `:1618-1619` (stream decrypt),
  `:1833-1835` (keyring stream decrypt), `:1865-1866` (rotate stream), `:1998-2000` (rotate legacy)
  all use strict UTF-8/duplicate-key parsing; probes confirmed duplicate-key and invalid-UTF-8
  asset manifest/signature exit `1` and asset key exit `2`. New unit test `:3678-3697` covers key
  duplicate/invalid UTF-8 and `decrypt_bytes` duplicate key; coverage is still narrower than
  R33-3 recommended (R34-4).
- **Docs/evidence accuracy (mostly accurate; caveats R34-4):**
  - `docs/index.md:137` links round 33; `docs/testing.md:297-298` names round 33 latest;
    `docs/roadmap.md:63` says thirty-three internal security review rounds, matching 33 committed
    security-review documents at `90eb79e` (`docs/security-review.md` plus rounds 2-33).
  - `docs/security-review-round32.md:328-330` accurately notes bounded lossy source-map reading
    and fail-closed duplicate/JSON-like classification (subject to BOM caveat R34-2).
  - `docs/cli-reference.md:182-186` is accurate for integrity files, asset manifest/signature/key/
    keyring and legacy envelope readers, but overbroad for asset stream inputs (R34-3).
  - Evidence refresh: `docs/evidence/sessions.json` has 136 rows, all models
    `nexus-fireworks/auto`, token sums 38,568,042 input / 8,969,005 output, matching
    `docs/evidence/SESSIONS.md:6-7`, `docs/SUBMISSION.md`, `docs/SUBMISSION-CHECKLIST.md` and
    `docs/leaderboard.md:255` (generated 2026-12-17 04:40 UTC). `docs/evidence/COMMITS.md:3`
    states 128 of 133 commits with a `Coding-Agent` trailer at the evidence generation point
    (commit `818cdd9`: 133 commits / 128 trailers); snapshot `90eb79e` has 135 commits / 130
    trailers after the evidence refresh and merge commits (consistent: +2 commits, +2 trailers).
- **Hygiene at `90eb79e`:** `git diff --check 13a1c62 90eb79e` exit `0`; `git diff --shortstat
  13a1c62 90eb79e` -> `24 files changed, 638 insertions(+), 43 deletions(-)`; added-line scan over
  all 638 added lines found 0 user-home/personal paths, 0 email addresses, 0 long hex/key patterns
  and 0 key-like patterns. No secrets were staged or committed by this reviewer.

## Residual risks

- **R34-1 follow-up:** Godot PCK duplicate-key `.map` entries currently suppress `NREA-PCK-002`;
  make PCK source-map classification fail-closed and test at the PCK audit level.
- **R34-2 follow-up:** strip/handle UTF-8 BOM before source-map strict parsing and JSON-like
  detection; add BOM valid/duplicate/malformed map regression tests.
- **R34-3 follow-up:** apply `reject_link_components` to `open_regular_input` (or narrow the CLI
  reference) and add an asset parent-junction integration test covering manifest/signature/key/
  keyring/stream paths.
- **R34-4 follow-up:** align changelog/status/TASKS/build-log/release-candidate/round-33 appendix
  wording with actual scope; add remaining asset strict-JSON, gitleaks invalid-UTF-8, BOM and
  Godot PCK caller tests.
- **Check-then-open timing (R31-1/R32-1/R33-2 residual, unchanged):** `reject_link_components`
  and pre-open `symlink_metadata` checks precede `File::open`; opened-handle metadata checks verify
  `is_file`/size but cannot detect a link swapped between check and open (on Windows opened handle
  metadata describes the target). Exploiting this needs a local attacker racing a writable path
  against a CLI invocation; impact is bounded by signature/manifest verification and trusted-input
  nature. No-follow opens would close this further.
- **Source-map reader limitations (partially documented):** `read_text_bounded` is lossy UTF-8
  and truncates at `max_file_read_bytes` without an explicit oversize error; unreadable files are
  silently skipped because the block is inside `if let Ok(text)`. BOM and other non-`{` prefixes
  can still make a JSON-like map skip classification (R34-2). These are pre-existing reader
  limitations, not new cycle-35 strictness claims.
- **Pre-existing opt-in provenance gating (unchanged; observed in rounds 32-33):** an invalid
  provenance envelope prints `provenance: FAILED` and a `[provenance_invalid]` issue but
  `nrea verify` exits `0` unless `--provenance` is passed; `--provenance` gates exit `1`. At
  `90eb79e` `docs/cli-reference.md` still did not document the provenance options (the observed
  cycle-36 working tree adds that section; not reviewed here).
- **Pre-existing manifest semantics (unchanged at `90eb79e`):** duplicate `files` array entries
  for the same path remain last-wins in the integrity verifier's `BTreeMap`; the observed cycle-36
  working tree adds duplicate manifest file-path rejection (not reviewed here).
- **Platform path note (not a new defect):** `reject_link_components` rejects symlinked ancestor
  components by design; on hosts where system temp paths contain symlinks (for example macOS
  `/tmp` -> `/private/tmp` and `/var` -> `/private/var`), config/policy, integrity and asset paths
  under those aliases are rejected fail-closed. Use canonical paths. Not probed on macOS.
- **Test-coverage residuals:** the integrity parent-junction integration test silently skips when
  link creation is not permitted (Windows file symlinks need privilege; directory junctions used
  by this review work without elevation); asset strict loaders and stream-input link checks lack
  committed integration tests; R32-2/R33-3 invalid-UTF-8 cases are only partly covered; gitleaks
  invalid-UTF-8 report parsing has no unit test.
- **Pre-existing residuals from earlier rounds:** residual lists in
  `docs/security-review-round27.md` through `docs/security-review-round33.md` remain applicable
  and were not re-audited in depth here.
- **Verification limitations:** cargo fmt/clippy/test/build, full `verify-all`, Unity/MSVC e2e,
  Docker/GitHub Actions/live release verification, live gitleaks execution and paid LLM harnesses
  were not run per instruction. The existing release binary was not rebuilt by this reviewer; its
  probes matched cycle-35 source behavior but do not replace cargo test/clippy. `TASKS.md`
  T81/T83/T84 "cargo tests/clippy clean"/VERIFIED claims and the verify-all/secret-scan claims in
  `docs/NEXUS-LOG.md` were not independently verified. Cycle-36 working-tree edits were not
  reviewed.

## Checks and test results

Environment: Windows host, Python 3.12.10, existing release binary `target/release/nrea.exe`
version `0.8.0` (observed mtime 2026-12-17 06:39 local, not rebuilt by this reviewer; probes
confirmed cycle-35 behavior). Temp probes were directed to temporary directories under the
approved temp location and removed after review (0 leftovers). No cargo commands were run, no
temp repository copy was made, no full `verify-all` was run, no web tools/paid calls were used,
and no commit/push occurred.

- Committed-blob inspection (`git show`/`git grep`/in-memory Python) of `90eb79e`:
  `crates/nrea-scan/src/scan.rs`, `crates/nrea-scan/src/godot.rs`,
  `crates/nrea-scan/src/external.rs`, `crates/nrea-core/src/json.rs`,
  `crates/nrea-core/src/fsutil.rs`, `crates/nrea-assets/src/lib.rs`,
  `crates/nrea-integrity/src/manifest.rs`, `crates/nrea-integrity/src/provenance.rs`,
  `crates/nrea-cli/tests/integration.rs`, `crates/nrea-cli/tests/provenance.rs`,
  `crates/nrea-cli/tests/assets.rs`, `CHANGELOG.md`, `STATUS.md`, `TASKS.md`,
  `docs/cli-reference.md`, `docs/security-review-round32.md`,
  `docs/security-review-round33.md`, `docs/index.md`, `docs/testing.md`, `docs/roadmap.md`,
  `docs/nexus-build-log.md`, `docs/release-candidate.md`, `docs/NEXUS-LOG.md`,
  `docs/evidence/*`, `docs/SUBMISSION.md`, `docs/SUBMISSION-CHECKLIST.md`,
  `docs/leaderboard.md`.
- Release-binary probes (all temp dirs, junctions and generated keys removed; no key material or
  personal paths included in this document):
  - Source-map directory probes: valid map with `sourcesContent` -> exit `1`, `NREA-MAP-001` High;
    duplicate top-level -> High with duplicate-key note; duplicate nested -> Medium; malformed
    JSON -> Medium; XML `.map` -> no finding; BOM-prefixed valid map alone -> exit `0`, no
    `NREA-MAP-001`; whitespace+BOM valid map -> exit `0`, no finding; BOM+duplicate map in mixed
    probe -> no finding (R34-2).
  - Godot PCK probe (synthetic PCK v2 with `valid.map`, duplicate top-level, duplicate nested,
    malformed and XML `settings.map` entries): scan exit `0`; only `valid.map` emitted
    `NREA-PCK-002` Medium; duplicate-key/malformed/XML entries unflagged (R34-1).
  - Integrity strict JSON probes: nested duplicate manifest exit `1`; invalid-UTF-8 manifest exit
    `1`; invalid-UTF-8 signature exit `1`; invalid-UTF-8 provenance with `--provenance` exit `1`;
    invalid-UTF-8 public key exit `1`; invalid-UTF-8 signing key exit `2`.
  - Asset strict JSON probes: signed manifest verify control exit `0`; asset manifest duplicate/
    invalid UTF-8 exit `1`; asset signature duplicate/invalid UTF-8 exit `1`; asset key duplicate/
    invalid UTF-8 exit `2`.
  - Asset link probes: signed verify/encrypt/decrypt controls exit `0`; ancestor-junction asset
    manifest/signature verify exit `1`; asset key via junction exit `2`; keyring directory via
    junction exit `2`; streaming decrypt input via junction exit `0` with matching plaintext;
    plaintext encrypt input via junction exit `0`; stream rotate input via junction exit `0`
    (R34-3).
- Snapshot-matching checks: `python scripts/check-docs-links.py` on the current working tree
  (which already had the other session's uncommitted cycle-36 provenance link in
  `docs/cli-reference.md`) -> `files=109 local_links=435 anchors=23 broken=0`, exit `0`; the one
  extra link versus the committed `434/23/0` count recorded in `TASKS.md` T33/T50/T67 and
  `docs/NEXUS-LOG.md:47` is that cycle-36 working-tree edit, so the committed `90eb79e` counts
  are consistent. `python scripts/validate-schemas.py` -> `checked=112 failed=0`;
  `git diff --check 13a1c62 90eb79e` exit `0`; `git diff --shortstat 13a1c62 90eb79e` ->
  `24 files changed, 638 insertions(+), 43 deletions(-)`; 33 committed security-review documents
  at `90eb79e`; added-line hygiene over 638 lines -> 0 personal paths/emails/long hex/key-like
  patterns.
- Evidence checks: `sessions.json` 136 rows, models `{'nexus-fireworks/auto'}`, sums 38,568,042
  in / 8,969,005 out, matching `SESSIONS.md:6-7`; `COMMITS.md:3` 128/133 trailer count at the
  generation point (`818cdd9`); `90eb79e` has 135 commits / 130 with `Coding-Agent:` trailer
  (consistent).
- Not run: `cargo fmt/clippy/test/build` (instruction: no cargo against shared target); full
  `scripts/verify-all.ps1` / `scripts/verify-all.sh`; full Unity/MSVC e2e scripts;
  Docker/GitHub Actions/live release verification (no web tools); gitleaks live execution (not
  installed on this host); paid LLM harness; cycle-36 working-tree changes.

## Overall verdict

At merged snapshot `90eb79e`, **R33-1 is fixed for directory duplicate-key and malformed JSON
`.map` files** (top-level duplicate High with note, nested duplicate/malformed Medium, XML
unflagged; committed integration test and probes match), **R33-2 is partially fixed**
(`read_regular_bounded` and `load_keyring` now reject ancestor symlink/reparse points for asset
manifest/signature/key/keyring/legacy-envelope readers, verified by probes, but streaming/
plaintext asset inputs via `open_regular_input` still accept ancestor junctions and the CLI
reference overstates stream coverage), and **R33-3 is partially fixed** (nested duplicate
manifest and invalid-UTF-8 manifest/signature/provenance/public-key/signing-key tests plus asset
key/envelope strict-JSON test are committed and verified, but asset manifest/signature/stream
tests, gitleaks invalid-UTF-8 test and asset parent-junction test remain missing and docs
overstate "fixed"). **Two new Medium findings** were identified: **R34-1**, switching Godot PCK
source-map detection to `parse_unique_json` makes duplicate-key JSON `.map` entries return
`false` from `looks_like_source_map`, so the caller marks them known non-source-map and suppresses
`NREA-PCK-002` (probe: valid map flagged, duplicate-key/nested-duplicate/malformed maps
unflagged); and **R34-2**, directory source-map fail-closed classification still skips
UTF-8-BOM-prefixed JSON-like `.map` files because `trim_start().starts_with('{')` sees U+FEFF, so
a BOM-prefixed valid map with `sourcesContent` exits `0` with no `NREA-MAP-001` and bypasses the
default high gate. **Two new Low findings**: **R34-3** (asset stream/plaintext input ancestor-link
gap and CLI-reference overstatement) and **R34-4** (remaining docs/test-coverage precision,
including the false "remaining production `serde_json::from_str` scan surface closed" changelog
claim despite the guarded fallback at `scan.rs:326`). No High or Critical new security defect was
found. Docs index/testing/roadmap, round-32/33 notes, evidence/submission/leaderboard counts
(136 sessions, 38,568,042 in / 8,969,005 out), schema (`112/0`) and changed-file hygiene are
accurate/clean at `90eb79e` with the R34-3/R34-4 precision caveats. No commit, push, merge or
source edit was performed by this reviewer; the only file written is
`docs/security-review-round34.md`.

## Post-review remediation (cycle 36 development branch)

- **R34-1 fixed:** `godot.rs` `looks_like_source_map` strips leading whitespace/BOM, parses
  strictly, and treats JSON-like unparseable/duplicate-key `.map` entries as source maps
  fail-closed (XML still unflagged); PCK integration test covers valid, duplicate top-level,
  malformed, BOM and XML `.map` entries.
- **R34-2 fixed:** `scan.rs` strips leading whitespace/BOM before strict/lenient parse and
  JSON-like checks; integration test adds BOM valid and BOM duplicate High maps.
- **R34-3 fixed:** `nrea-assets` `open_regular_input` now calls `reject_link_components`,
  covering streaming/plain encrypt/decrypt/rotate inputs; unit test covers streaming input and
  asset key through a parent junction when supported.
- **R34-4 fixed:** changelog/status/TASKS/build-log/release-candidate wording corrected (guarded
  lenient duplicate-key fallback remains; Godot/asset coverage documented); added gitleaks
  invalid-UTF-8/duplicate report test and asset parent-junction test; `docs/testing.md` names
  this round latest and `docs/index.md` links it. Cycle 36 also rejects duplicate manifest file
  paths and documents provenance CLI options.

Cycle 37 follow-up: R34-4 remaining test gaps were closed by asset manifest/signature/
stream-header tests and BOM map severity/evidence assertions (see round 35 R35-2).

Cycle 38 follow-up: asset envelope invalid-UTF-8, duplicate asset-path and extended parent-junction
tests are now committed (round 36 R36-1 remediation).
