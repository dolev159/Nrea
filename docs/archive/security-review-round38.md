# Security review round 38 - cycle-39 additions and R37-1..R37-3 remediation

Date: 2026-12-17 (UTC)
Reviewer: independent read-only subagent review of merged snapshot `53fbf18` (main, merge
`merge: protection R&D cycle 39 (checked totals, SDK parity, security round 37 fixes)`), branch
`feat/protection-cycle40`; no commit/push/merge performed
State reviewed: commit `53fbf18` (tree includes normalized manifest path duplicate detection in
`crates/nrea-integrity/src/manifest.rs`, checked `u64` totals in `crates/nrea-integrity/src/manifest.rs`
and `crates/nrea-assets/src/lib.rs`, cycle-39 SDK verifier count/total parity changes and tests,
`scripts/verifier-sdk-tests.ps1` precedence fix, JS verifier test added to default `verify-all`,
cycle-39 remediation of round-37 findings R37-1..R37-3, and refreshed docs/evidence)
Status: review only; no source/test/evidence/doc edits other than this document. The only file
written by the reviewer is `docs/security-review-round38.md`.

Working-tree note: while this review ran, another session had uncommitted cycle-40 changes in
`crates/nrea-cli/tests/integration.rs`, `crates/nrea-cli/tests/provenance.rs`,
`crates/nrea-scan/src/external.rs` and `crates/nrea-scan/src/godot.rs`. Those working-tree changes
were not reviewed. All findings, line numbers and quotes below were verified against committed
`53fbf18` blobs via `git show`/`git grep` and in-memory Python reads; no repository snapshot was
copied. Read-only probes used temporary directories under the approved temp location, the existing
release binary `target/release/nrea.exe` (version `0.8.0`; not rebuilt by this reviewer; observed
mtime 2026-12-17 07:32 local, before the cycle-39 commit at 07:37 local; probes matched cycle-39
source behavior), Node v24.14.1, Python 3.12.10 and OpenJDK/javac 21.0.10. All temp probes,
generated keys and outputs were removed after use (0 leftovers). No cargo commands, no full
`verify-all`, no web tools, no paid calls and no commit/push were used.

## Scope

1. `crates/nrea-integrity/src/manifest.rs`: normalized manifest path duplicate detection
   (`normalize_rel` use at `:61-74`), checked totals in `manifest_semantic_issues` (`:46-60`),
   `build_manifest` (`:227-230`) and `canonical_manifest_bytes` (`:245-249`), and
   `crates/nrea-cli/tests/provenance.rs` alias duplicate integration test (`:635-664`).
2. Checked `u64` totals in `crates/nrea-assets/src/lib.rs` (`build_asset_manifest` `:338-342`,
   `canonical_asset_manifest_bytes` `:360-364`, `verify_asset_manifest` `:606-622`), overflow
   tests (`:3864-3889`), canonicalization errors, and asset parent-junction/duplicate-path test
   updates (`:3720-3793`, `:3829-3862`).
3. Cycle-39 SDK parity changes: JavaScript `integrations/javascript/verify-manifest.mjs` (`:475-483`,
   `:541-571`) + test (`:168-233`), .NET `integrations/dotnet/NreaVerifier.cs` (`:393-394`,
   `:410-411`, `:487-523`) + demo/self-test (`NreaVerifierDemo/test-demo.ps1:62-72`,
   `NreaVerifierSelfTest/Program.cs:217-255`, `:383-408`, `:863-885`), Java
   `integrations/java/NreaManifestVerifier.java` (`:716-730`, `:776-797`) + self-test (`:349-368`),
   Python `integrations/python-verifier/verify_manifest.py` (`:277-282`, `:337-362`) + test
   (`:196-225`); `scripts/verifier-sdk-tests.ps1:338-346` precedence fix; JS verifier test added to
   default `scripts/verify-all.ps1:419` / `scripts/verify-all.sh:272` (44 steps expected).
4. Cycle-39 remediation of round-37 findings R37-1..R37-3: checked totals, `total_bytes`/overflow/
   no-provenance tests, duplicate asset path `valid`/counts assertions, asset parent-junction
   root/stream/keyring coverage, docs/sdk-verifiers/README/CLI reference/round-34/35/36/37 wording,
   index/testing/roadmap/changelog/build-log/release-candidate accuracy.
5. Docs/evidence and changed-file hygiene in `74a53e7..53fbf18` (46 files, 947 added lines).

## New findings

| # | Severity | File:line | Issue | Impact / evidence | Fix |
|---|---|---|---|---|---|
| R38-1 | **Low** (documentation precision; no runtime security impact) | `docs/cli-reference.md:250-253` ("Both `attest` and `verify` require manifest schema_version `1.0`, algorithm `sha256`, safe relative paths, ... (violations fail `verify` as `manifest_invalid` and fail `attest` before signing)"); `docs/sdk-verifiers.md:96-99` ("mismatches are rejected as `manifest_invalid` by `nrea verify`/`nrea attest` and by all four verifiers"); `docs/security-review-round37.md:330-332` ("reject mismatches ... as `manifest_invalid`, matching `nrea verify`/`attest`") | `verify_directory` does not run `validate_rel` on manifest entries; it matches raw manifest paths against walked files (`crates/nrea-integrity/src/manifest.rs:396-467`), so an unsafe manifest path is rejected as `missing`/`unexpected`, not `manifest_invalid`. Probe (temp removed): manifest path changed to `../escape.txt` with consistent counts/total -> `verify` exit `1` with `missing` and `unexpected` issues and **no** `manifest_invalid`; `attest` exit `2`, no provenance file. Also `attest` does not emit an issue kind: `create_statement` returns joined semantic text as an error (`crates/nrea-integrity/src/provenance.rs:175-178`; `crates/nrea-cli/src/main.rs:852-854`). Probe `file_count: 999` -> `attest` exit `2` with `nrea: error: manifest file_count 999 does not match files length 2` (no `manifest_invalid` label). Runtime behavior is fail-closed; only the documented classification is overstated. | Reword the CLI reference to state that `verify` rejects unsafe paths via file-set mismatch (or add `validate_rel` path validation to `verify_directory` and emit `manifest_invalid`), and reword the SDK/round-37 sentences to say `attest` fails before signing with an error message rather than a `manifest_invalid` issue kind. |
| R38-2 | **Low** (remaining single-alias path gap after cycle-39 duplicate normalization; no verification bypass) | `crates/nrea-core/src/fsutil.rs:377-404` (`validate_rel` iterates `Path::components()`, which normalizes interior `.` segments, repeated separators and trailing slashes; on Windows also backslash separators; tests explicitly accept `a/./b.txt` at `:618` and Windows `dir\sub\file.txt` at `:645`); `crates/nrea-integrity/src/manifest.rs:61-74` (normalization is used only to find duplicate entries, not to validate single paths); `crates/nrea-integrity/src/provenance.rs:181-183` (`attest` uses `validate_rel`); `crates/nrea-integrity/src/manifest.rs:404-467` (`verify_directory` matches raw manifest path strings against walked `rel` paths); SDK `isSafeManifestPath` rejects these aliases (`integrations/javascript/verify-manifest.mjs`, `integrations/dotnet/NreaVerifier.cs`, `integrations/java/NreaManifestVerifier.java`, `integrations/python-verifier/verify_manifest.py`) | Cycle 39 rejects duplicate alias paths (`a/b` + `a//b`), but a manifest containing a **single** non-canonical alias still passes `attest` and is rejected by `verify` and all four SDKs. Probe on Windows release binary (temp removed), replacing `nested/data.bin` with each alias and keeping counts/total consistent: `nested/./data.bin`, `nested//data.bin`, `nested/data.bin/`, and `nested\data.bin` all gave `verify` exit `1` (no `manifest_invalid`, missing/unexpected) and `attest` exit `0` with `nrea-provenance.json` written. No verification bypass: `verify` fails closed, provenance binds the raw manifest bytes, and duplicate aliases are rejected; impact is attest/verify/SDK inconsistency and `attest` signing a manifest that `verify` rejects. Pre-existing residual of `validate_rel`; cycle 39 closed the duplicate variant only. | Enforce canonical relative path form in the shared validator/`create_statement` (for example reject when `path != normalize_rel(Path::new(path))` or when the raw string contains `.`/empty/backslash segments), or normalize paths consistently in `verify_directory` matching; add integration tests for single `./`, `//`, trailing-slash and Windows backslash aliases. |

No High or Medium new security defect was identified in the reviewed cycle-39 additions. Two Low
findings are listed: R38-1 (documentation classification precision for unsafe paths in `verify` and
for `attest` errors) and R38-2 (remaining single-alias manifest path gap after the duplicate-alias
fix).

## R37-1 remediation verification

R37-1 asked to align the four SDK verifiers and docs/tests with the cycle-38 `nrea verify`
count/total rejection, refresh measured SDK evidence, and close the default-gate coverage gap.

- **JavaScript (verified by run):** `integrations/javascript/verify-manifest.mjs:477-483` captures
  `file_count`/`total_bytes`; `:541-571` checks count, safe-integer sum overflow and total mismatch
  as `manifest_invalid`; `integrations/javascript/verify-manifest.test.mjs:172-179` writes consistent
  counts in the reformat test, and `:197-198` adds `mismatched-file-count` / `mismatched-total-bytes`
  invalid cases. Probe with the existing release binary and temp env -> 19 tests, **18 passed, 0
  failed, 1 skipped** (file symlink EPERM on Windows), exit `0`.
- **.NET (static + committed evidence log):** `integrations/dotnet/NreaVerifier.cs:393-394,410-411,
  487-523` captures and validates counts/totals with checked `ulong` sum overflow; demo reformat
  uses consistent counts (`NreaVerifierDemo/test-demo.ps1:62-72`); self-test reformat uses consistent
  counts (`NreaVerifierSelfTest/Program.cs:229-254`), invalid mutations include mismatched
  count/total (`:391-392`), and the issue-cap test keeps counts consistent (`:878-879`). Committed
  `benchmarks/raw/sdk-verifiers/dotnet.log` shows 6 `PASS:` lines; `dotnet-selftest.log` shows
  `SUMMARY: 22 passed, 0 failed, 1 skipped` (file symlink privilege). The .NET demo/self-test was not
  executed by this reviewer to avoid creating build artifacts in the repository.
- **Java (verified by run):** `integrations/java/NreaManifestVerifier.java:716-730,776-797` captures
  and validates counts/totals with `Math.addExact` overflow; self-test adds mismatched count/total
  cases (`NreaVerifierSelfTest.java:349-368`). Probe compiled both Java files to a temp directory
  and ran the self-test with the existing release binary and temp `java.io.tmpdir` -> `SUMMARY: 20
  passed, 0 failed`, exit `0`.
- **Python (verified by run):** `integrations/python-verifier/verify_manifest.py:277-282,337-362`
  captures and validates counts/totals with `computed_total > 0xFFFFFFFFFFFFFFFF` overflow;
  `test_verify_manifest.py:196-225` adds mismatched count/total tests that also cross-check real
  `nrea verify` exit non-zero with `manifest_invalid`. Probe `python -m unittest -v
  integrations/python-verifier/test_verify_manifest.py` with temp env and existing binary ->
  `Ran 17 tests ... OK`, exit `0`.
- **Docs/evidence refreshed:** `docs/sdk-verifiers.md:88-106,257-276,278-322,354-359` now describes
  strict count/total validation, the 2026-12-17 measured results (`nrea 0.8.0`, JS 18 pass/1 skip,
  .NET demo 6, .NET self-test 22 pass/1 skip, Java 20, Python 17, cross-check 3/3) and matches the
  committed `benchmarks/raw/sdk-verifiers/` logs/summary (`generated_utc 2026-12-17T05:34:06Z`).
  The four SDK READMEs are updated (`integrations/javascript/README.md:83-88,159-166`,
  `integrations/dotnet/README.md:121-128,235-247`, `integrations/java/README.md:36-39,103-110`,
  `integrations/python-verifier/README.md:49-52,109-117`).
- **Verdict on R37-1:** remediated in substance; parity, tests, docs and evidence are aligned (minor
  wording precision is R38-1).

## R37-2 remediation verification

R37-2 asked to replace unchecked `u64` sums with checked arithmetic and report overflow fail-closed.

- **Manifest semantic validator:** `crates/nrea-integrity/src/manifest.rs:46-60` uses
  `try_fold(0u64, ... checked_add)` and pushes `manifest total_bytes overflow` on `None`;
  `verify_directory` adds semantic issues as `manifest_invalid` (`:397-403`), sets `manifest_ok` false
  (`:468-469`) and skips signature verification; final `ok` requires no `manifest_invalid` (`:562-569`).
  `create_statement` returns semantic issues before hashing/signing (`crates/nrea-integrity/src/provenance.rs:175-178`);
  `cmd_attest` calls `create_statement` before `sign_statement`/`write_provenance`
  (`crates/nrea-cli/src/main.rs:852-854`).
- **Canonicalization/build paths:** `build_manifest` (`manifest.rs:227-230`) and
  `canonical_manifest_bytes` (`:245-249`) use checked sums and return `manifest total_bytes overflow`
  on overflow; `write_manifest`/`sign_manifest` propagate the `Err`; `verify_directory` calls
  `canonical_manifest_bytes` only when `manifest_ok` is true (`:512-513`), where the same checked
  semantic check has already passed, so the `?` error path is unreachable for overflow inputs.
- **Asset paths:** `build_asset_manifest` (`crates/nrea-assets/src/lib.rs:338-342`) and
  `canonical_asset_manifest_bytes` (`:360-364`) use checked sums and return errors;
  `verify_asset_manifest` (`:606-622`) emits `[manifest_invalid] ... total_bytes overflow` on
  overflow and `valid` is false via non-empty issues (`:789`).
- **Tests:** `crates/nrea-cli/tests/provenance.rs:742-763` covers a `u64::MAX + 1` overflow manifest
  for `verify` (exit `1`, `overflow` in stderr) and `attest` (exit `2`, `overflow` in stderr, no
  provenance file); `crates/nrea-assets/src/lib.rs:3864-3889` covers asset manifest overflow
  (`!result.valid` and `total_bytes overflow` issue). Release-binary probe confirmed the same:
  overflow manifest (`u64::MAX` + `1`, `file_count: 2`, `total_bytes: 0`) -> `verify` exit `1` with
  `manifest_invalid`/`overflow`, `attest` exit `2` with `overflow` and no provenance file.
- **Search check:** `git grep` over committed `53fbf18` found no remaining unchecked `.sum()` for
  manifest/asset totals in `crates/nrea-integrity`, `crates/nrea-assets`, `crates/nrea-cli` or
  `crates/nrea-core`; all matching total sums use `try_fold`/`checked_add`.
- **Verdict on R37-2:** remediated; overflow no longer wraps in release or panics in debug for the
  reviewed paths, and both verify/attest and asset verification fail closed.

## R37-3 remediation verification

R37-3 asked for test/documentation precision follow-ups from R36-1.

- **Provenance integration tests:** `crates/nrea-cli/tests/provenance.rs` adds a `total_bytes` tamper
  case (`:722-740`) and an overflow case (`:742-763`), and asserts
  `!nrea-provenance.json.exists()` after every `attest` failure in the test: duplicate path (`:633`),
  alias duplicate (`:664`), schema `9.9` (`:681`), algorithm `md5` (`:701`), `file_count` (`:720`),
  `total_bytes` (`:740`), overflow (`:763`). Probe confirmed no provenance file is written on
  count/total/overflow failures.
- **Duplicate asset path test:** `crates/nrea-assets/src/lib.rs:3829-3862` now updates
  `asset_count` and `total_bytes` when duplicating the first asset, asserts `!result.valid`, asserts
  the `duplicate asset path` issue, and asserts no `asset_count`/`total_bytes` issue; production
  duplicate check remains at `:675-680`.
- **Asset parent-junction coverage:** `crates/nrea-assets/src/lib.rs:3720-3793` now also asserts
  `verify_asset_manifest(&link, None, false)` rejects the junction root (walk rejects the reparse
  root before reading; `verify_asset_manifest` calls `walk` at `:470-474`), and exercises
  `decrypt_file_stream` (`:3779-3782`) and `decrypt_file_with_keyring` (`:3783-3787`) in addition to
  the existing manifest/signature `read_regular_bounded`, `load_keyring`, `decrypt_file` and
  `rotate_file` assertions (`:3754-3790`). Legacy envelope decrypt/rotate and direct
  `verify_asset_manifest` manifest/signature-path coverage remain outside this test (residual).
- **Wording/docs:** "full" parent-junction phrasing was changed to "extended" where it described the
  committed matrix (`CHANGELOG.md:32-35`, `STATUS.md:113`, `docs/nexus-build-log.md:330`,
  `docs/NEXUS-LOG.md:50`, `docs/security-review-round34.md:342-343`,
  `docs/security-review-round35.md:363-365`);
  `docs/security-review-round36.md:294-301` records the cycle-39 additions;
  `docs/security-review-round37.md:328-352` post-review remediation matches the committed changes
  (R37-1..R37-3 and duplicate alias fix). `docs/cli-reference.md:249-253` now documents normalized
  duplicate paths and count/total/overflow consistency, with the R38-1 classification caveat.
- **Verdict on R37-3:** remediated in substance; residual test-breadth items are noted below.

## Normalized manifest path duplicate detection verification

- `manifest_semantic_issues` (`crates/nrea-integrity/src/manifest.rs:61-74`) normalizes each
  `rec.path` with `normalize_rel` (`crates/nrea-core/src/fsutil.rs:168-176`, Normal components joined
  with `/`) and reports sorted unique normalized duplicate paths as `manifest lists duplicate file
  path(s): ...`.
- `verify_directory` adds every semantic issue as `manifest_invalid` (`:397-403`), sets
  `manifest_ok = false` and skips signature verification (`:468-469`); `create_statement` rejects the
  same issues before signing (`provenance.rs:175-178`).
- Integration test `crates/nrea-cli/tests/provenance.rs:635-664` adds `./{first_path}` alias and
  asserts `verify` exit `1` with `duplicate file path`, `attest` exit `2` with `duplicate file path`,
  and no provenance file. Release-binary probes with consistent `file_count`/`total_bytes` confirmed
  both `./app.txt` and `nested//data.bin` aliases are rejected as duplicate by `verify` (exit `1`,
  `manifest_invalid`) and `attest` (exit `2`, no provenance).
- Exact duplicates still normalize to the same key and are rejected; no false duplicate was found
  for valid walked paths. Single non-canonical alias paths remain a residual (R38-2).
- **Verdict:** duplicate alias residual from rounds 36/37 is fixed; no signature or verification
  bypass found.

## SDK parity, script precedence and default verify-all verification

- All four SDK verifiers now validate `file_count`/`total_bytes` and reject mismatches/overflow as
  `manifest_invalid` (lines cited in R37-1 above); duplicate alias paths are rejected by SDK
  `isSafeManifestPath` rules as unsafe paths (so SDKs and Rust agree on rejecting alias entries,
  though SDKs do not use `normalize_rel`). Runtime probes: JS 18 pass/1 skip, Python 17 pass, Java
  20 pass; committed logs show .NET demo 6 pass and .NET self-test 22 pass/1 skip; summary JSON
  records `overall: PASS` and cross-check 3/3.
- `scripts/verifier-sdk-tests.ps1:338-346` now wraps pipeline results in `@(...)` and parenthesizes
  comparisons: `$crossPass = @(...).Count -eq 0`, `$requiredFail = @(... Count -gt 0)`,
  `$dotnetFail = @(... Count -gt 0)`, `$overallOk = (-not $requiredFail) -and (-not $dotnetFail) -and
  $crossPass`. An in-memory PowerShell probe with a required PASS suite, an optional .NET FAIL suite
  and a failing cross-check produced `requiredFail=False`, `dotnetFail=True`, `crossPass=False`,
  `overallOk=False`; the old unparenthesized expression produced `dotnetFail=False` for the same
  optional .NET failure, confirming the fix addresses a real summary-gating bug.
- `scripts/verify-all.ps1:419` and `scripts/verify-all.sh:272` include the JS verifier test in the
  default Node suite. Static step count at `53fbf18` is 44 (4 cargo + 3 mandatory hygiene + 8 Python
  + 23 Node tests + 2 wasm variants + 1 Godot + 1 native-audit + 1 native-exports + 1 opt-in e2e
  skip), matching docs/evidence claims; all 31 referenced Python/Node test paths exist at `53fbf18`.

## Docs/evidence accuracy and hygiene

- `docs/index.md:140` links round 37; `docs/testing.md:297` names round 37 latest and step range
  `8-43` matches the 44-step layout; `docs/roadmap.md:63` says thirty-seven internal security review
  rounds, matching 37 committed security-review documents at `53fbf18` (`docs/security-review.md`
  plus rounds 2-37); `CHANGELOG.md:9-25`, `STATUS.md:115-119`, `TASKS.md:99-100`,
  `docs/nexus-build-log.md:314-323`, `docs/release-candidate.md:70-72`, `docs/NEXUS-LOG.md:51` and
  `autopilot/journal/core.md:515-529` describe cycle 39 accurately apart from R38-1 wording.
- `python scripts/check-docs-links.py` at snapshot (working tree clean before the cycle-40 edits) ->
  `files=113 local_links=439 anchors=23 broken=0`, matching `TASKS.md:38,58` and `docs/NEXUS-LOG.md:51`;
  `python scripts/validate-schemas.py` -> `checked=112 failed=0`; `python tools/secret_scan.py --all`
  -> `secret scan ok (--all)`; `git diff --check 74a53e7 53fbf18` exit `0`; `git diff --shortstat
  74a53e7 53fbf18` -> `46 files changed, 947 insertions(+), 160 deletions(-)`.
- Added-line hygiene over all 947 added lines: 0 personal/user-home paths, 0 email addresses,
  0 long hex/key patterns and 0 key-like patterns. No secrets were staged or committed by this
  reviewer.
- Evidence counts: `docs/evidence/sessions.json` has 140 rows, all models
  `nexus-fireworks/auto`, sums 39,582,584 input / 9,255,844 output, matching `SESSIONS.md:3-7`,
  `docs/SUBMISSION.md`, `docs/SUBMISSION-CHECKLIST.md`, `docs/leaderboard.md:255` and
  `autopilot/journal/core.md:527-528` (generated 2026-12-17 05:37 UTC). `docs/evidence/COMMITS.md:3`
  states 140 of 145 commits with a `Coding-Agent:` trailer at the generation point: verified
  `c31373f` has 145 commits / 140 trailers; snapshot `53fbf18` has 147 commits / 142 trailers
  (consistent +2/+2 for `16d9598` and the merge). 37 security-review documents at `53fbf18`.
- Committed SDK logs match `docs/sdk-verifiers.md:269-276`: JS `# tests 19 / # pass 18 / # fail 0 /
  # skipped 1`, .NET demo 6 `PASS:`, .NET self-test `SUMMARY: 22 passed, 0 failed, 1 skipped`, Java
  `SUMMARY: 20 passed, 0 failed`, Python `Ran 17 tests ... OK`, cross-check 3/3.

## Area assessment and verified-good controls

- **Shared manifest validator and fail-closed verify/attest (verified good):** schema/algorithm,
  `file_count`, checked `total_bytes`, and normalized duplicate checks are centralized in
  `manifest_semantic_issues` (`manifest.rs:25-76`) and used by both `verify_directory` (`:397-403`)
  and `create_statement` (`provenance.rs:175-178`); `attest` validates before signing/writing
  (`main.rs:852-854`). Release-binary probes confirmed valid control `protect`/`verify` exit `0`,
  count/total/overflow/alias failures reject with no provenance file.
- **Checked arithmetic and canonicalization (verified good):** all manifest/asset total sums in the
  reviewed paths use checked `u64` arithmetic; overflow is surfaced as `manifest_invalid`/error rather
  than wrapping or panicking; canonicalization errors propagate to callers and `verify` skips
  canonicalization/signature verification when the manifest is semantically invalid.
- **SDK parity (verified good with R38-1 wording caveat):** JS/.NET/Java/Python reject mismatched
  counts/totals and overflow within their documented integer bounds; reformat/reorder tests use
  consistent counts; tests and measured evidence refreshed; default `verify-all` now exercises the JS
  verifier test (44 steps: 43 pass, 1 opt-in e2e skip claimed; static count and referenced paths
  verified, full harness not re-run).
- **Round-37 remediation (verified good):** R37-1 (SDK parity/docs/evidence/tests), R37-2 (checked
  totals), R37-3 (total_bytes/overflow/no-provenance tests, duplicate asset path `valid`/counts,
  parent-junction root/stream/keyring coverage, wording) are implemented as described in
  `docs/security-review-round37.md:328-352`; only R38-1 wording precision and residual test-breadth
  gaps remain.
- **Asset strict JSON, duplicate paths and link checks (unchanged, verified good):** asset
  manifest/signature/envelope/stream loaders continue to use `parse_unique_json_bytes` (invalid
  UTF-8/duplicate keys rejected); duplicate asset paths are `[manifest_invalid]` at
  `crates/nrea-assets/src/lib.rs:675-680` and make `valid` false (`:789`); ancestor link checks use
  `reject_link_components`/`walk` root rejection and cycle-39 tests cover manifest/signature/keyring
  helpers, `verify_asset_manifest` root rejection, stream/keyring decrypt and rotate.

## Residual risks

- **R38-2 follow-up:** single alias manifest paths (interior `./`, `//`, trailing slash, and
  Windows backslash) still pass `attest` while `verify` and SDKs reject them; pre-existing
  `validate_rel` behavior, no verification bypass.
- **R38-1 follow-up:** align CLI reference/SDK docs/round-37 wording with actual `verify` issue
  classification for unsafe paths and `attest` pre-sign error format.
- **Test-breadth residuals:** provenance alias test covers `./` only (probe covers `//` with
  consistent counts); asset parent-junction test silently skips if junction creation fails
  (`crates/nrea-assets/src/lib.rs:3743`), exercises manifest/signature paths through
  `read_regular_bounded` rather than directly through `verify_asset_manifest`, and does not cover
  legacy envelope decrypt/rotate; envelope invalid-UTF-8 test exercises `decrypt_bytes` only;
  .NET demo/self-test was not re-executed by this reviewer (committed logs inspected).
- **Check-then-open timing (pre-existing):** `reject_link_components` and pre-open metadata checks
  precede opens; opened-handle metadata checks cannot detect a link swapped between check and open.
  Exploiting this needs a local attacker racing a writable path; impact bounded by manifest/signature
  verification and trusted-input nature.
- **Opt-in provenance gating (documented):** without `--provenance`, an invalid provenance envelope
  is reported but does not by itself fail `verify` (`docs/cli-reference.md:247-249`).
- **Platform path note:** `reject_link_components` rejects symlinked ancestor components by design;
  hosts where system temp paths contain symlinks reject those aliases fail-closed (not probed on
  macOS). `validate_rel` behavior for Windows backslash aliases differs from Unix (R38-2).
- **Pre-existing residuals from earlier rounds:** residual lists in `docs/security-review-round27.md`
  through `docs/security-review-round37.md` remain applicable and were not re-audited in depth here.
- **Verification limitations:** cargo fmt/clippy/test/build, full `verify-all`, full
  `scripts/verifier-sdk-tests.ps1` matrix (writes evidence under `benchmarks/raw/sdk-verifiers/`),
  .NET demo/self-test execution, Unity/MSVC e2e, Docker/GitHub Actions/live release verification,
  live gitleaks execution and paid LLM harnesses were not run per instruction. The existing release
  binary was not rebuilt by this reviewer; its probes matched cycle-39 behavior but do not replace
  cargo test/clippy. The default `verify-all` "44 steps: 43 pass, 1 skip" claim was verified
  statically (step count, test paths, JS test registration) but not re-run. Uncommitted cycle-40
  working-tree changes were not reviewed.

## Checks and test results

Environment: Windows host, Python 3.12.10, Node v24.14.1, OpenJDK/javac 21.0.10, existing release
binary `target/release/nrea.exe` version `0.8.0` (observed mtime 2026-12-17 07:32 local, not rebuilt
by this reviewer; probes confirmed cycle-39 behavior). Temp probes were directed to temporary
directories under the approved temp location and removed after review (0 leftovers). No cargo
commands were run, no temp repository copy was made, no full `verify-all` was run, no web
tools/paid calls were used, and no commit/push occurred.

- Committed-blob inspection (`git show`/`git grep`/in-memory Python) of `53fbf18`:
  `crates/nrea-integrity/src/manifest.rs`, `crates/nrea-integrity/src/provenance.rs`,
  `crates/nrea-core/src/fsutil.rs`, `crates/nrea-assets/src/lib.rs`,
  `crates/nrea-cli/src/main.rs`, `crates/nrea-cli/tests/provenance.rs`,
  `docs/cli-reference.md`, `docs/sdk-verifiers.md`, `docs/security-review-round34.md`,
  `docs/security-review-round35.md`, `docs/security-review-round36.md`,
  `docs/security-review-round37.md`, `docs/index.md`, `docs/testing.md`, `docs/roadmap.md`,
  `docs/nexus-build-log.md`, `docs/release-candidate.md`, `docs/NEXUS-LOG.md`,
  `docs/evidence/*`, `docs/SUBMISSION.md`, `docs/SUBMISSION-CHECKLIST.md`, `docs/leaderboard.md`,
  `CHANGELOG.md`, `STATUS.md`, `TASKS.md`, `autopilot/journal/core.md`,
  `integrations/javascript/verify-manifest.mjs`,
  `integrations/javascript/verify-manifest.test.mjs`, `integrations/dotnet/NreaVerifier.cs`,
  `integrations/dotnet/NreaVerifierDemo/test-demo.ps1`,
  `integrations/dotnet/NreaVerifierSelfTest/Program.cs`, `integrations/java/NreaManifestVerifier.java`,
  `integrations/java/NreaVerifierSelfTest.java`, `integrations/python-verifier/verify_manifest.py`,
  `integrations/python-verifier/test_verify_manifest.py`, `scripts/verify-all.ps1`,
  `scripts/verify-all.sh`, `scripts/verifier-sdk-tests.ps1`, `benchmarks/raw/sdk-verifiers/*`.
- Release-binary probes (all temp dirs/keys removed; no key material, secrets or personal paths
  included in this document):
  - Control: `keygen` exit `0`, `protect --sign-key` exit `0`, `verify --public-key
    --require-signature` exit `0`.
  - Alias duplicate with consistent `file_count`/`total_bytes`: `./app.txt` and `nested//data.bin`
    -> `verify` exit `1` with duplicate + `manifest_invalid`; `attest` exit `2` with duplicate and
    no provenance file.
  - Overflow (`u64::MAX` + `1`, `file_count: 2`, `total_bytes: 0`): `verify` exit `1` with
    `manifest_invalid`/`overflow`; `attest` exit `2` with `overflow` and no provenance file.
  - Count mismatch (`file_count: 999`): `verify` exit `1`, `attest` exit `2`, no provenance;
    `attest` stderr plain `nrea: error: manifest file_count 999 does not match files length 2`.
  - Total mismatch (`total_bytes: 999`): `verify` exit `1`, `attest` exit `2`, no provenance.
  - Unsafe path (`../escape.txt`, counts/total consistent): `verify` exit `1` with
    `missing`/`unexpected`, no `manifest_invalid`; `attest` exit `2`, no provenance (R38-1).
  - Single alias paths (`nested/./data.bin`, `nested//data.bin`, `nested/data.bin/`,
    `nested\data.bin`): `verify` exit `1` (no `manifest_invalid`), `attest` exit `0` with
    `nrea-provenance.json` written (R38-2).
- SDK test probes (temp env/dirs removed):
  - `node --test --test-reporter=tap integrations/javascript/verify-manifest.test.mjs` with
    `NREA_BIN` set to the existing release binary -> 19 tests, 18 passed, 0 failed, 1 skipped, exit `0`.
  - `python -m unittest -v integrations/python-verifier/test_verify_manifest.py` with `NREA_BIN`
    and temp env -> `Ran 17 tests ... OK`, exit `0`.
  - `javac -Xlint:all` to temp classes + `NreaVerifierSelfTest` with existing release binary and
    temp `java.io.tmpdir` -> `SUMMARY: 20 passed, 0 failed`, exit `0`.
  - PowerShell in-memory precedence probe -> new summary logic yields `dotnetFail=True` and
    `overallOk=False` for an optional .NET failure; old unparenthesized expression yielded
    `dotnetFail=False` (confirms `scripts/verifier-sdk-tests.ps1` fix).
- Snapshot checks: `python scripts/check-docs-links.py` -> `files=113 local_links=439 anchors=23
  broken=0`, exit `0`; `python scripts/validate-schemas.py` -> `checked=112 failed=0`, exit `0`;
  `python tools/secret_scan.py --all` -> `secret scan ok (--all)`, exit `0`; `git diff --check
  74a53e7 53fbf18` exit `0`; `git diff --shortstat 74a53e7 53fbf18` -> `46 files changed, 947
  insertions(+), 160 deletions(-)`; 37 committed security-review documents; added-line hygiene over
  947 lines -> 0 personal paths/emails/long hex/key-like patterns; all 31 Python/Node paths
  referenced by `verify-all.ps1` exist at `53fbf18`.
- Evidence checks: `sessions.json` 140 rows, models `{'nexus-fireworks/auto'}`, sums 39,582,584 in /
  9,255,844 out, matching `SESSIONS.md:3-7`; `COMMITS.md:3` 140/145 trailer count at `c31373f`
  (verified 145 commits / 140 trailers); `53fbf18` has 147 commits / 142 trailers (consistent +2/+2).
- Not run: `cargo fmt/clippy/test/build` (instruction: no cargo against shared target); full
  `scripts/verify-all.ps1` / `scripts/verify-all.sh`; full dotnet demo/self-test (would write build
  artifacts in repo; committed logs inspected); full `scripts/verifier-sdk-tests.ps1` (writes
  evidence under `benchmarks/raw/sdk-verifiers/`); full Unity/MSVC e2e scripts; Docker/GitHub
  Actions/live release verification (no web tools); gitleaks live execution (not installed on this
  host); paid LLM harness; uncommitted cycle-40 working-tree changes.

## Overall verdict

At merged snapshot `53fbf18`, **R37-1, R37-2 and R37-3 are remediated** in substance: all four SDK
verifiers reject mismatched `file_count`/`total_bytes` and overflow within their documented bounds,
their tests/demo/self-test and measured evidence are refreshed, the JS verifier test is in the
default `verify-all` Node suite (44-step layout verified statically), the PowerShell summary
precedence bug is fixed, manifest/asset totals use checked `u64` arithmetic with fail-closed
overflow handling, and the R37-3 test/documentation precision items are addressed. Normalized-path
duplicate detection rejects `./` and `//` alias duplicates in both `verify` and `attest` (probed
with consistent counts), and the shared validator remains correctly reused by both paths.
**No High or Medium new security defect was identified.** Two Low findings are reported: **R38-1**
(documentation overstates `manifest_invalid` classification for unsafe paths in `verify` and for
`attest` pre-sign errors; no runtime impact) and **R38-2** (remaining single-alias manifest path gap:
`attest` accepts interior `./`, `//`, trailing slash and Windows backslash aliases that `verify` and
SDKs reject; pre-existing, no verification bypass). Docs index/testing/roadmap/changelog/build-log/
release-candidate/NEXUS-LOG wording and evidence counts (140 sessions, 39,582,584 in / 9,255,844 out;
COMMITS 140/145 at `c31373f`; 37 review documents), link check (`113 files / 439 links / 23 anchors /
0 broken`), schema (`112/0`), secret scan and changed-file hygiene are accurate/clean at `53fbf18`,
apart from the R38-1 wording. No commit, push, merge or source edit was performed by this reviewer;
the only file written is `docs/security-review-round38.md`.

## Post-review remediation (cycle 40 development branch)

- **R38-2 fixed:** `manifest_semantic_issues` now calls `validate_rel` and requires each manifest
  path to equal `normalize_rel(Path::new(path))`, so single non-canonical aliases (`a/./b`,
  `a//b`, trailing slash, Windows backslash) are rejected by both `verify` (`manifest_invalid`) and
  `attest` (exit `2`, pre-sign error, no provenance file). Integration tests cover single `./`,
  `//`, trailing-slash, backslash aliases and an unsafe `../` path; duplicate-alias tests remain.
- **R38-1 fixed:** CLI reference, `docs/sdk-verifiers.md` and the round-37 remediation wording now
  state that `verify` reports violations as `manifest_invalid` issues while `attest` exits with an
  error message before signing (no `manifest_invalid` issue kind on `attest`).
- **Test-precision residuals closed:** BOM+malformed source-map integration test asserts `medium`
  severity and malformed/truncated evidence; gitleaks duplicate-key tests assert the strict JSON
  error detail (parser now preserves parse error detail in its error message); PCK map unit test
  asserts each map finding is `medium` with debug-symbol/source-map evidence.
