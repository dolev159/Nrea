# Security review round 8 — cycle-8 merged code and round-7 remediation verification

Date: 2026-12-16 (UTC)
Reviewer: independent read-only subagent review of merged main commit `8e6d882` (branch
`feat/protection-cycle9`; no commit/push/merge performed)
State reviewed: commit `8e6d882863cd352f756643297f329a3a9db37d92` (`merge: protection R&D cycle 8
(Electron fuses, Android DEX, Unreal IoStore, asset key rotation, native exports, AI statistics)`),
which merges feature commit `857e89a` and docs/evidence commit `5ea67f6` on top of the v0.4.0
version-bump commit `856ecdd`, plus release commit
`da58ca31c3eaadc23b9240d191d1815d1befd59f` (`chore: release v0.5.0`, parent of `8e6d882`'s
descendant; tree identical except version/docs/script-default bumps). All findings and line
numbers below were checked against clean `git archive 8e6d882` snapshots (default and
`-c core.autocrlf=false` LF) extracted to the approved temp directory; both snapshots, the copied
test-only `@electron/asar` module, probe fixtures and reproduction files were removed after the
review.
Status: review only; no source edits, no commit, no push. The only file written by the reviewer is
this document.

Snapshot note (line endings): the local Windows Git config has `core.autocrlf=true`; `.gitattributes`
only forces LF for `fixtures/web-demo/release/**`. The default `git archive 8e6d882` extraction
converts the synthetic text fixture `fixtures/unreal-demo/release/Game/Content/Paks/Game-Windows.ucas`
from 116 committed LF bytes to 120 CRLF bytes, which breaks its deterministic fixture assertions on
Windows (part of R8-2). Authoritative Node/Rust checks below were run on the LF snapshot unless
noted; committed-snapshot line numbers are identical in both extractions.

Concurrent working-tree changes observed during the review (out of scope, not reviewed): at the
start, modified `crates/nrea-plan/src/lib.rs`, `crates/nrea-plan/src/platform.rs`,
`scripts/regression-benchmarks.ps1`; new `integrations/java/`, `integrations/python-verifier/`,
`integrations/unity/scan-unityfs.mjs`, `scripts/java-reconstruct-prep.py`,
`scripts/test_java_reconstruct_prep.py`, `benchmarks/raw/java-reconstruction/`,
`benchmarks/tasks/java-demo-reconstruction.json`, `fixtures/unity-demo/assetbundles/`. Later in the
review additional concurrent edits appeared in `docs/SUBMISSION-CHECKLIST.md`,
`docs/release-candidate.md`, `docs/release-verification.md`, `docs/support-matrix.md`, planner /
regression / plan-demo evidence, fixtures and new SDK/Unity/Java files; all findings below are
against the committed `8e6d882`/`da58ca3` snapshots only. The working tree was not clean when the
review started; all authoritative gates and reproductions were run on the clean `8e6d882` snapshots.
The shared existing cargo target directory (`D:\Nrea\target`) was used as instructed (no new target
directory was created); one first `cargo test` run hit a concurrent overwrite of
`target\debug\nrea.exe` and is noted under checks.

Live repository/release state observed during the review (read-only `gh` API / `git ls-remote`;
state moved during the review):
- Initial check (~18:34Z): `gh release view v0.5.0` returned `release not found` and
  `git ls-remote --tags origin v0.5.0` returned no tag.
- Later check (after 18:38Z): annotated tag `v0.5.0` = `b18ae5324f27262f20f6fab139a59d6990f9b1d8`
  points to commit `da58ca31c3eaadc23b9240d191d1815d1befd59f`; GitHub release `v0.5.0` exists,
  not draft/prerelease, published `2026-12-16T18:36:12Z`, six assets uploaded 18:38:05–18:38:06Z;
  release workflow run `49873825180` (and `ci` `49873824961`, `secret-scan` `49873824898`,
  `dogfood` `49873825069`) completed success on `da58ca3`; `ci` `49873330439`, `secret-scan`
  `49873330485`, `dogfood` `49873330510` completed success on `8e6d882`.
- Actual live v0.5.0 asset sizes/API digests observed:
  `nrea-windows-x86_64.exe` 5,805,568 `f9f31cbc...b75911`; `nrea-linux-x86_64` 7,400,000
  `77a8fc5b...8fed68`; `nrea-macos-x86_64` 5,954,496 `ed0c946b...7c5c14` (plus `.sha256` files).
  These differ from the hashes/sizes/run recorded in `docs/release-verification.md` at `da58ca3`
  (see R8-6).

## Scope

1. Verify round-7 findings R7-1–R7-8 and residuals in `docs/security-review-round7.md` against
   `8e6d882`.
2. Review cycle-8 merged code:
   - Electron fuse scanner `integrations/electron/scan-fuses.mjs` + tests/fixtures.
   - Android DEX parser `integrations/android/scan-dex.mjs` + `scan-apk.mjs` integration.
   - Unreal IoStore parser `integrations/unreal/scan-iostore.mjs` + `scan-unreal.mjs` integration.
   - Asset Vault key IDs/keyring/rotation `crates/nrea-assets/src/lib.rs` + CLI assets commands.
   - Native export auditing PE export directory / ELF `.dynsym` in `crates/nrea-scan/src/native.rs`
     + `scan.rs` + integration tests.
   - AI statistics `scripts/summarize-ai-runs.py` + tests.
   - Docs/support matrix/release verification/SUBMISSION-CHECKLIST claims for v0.5.0.
3. Run read-only quality gates on clean snapshot and write this review.

## Methodology

- Static reading of the cycle-8 diff (`856ecdd..8e6d882`) and all in-scope files, plus targeted
  searches for execution/network/write patterns, path/secret leakage and panics.
- Manual reproductions in temporary directories under the approved temp location: mocked-`gh`
  `verify-release.ps1` tampered-checksum and API-digest-mismatch tests; crafted ELF debug-size
  overflow probe; Android/iOS/Web hostile timing probes; AI harness malformed-response probes;
  crafted DEX field/string amplification probes; crafted ELF `.dynsym`/`.dynstr` amplification
  probe; summarizer numeric/edge/malformed probes; live release metadata/tag/workflow checks.
- Read-only gates on clean `8e6d882` LF snapshot: Rust fmt/clippy/test reusing existing
  `D:\Nrea\target`, Node adapter/fixture suites, Python suites, schema validation, secret scan,
  shell/PowerShell syntax checks, README local-link check, raw-evidence cross-checks.
- No commit, push, merge or repository modification was performed by this reviewer.

## Round 7 findings verification

| # | Round 7 finding | Status at `8e6d882` | Evidence / notes |
|---|---|---|---|
| R7-1 | Medium: release verifier executes downloaded binaries before/regardless of checksum verification | **Fixed (core gate); new residual R8-1** | `scripts/verify-release.ps1:277,296-299` tracks per-binary SHA-256+size verification and refuses smoke execution unless that binary verified; `scripts/verify-release.sh:219-220,253-256` tracks `VERIFIED_BINARIES` and refuses Linux smoke unless verified. Mocked-`gh` probe on the LF snapshot with a deliberately wrong Windows `.sha256`: exit 1, `Windows smoke checks refused ... binary was not executed`, no `smoke` directory created. Residual: API digest mismatch does not clear `$verifiedBinaries` and still executes smoke (R8-1). Bash gate verified by inspection only (no clean live bash run). |
| R7-2 | Low: unchecked ELF/PE debug-section byte addition (debug panic / release wrap) | **Fixed** | `crates/nrea-scan/src/native.rs:1118,1723,2262,2394-2422` use `saturating_add`. Crafted 352-byte ELF64 with two `.debug_*` sections declaring size `0x8000000000000000`: release `nrea scan` exited 1 (policy gate) with evidence `18446744073709551615 bytes total`, no panic/overflow. |
| R7-3 | Low: quadratic Android manifest / iOS plist regexes | **Fixed** | `integrations/android/scan-apk.mjs:913-991` uses linear `indexOf`/char scans; `integrations/ios/scan-ipa.mjs:704-739` uses `stripXmlPrologLinear`. Measured direct parser calls on LF snapshot: Android `parsePlainManifest` 64/256/2048 KiB `<manifest>` + repeated `<activity ` = 0.7/1.7/6.3 ms; iOS `parseXmlPlist` 64/256/2048 KiB repeated `<!--` = 1.4/0.8/8.6 ms. Existing adapter/fixture tests pass (20+6, 20+6). |
| R7-4 | Low: quadratic Web HTML/JS regexes | **Fixed** | `integrations/web/scan-web.mjs:297-335,451-510` use linear index/state loops. Measured: `analyzeHtml` 64/512 KiB repeated `<script>` = 0.6/1.7 ms; `scanRelease` on 512 KiB JS with unclosed `/*` comments = 36.3 ms (including file I/O). Web tests 15 + fixture 12/12 pass; `.gitattributes:1` enforces LF for web fixture. |
| R7-5 | Low: malformed provider JSON shape causes uncaught exceptions in AI harness | **Partially fixed (R8-5)** | `scripts/run-ai-benchmark.py:544-569` now validates OpenAI-compatible response object/choices/message/usage and raises clear `ValueError`s instead of `TypeError`; usage null/message null handled. However `main()` catch tuple `:684-691` still omits `ValueError`, `TypeError`, `AttributeError`, and `call_anthropic` (`:587-589`) / `call_google` (`:609-613`) still index unvalidated shapes. Probe: local malformed response `{"choices":"bad","usage":{}}` raised uncaught `ValueError` out of `main()`, aborting before output JSON was written; Anthropic `content:null` -> `TypeError`, `content:[null]` -> `AttributeError`; Google `candidates:[null]` -> `TypeError`, `content:null`/`usageMetadata:null` -> `AttributeError`. See R8-5. |
| R7-6 | Low: stale/contradictory release-state and support-matrix docs | **Fixed at `8e6d882` for v0.4.0; new cycle-8 docs issues R8-6** | At `8e6d882`: `CHANGELOG.md:6` marks `[0.5.0] — unreleased (cycle 8 development branch)`, `README.md:51` states latest release v0.4.0, `docs/release-verification.md` default/verified v0.4.0 with matching v0.4.0 hashes, support matrix lists Mach-O/planner/architecture/regression and cycle-7 counts. However `docs/release-candidate.md:5,15-18,75,137,149`, `docs/SUBMISSION-CHECKLIST.md` (session count/security rounds/release list), `docs/launch-drafts.md:5-6` and `docs/support-matrix.md:18,38,48` still contain stale values; at `da58ca3` `docs/release-verification.md:73-93` labels v0.4.0 hashes/run/smoke as v0.5.0. See R8-6. |
| R7-7 | Low: `verify-all` omitted fixture self-tests/e2e scripts | **Partially fixed (R8-7)** | `scripts/verify-all.ps1:386-403` now includes iOS/web/architecture/electron/unreal/android/python tests, and `:444-457` e2e list now includes `architecture-e2e.ps1`, `native-audit-e2e.ps1`, `macho-audit-e2e.ps1`, `native-exports-e2e.ps1`; bash mirrors these. Still omitted: `fixtures/native-audit-demo/self-test.ps1` / `.sh` (and default-harness native-exports fixture self-test); `docs/testing.md:84-118` still lists the old subset. See R8-7. |
| R7-8 | Low: BOM-skipped evidence summaries | **Fixed (schema script residual)** | No UTF-8 BOM found in any `benchmarks/**/*.json` on the LF snapshot; `python scripts/validate-schemas.py` reports `checked=102 failed=0` with no `SKIP` lines. Residual: `scripts/validate-schemas.py:17` still reads with `encoding="utf-8"` rather than `utf-8-sig`, so a future BOM JSON would still be skipped with only a `SKIP` message. |

### Earlier residuals

- **R4-9 (unchanged, documented residual):** historical tracked evidence still contains local repo
  path `D:\Nrea` (no usernames/secrets) in old dotnet-demo LLM evidence/dashboards and
  `autopilot/MISSION.md`; independent scan of the 122 cycle-8 changed files found 0 hits for
  `D:\Nrea`, `C:\Users`, or the local user-profile name in new cycle-8 files, and `python tools/secret_scan.py --all`
  passes on the clean snapshot.
- **Round 3 residuals N2/N3/N7/N11 and round-5 residuals:** unchanged (Unix private archive
  permissions, cleanup edge cases, dry-run wording, external adapter probes, descendant process
  cleanup, `strip_root_prefix` edge cases, canonical parsed-manifest verification/local lstat/open
  TOCTOU windows, `--require-signature` trust `null`, legacy whole-file encryption memory cap,
  server-isolation limiter eviction, direct `scan_jar_file` symlink callers, third-party tool
  behavior).
- **Round-7 residuals unchanged:** exported `readZipDirectory` helpers lack the cumulative
  inspected-byte budget that `scanArchive` enforces; iOS `parseBinaryPlist` throws `RangeError` on
  extreme finite dates (handled fail-closed by `scanArchive`); Node/Python stat-then-read local
  TOCTOU; release workflow actions are tag-pinned rather than commit-SHA pinned; paid-LLM approval
  provenance cannot be independently verified from the repository.

## New findings

| # | Severity | File:line | Issue | Impact / evidence | Fix |
|---|---|---|---|---|---|
| R8-1 | **Low** (supply-chain verification residual of R7-1) | `scripts/verify-release.ps1:265-277,296-299` | PowerShell verifier still executes the downloaded Windows binary when the GitHub API asset `digest` mismatches. A digest mismatch appends to `$failures` but does not change `$shaStatus` or `$verifiedBinaries`, and the smoke gate checks only `$verifiedBinaries["nrea-windows-x86_64.exe"]`. | Mocked-`gh` probe with matching `.sha256`/size but deliberately wrong API digest: script printed `FAILED checks: GitHub API digest mismatch ...` and exited 1, yet ran all three smoke checks (`--version`, `doctor --json`, `scan`) and created `work\smoke` with `PASS` results. Scenario: a mirror/CDN/local tampering that replaces both binary and `.sha256` consistently is detected only by the API digest, yet the binary is still executed. Also, a failure on another asset does not stop Windows smoke (less important because the Windows binary itself verified). | Treat API digest mismatch as failure of that binary (set verified false) and/or gate all smoke execution on zero failures so far; add a negative test with mismatched metadata digest. |
| R8-2 | **Low** (QA / fixture reproducibility) | `.gitignore:9`; `.gitattributes:1`; `fixtures/unreal-demo/test-fixture.mjs:134,182`; `integrations/unreal/scan-unreal.test.mjs:454,964`; missing `fixtures/unreal-demo/release/Game/Intermediate/Build/Win64/Game.pch` | The committed Unreal fixture is incomplete on a clean checkout: `Game.pch` is not in the git tree (the local file exists only because `.gitignore`'s `build/` rule ignores `Intermediate/Build/` on case-insensitive Windows), and `Game-Windows.ucas` is unmarked text that Windows checkouts/archives convert LF->CRLF (116 -> 120 bytes). | Clean LF snapshot: `node --test integrations/unreal/scan-unreal.test.mjs` = 17 pass / 2 fail (expected 20 findings / 11 loose files / `NREA-PAK-004` Game.pch; actual 18 findings / 10 loose files); `fixtures/unreal-demo/test-fixture.mjs` = 6 pass / 1 fail (`high 7` vs `9`, `total 18` vs `20`). Copying only the ignored local `Game.pch` into the temp snapshot makes both suites pass 19/19 and 7/7. Default Windows CRLF snapshot additionally fails `partition_size 120 !== 116` in the single-`.utoc` test and `.ucas` stale-hash fixture check. Committed raw evidence/docs (`docs/unreal-auditing.md:261`, `benchmarks/raw/unreal-demo/summary.json`) claim 20 findings, which a clean clone cannot reproduce; `verify-all` would fail on clean checkout. | Force-add the synthetic `Game.pch` fixture (`git add -f`) or add a `.gitignore` exception/rename the directory; mark `fixtures/unreal-demo/release/**/Game-Windows.ucas` (and similar synthetic text-binary fixtures) `-text` or `binary` in `.gitattributes`; re-run fixture tests from a clean clone on Windows and Linux. |
| R8-3 | **Low** (CPU amplification / local DoS) | `crates/nrea-scan/src/native.rs:1434-1473` (name scan at `:1460-1464`; caps `:1339-1348,1408-1418`) | ELF `.dynsym` name extraction scans from `st_name` to the next NUL across the whole read string table for every defined exported symbol, with no per-name bound and no memoization. Up to 20,000 symbols and a 4 MiB `.dynstr` are accepted. | Crafted ELF64 with 2,000 symbols / 4 MiB no-NUL `.dynstr` (4.24 MB file): release `nrea scan` took 4.3 s; 20,000 symbols / 4 MiB (4.67 MB file): 37.8 s (measured wall clock, exit 0, `NREA-NATIVE-007` Low). With max symbols/dynstr this is 80 GB of byte scanning from one <5 MB file; multiple `.so` files in a release directory multiply it (no native-file count cap). Pre-existing ELF section-name loop (`native.rs:1674-1675`) has the same unbounded-NUL pattern. | Bound each symbol-name scan to `MAX_EXPORT_NAME_READ_BYTES` (e.g., 256) or precompute/cache NUL-terminated name boundaries/dedupe `st_name` offsets; consider the same bound for section names; add an adversarial no-NUL `.dynstr` test. |
| R8-4 | **Low** (CPU amplification / local DoS) | `integrations/android/scan-dex.mjs:23-32,345-431,447-495` | DEX class-data parsing has only a per-class `fieldTotal` cap and no cumulative field work cap or deduplication of `classDataOff`/`classIdx`; `class_defs` may repeat the same `classDataOff`. Separately, oversized strings skip the total-string-byte budget (`:452-457`), and duplicate `string_ids` offsets are re-scanned. | Crafted valid DEX (Adler-32 + SHA-1 valid) with 100/400/2,000 `class_defs` all pointing to one 50,000-field `class_data_item` (103–164 KB files) parsed in 61.7 / 114.4 / 632.6 ms with `complete:true`; extrapolating max caps (100,000 classes x 50,000 fields) is ~32 s, and 500,000 fields/class (maxDexMethods allowed for `fieldTotal`) is ~5.3 min. Second probe: 805 KB DEX with 200,000 `string_ids` pointing at one 5,000-byte no-NUL string parsed in 649 ms (200,000 oversized strings, `total_string_bytes_scanned=0`); 32 such DEX files per APK (maxDexFiles 32, within 64 MiB total inspected) is ~20 s. | Add a cumulative field/member work cap (fail closed or mark incomplete), memoize/reject duplicate `classDataOff`/string offsets, and charge oversized string scan bytes to `maxDexTotalStringBytes` (or cap total scanned string window bytes); add hostile duplicate-offset tests. |
| R8-5 | **Low** (round-7 R7-5 incomplete) | `scripts/run-ai-benchmark.py:544-569,587-589,609-613,684-691,798-800` | Malformed provider JSON shape still aborts the entire paid benchmark run: OpenAI-compatible validation raises `ValueError`, but `main()` catches only `URLError, KeyError, IndexError, TimeoutError, OSError, JSONDecodeError`; Anthropic/Google callers still perform unguarded `.get`/indexing. Output JSON is written only after all tasks (`:798-800`), so prior paid results are lost. | Direct probes: `call_openai_compatible` malformed responses raise `ValueError` (`provider response is not a JSON object` / `no valid choices`); `call_anthropic` with `content:null` -> `TypeError`, `content:[null]` -> `AttributeError`; `call_google` with `candidates:[null]` -> `TypeError`, `content:null`/`usageMetadata:null` -> `AttributeError`. Invoking `main()` with a local provider returning `{"choices":"bad","usage":{}}` raised an uncaught `ValueError`; `out.json` was not written. No key leakage observed. | Validate Anthropic/Google response shapes (dict, list/dict content, dict usage) like OpenAI-compatible; catch `ValueError`/`TypeError`/`AttributeError` in `main()` and classify as `provider_error`; add tests for each provider and for `main()`; consider incremental result persistence. |
| R8-6 | **Low** (documentation / release verification accuracy) | `docs/release-verification.md:73-93`; `docs/release-candidate.md:5,15-18,75,137,149`; `docs/SUBMISSION-CHECKLIST.md:41-42,59,121-122`; `docs/launch-drafts.md:5-6`; `docs/installation.md:25-26`; `docs/support-matrix.md:18,38,48` | At `da58ca3`, `docs/release-verification.md` labels a **v0.5.0** verified release while listing the exact v0.4.0 asset sizes/hashes (`nrea-windows-x86_64.exe` 5,703,680 `8d25371b...`; Linux 7,297,960 `2fc6e18e...`; macOS 5,862,736 `6bd000b7...`), the v0.4.0 release workflow run `49871298506`, and v0.4.0 smoke output (`--version printed nrea 0.4.0`). Other release-state docs remain stale/inconsistent. | Live v0.5.0 release (published 18:36:12Z, tag `da58ca3`, workflow `49873825180`) actually has Windows 5,805,568 `f9f31cbc...`, Linux 7,400,000 `77a8fc5b...`, macOS 5,954,496 `ed0c946b...` (GitHub API digests observed). A user comparing the real v0.5.0 binary to the documented hashes would see a false mismatch; the verification record claims measurements not performed for v0.5.0. `docs/release-candidate.md` still says latest verified v0.4.0, cycle 7 in progress, `Expected for v0.3.0`, security assurance rounds 1–6; `SUBMISSION-CHECKLIST.md` lists 49 sessions/16:03 UTC (actual `docs/evidence/SESSIONS.md` = 78 sessions/18:33 UTC), omits `security-review-round7.md` and v0.5.0 from verified releases, and still has the v0.3.0 tag checkbox text; `launch-drafts.md` says latest v0.3.0; `installation.md:25` claims Windows/Linux verified for v0.5.0; `support-matrix.md` says `checked=97` (actual 102), signed-asset row `15 unit + 12 CLI` (actual 19 + 14), and Unreal fixture 20 findings (clean clone 18, R8-2). | Re-run `scripts/verify-release.ps1`/`.sh` against the actual v0.5.0 release and record real sizes/hashes/smoke/run ID; refresh `release-candidate.md`, `SUBMISSION-CHECKLIST.md`, `launch-drafts.md`, `installation.md` and support-matrix counts; keep release-state docs generated or checked against the live tag. |
| R8-7 | **Low** (round-7 R7-7 incomplete / docs coverage) | `scripts/verify-all.ps1:386-403,444-457`; `scripts/verify-all.sh:239-254,282`; `docs/testing.md:84-118` | The one-command harness still does not run `fixtures/native-audit-demo/self-test.ps1` / `.sh` (the explicit R7-7 omission) or `fixtures/native-exports-demo/self-test.py` in the default harness; `docs/testing.md` omits cycle-7/8 Node tests (`scan-fuses`, `scan-dex`, `scan-architecture`, architecture fixture, iOS fixture) and lists only 8 e2e scripts while `verify-all` now schedules 12 (adds architecture/native-audit/macho/native-exports). | A regression in the native-audit fixture self-test or native-exports self-test is not caught by default `verify-all`; docs do not describe the tests actually run. Existing suites pass when run manually (`native-exports-demo/self-test.py` 13/13; native-audit committed raw self-test 9/9 not re-run natively). | Add the missing fixture self-test step(s) to both harness scripts and docs/testing.md, update the Node/e2e tables to match `verify-all`, and keep optional-file skip checks. |
| R8-8 | **Low** (malformed raw evidence robustness) | `scripts/summarize-ai-runs.py:313-318,328-339,493,936` | Python's `json.loads` accepts non-standard `NaN`/`Infinity`, and `_number()` passes them through; a raw run with `"reported_cost_usd": NaN` is accepted and the summary JSON/Markdown emits `NaN` (`json.dumps` default `allow_nan=True`). | Probe raw file `{"provider":"local","model":"m","total_tasks":1,"results":[...],"reported_cost_usd":NaN}` produced `runs[0].reported_cost_usd = nan` and `json.dumps` output containing `NaN`, which is not valid strict JSON and can break downstream parsers/schema validators; other malformed JSON is skipped correctly and old raw files without `failure_class` work. | Reject non-finite numbers in `_number`/input validation (or skip the file with a warning) and use `allow_nan=False` when serializing summary output; add tests for NaN/Infinity. |

## Verified-good controls

- **Secrets/personal paths:** `python tools/secret_scan.py --all` passes on the clean LF snapshot
  (`secret scan ok (--all)`, exit 0). Independent scan of cycle-8 changed files found no local
  personal paths/usernames/secrets; only the documented historical R4-9 `D:\Nrea` evidence remains
  outside cycle-8 files. No keys/tokens were printed in probe outputs; asset errors/JSON report only
  public `key_id` values.
- **Electron fuse scanner (`integrations/electron/scan-fuses.mjs`):** streaming 4 MiB chunks with
  31-byte carry correctly detects sentinels across chunk boundaries; hash covers the streamed file;
  sentinel search stops at `maxSentinels` with a truncation flag and excessive/inconsistent copy
  finding (`NREA-EFUSE-011`); wire read is bounded to `2 + 255` bytes; version/state/length/truncation
  validation (`NREA-EFUSE-009..014`), insecure defaults `NREA-EFUSE-001..008`, schema v1 index
  mapping, removed/unknown states, short/extra slots handled; strong/explicit uninspected binaries
  fail closed (`NREA-EFUSE-013`), weak non-Electron `.exe` without sentinel is `not-electron` with a
  note; directory walk skips symlinks, excludes `node_modules`/`.git`, bounds depth/count/size;
  labels strip drive/control/traversal/colon and reports contain relative labels only; no execution,
  network, eval or archive extraction. Tests: 12/12 (`scan-fuses.test.mjs`), fixture 7/7 (with
  `@electron/asar` present).
- **Android DEX parser (`integrations/android/scan-dex.mjs` + `scan-apk.mjs`):** validates magic,
  DEX 035–040 (041 container fails closed), endian tag, header size, exact file size, Adler-32
  checksum and SHA-1 signature before parsing; validates link/map/string/type/proto/field/method/
  class sections with checked/safe arithmetic and count caps; ULEB128 truncation/5-byte overflow
  checks; MUTF-8 decoder handles 1/2/3-byte sequences with replacement and bounded chunking;
  `debug_info_off`/`source_file_idx` semantics and multi-dex counters recorded; source names reduced
  to sanitized basenames (80-char cap), absolute paths redacted to `<abs>/.../<basename>` with count;
  malformed/corrupt/unsupported/over-limit DEX fails closed (`NREA-DEX-004` high) and bounded scans
  report `complete:false`/limited reasons; APK integration enforces ZIP size/entry/ratio/byte
  budgets, `inflateRawSync` `maxOutputLength`, maxDexFiles/bytes/strings/classes/methods and total
  inspected budget; no extraction/execution/network; DEX tests 15/15, APK 20/20, fixture 8/8.
  Residual CPU amplification is R8-4.
- **Unreal IoStore parser (`integrations/unreal/scan-iostore.mjs` + `scan-unreal.mjs`):** bounded
  reads (144-byte header + method-name table <=8 KiB by fixed caps, <= `maxIostoreReadBytes`),
  magic/version 1–11/header-size validation, checked cursor arithmetic for chunk/hash/block tables,
  count caps (`maxChunks` 200k, `maxCompressionBlocks` 2M, methods 64, name length 128, partitions
  64, hash entries 800k), safe-integer partition size, block entry size/block size validation;
  compression method names sanitized to `[A-Za-z0-9 _+-]` and capped; encryption status is honest
  (unencrypted advisory `NREA-IOSTORE-001`, encrypted info `NREA-IOSTORE-002`, inconsistent
  flag/method -> unknown info, AES-CTR/version 12 fail closed `NREA-IOSTORE-003`); never reads or
  decrypts `.ucas` chunk data, only reports paired `.ucas` presence/size; corrupt/truncated/oversize/
  missing `.ucas` behavior documented; labels normalized relative paths; tests 19/19 and fixture
  7/7 pass with the R8-2 fixture file present (clean snapshot: 17/19 and 6/7; see R8-2).
- **Asset Vault key IDs/keyring/rotation (`crates/nrea-assets/src/lib.rs`, CLI):** `key_id` is
  first 8 bytes of SHA-256(key) as 16 lowercase hex chars, validated in key files and authenticated
  stream headers; mismatch fails before chunks with clear error; old key files/streams without
  `key_id` and legacy JSON envelopes still work; new stream header key_id tamper/malformed fails
  closed and header bytes remain authenticated via GCM AAD; keyring loads sorted regular files
  non-recursively, rejects symlinks/reparse points/non-regular files, empty dirs, >64 entries,
  malformed keys and duplicate derived key IDs, redacts raw keys in `Debug`; keyring decrypt matches
  by key_id or tries legacy keys deterministically; rotation re-encrypts stream chunks in memory
  with fresh stream ID/nonces/AAD/new key_id, verifies old chunks/trailing data, preserves AAD digest,
  writes streaming output via `create_new` 0600 (Unix), removes partial output on failure, and
  creates no plaintext temp file (legacy envelope decrypts in memory under existing 256 MiB cap);
  CLI conflicts enforce exactly one of `--key-file`/`--keyring`; outcome JSON/stdout never include
  key hex. Tests: `nrea-assets` 19/19, CLI `assets.rs` 14/14 (includes rotation, keyring, legacy,
  tamper, overwrite, wrong-key/AAD cleanup and key-leak assertions).
- **Native export auditing (`crates/nrea-scan/src/native.rs`, `scan.rs`):** PE export directory
  checks 4 MiB directory cap/40-byte header/table spans, 10,000-name cap, 256-byte name reads,
  validates function/name/ordinal tables, sanitizes library/export names (control/`/`/`\`/`:` stripped,
  64-char cap), reports `NREA-NATIVE-006` Low only for readable names, marks truncated/incomplete on
  bounds/malformed/ordinal issues; ELF `.dynsym` validates type/entry size/file bounds/size
  multiple/20,000-symbol cap/8 MiB read bound/linked `.dynstr` type+bounds/4 MiB dynstr read,
  supports 32/64-bit big/little endian, only defined global/weak non-`SHN_UNDEF` symbols, sanitizes
  names (64-char cap, max 64 shown), reports `NREA-NATIVE-007` Low, marks bad links/names/truncation
  incomplete; no panics in 27 native unit + 12 integration tests; `fixtures/native-exports-demo`
  self-test 13/13. Residual CPU amplification is R8-3.
- **AI statistics (`scripts/summarize-ai-runs.py`):** exact Clopper-Pearson two-sided/one-sided
  intervals verified against known values (`5/10` 95% two-sided `[0.187086, 0.812914]`; `0/12`
  upper `0.264648`, one-sided `0.220922`; `0/299` one-sided `0.009969`; `1/1` lower `0.025`,
  one-sided `0.05`; `12/12` lower `0.735352`/`0.779078`); required-trials 29/59/299 match formula;
  task and recorded-case denominators/caveats documented; malformed JSON skipped with safe relative
  labels; non-benchmark JSON ignored; old raw files without `failure_class` supported; output
  deterministic (two runs on `benchmarks/raw/js-protect-demo` byte-identical JSON; 12 runs, 36 tasks,
  33 passed, cost `$0.28704809`, failure counts `{none:33, budget_exhausted:3}`); all committed raw
  summary run: 73 runs/316 tasks/0 skipped/408 ignored non-benchmark files, cost `$2.5066019`, no
  absolute/personal paths in Markdown; 13 summarizer + 27 harness tests pass. Residual R8-8 NaN.
- **QA/release/install scripts (apart from R8-1/R8-6/R8-7):** `verify-release` validates tag/draft/
  asset set/size/checksum format/filename/SHA-256/API digest (PowerShell) and cleans temp dirs;
  checksum/size gate prevents execution on tampered checksum (PowerShell probe verified); install
  scripts verify SHA-256 before install and default v0.5.0; verify-all collects failures and cleans
  temp dirs; shell scripts pass `bash -n`, PowerShell scripts parse with 0 errors; release workflow
  has green-CI preflight and least-privilege permissions (actions tag-pinned residual); CI runs Rust
  fmt/clippy/test/release smoke + secret scan + schema validation.
- **Docs/evidence spot checks (apart from R8-6/R8-7/R8-2):** README local links 29/29 resolve;
  schema validation 102/0 with no BOM skips; new cycle-8 auditing docs' limits/rule tables match
  code; asset-protection stream format/key_id/keyring/rotation sections match code and committed
  streaming evidence; native exports fixture self-test 13/13; Android fixture 5,830 bytes/14
  entries/2 DEX/18 findings matches docs; Electron fixture 8 default-insecure vs 0 hardened findings
  matches docs; statistical-methods examples match summarizer output.

## Checks and test results

Snapshots: clean `git archive 8e6d882` extractions to `<TEMP>\opencode\nrea-snap-8e6d882` (default)
and `nrea-snap-8e6d882-lf` (`-c core.autocrlf=false`); existing target dir `D:\Nrea\target` reused
for cargo; all snapshots, probe dirs, temp logs and copied test-only `node_modules` removed after
review. Free RAM ~12.5 GiB, D: free ~163 GiB before build.

- `cargo fmt --all -- --check` (LF snapshot) — **exit 0 (pass)**.
- `cargo clippy --workspace --all-targets --offline -- -D warnings` (LF snapshot, existing
  `D:\Nrea\target`) — **exit 0 (pass)** (12.85 s).
- `cargo test --workspace --offline --no-fail-fast` (LF snapshot, existing `D:\Nrea\target`) —
  first attempt failed only `provenance::attest_and_verify_roundtrip_with_schema_fields` with
  `left "0.5.0" right "0.4.0"` because a concurrent agent overwrote shared
  `target\debug\nrea.exe` with the 0.5.0 working-tree binary while the snapshot test expected
  `0.4.0`; after rebuilding snapshot `nrea-cli` (`cargo build -p nrea-cli --offline` ->
  `nrea 0.4.0`), the rerun — **exit 0: 233 passed; 0 failed; 0 ignored** across test binaries:
  `nrea-assets` 19, `nrea-benchmark` 5, `nrea-cli` main 0, `assets.rs` 14, `fuzz_like.rs` 5,
  `godot_audit.rs` 5, `harden.rs` 3, `harden_security.rs` 8, `integration.rs` 13, `jar_security.rs`
  4, `java_audit.rs` 2, `native_audit.rs` 12, `plan.rs` 5, `provenance.rs` 4, `report_llm.rs` 5,
  `security_extra.rs` 16, `nrea-core` 17, `nrea-harden` 3, `nrea-integrity` 5, `nrea-plan` 14,
  `nrea-protect` 0, `nrea-report` 5, `nrea-scan` 69 (including 27 `native::tests`); doc-tests 0.
- Node tests (LF snapshot unless noted; `@electron/asar` node_modules copied from existing
  `D:\Nrea\tools\electron-asar\node_modules` into the temp snapshot only for the Electron tests):
  - `node --test integrations/electron/scan-asar.test.mjs` — 12 passed, 0 failed.
  - `node --test integrations/electron/scan-fuses.test.mjs` — 12 passed, 0 failed.
  - `node --test fixtures/electron-demo/test-fixture.mjs` — 7 passed, 0 failed.
  - `node --test integrations/android/scan-apk.test.mjs` — 20 passed, 0 failed.
  - `node --test integrations/android/scan-dex.test.mjs` — 15 passed, 0 failed.
  - `node --test fixtures/android-demo/test-fixture.mjs` — 8 passed, 0 failed.
  - `node --test integrations/unreal/scan-unreal.test.mjs` — **17 passed, 2 failed** on clean LF
    snapshot (missing ignored `Game.pch`; R8-2); **19/19 passed** after copying only the local
    ignored `Game.pch` into the temp snapshot. Default CRLF snapshot: 16 passed, 3 failed (extra
    `.ucas` CRLF assertion).
  - `node --test fixtures/unreal-demo/test-fixture.mjs` — **6 passed, 1 failed** clean LF
    snapshot (R8-2); **7/7 passed** with `Game.pch` present. Default CRLF snapshot: 4 passed, 3
    failed.
  - `node --test integrations/ios/scan-ipa.test.mjs` — 20 passed; `fixtures/ios-demo/test-fixture.mjs`
    — 6 passed.
  - `node --test integrations/python/scan-python.test.mjs` — 13 passed.
  - `node --test integrations/web/scan-web.test.mjs` — 15 passed; `fixtures/web-demo/fixture-self-test.mjs`
    — 12/12 checks passed.
  - `node --test integrations/architecture/scan-architecture.test.mjs` — 13 passed;
    `fixtures/architecture-demo/fixture-self-test.mjs` — 9/9 checks passed.
  - `node fixtures/godot-demo/self-test.mjs` — 15/15 checks passed.
  - `node --test fixtures/server-isolation-demo/test.mjs` — 28 passed.
  - `node fixtures/js-protect-demo-wasm/test.js fixtures/js-protect-demo-wasm/release` — 19/19
    checks passed.
  - `node --test integrations/javascript/verify-manifest.test.mjs` — 11 passed with
    `NREA_BIN=D:\Nrea\target\release\nrea.exe` (0 pass/11 skipped without a built binary, as
    designed).
  - `python fixtures/native-exports-demo/self-test.py` — 13/13 checks passed.
  - `python fixtures/python-demo/build_fixture.py` + `python fixtures/python-demo/release/app.py
    --self-test` — 10/10 checks passed.
- Python tests (LF snapshot):
  - `python scripts/test_run_ai_benchmark.py` — 27 tests, OK.
  - `python scripts/test_summarize_ai_runs.py` — 13 tests, OK.
  - `python scripts/test_dotnet_reconstruct_prep.py` — 8 tests, OK.
  - `python benchmarks/human/test_human_harness.py` — 11 tests, OK.
  - `python scripts/human-benchmark.py --self-test` — self-test OK (2/5 as expected).
- `python tools/secret_scan.py --all` — LF snapshot: `secret scan ok (--all)`, exit 0.
- `python scripts/validate-schemas.py` — LF snapshot: `schema validation: checked=102 failed=0`,
  exit 0, no BOM skips (support matrix still says checked=97, R8-6).
- Syntax checks (LF snapshot): `bash -n scripts/verify-all.sh`, `scripts/verify-release.sh`,
  `scripts/install.sh` — all exit 0; PowerShell parser on `verify-all.ps1`, `verify-release.ps1`,
  `install.ps1`, `android-e2e.ps1`, `electron-e2e.ps1`, `unreal-e2e.ps1`,
  `native-exports-e2e.ps1` — 0 parse errors each.
- README local link check — 29 local links, 0 missing.
- Manual reproductions (all in temp dirs under approved temp, cleaned up after review):
  1. **R7-1 / R8-1 verify-release probes:** mocked `gh.cmd` + local six-asset fixture.
     Tampered Windows `.sha256`: exit 1, `Windows smoke checks refused ... binary was not executed`,
     `smoke` dir absent. Matching `.sha256`/size with wrong API digest: exit 1 with `FAILED checks:
     GitHub API digest mismatch ...`, but smoke ran all three checks and `smoke` dir existed (R8-1).
     Bash script gate inspected statically; a Git Bash/WSL mocked run was not completed due to
     host shell path quoting (not a repo result).
  2. **R7-2 ELF overflow probe:** 352-byte ELF64 with two `.debug_*` sections size
     `0x8000000000000000`; release `nrea scan` exited 1 (policy gate) with evidence
     `18446744073709551615 bytes total`, no panic.
  3. **R7-3/R7-4 timing probes:** Android 2 MiB = 6.3 ms; iOS 2 MiB = 8.6 ms; Web `analyzeHtml`
     512 KiB = 1.7 ms; Web `scanRelease` 512 KiB unclosed comments = 36.3 ms.
  4. **R7-5 / R8-5 AI harness probe:** OpenAI-compatible malformed -> `ValueError`; Anthropic
     `content:null` -> `TypeError`, `content:[null]` -> `AttributeError`; Google `candidates:[null]`
     -> `TypeError`, `content:null`/`usageMetadata:null` -> `AttributeError`; `main()` with local
     malformed response raised uncaught `ValueError` and wrote no `out.json`.
  5. **DEX amplification probe (R8-4):** 100/400/2,000 classes x 50,000 fields = 61.7/114.4/632.6 ms
     (`complete:true`); 200,000 oversized strings in 805 KB = 649 ms.
  6. **ELF `.dynsym` amplification probe (R8-3):** 2,000 symbols x 4 MiB dynstr = 4.3 s;
     20,000 symbols x 4 MiB dynstr (4.67 MB file) = 37.8 s; 2,000 x 256 KiB = 0.36 s including
     startup.
  7. **Summarizer probes:** Clopper-Pearson values/required-trials verified; malformed files skipped;
     NaN cost produces `NaN` in summary JSON (R8-8); deterministic outputs; committed raw summary
     73 runs/316 tasks/0 skipped; no path leakage.
  8. **Live release checks:** tag/release/workflow state observed as described above; v0.4.0 API
     digests match the table currently published under the v0.5.0 heading in
     `docs/release-verification.md` (R8-6).

## Residual risks

- R4-9 historical tracked evidence still contains local repo path `D:\Nrea` (no usernames/secrets).
- Round 3 residuals N2/N3/N7/N11 and the round-5/7 residuals listed above remain open/documented.
- R8-1: PowerShell verify-release can execute the Windows binary despite an API digest mismatch.
- R8-2: committed Unreal fixture is incomplete on clean checkout (`Game.pch` ignored) and `.ucas`
  line endings are not pinned; Windows default checkouts fail deterministic fixture assertions.
- R8-3/R8-4: bounded-input CPU amplification in ELF `.dynsym` name scanning and DEX class-data /
  oversized-string scanning; local/CI DoS on hostile releases, not confidentiality/integrity.
- R8-5: malformed provider responses still abort paid benchmark runs and lose prior results;
  no key leakage observed.
- R8-6: release verification record for v0.5.0 is inaccurate (v0.4.0 hashes/run/smoke) and multiple
  release-state/coverage docs are stale; live release state moved during review (v0.5.0 tag/release
  appeared at 18:36–18:38Z).
- R8-7: verify-all/docs still omit native-audit fixture self-test and several cycle-7/8 suites.
- R8-8: summarizer emits non-standard `NaN`/`Infinity` for malformed raw JSON; Markdown table cells
  from raw variant/model/provider strings are not escaped (low, local report only).
- `scripts/validate-schemas.py` still decodes UTF-8 strictly (future BOM files would skip, not fail).
- Legacy keyring try-all decrypt can repeatedly read/decode a bounded 256 MiB legacy envelope up to
  64 times (local CPU/I/O amplification, documented keyring behavior).
- Release workflow actions remain tag-pinned, not commit-SHA pinned; checksums still rely on GitHub
  release access control (no publisher signing); paid-LLM evidence relies on owner approval stated
  in docs (not independently verifiable from repository).

## Post-review remediation (implementer, 2026-12-16, branch feat/protection-cycle9)

The review above is preserved as the snapshot verdict on `8e6d882`/`da58ca3`. Fixes applied on
`feat/protection-cycle9` after the review:

| # | Status | Remediation |
|---|---|---|
| R8-1 | Fixed | `scripts/verify-release.ps1` now marks `shaStatus = FAIL (API digest mismatch)` on GitHub API digest mismatch, so `$verifiedBinaries` is false and the Windows smoke binary is not executed (tamper probe refused). |
| R8-2 | Fixed | `.gitignore` un-ignores `fixtures/unreal-demo/release/Game/Intermediate/Build/Win64/Game.pch` and it is now tracked; `.gitattributes` pins `.ucas`/`.utoc`/`.pak`/`Game.pch` as `-text`; rebuilt fixture passes 7/7 fixture and 19/19 adapter tests with byte-identical `.ucas` (116 B, SHA-256 `597a81ba...bfcd`). |
| R8-3 | Fixed | ELF `.dynsym` name scan bounded to `MAX_ELF_DYNSYM_NAME_SCAN_BYTES = 4096` per symbol, preventing quadratic CPU amplification on a huge no-NUL `.dynstr`. |
| R8-4 | Fixed | DEX parser skips duplicate `class_data_item` offsets, enforces cumulative field/method budgets, and charges oversized-string scan windows against the shared string byte budget; Android tests (20 APK + 15 DEX + 8 fixture) pass. |
| R8-5 | Fixed | `run-ai-benchmark.py` guards Anthropic/Google response shapes and catches `TypeError`/`ValueError`/`AttributeError` in the per-task loop so malformed provider responses record failures instead of aborting; harness tests 27 pass. |
| R8-6 | Fixed | `docs/release-verification.md` updated with verified live v0.5.0 assets/hashes/run 49873825180; `SUBMISSION-CHECKLIST.md`, `release-candidate.md`, `launch-drafts.md`, `support-matrix.md` updated for v0.5.0 and current test/schema counts (checked=110 failed=0). |
| R8-7 | Fixed | `verify-all.ps1`/`.sh` include native-audit fixture self-test, Java reconstruction prep test, Unity adapter/fixture tests, architecture/unity/verifier e2e scripts; `docs/testing.md` updated for cycle-7/8/9 suites. |
| R8-8 | Fixed | Summarizer `_number` rejects non-finite `NaN`/`Infinity` values; verified `nan -> None`, `inf -> None`, `1.25 -> 1.25`; summarizer tests 13 pass. |

Additional consistency fix: JS verifier now canonicalizes manifest bytes like `nrea verify`/Java/Python
(15 tests, reformatted manifests pass, canonical field tampering fails). Follow-up cycle 10 fixed
the .NET verifier canonicalization too (demo 6 tests + self-test 15 tests, real nrea keygen/protect
cross-checks); SDK verifier suite passes JS 15, .NET demo 6, .NET self-test 15, Java 19, Python 16,
cross-checks 3/3.

## Overall verdict

The merged `8e6d882` snapshot contains **no High, Critical or Medium code security defect** in the
reviewed cycle-8 code, and the main round-7 fixes are verified: R7-1 checksum/size execution gate,
R7-2 saturating debug totals, R7-3/R7-4 linear scanners, R7-8 BOM normalization, and the v0.4.0
docs corrections at `8e6d882`. R7-5 (AI malformed provider responses) and R7-7 (verify-all
coverage) are only partially fixed, and the PowerShell R7-1 gate has an API-digest residual.

The new cycle-8 controls are substantively sound: Electron fuse parsing/bounds/path hygiene,
Android DEX parsing/redaction/fail-closed integration, Unreal IoStore header/encryption honesty/no
decryption, Asset Vault key IDs/keyring/rotation without plaintext temp or key leakage, native PE
export/ELF `.dynsym` bounds and sanitization, and exact Clopper-Pearson statistics/determinism all
held up under review and probes. Eight Low findings remain: R8-1 API digest gate residual; R8-2
clean-checkout Unreal fixture gaps; R8-3 ELF dynsym CPU amplification (37.8 s measured on a 4.67 MB
ELF); R8-4 DEX field/oversized-string CPU amplification; R8-5 incomplete R7-5 fix; R8-6 inaccurate
v0.5.0 release-verification hashes/run and stale release/coverage docs; R8-7 incomplete R7-7
verify-all/docs coverage; R8-8 NaN handling in malformed raw summaries.

Release readiness: **v0.5.0 is now published** (annotated tag `v0.5.0` -> `da58ca3`, GitHub release
published 2026-12-16T18:36:12Z with six assets, release workflow `49873825180` success; observed
after the state moved during the review), and CI/secret-scan/dogfood are green on `8e6d882` and
`da58ca3`. However `docs/release-verification.md` at `da58ca3` records the v0.4.0 hashes/run/smoke
under a v0.5.0 heading; users should use the live GitHub API digests until that document is
corrected. Recommend fixing R8-1/R8-5/R8-6 (and the R8-2 fixture commit) before relying on the
verification scripts or publishing further release/submission claims, and addressing R8-3/R8-4
CPU bounds and R8-7/R8-8 in the next cycle.

No commit, push, merge or source edit was performed by this reviewer.
