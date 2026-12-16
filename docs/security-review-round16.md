# Security review round 16 — cycle-17 additions and round-15 remediation verification

Date: 2026-12-16 (UTC)
Reviewer: independent read-only subagent review of merged snapshot `58b6e80` (merge
`merge: protection R&D cycle 17 (UnityFS LZ4 blocks-info decompression, security round 15 fixes)`,
branch `feat/protection-cycle18` working tree based on that commit); no commit/push/merge performed
State reviewed: commit `58b6e80` (tree includes cycle-17 code/tests/fixtures/docs/evidence)
Status: review only; no source/test/evidence/doc edits other than this document. The only file
written by the reviewer is this document.

Working-tree note: concurrent out-of-scope working-tree changes by another session were observed
after the review started (`CHANGELOG.md`, `STATUS.md`, `TASKS.md`, `docs/index.md`,
`docs/nexus-build-log.md`, `docs/release-candidate.md`, `docs/testing.md`, `scripts/verify-all.ps1`,
`scripts/verify-all.sh`, untracked `scripts/check-docs-links.py`). All in-scope code/test/script/doc/
evidence files reviewed here were unchanged in the working tree; findings, line numbers and
committed-evidence checks were verified against committed `58b6e80` blobs. No repository snapshot
was copied; probes used temporary directories under the approved temp location and were removed
after the review.

## Scope

1. Verify round-15 findings R15-1–R15-4 in `docs/security-review-round15.md` against `58b6e80`.
2. Review cycle-17 additions and fixes:
   - `integrations/unity/scan-unityfs.mjs`: bounded pure-JS LZ4 block decoder
     (`lz4BlockDecompress`), LZ4/LZ4HC blocks-info decompression path and output caps,
     malformed/overrun/offset/bounds handling, `blocks-info-decompression-failed` partial path,
     Unity 6 `unity_version: "5.x.x"` revision fallback for archive flags/header alignment,
     `NREA-UNITYFS-001` wording and report fields; planner mappings in
     `crates/nrea-plan/src/lib.rs`; adapter/fixture tests
     (`integrations/unity/scan-unityfs.test.mjs`,
     `fixtures/unity-demo/assetbundles/test-fixture.mjs`,
     `fixtures/unity-demo/assetbundles/build-bundles.mjs` `lz4LiteralBlocksInfo` option).
   - Real/synthetic Unity e2e scripts (`scripts/unity-assetbundle-real-e2e.ps1`,
     `scripts/unity-il2cpp-real-e2e.ps1`) and refreshed evidence/docs under
     `benchmarks/raw/unity-assetbundle-real/`, `benchmarks/raw/unity-demo-assetbundle/`,
     `benchmarks/raw/unity-il2cpp-real/`, `docs/unity-assetbundle-auditing.md`, README/FAQ/
     SUBMISSION/SUBMISSION-CHECKLIST/leaderboard/index/benchmark-results/support-matrix/
     protection-planner/CHANGELOG/STATUS/TASKS/NEXUS-LOG/build-log, and `docs/evidence/*`.
   - Cycle-17 remediation of R15-1–R15-4: config profile scope and policy-file-only commands,
     explicit `--config` global validation, strict lowercase/non-null config validation,
     `symlink_metadata` auto-discovery, trust-boundary docs, .NET `SafeExceptionMessage`
     whitespace redaction + self-test, staged evidence/publish and dynamic rule/field assertions
     in the Unity real e2e scripts.

## Methodology

- Static reading of the cycle-17 diff (`51b1c84..58b6e80`) and all in-scope files at `58b6e80`,
  with targeted searches for integer/offset/bounds issues in the LZ4 decoder, output/resource caps,
  fail-closed vs partial paths, config validation/precedence/auto-discovery behavior, path/secret
  leakage, script staging/cleanup/quoting/assertion logic, and evidence/doc numeric consistency.
- Read-only probes in temporary directories under the approved temp location (all removed):
  existing repository binaries `target/release/nrea.exe` (`nrea 0.8.0`, includes cycle-17 config
  behavior) and the existing .NET `NreaVerifierSelfTest` Release binary; Node adapter/fixture test
  suites; a custom Node probe of `lz4BlockDecompress`, synthetic LZ4 bundles and partial paths; a
  PowerShell parser check of both real e2e scripts; inline regex probes of `SafeExceptionMessage`;
  a Python evidence/doc consistency and path-hygiene probe; `python tools/secret_scan.py --all`;
  `python scripts/validate-schemas.py`.
- No cargo commands were run (per instruction: lead is building in the shared target), no temp
  repository copy was made, no full `verify-all` was run, no web tools or paid calls were used,
  and no commit/push occurred.

## Round 15 remediation verification

| # | Round 15 finding | Status at `58b6e80` | Evidence / notes |
|---|---|---|---|
| R15-1 | Low: config docs/schema/runtime divergences (`profile` scope, explicit `--config` on non-config commands, `null`/case validation, `Path::exists` edge) | **Fixed** | (a) Policy-file-only commands `verify`, `compare`, `benchmark`, `sbom`, `ai benchmark`, `ai compare` now call `resolve_policy_file_or_default` (`crates/nrea-cli/src/main.rs:462-475`, call sites `:1149,:1227,:1274,:1321,:1747`; `ai compare` dispatches to `cmd_ai_benchmark` `:2131-2146`), so config `profile` no longer changes their base policy; explicit `--policy` > config `policy` > built-in `standard`. All remaining `resolve_policy` callers (`scan`, `plan`, `protect`, `harden`, `attest`, `assets manifest`, `ai scan`) accept `--profile` (`main.rs:536,599-602,650,747,809,855,1689`). Probe: auto-discovered `{"profile":"hardened"}` left unsigned `verify` at exit 0 (cycle-16 behavior was exit 1); config `policy` still applied (missing referenced policy on `verify` exit 2); integration test added `crates/nrea-cli/tests/config.rs:263-300`. (b) Explicit `--config` is now loaded/validated for every command (`main.rs:1874-1878`: `config_path.is_some() || command_uses_config`); probes: `--config <missing> init`, `completions bash`, `scan` all exit 2 (`tests/config.rs:377-397`). (c) Config parsing rejects JSON `null` optional fields and requires exact lowercase/no-surrounding-whitespace `profile`/`fail_on` (`crates/nrea-cli/src/config.rs:50-72,83-118`), matching `schemas/config.schema.json` (`profile`/`fail_on` lowercase enums, no `null`, `policy` minLength 1, `additionalProperties:false`); probes: `profile:null`, `"Hardened"`, `" HIGH "` all exit 2. Unit cases added `config.rs:215-220`. (d) Auto-discovery uses `fs::symlink_metadata` and propagates non-`NotFound` errors (`config.rs:35-42`), fail-closed for metadata errors/dangling links. Docs updated `docs/cli-reference.md:123-147`; test counts match source (4 unit + 5 integration, verified by count). |
| R15-2 | Low: auto-discovered config trust boundary / CI gate weakening documentation gap | **Fixed** | `docs/cli-reference.md:149-155` adds an explicit trust-boundary/CI paragraph (auto-discovered config/policy are trusted project input; pass explicit `--fail-on`/`--profile`/`--policy` or a trusted `--config` in CI; protect config/policy as base-branch files; CLI flags override config), and `README.md:80` repeats the warning and points to the CLI reference. Matches runtime behavior (config is project-owned input; explicit flags override; invalid config fails closed). No `--no-config` opt-out was added; residual design note only. |
| R15-3 | Low: .NET `SafeExceptionMessage` paths with whitespace only partially redacted | **Fixed** (narrow residual) | `integrations/dotnet/NreaVerifier.cs:946-953` changed UNC and POSIX regexes to `(?i)\\\\[^'""\r\n]+` and `(?i)(?<![\w.-])/[^'""\r\n]+`, redacting through spaces to a quote/control/end; drive regex `:942-945` already did. Self-test `integrations/dotnet/NreaVerifierSelfTest/Program.cs:661-705` adds `/Users/First Last/secret`, `/home/Test User/my file.txt`, `\\server\My Share\file` cases and keeps controlled text preservation; existing Release self-test binary run: **22 passed, 0 failed, 1 skipped** (file-symlink privilege), including `PASS: issue detail path redaction covers drive/UNC/POSIX paths`, matching refreshed `benchmarks/raw/sdk-verifiers/{dotnet-selftest.log,summary.json}` (`22 passed, 0 failed`, generated `2026-12-16T20:50:09Z`). Inline regex probe: whitespace paths fully redacted; controlled `manifest exceeds size limit (16 bytes)` preserved; unquoted `/root/secret` over-redacts trailing text safely. Narrow residual: paths containing `'`/`"`/newline still stop at the quote/newline (local issue detail only; fail-closed unaffected). |
| R15-4 | Low: AssetBundle real e2e partial note/rule assertions/direct-write evidence; IL2CPP direct-write residual | **Fixed** (residual notes) | `scripts/unity-assetbundle-real-e2e.ps1`: evidence staged under `$tempRoot\evidence` (`:283-288`), path-hygiene check runs on staged files and throws before publishing (`:583-605`), then final `benchmarks/raw/unity-assetbundle-real/` is replaced (`:606-610`); failure before publish leaves previous evidence untouched and `finally` removes staging (`:612-625`). Partial note is field-derived via `$parsedFieldRecords` checking `block_count`/`node_count`/`node_paths` (`:505-512`); complete/mixed/partial status derived from records and mixed now throws (`:482-516`); directory scan asserts exact rule set/severity counts for all-complete (`NREA-UNITYFS-001` medium x count, zero high/critical/low/info) and all-partial (`NREA-UNITYFS-002` info x count, zero high/critical/medium/low) (`:486-500`), and single scans assert expected rule/severity sets (`:439-449`). `scripts/unity-il2cpp-real-e2e.ps1` received the same staged-evidence/hygiene/publish flow (`:196-200,477-505,506-517`). Both scripts parse with 0 PowerShell syntax errors; committed evidence refreshed (10 AssetBundle files, 7 IL2CPP files; hygiene clean). Residuals: publish is remove-then-copy rather than atomic replace; single-scan branches do not check every zero severity (complete lacks low/info, partial lacks medium/low) though directory scan does; IL2CPP script retains pre-existing synchronous stdout/stderr reads and simpler argument quoting. |

## New findings

| # | Severity | File:line | Issue | Impact / evidence | Fix |
|---|---|---|---|---|---|
| R16-1 | **Low** (cycle-17 refreshed doc/evidence residual drift) | `docs/unity-assetbundle-auditing.md:209,265`; `docs/evidence/COMMITS.md:3`; `docs/SUBMISSION.md:237`; `docs/leaderboard.md:254` | (1) `docs/unity-assetbundle-auditing.md:209` still says the synthetic fixture measurement used `target/release/nrea.exe` `(NREA 0.4.0)`, but the refreshed committed evidence `benchmarks/raw/unity-demo-assetbundle/summary.json` (`core_scan_fixture_dir.version: "0.8.0"`) and `benchmarks/raw/unity-demo-assetbundle/scan-fixture.json` (`tool.version: "0.8.0"`, `files_scanned: 8`, `total_bytes: 18506`) were produced with 0.8.0; the same doc line 230 was updated to 18,506 bytes from that refresh. Line 265 also contains a stray literal `?` in `info 0 ? \`NREA-UNITYFS-001\` x3`. (2) `docs/evidence/COMMITS.md:3` and the mirrored claims `docs/SUBMISSION.md:237`, `docs/leaderboard.md:254` state `74 of 79` commits carry a `Coding-Agent:` trailer; at snapshot `58b6e80`, `git rev-list --count HEAD` is 81 and 76 commits carry the trailer (the docs commit `b8b6684` and merge commit `58b6e80` both carry trailers but are absent because evidence was generated at `e39a463` before them; the `COMMITS.md` table likewise omits those two commits). | Low: documentation/evidence accuracy only; no runtime security impact. Real-bundle evidence itself is consistent (3/3 complete, 1/1/5 blocks, 2 nodes each, 3 `NREA-UNITYFS-001` medium, exit 0, 15.2 s wall clock, sizes/hashes match docs) and refreshed synthetic/IL2CPP/SDK/session numbers match committed raw (`117` sessions, `29,405,101` in / `7,690,788` out, 20 adapter + 7 fixture tests, IL2CPP `53.897 s`). | Update `docs/unity-assetbundle-auditing.md:209` to `0.8.0` (or remove the version parenthetical) and fix the line 265 punctuation; regenerate/commit `docs/evidence/` (or update `COMMITS.md` and the SUBMISSION/leaderboard counts) after the docs/merge commits so the count/table reflects snapshot `58b6e80` (`76 of 81`). |

No Medium, High or Critical code security defect was identified in the reviewed cycle-17
additions.

## Area assessment and verified-good controls

- **UnityFS LZ4 decoder and blocks-info path (`integrations/unity/scan-unityfs.mjs`):**
  - `lz4BlockDecompress` (`:195-284`) validates `Buffer` input and positive safe-integer
    `expectedSize`; starts with `min(expectedSize, 64 KiB)` and grows only to the needed size
    capped at `expectedSize` (`:202-214`). Literal length extension checks stream truncation,
    safe-integer overflow and `literalLength > expectedSize` (`:221-234`); literals check input
    bounds and output bounds before copy (`:235-244`); match offset checks 2-byte truncation,
    `offset === 0` and `offset > outPos` (`:246-253`); match length extension checks truncation,
    overflow and `matchLength > expectedSize` (`:254-268`); output bound check before byte-wise
    overlap-safe copy (`:269-276`); final exact `outPos === expectedSize` required (`:278-282`).
    `Buffer.allocUnsafe` never exposes uninitialized bytes because only written bytes are copied/
    returned and exact length is enforced. Probe: valid literal/match streams, malformed
    truncation/offset/bounds/length cases, invalid `expectedSize` values, 69-byte input expanding
    to exact 16 KiB (accepted) and one-byte-smaller declared size (rejected) all behaved as
    expected.
  - CLI path bounds: compressed and declared uncompressed blocks-info sizes are both rejected
    above `maxBlocksInfoBytes` (`:561-576`; default 16 MiB, `:79`), compressed read is bounded
    `readExact` (`:675`), decompression output capped at declared uncompressed size
    (`:677`), and `parseBlocksInfo` (`:430-496`) keeps existing block/node count/table/node-range/
    cstring bounds. Malformed LZ4 `UnityFsFormatError` becomes partial/uninspected
    `limited_reasons: ["blocks-info-decompression-failed"]` (`:678-682`) with `complete:false`,
    `blocks_info_readable:false`, null block/node metadata, `NREA-UNITYFS-002` info; non-format
    errors propagate to fail-closed `NREA-UNITYFS-003` high. Probe confirmed partial record and
    `NREA-UNITYFS-002:info`; `maxBlocksInfoBytes:3` gave `NREA-UNITYFS-003:high`. LZMA/LZHAM,
    encrypted/unknown flags still return partial (`:663-671`) and never clean; data blocks are
    never read/decompressed/decrypted. Residual resource note: operator-raised
    `--max-blocks-info-bytes` has no upper cap in `validateLimits` (`:358-388`), so a deliberate
    large limit permits proportional memory/CPU; default 16 MiB bounds untrusted input.
  - Unity 6 header fallback (`:548-554,578-582`): non-numeric `unity_version` (`5.x.x`) falls
    back to `unity_revision` for archive-flag era and header alignment; numeric versions still
    use `unity_version`. Probe: synthetic `5.x.x`/`6000.6.11f1` LZ4/LZ4HC bundles parse complete
    and unencrypted with `block_info_need_padding_at_start:true`; legacy numeric `2019.4.15f1`
    format-6 and `2021.3.1f1` format-7 parse complete. Unparseable versions with only `0x200`
    remain `encryption_status: "unknown"` partial (existing test `scan-unityfs.test.mjs:395-437`).
    Edge residual: fixture builder computes header alignment from `unityVersion` only
    (`build-bundles.mjs:178-180`), while the adapter now also falls back to `unity_revision` for
    format-6 non-numeric `unity_version`; such a synthetic format-6 combination misaligns/fails
    closed. Real Unity 6 bundles are format 8 (`formatVersion >= 7` already aligns), so real
    evidence is unaffected.
  - Finding wording/report: `NREA-UNITYFS-001` title/evidence (`:942-955`) now says unencrypted
    metadata readable, lists compression (`none`/`lz4`/`lz4hc`, decompressed in memory for
    metadata parsing only), and explicitly states data blocks were not read/decompressed/
    decrypted/extracted; partial `NREA-UNITYFS-002` evidence (`:957-978`) says blocks-info/node
    table not parsed and names limited reasons. No overclaim of data contents/serialized parsing.
  - Planner mapping (`crates/nrea-plan/src/lib.rs:2052-2115`): `NREA-UNITYFS-001` mapping updated
    to unencrypted readable blocks-info metadata (compression none/LZ4/LZ4HC) with bounded
    in-memory blocks-info decompression only and no data-block decompression/decryption/rewrite;
    `NREA-UNITYFS-002` mapping covers LZMA/LZHAM, malformed LZ4, encryption/unknown; `003`/`004`/
    generic mapping consistently say data blocks not decompressed; existing planner tests
    (`:4612-4714`) still assert rule/category mappings and no fallthrough.
  - Tests/fixture: adapter suite 20 tests incl. valid LZ4/LZ4HC decompression + malformed/bounds
    (`scan-unityfs.test.mjs:204-248`) and partial-placeholder expectation
    (`:178-202`); fixture self-test updated to expect `blocks-info-decompression-failed` for the
    synthetic LZ4 placeholder (`test-fixture.mjs:82-96`); builder `lz4LiteralOnly` emits a valid
    literal-only LZ4 block (`build-bundles.mjs:67-84,141-146`). Probe/run: **20 passed, 0 failed**
    adapter, **7 passed, 0 failed** fixture.
- **Config R15-1/R15-2 remediation (`crates/nrea-cli/src/config.rs`, `main.rs`,
  `tests/config.rs`, `schemas/config.schema.json`, `docs/cli-reference.md`, `README.md`):**
  - Runtime probes with existing `nrea 0.8.0` binary confirmed: auto-discovered
    `profile:"hardened"` no longer affects `verify` (exit 0); missing explicit `--config` on
    `init`/`completions`/`scan` exits 2; invalid auto-discovered config fails closed on `scan`
    (exit 2) while non-config `completions` stays usable (exit 0); null/uppercase/whitespace
    config fields exit 2; valid `audit`/`critical` config scans exit 0; missing referenced policy
    on `verify` exits 2. Static reading confirms schema/runtime alignment, global explicit
    `--config` loading, `symlink_metadata` non-`NotFound` error propagation, and trust-boundary
    docs. Residual: auto-discovered/explicit config symlink to regular file is followed (trusted
    project input; no content leak) and `read_bounded` opens before `metadata.is_file` (`:142-149`),
    so on Unix a special file such as a FIFO could block; pre-existing trusted-input pattern.
- **.NET `SafeExceptionMessage` (`integrations/dotnet/NreaVerifier.cs:937-955`,
  self-test `Program.cs:661-705`):** whitespace paths fixed and self-tested; existing self-test
  binary run **22 passed, 0 failed, 1 skipped**; regexes remain linear (no nested quantifiers)
  and controlled messages preserved; residual quote/newline boundary noted above.
- **Unity real e2e scripts and refreshed evidence/docs:** both scripts stage evidence under the
  temp folder, run path-hygiene checks on staged files, and only then replace final raw evidence;
  AssetBundle assertions/note are record-derived and cover complete/partial/mixed; PowerShell
  parser reports 0 errors for both scripts. Committed evidence matches docs for real bundles
  (Unity exit 0, 0 compile errors/warnings, 15.2 s wall clock, sizes/hashes `643,024`/`9b35a754...`,
  `67,477`/`488e2caa...`, `156,524`/`9c6da927...`, format 8, `5.x.x`/`6000.6.11f1`, flags `0x243`,
  LZ4HC blocks-info, 3/3 complete, block counts 1/1/5, 2 nodes each
  `BuildPlayer-Demo.sharedAssets`/`BuildPlayer-Demo`, 3 `NREA-UNITYFS-001` medium, exit 0; 10
  evidence files), synthetic fixture (6 bundles/1,361 bytes, 2 complete/4 partial, 7 findings:
  0 high/3 medium/4 info, `NREA-UNITYFS-002` ×4 incl. LZ4 placeholder
  `blocks-info-decompression-failed`, exit 0 high / exit 1 medium; core scan 8 files/18,506 bytes/
  1 low `NREA-INT-001`; 13 raw files + dashboard), IL2CPP (7 files, fail-closed metadata version
  108, 2 high findings, exit 1, 53.897 s wall clock), SDK matrix (22 passed/0 failed self-test),
  sessions/commits counts (except R16-1 commit count drift). Evidence path-hygiene probe found no
  drive/user/temp/repo/email paths; the only UNC-regex matches were JSON-escaped
  `<project>\\Builds\\...` placeholder strings in the IL2CPP summaries (benign).
- **Secrets/hygiene:** `python tools/secret_scan.py --all` — `secret scan ok (--all)`, exit 0;
  `python scripts/validate-schemas.py` — `checked=112 failed=0`, exit 0. New cycle-17 code/tests/
  fixtures contain no keys, tokens, emails or personal paths; probe temp dirs removed.

## Residual risks

- **R16-1 doc/evidence drift:** `docs/unity-assetbundle-auditing.md:209,265` stale NREA version
  and stray `?`; `docs/evidence/COMMITS.md:3`/`docs/SUBMISSION.md:237`/`docs/leaderboard.md:254`
  `74 of 79` vs snapshot `58b6e80` `76 of 81` (evidence generated before docs/merge commits).
- **R15-4 residuals:** staged publish removes then recreates/copies final raw dir (not atomic; a
  failure during publish can leave partial evidence); single-scan assertions omit a few zero
  severity checks (complete: low/info; partial: medium/low) though directory scan checks all;
  IL2CPP script retains pre-existing synchronous pipe reads/naive quoting; script temp cleanup
  happens after `New-Item` failure before `try` only for pre-existing pattern; final raw dir
  removal assumes repo-owned non-reparse path.
- **R15-3 residual:** `SafeExceptionMessage` stops redaction at `'`, `"`, CR/LF; Unix paths
  containing those characters can leave a suffix in local issue details (local only; fail-closed
  unaffected; over-redaction of unquoted paths is safe).
- **UnityFS edge/resource residuals:** direct exported `lz4BlockDecompress` is not internally
  capped by `DEFAULT_LIMITS` (CLI path caps compressed/declared uncompressed at
  `maxBlocksInfoBytes`, default 16 MiB); operator can raise `--max-blocks-info-bytes` without an
  upper cap; decoder accepts a harmless trailing zero token after exact output (no output effect);
  format-6 non-numeric `unity_version` header-alignment fallback vs fixture builder noted above;
  scanBundle stat/hash/header read remains TOCTOU-prone as pre-existing.
- **Config residuals:** auto-discovery/explicit config symlink to regular file followed; Unix
  special-file open-before-metadata-check can block; auto-discovered config remains trusted
  project input (documented; CI should pin flags/trusted config).
- **Pre-existing / unchanged residuals:** .NET verifier check-then-open TOCTOU, linked-ancestor
  root resolution, Unix special-file handling, `IsReparseOrSymlink` attribute errors skipped
  without truncation, root `.git` skip, no built-in Ed25519; offline evaluator stat/read and
  check-then-open windows, linked answer-directory roots, raw output answer text/paths, cap-boundary
  enumeration ordering, Markdown label sanitization; scan/walk pre-existing stat/open TOCTOU and
  parser limits; Unity real e2e Windows/Unity/MSVC dependence (not re-run here; committed snapshot
  evidence inspected); large-build single-machine noise/sampled-memory caveats; R4-9 historical
  tracked docs containing a local repo path; earlier review-round residuals (Unix archive
  permissions, descendant process cleanup, external adapter probes, legacy encryption memory cap,
  server isolation limiter eviction, Node/Python TOCTOU, paid-LLM approval provenance, CI mutable
  tags).
- **Release-state verification limitation:** live GitHub release/workflow/asset-hash claims were
  not independently verified live (local-only, no web tools); `verify-all` and cargo checks were
  not re-run per instruction.

## Checks and test results

Environment: Windows host, Node v24.14.1; existing repository binaries `target/release/nrea.exe`
(`nrea 0.8.0`) and `integrations/dotnet/NreaVerifierSelfTest/bin/Release/net10.0/
NreaVerifierSelfTest.exe` used for probes. Temp probes directed to temporary directories under
the approved temp location and removed after review (verified no `nrea-r16-*` leftovers). No cargo
commands were run, no temp repository copy was made, no full `verify-all` was run, no web
tools/paid calls were used, and no commit/push occurred.

- `node --test integrations/unity/scan-unityfs.test.mjs` (TEMP/TMP redirected) — **20 passed,
  0 failed, 0 skipped**.
- `node --test fixtures/unity-demo/assetbundles/test-fixture.mjs` — **7 passed, 0 failed**.
- Custom Node probe of `lz4BlockDecompress`/`readUnityFsHeader`/`scanRelease` (temp removed):
  valid literal/match decode; malformed empty/truncated/invalid-offset/over-length/overflow/
  bad-`expectedSize`/non-Buffer rejections; 69-byte expansion to exact 16 KiB accepted and
  declared-size-minus-one rejected; synthetic LZ4/LZ4HC `5.x.x`/`6000.6.11f1` bundles complete/
  unencrypted/padding; malformed LZ4 bundle partial `NREA-UNITYFS-002:info` with
  `blocks-info-decompression-failed`, null `block_count`, empty `node_paths`; `maxBlocksInfoBytes:3`
  -> `NREA-UNITYFS-003:high`.
- Config CLI probes with existing `target/release/nrea.exe` in temp dirs (removed):
  auto-discovered `profile:"hardened"` verify exit 0; missing explicit `--config` on `init`,
  `completions`, `scan` exit 2; `profile:null`, `profile:"Hardened"`, `fail_on:" HIGH "` scan
  exit 2; invalid auto-discovered config scan exit 2 / completions exit 0; missing referenced
  policy on verify exit 2; valid `audit`+`critical` config scan exit 0.
- Existing .NET self-test Release binary with `target/release/nrea.exe` — **22 passed, 0 failed,
  1 skipped** (file-symlink privilege unavailable; path redaction test PASS; second run left no
  temp fixture behind). Inline regex probe confirmed whitespace paths redacted, controlled text
  preserved, quote/newline residual.
- PowerShell parser check: `scripts/unity-assetbundle-real-e2e.ps1` and
  `scripts/unity-il2cpp-real-e2e.ps1` — **0 parse errors** each.
- `python tools/secret_scan.py --all` — `secret scan ok (--all)`, exit 0.
- `python scripts/validate-schemas.py` — `schema validation: checked=112 failed=0`, exit 0.
- Evidence/doc consistency probe against committed `58b6e80` blobs: AssetBundle real summary
  3/3 complete, 1/1/5 blocks, 2 nodes each, 3 `NREA-UNITYFS-001:medium`, exit 0, 15.2 s, hashes/
  sizes match; synthetic summary 20 adapter/7 fixture tests, 7 findings (0 high/3 medium/4 info),
  core scan version 0.8.0/8 files/18,506 bytes/1 low; IL2CPP 53.897 s/2 high/metadata version 108;
  SDK summary 22 passed/0 failed; sessions 117/29,405,101 in/7,690,788 out matching JSON; path
  hygiene clean; `COMMITS`/SUBMISSION/leaderboard commit count and NREA 0.4.0 line are R16-1.
- Not run: `cargo fmt/clippy/test/build` (instruction: no cargo against shared target); full
  `scripts/unity-assetbundle-real-e2e.ps1` / `scripts/unity-il2cpp-real-e2e.ps1` (require Unity
  Editor + MSVC; static script parse/syntax and committed snapshot evidence checked); full
  `scripts/large-build-benchmark.ps1` (static/committed evidence checked); full `verify-all`
  (instruction); Docker/GitHub Actions/live GitHub release verification (no web tools).

## Overall verdict

The merged `58b6e80` snapshot contains **no High, Medium or Critical code security defect** in the
reviewed cycle-17 additions. Round-15 remediation is verified as follows: **R15-1 fixed** (config
`profile` scoped to profile commands/`plan`, explicit `--config` validated globally, strict
lowercase/non-null validation matching schema, `symlink_metadata` fail-closed auto-discovery,
5 integration + 4 unit tests, runtime probes pass), **R15-2 fixed** (trust-boundary/CI guidance in
`docs/cli-reference.md:149-155` and `README.md:80`), **R15-3 fixed** (whitespace path redaction +
self-test cases; 22 passed/0 failed/1 skipped; narrow quote/newline residual), and **R15-4 fixed**
(staged evidence + hygiene-before-publish in both Unity real e2e scripts, field-derived partial
note, dynamic rule/severity assertions; residual non-atomic publish/single-scan zero checks).
Cycle-17 UnityFS additions are bounded and fail-closed: pure-JS LZ4/LZ4HC blocks-info decoder
enforces input/output/offset/length bounds and exact declared size, malformed streams go to
partial/uninspected `NREA-UNITYFS-002` (`blocks-info-decompression-failed`), LZMA/LZHAM and
encrypted/unknown flags remain partial, data blocks are never read/decompressed/decrypted, Unity 6
revision fallback is conservative, `NREA-UNITYFS-001` wording and planner mappings are accurate,
and refreshed real-build evidence (3/3 complete, 1/1/5 blocks, 2 nodes each, 3 medium findings,
exit 0) matches docs. The only new finding is **one Low** item R16-1 (residual cycle-17 doc/
evidence drift: stale NREA 0.4.0 reference/stray `?` in `docs/unity-assetbundle-auditing.md` and
`74 of 79` commit count vs snapshot `58b6e80` `76 of 81`). No commit, push, merge or source edit
was performed by this reviewer; the only file written is this document.

## Post-review remediation (cycle 18 development branch)

- **R16-1 fixed:** `docs/unity-assetbundle-auditing.md` now cites `nrea.exe` `0.8.0` for the
  refreshed synthetic measurement and the stray `?` punctuation is replaced with `-`; the
  evidence files (`docs/evidence/`) are regenerated on cycle 18 (based on `58b6e80`) so the
  committed commit/session counts and `COMMITS.md` table include snapshot `58b6e80` and the
  cycle-17 docs commit (subsequent cycle-18 commits/merge are still newer than any committed
  evidence snapshot by construction, as with every cycle). `docs/index.md` now links security
  review round 16; docs link checker reports 413 local links / 22 anchors / 0 broken.
