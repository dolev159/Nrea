# Security review round 15 — cycle-16 additions and round-14 remediation verification

Date: 2026-12-16 (UTC)
Reviewer: independent read-only subagent review of merged snapshot `51b1c84` (merge
`merge: protection R&D cycle 16 (project CLI config, security round 14 fixes)`, branch
`feat/protection-cycle17` working tree based on that commit); no commit/push/merge performed
State reviewed: commit `51b1c84` (tree includes cycle-16 code/tests/docs/evidence)
Status: review only; no source/test/evidence/doc edits other than this document. The only file
written by the reviewer is this document.

Working-tree note: concurrent out-of-scope cycle-17 working-tree changes by another session were
observed during the review (44 modified/untracked paths, including `integrations/unity/scan-unityfs.mjs`
and its tests, AssetBundle raw evidence/dashboard/docs/scripts, `crates/nrea-plan/src/lib.rs`, and
several docs). Five in-scope paths also had concurrent working-tree edits
(`docs/benchmark-results.md`, `docs/index.md`, `docs/leaderboard.md`, `docs/support-matrix.md`,
`scripts/unity-assetbundle-real-e2e.ps1`); all findings, line numbers and doc/evidence checks for
those paths were verified against committed `51b1c84` blobs, not the working tree. The cycle-16
code/test files reviewed (`crates/nrea-cli/src/config.rs`, `crates/nrea-cli/src/main.rs`,
`crates/nrea-cli/tests/config.rs`, `crates/nrea-scan/src/scan.rs`,
`integrations/dotnet/NreaVerifier.cs`/self-test, `scripts/test_offline_eval.py`,
`scripts/validate-schemas.py`, `schemas/config.schema.json`, `benchmarks/raw/*` cycle-16 evidence)
were unchanged against `51b1c84`. No repository snapshot was copied; probes used temporary
directories under the approved temp location and were removed after the review.

## Scope

1. Verify round-14 findings R14-1–R14-6 in `docs/security-review-round14.md` against `51b1c84`.
2. Review cycle-16 additions and fixes:
   - New project CLI config feature: `crates/nrea-cli/src/config.rs`,
     `crates/nrea-cli/tests/config.rs`, `crates/nrea-cli/src/main.rs` config plumbing (global
     `--config`, auto-discovery `./nrea.config.json`, profile/policy/fail_on resolution, CLI
     precedence, fail-closed validation, 64 KiB regular UTF-8 file bound, unknown fields rejected,
     relative policy path resolution, `command_uses_config` scope), `schemas/config.schema.json`,
     `scripts/validate-schemas.py` config schema support, docs/README/support-matrix/TASKS.
   - Cycle-16 remediation of R14-1–R14-6: raw numeric alignment (AssetBundle wall clock/hashes,
     offline demo bytes/aggregate hash), leaderboard/index/benchmark-results/support-matrix/STATUS/
     TASKS doc drift, AssetBundle real e2e dynamic status/notes/assertions/async pipe drain/quoting/
     hygiene cleanup, parallel scan fallible spawn fallback in `crates/nrea-scan/src/scan.rs`,
     .NET `SafeExceptionMessage` broad POSIX path redaction + reflection self-test,
     `scripts/test_offline_eval.py` restore checks + simulated `entry_errors` test and
     `validation.json`.

## Methodology

- Static reading of the cycle-16 diff (`f2bcb4e..51b1c84`) and all in-scope files at `51b1c84`,
  plus targeted searches for validation/precedence/path-resolution issues, trust boundaries,
  resource bounds, error-masking, path/secret leakage, cleanup and quoting behavior, evidence/doc
  numeric consistency, and synthetic/overclaim wording.
- Read-only probes in temporary directories under the approved temp location (all removed):
  existing `target/release/nrea.exe` (`nrea 0.8.0`, includes `--config`) config CLI probes;
  existing .NET self-test Release binary with the existing nrea binary; inline PowerShell probe of
  the exact `SafeExceptionMessage` regexes; `python scripts/test_offline_eval.py`;
  `python scripts/validate-schemas.py`; `python tools/secret_scan.py --all`; committed-blob
  evidence path-hygiene scan of the 30 files under `benchmarks/raw/{unity-assetbundle-real,
  unity-il2cpp-real,offline-eval-demo,large-build-benchmark}` at `51b1c84`.
- No cargo commands were run (per instruction: lead is building in the shared target), no temp
  repository copy was made, no full `verify-all` was run, no web tools or paid calls were used,
  and no commit/push occurred.

## Round 14 remediation verification

| # | Round 14 finding | Status at `51b1c84` | Evidence / notes |
|---|---|---|---|
| R14-1 | Low: cycle-15 evidence/doc numeric mismatches | **Fixed** | `docs/unity-assetbundle-auditing.md:238` now states `13.309 s` wall clock and points to `summary.json` for hashes; matches `benchmarks/raw/unity-assetbundle-real/build-summary.json:9` and `summary.json:37` (`wallClockSeconds: 13.309`), and table sizes/hashes (`643,024`/`9b35a754...`, `67,477`/`488e2caa...`, `156,524`/`9c6da927...`) match `build-summary.json` bundle records. The unverifiable "identical across two runs" sentence was removed. `docs/tool-assisted-evaluation.md:188-190` now records `294 bytes`, aggregate SHA-256 `cf5d9851af4a68ee0193b4e65463a55e3b61d16b41528aad3fa9570d66f251c2`, `listing_errors: 0`, `entry_errors: 0`, `limits.max_entries: 100000`, matching `benchmarks/raw/offline-eval-demo/offline-demo.json:27-33` (`total_bytes: 294`, same aggregate hash). Docs counts now say 11 tests and `validation.json` records `tests_run: 11`. |
| R14-2 | Low: R13-5 residual doc drift | **Fixed** | `docs/leaderboard.md:241-243` now records real Unity 6000.6.11f1 IL2CPP fail-closed (version 108 unsupported, no real metadata parsed) and AssetBundle header-facts-only partial validation (0 complete/3 partial, 3 `NREA-UNITYFS-002` info, exit 0); `docs/index.md:56-57` updated likewise; `docs/benchmark-results.md:348` cites 72 `nrea-scan` unit tests, `:363-377` updates IL2CPP with real fail-closed build, `:379-396` updates AssetBundle with real header-facts-only build and honest limits, `:533` cites 11/11 offline tests; `docs/support-matrix.md:28` cites 23 .NET checks (22 passed, 1 skipped), `:51` AssetBundle row matches snapshot raw, `:52` cites 72 `nrea-scan` unit tests, `:69` config row, `:72` 11 offline tests; `STATUS.md:22-29` has cycle-15 and cycle-16 bullets; `TASKS.md:37,38,53-55` updates T29/T30/T45/T46/T47. Snapshot source counts confirmed: 72 `#[test]` in `crates/nrea-scan/src/*.rs`, 4 unit + 4 integration config tests, 11 `def test_` in `scripts/test_offline_eval.py`. Remaining "42 nrea-scan unit tests" mentions are historical cycle entries (`CHANGELOG.md:262`, `docs/nexus-build-log.md:126`), not current claims. |
| R14-3 | Low: Unity AssetBundle real e2e narrative/assertion robustness | **Fixed** (residual Low R15-4) | `scripts/unity-assetbundle-real-e2e.ps1` now builds status/note from actual per-bundle records (`:473-497`: complete/partial counts, rule counts, limited reasons, block/node counts), asserts exit 0 for directory and single scans (`:418,434`, explicit `$dirExit -ne 0` check `:447`), asserts no high/critical findings (`:436-438,448-450`), asserts all three bundles share header fields (`:464-471`), drains stdout/stderr asynchronously (`:89-93`), uses backslash-aware `ConvertTo-ArgString` quoting (`:66-72`), scrubs cleanup-failure messages (`:566`), and removes `rawDir` if hygiene finds bad files (`:592-595`). Committed snapshot summary/evidence is consistent with docs and still honestly header-facts-only/partial (0 complete/3 partial, 3 `NREA-UNITYFS-002` info, exit 0, `block_count`/`node_count` null, `node_paths` empty); 10 evidence files scanned clean. Residuals: partial-branch note still hardcodes "No block count ... parsed" without field checks, expected rule set is not asserted, and evidence is still written directly (R15-4). |
| R14-4 | Low: parallel scan thread-spawn panic and memory amplification | **Fixed** (residual resource/coverage note) | `crates/nrea-scan/src/scan.rs:573-592` uses `std::thread::Builder::new().name(...).spawn_scoped(scope, ...)` and on `Err` stops spawning and falls through; `:595-603` takes completed slots in index order and completes any `None` slot sequentially via `inspect_file_safely(&files[index], shared)?`. If zero workers spawn, all slots are filled sequentially; if a worker panicked after fetching an index without writing its slot, the sequential fill covers it; if at least one worker spawned it drains the queue until exhausted. Deterministic index-order folding and fail-closed error propagation are preserved. No compile/test run here (no cargo per instruction); static review found no defect in the fallback. Residuals: spawn-failure branch has no unit test, no global worker pool across concurrent callers, and peak memory still includes up to 8 concurrent per-file buffers plus slots and the output vector. |
| R14-5 | Low: .NET `SafeExceptionMessage` incomplete POSIX path redaction | **Fixed** (residual Low R15-3) | `integrations/dotnet/NreaVerifier.cs:950-953` now uses `(?i)(?<![\w.-])/[^\s'""\r\n]+` for any absolute POSIX path-like token; inline probe of the exact three regexes redacts `/root/secret`, `/srv/data/secret`, `/home/user/secret`, Windows drive and UNC paths to `<path>` and preserves controlled text `manifest exceeds size limit (16 bytes)`. New reflection self-test `TestSafeExceptionMessageRedactsPaths` (`integrations/dotnet/NreaVerifierSelfTest/Program.cs:661-696`, registered `:138`) covers `/root`, `/srv`, `/home`, drive, UNC and preserved text; existing self-test binary run: **22 passed, 0 failed, 1 skipped** (file-symlink privilege unavailable on Windows), matching `benchmarks/raw/sdk-verifiers/dotnet-selftest.log`, `summary.json` (22 passed, 0 failed), `docs/sdk-verifiers.md:273` and `docs/support-matrix.md:28` (23 checks: 22 passed, 1 skipped). Residual: paths containing whitespace leak the suffix after the first space (R15-3). |
| R14-6 | Low: offline evaluator test restore/coverage residual | **Fixed** | `scripts/test_offline_eval.py:524-571` now checks the `icacls /remove:d` return code and raises `RuntimeError` on failure (`:541-551`), saves/restores the original Unix directory mode (`:556,563`), and raises naturally if `chmod` restore fails; new test `test_artifact_metadata_entry_errors_are_counted` (`:574-591`) mocks `_is_link_like` to raise `OSError` for one entry and asserts `entry_errors >= 1`, `truncated is True`, retained `ok.txt`. `python scripts/test_offline_eval.py` run: **11 tests OK** (including the unlistable-directory test on the Windows ACL path and the simulated entry-error test), matching `validation.json` (`tests_run: 11`) and docs counts. |

## New findings

| # | Severity | File:line | Issue | Impact / evidence | Fix |
|---|---|---|---|---|---|
| R15-1 | **Low** (project config docs/schema vs runtime divergences) | `crates/nrea-cli/src/main.rs:441-460,1134,1831-1863`; `crates/nrea-cli/src/config.rs:19-24`; `docs/cli-reference.md:123,127-141`; `schemas/config.schema.json:13-24` | (1) `profile` is documented/schema-described as the default only for commands that accept `--profile` and for `nrea plan`, but `resolve_policy(None, policy_path, config)` (`main.rs:441-460`) is also used by `verify` (`:1134`), `compare` (`:1212`), `benchmark` (`:1259`), `sbom` (`:1306`) and `ai benchmark`/`ai compare` (`:1732`), so config `profile` silently selects their base policy even though those commands have no `--profile` flag. Probe: `verify` on an unsigned protected fixture exits `0` with no config, but exits `1` (signature required) with auto-discovered `{"schema_version":"1.0","profile":"hardened"}`; there is no CLI profile override for `verify` except `--policy`. (2) `docs/cli-reference.md:139-141` says a missing explicit `--config` path exits `2` without running the command, but `run` only calls `Config::load` when `command_uses_config` is true (`main.rs:1859-1863`); probe: `nrea --config <missing> init --dir ...` and `nrea --config <missing> completions bash` both exit `0` (explicit `--config` silently ignored). (3) Runtime accepts JSON `null` for optional `profile`/`policy`/`fail_on` (`Option<T>` + `#[serde(default)]`, `config.rs:19-24`) and accepts trimmed/case-insensitive `profile`/`fail_on` (`Profile`/`Severity` `FromStr` use `trim().to_ascii_lowercase()`), while `schemas/config.schema.json:13-24` rejects both; probe: null-fields config exits `0`, `" Hardened "`/`" HIGH "` config parses (exit `1` from gate), both rejected by `jsonschema` against the schema. (4) Edge: auto-discovery uses `Path::exists()` (`config.rs:36`), which returns `false` on metadata errors (e.g., symlink loop/permission error), silently treating an inaccessible `./nrea.config.json` as absent rather than failing closed as docs state. | Low: doc/schema/behavior inconsistency; probes are local CLI runs. No fail-open on config-using commands (invalid/oversized/non-UTF-8/unknown-field configs exit `2`; boundary 65,536 bytes accepted, 65,537 rejected). Impact is unexpected policy behavior (e.g., hardened `verify` signature requirement), silent ignored explicit `--config` on non-config commands, and schema/runtime divergence. | Update `docs/cli-reference.md` and `schemas/config.schema.json` to state that config `profile` is also the base profile for `verify`/`compare`/`benchmark`/`sbom`/`ai benchmark`/`ai compare` (or pass `None` to `resolve_policy` for those commands if config profile is not intended); either validate an explicit `--config` globally or document that it is ignored by non-config commands; align schema/runtime on `null` and case/whitespace (prefer strict lowercase in config validation or allow them in schema); use `symlink_metadata`/`try_exists` and propagate metadata errors on auto-discovery. |
| R15-2 | **Low** (auto-discovered config trust boundary / gate weakening) | `crates/nrea-cli/src/config.rs:31-40,95-103`; `crates/nrea-cli/src/main.rs:446-475`; `docs/cli-reference.md:106-142` | Auto-discovery loads `./nrea.config.json` from the current working directory for `scan`, `verify`, `protect`, etc. when `--config` is omitted, and that file can set `policy` (resolved relative to the config directory) plus `fail_on` and `profile`. In a CI or shared checkout where an untrusted contributor can add or modify `nrea.config.json` (and a referenced policy file), the committed file changes scanner defaults without any CLI change. Probe: on a release with a high finding, auto-discovered `{"schema_version":"1.0","profile":"audit","fail_on":"critical"}` produced `scan` exit `0`, while the same tree with CLI `--profile hardened --fail-on high` exited `1`. `docs/cli-reference.md` and `README.md:80` document the feature and precedence but give no trust-boundary warning or CI guidance to pin flags/config. | Low (design/trust-boundary documentation): config is project-owned input and CLI flags override it, validation is fail-closed, and the report records `profile`/`policy_name`; however a repository-supplied config can weaken a default CI gate (fail_on/profile/policy) unless the pipeline passes explicit flags or a trusted config path. | Document that auto-discovered config/policy files are trusted project input and recommend CI pass explicit `--fail-on`/`--profile`/`--policy` or `--config` from a trusted location (and treat `nrea.config.json`/policy as protected base-branch files); optionally add a CLI opt-out flag for auto-discovery (e.g., `--no-config`) or record the resolved `fail_on` in scan reports. |
| R15-3 | **Low** (R14-5 residual: paths containing whitespace) | `integrations/dotnet/NreaVerifier.cs:946-953`; `integrations/dotnet/NreaVerifierSelfTest/Program.cs:678-695` | The POSIX regex `(?i)(?<![\w.-])/[^\s'""\r\n]+` (`:952`) stops at the first whitespace character, and the UNC regex `(?i)\\\\[^'""\r\n\s]+` (`:948`) does the same, so absolute paths containing spaces (common on macOS `/Users/...` and Windows UNC shares) are only partially redacted. Inline probe of the exact regexes: `/Users/First Last/secret` -> `<path> Last/secret`; `/home/Test User/my file.txt` -> `<path> User/my file.txt`; UNC `\\server\My Share\file` -> `<path> Share\file`. New self-test cases cover only whitespace-free paths. | Low: local issue details/errors (consumed by callers, not written to evidence) can retain a path/username suffix after a space; fail-closed behavior unaffected. | Redact POSIX/UNC path tokens through whitespace up to a quote/control character (as the drive-letter regex does) or emit generic filesystem-error details (`ex.GetType().Name`) at exception sites; add self-test cases for paths with spaces. |
| R15-4 | **Low** (R14-3/R13-4 residual: AssetBundle real e2e note/assertions/evidence staging) | `scripts/unity-assetbundle-real-e2e.ps1:32-34,411-434,481-483,592-595` | (1) The partial branch note (`:481-483`) is selected only by `completeCount == 0` and still hardcodes "No block count, node count, node paths or data-block metadata was parsed for any real bundle" without checking that the per-bundle `block_count`/`node_count`/`node_paths` fields are actually null/empty (it appends `$bundleFacts` with the actual values, so a future partial record with parsed block metadata would contradict the sentence). (2) The script asserts exit `0` and no high/critical findings (`:418,434,447-450`), but not the expected rule set (`NREA-UNITYFS-002` info) or absence of medium findings; a regression emitting `NREA-UNITYFS-001` medium would still exit `0` at `--fail-on high` and receive status `real-build-validated-header-facts-only-partial`. (3) Evidence is still written directly into `rawDir` after clearing it at start (`:32-34,411-434`); `rawDir` is removed only when the final hygiene loop finds bad files (`:592-595`), so an exception during scans/assertions/hygiene before that point leaves partial evidence in the working tree (R14-3 recommended staging to a temp directory and replacing `rawDir` after hygiene passes). | Low: future-run honesty/robustness only; current committed snapshot evidence and docs are consistent (header-facts-only partial, 3 `NREA-UNITYFS-002` info, exit 0, 10 clean files). The IL2CPP script received the same cleanup scrub/hygiene removal (`scripts/unity-il2cpp-real-e2e.ps1:487,513-515`) and has the same direct-write residual. | Derive the partial note's "no block/node metadata" sentence from per-bundle field checks (or include only `bundleFacts`); assert the expected finding rule/severity set (or derive status from it); stage evidence in a temp directory and atomically replace `rawDir` only after hygiene checks pass. |

No Medium, High or Critical code security defect was identified in the reviewed cycle-16
additions.

## Area assessment and verified-good controls

- **Project CLI config (`crates/nrea-cli/src/config.rs`, `crates/nrea-cli/src/main.rs`,
  `crates/nrea-cli/tests/config.rs`, `schemas/config.schema.json`, `scripts/validate-schemas.py`):**
  - Loading/validation: explicit `--config` path is opened and bounded (`File::open` then
    `metadata()` on the same handle, regular-file check, `metadata.len() > 64 KiB` pre-check and
    `take(MAX_CONFIG_BYTES + 1)` read cap, UTF-8 check; `config.rs:115-142`); parse errors/unknown
    fields are rejected by `#[serde(deny_unknown_fields)]` (`:15-17`); `schema_version` must be
    exactly `"1.0"`; `profile` must parse to `audit|standard|hardened` (`custom` rejected with
    "use policy"); `fail_on` must parse to a valid severity; empty `policy` rejected
    (`:59-93`). Probe: 65,536-byte padded config accepted; 65,537-byte, non-UTF-8, invalid schema,
    unknown field, missing explicit `--config` on `scan` all exit `2`; auto-discovered invalid
    config fails closed for config-using commands (`tests/config.rs:320-324`); non-config commands
    (`completions`, `init`) still work with an invalid local config (`tests/config.rs:326-333`).
  - Policy resolution: `resolve_policy` (`main.rs:441-460`) precedence matches docs: explicit
    `--policy` > config `policy` (relative path joined to config file parent, absolute kept;
    `config.rs:95-104`) > explicit `--profile` > config `profile` > `standard`; missing config
    policy fails closed for shared commands (`tests/config.rs:196-213`). `fail_on` precedence:
    explicit CLI > config `fail_on` > policy `verification.fail_on` (`main.rs:462-476`), applied to
    `scan` and `ai scan` (`main.rs:553,1709`). `plan` uses CLI profile > config profile > standard
    (`main.rs:584-588`) and ignores config policy as documented. Config scope matches
    `command_uses_config` (`main.rs:1831-1852`); docs scope list matches.
  - Tests: 4 unit tests in `config.rs` (parse defaults/relative policy, absolute policy,
    invalid values/unknown fields/array, oversized/non-UTF-8/missing file) and 4 CLI integration
    tests in `tests/config.rs` (auto-discovery + CLI override + `--config` placement, relative
    policy + `--policy` override + missing policy fail-closed on verify, plan profile + override,
    invalid/oversized/missing config and non-config command behavior). Tests use unique temp dirs
    with `Drop` cleanup. Docs/README/support-matrix/TASKS counts match source (4 unit + 4
    integration; 64 KiB; unknown fields rejected). `scripts/validate-schemas.py` loads
    `config.schema.json` and validates files named `nrea.config.json`; schema is loaded/compiled
    during `validate-schemas.py` run (`checked=112 failed=0`). No secret/telemetry/network behavior
    in config code; config error messages are local stderr only.
  - Residuals: R15-1 (docs/schema/runtime divergences, `Path::exists` metadata-error edge) and
    R15-2 (auto-discovery trust boundary). Note the integration tests do not cover the R15-1
    divergences (verify profile, explicit missing `--config` on non-config commands, schema
    `null`/case mismatch).
- **Parallel scan fallible spawn (`crates/nrea-scan/src/scan.rs:552-605`):**
  - Worker count bound unchanged (`MAX_SCAN_WORKERS = 8`, sequential for `<=1` worker/one-file
    trees); `spawn_scoped` failure breaks the spawn loop and unprocessed slots are completed
    sequentially in index order after the scope joins (`:595-603`); `inspect_file_safely` still
    catches per-file panics and returns `Err`, and any missing slot is filled rather than returning
    the old "missing inspection result" error. Index queue/atomic fetch and mutex slot writes with
    poison recovery preserved; deterministic folding order preserved. No new race/deadlock/error
    masking found statically; not compiled/tested here per instruction. Residuals: fallback path
    not unit-tested; per-call not global pool; peak memory slots+output remains.
- **.NET `SafeExceptionMessage` + self-test (`integrations/dotnet/NreaVerifier.cs:937-954`,
  `integrations/dotnet/NreaVerifierSelfTest/Program.cs:138,661-696`):**
  - Broad POSIX regex fixes the round-14 `/root`, `/srv`, `/workspace`-style gap while preserving
    relative tokens preceded by word/dot/hyphen and controlled messages; Windows drive and UNC
    redaction remain first/second. Applied at all exception-message sites (`:181,212,229,268,277,
    388,413,497,523,552,575,767,804,817,904,1104,1150`); `WalkDir` detail remains
    relative/type-only. Reflection self-test checks method existence, unwraps
    `TargetInvocationException`, covers `/root`, `/srv`, `/home`, drive, UNC and controlled text.
    Existing binary run: 22 passed, 0 failed, 1 skipped. Residual R15-3 (whitespace paths).
- **Offline evaluator tests/evidence (`scripts/test_offline_eval.py`, `validation.json`,
  `docs/tool-assisted-evaluation.md`):**
  - Restore callbacks now fail loudly (`icacls` return code + stderr; Unix original mode),
    `entry_errors` branch tested via mocked `_is_link_like` (`test_offline_eval.py:574-591`);
    unlistable-directory test still covers `listing_errors`/`truncated`; 11 tests pass. Demo docs
    now match committed raw (294 bytes, `cf5d9851...`, 11 tests, 5 hygiene files/0 hits, 2
    normalized runs equal); raw JSON records `listing_errors: 0`, `entry_errors: 0`,
    `limits.max_entries: 100000`. No source change to `evaluate-offline.py` in cycle 16; prior
    controls (bounded no-link metadata, fail-closed counters, synthetic labeling, zero cost)
    remain intact.
- **Unity AssetBundle/IL2CPP real e2e scripts and evidence (snapshot `51b1c84`):**
  - AssetBundle script cycle-16 fixes verified statically: dynamic status/note branches based on
    complete/partial counts with actual rule counts and bundle facts (`:473-497`), exit-code and
    high/critical assertions (`:418,434,436-438,447-450`), header-field equality assertions
    (`:464-471`), async stdout/stderr drain (`:89-93`), backslash-aware argument quoting (`:66-72`),
    scrubbed cleanup failure (`:566`), hygiene failure removes `rawDir` (`:592-595`). Committed
    snapshot evidence remains honest: Unity exit 0, 0 compile errors/warnings, 13.309 s wall clock,
    3 bundles (643,024 / 67,477 / 156,524 B; hashes `9b35a754...`/`488e2caa...`/`9c6da927...`),
    format 8, `5.x.x` / `6000.6.11f1`, flags `0x243`, LZ4HC blocks-info, all `complete: false`,
    `blocks_info_readable: false`, limited reasons `blocks-info-compressed`,
    `encryption-status-unknown`, block/node counts null, node paths empty, 3 findings (0
    high/medium/low/critical, 3 info `NREA-UNITYFS-002`), exit 0, summary status
    `real-build-validated-header-facts-only-partial`, `parsed_block_or_node_metadata: false`, note
    matching docs (no decompression/decryption/extraction/serialized parsing claimed). IL2CPP
    script cleanup scrub/hygiene removal verified (`:487,513-515`); snapshot IL2CPP evidence
    remains fail-closed metadata version 108, 2 high findings, exit 1.
  - Path hygiene: 30 snapshot evidence files scanned for drive-letter/user-home/UNC/email/
    repo-absolute/temp patterns; 0 actual hits (the only regex matches were the literal phrase
    `repo/user/temp/work paths` in the large-build summary note and a scrubbed `<project>` build
    output path in IL2CPP raw logs). No repo `.meta` side effects observed in snapshot.
- **Docs/evidence consistency:** all R14-1/R14-2 named items fixed and verified against committed
  blobs; offline demo raw/validation, AssetBundle build/summary, SDK verifier log/summary,
  `docs/evidence/SESSIONS.md` (116 sessions, 28,996,136 in / 7,541,484 out), `COMMITS.md` (71 of
  76) match `docs/leaderboard.md:253-254`; `docs/support-matrix.md` config row (line 69) and
  README config paragraph (line 80) present; `STATUS.md:26-29` and `TASKS.md:53-55` record cycle-16
  state. Residual docs issues are limited to R15-1/R15-2 config documentation/trust boundary.
- **Secrets/hygiene:** `python tools/secret_scan.py --all` — `secret scan ok (--all)`, exit 0;
  `python scripts/validate-schemas.py` — `checked=112 failed=0`, exit 0 (run against current
  working tree, which includes concurrent cycle-17 edits; in-scope snapshot files unchanged).
  New config code/tests contain no keys, tokens, emails or personal paths; probe temp dirs
  removed.

## Residual risks

- **R15-1/R15-2 residuals:** auto-discovered project config is trusted input; CI relying on
  default `scan`/`verify` gates in an untrusted checkout should pin explicit flags or a trusted
  `--config` path. Config `profile` affects `verify`/`compare`/`benchmark`/`sbom`/`ai
  benchmark`/`ai compare` despite docs/schema wording; explicit missing `--config` is ignored for
  non-config commands; schema rejects `null`/trimmed/case values accepted by runtime;
  `Path::exists()` can treat metadata-error config paths as absent.
- **R15-3 residual:** `SafeExceptionMessage` leaves suffix after first whitespace for POSIX/UNC
  paths containing spaces; local issue details should still be treated as potentially containing
  local path fragments on such paths.
- **R15-4/R13-4 residual:** Unity e2e scripts write evidence directly into `rawDir` after clearing
  it at start; exceptions before the hygiene-failure cleanup can leave partial evidence in the
  working tree. AssetBundle partial-branch note and expected rule-set assertion remain less strict
  than field-derived checks. Console cleanup-failure messages are scrubbed; `Remove-Item -Recurse`
  on repo `rawDir` assumes it is not a reparse point (repo-owned path).
- **R14-4 residual:** parallel scanning is bounded per `scan_directory` call (max 8 threads), not
  globally pooled; peak memory includes up to 8 concurrent per-file buffers plus result slots and
  folded output vector; spawn-failure fallback path is statically reviewed but not exercised by a
  test (and cargo tests were not run here).
- **Config test residual:** `config.rs` unit test `rejects_oversized_or_non_utf8_config_file`
  removes its temp dir at the end of the test body (no `Drop` guard), so a failed assertion could
  leave a temp directory (test hygiene only).
- **Pre-existing / unchanged residuals:** .NET verifier check-then-open TOCTOU, linked-ancestor
  root resolution, Unix special-file handling, `IsReparseOrSymlink` attribute errors skipped
  without truncation, root `.git` skip, no built-in Ed25519; offline evaluator
  `_read_json_file_bounded` stat-then-read and `_answers_from_dir` check-then-open windows,
  linked answer-directory roots not rejected, raw output stores precomputed answer text/paths,
  cap-boundary enumeration ordering (documented), Markdown label sanitization; scan/walk
  pre-existing stat/open TOCTOU and parser limits; Unity real e2e Windows/Unity/MSVC dependence
  (not re-run here; committed snapshot evidence inspected); large-build single-machine noise and
  sampled-memory caveats; R4-9 historical tracked docs containing a local repo path; earlier
  review-round residuals (Unix archive permissions, descendant process cleanup, external adapter
  probes, legacy encryption memory cap, server isolation limiter eviction, Node/Python TOCTOU,
  paid-LLM approval provenance, CI mutable tags).
- **Release-state verification limitation:** live GitHub release/workflow/asset-hash claims were
  not independently verified live (local-only, no web tools); `verify-all` and cargo checks were
  not re-run per instruction.

## Checks and test results

Environment: Windows host, Node v24.14.1, Python 3.12.10, .NET SDK 10.0.300; existing repository
binaries `target/release/nrea.exe` (nrea 0.8.0, includes `--config`) and existing
`integrations/dotnet/NreaVerifierSelfTest` Release binary used for probes. Temp probes directed to
temporary directories under the approved temp location and removed after review (verified no
`nrea-r15-*` or self-test temp leftovers). No cargo commands were run, no temp repository copy was
made, no full `verify-all` was run, no web tools/paid calls were used, and no commit/push occurred.

- `python scripts/test_offline_eval.py` (with temp dir redirected) — **Ran 11 tests, OK**
  (including `test_artifact_metadata_unlistable_directory` and
  `test_artifact_metadata_entry_errors_are_counted`).
- Existing .NET self-test Release binary with `target/release/nrea.exe` — **22 passed, 0 failed,
  1 skipped** (file-symlink privilege unavailable; `issue detail path redaction covers
  drive/UNC/POSIX paths` PASS; unreadable subdirectory fail-closed PASS; temp fixture cleaned).
- Config CLI probes with `target/release/nrea.exe` in temp dirs (removed):
  - auto-discovered `profile: audit` + `fail_on: critical` -> `scan` exit 0, report profile
    `audit`, policy `nrea-audit`; CLI `--profile hardened --fail-on high` -> exit 1, profile
    `hardened`, policy `nrea-hardened`; explicit `--config` before subcommand works;
  - relative policy path resolved relative to config directory (policy name
    `nrea-r15-relative`; exit 1 from gate);
  - invalid `schema_version`, unknown field, 65,537-byte file, non-UTF-8 file, missing explicit
    `--config` on `scan` -> exit 2; 65,536-byte file -> exit 0;
  - missing explicit `--config` on `init` and `completions bash` -> exit 0 (R15-1b evidence);
  - auto-discovered `profile: hardened` made unsigned `verify` exit 1 (signature required) where
    no-config `verify` exited 0; `profile: audit` verify exited 0 (R15-1a evidence);
  - config with `null` fields -> scan exit 0; config with `"profile":" Hardened "`,
    `"fail_on":" HIGH "` -> parses and gates exit 1; both rejected by `jsonschema` against
    `schemas/config.schema.json` (R15-1c evidence);
  - same high-finding release: auto-discovered `audit`+`critical` config scan exit 0 vs CLI
    `--profile hardened --fail-on high` exit 1 (R15-2 evidence).
- `SafeExceptionMessage` exact-regex probe (inline PowerShell, same three .NET regexes):
  `/root/secret`, `/srv/data/secret`, `/home/user/secret`, Windows drive and UNC redacted to
  `<path>`; controlled size-limit text preserved; `/Users/First Last/secret` ->
  `<path> Last/secret` and `/home/Test User/my file.txt` -> `<path> User/my file.txt` (R15-3
  evidence).
- `python tools/secret_scan.py --all` — `secret scan ok (--all)`, exit 0.
- `python scripts/validate-schemas.py` — `schema validation: checked=112 failed=0`, exit 0.
- Snapshot committed-blob checks: 30 evidence files under the four raw dirs scanned for
  drive/user-home/UNC/email/repo/temp patterns (0 actual hits; 2 benign pattern matches noted
  above); AssetBundle `build-summary.json:9` / `summary.json:37` `wallClockSeconds: 13.309`;
  AssetBundle summary 3 bundles/3 `NREA-UNITYFS-002` info/exit 0/`complete: false` for all;
  offline-demo raw `total_bytes: 294`, aggregate `cf5d9851...`, `listing_errors: 0`,
  `entry_errors: 0`, `max_entries: 100000`; `validation.json` `tests_run: 11`; SDK summary
  `dotnet-selftest` 22 passed, 0 failed; `docs/evidence/SESSIONS.md` 116 sessions / 28,996,136 in
  / 7,541,484 out; `COMMITS.md` 71 of 76; snapshot counts: 72 `nrea-scan` `#[test]`, 4 + 4 config
  tests, 11 offline tests.
- Not run: `cargo fmt/clippy/test/build` (instruction: no cargo against shared target); full
  `scripts/unity-assetbundle-real-e2e.ps1` / `scripts/unity-il2cpp-real-e2e.ps1` (require Unity
  Editor + MSVC; static script and committed snapshot evidence checked); full
  `scripts/large-build-benchmark.ps1` (static/committed evidence checked); Node adapter test
  suites (working tree contains concurrent cycle-17 adapter/test edits, so a run would not test
  the `51b1c84` snapshot; snapshot adapter/evidence reviewed statically); full `verify-all`
  (instruction); Docker/GitHub Actions/live GitHub release verification (no web tools).

## Overall verdict

The merged `51b1c84` snapshot contains **no High, Medium or Critical code security defect** in the
reviewed cycle-16 additions. Round-14 remediation is verified as follows: **R14-1 fixed** (docs
now match committed raw: 13.309 s wall clock/hashes, 294 bytes/cf5d9851...), **R14-2 fixed**
(leaderboard/index/benchmark-results/support-matrix/STATUS/TASKS updated and counts match source),
**R14-3 fixed** (AssetBundle e2e dynamic status/notes, exit and header/finding assertions, async
pipe drain, quoting helper, cleanup scrub and hygiene-failure raw removal; residual Low R15-4),
**R14-4 fixed** (fallible `spawn_scoped` with sequential completion of unprocessed slots in
`scan.rs`; residual resource/coverage note), **R14-5 fixed** (broad POSIX path redaction and
reflection self-test; 22 passed/0 failed/1 skipped; residual Low R15-3 for paths with spaces),
and **R14-6 fixed** (offline test restore failure checks/original Unix mode + simulated
`entry_errors` test; 11 tests OK). The project config feature is bounded, fail-closed on
invalid/oversized/non-UTF-8/unknown-field input, respects CLI precedence and relative policy
resolution, and has matching 4+4 tests, schema and docs; new findings are **four Low** items:
R15-1 (config docs/schema/runtime divergences: profile applied to policy-only commands, explicit
missing `--config` ignored on non-config commands, null/case mismatch, `Path::exists` edge),
R15-2 (auto-discovered config trust boundary/CI gate weakening documentation gap), R15-3
(`SafeExceptionMessage` whitespace path suffix leak), and R15-4 (AssetBundle e2e partial-note/
rule-set assertion/direct-write evidence residual). No commit, push, merge or source edit was
performed by this reviewer; the only file written is this document.

## Post-review remediation (cycle 17 development branch)

- **R15-1 fixed:** policy-file-only commands (`verify`, `compare`, `benchmark`, `sbom`, `ai
  benchmark`, `ai compare`) now use `resolve_policy_file_or_default` (explicit `--policy` >
  config `policy` > built-in `standard`), so config `profile` no longer changes their base
  policy; `docs/cli-reference.md` and `schemas/config.schema.json` describe the same scope.
  An explicit `--config <PATH>` is now validated for every command (including `init`,
  `completions` and other non-config commands), while an auto-discovered `nrea.config.json`
  remains ignored by non-config commands. Config parsing rejects JSON `null` optional fields
  and requires exact lowercase schema values for `profile`/`fail_on` (no surrounding
  whitespace), matching the JSON Schema; auto-discovery uses `symlink_metadata` and propagates
  non-NotFound metadata errors. Integration tests now cover the policy-only command scope and
  explicit `--config` validation on non-config commands (5 integration + 4 unit tests).
- **R15-2 fixed:** `docs/cli-reference.md` adds an explicit trust-boundary/CI guidance paragraph
  (auto-discovered config/policy are trusted project input; pass explicit flags or a trusted
  `--config` in CI; protect config/policy as base-branch files), and `README.md` points to it.
- **R15-3 fixed:** `SafeExceptionMessage` UNC and POSIX regexes now redact through whitespace up
  to a quote/control character; self-test cases for `/Users/First Last/secret`,
  `/home/Test User/my file.txt` and `\\server\My Share\file` added. Self-test **22 passed,
  0 failed, 1 skipped**; SDK matrix PASS at 2026-12-16T20:50:09Z.
- **R15-4 fixed:** `scripts/unity-assetbundle-real-e2e.ps1` now stages evidence under the
  temporary folder, runs path-hygiene checks on the staged files and only replaces the final
  `benchmarks/raw/unity-assetbundle-real/` after hygiene passes (failure leaves the previous
  evidence untouched and the temp cleanup removes staging); it derives the partial-branch note
  from per-bundle `block_count`/`node_count`/`node_paths` field checks and asserts the expected
  rule/severity set for directory and single scans (complete -> `NREA-UNITYFS-001` medium;
  partial -> `NREA-UNITYFS-002` info; mixed/unexpected fails). `scripts/unity-il2cpp-real-e2e.ps1`
  received the same staged-evidence/publish flow. Both scripts were rerun successfully (10 and 7
  evidence files, hygiene clean); `docs/unity-assetbundle-auditing.md` (15.2 s) and
  `docs/unity-il2cpp-auditing.md` (53.897 s) match the refreshed raw evidence.
