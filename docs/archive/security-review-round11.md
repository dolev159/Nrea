# Security review round 11 — cycle-11/12 additions and round-10 remediation verification

Date: 2026-12-16 (UTC)
Reviewer: independent read-only subagent review of merged branch `feat/protection-cycle13` at
commit `31ec4b2` (merge `merge: release v0.8.0`; code snapshot includes protection R&D cycles 11
and 12); no commit/push/merge performed
State reviewed: commit `31ec4b2` (tree includes v0.8.0 release bump `b7c4c75` and cycles 11-12
merge commits `2ca6099` / `918e40e`)
Status: review only; no source/test/evidence/doc edits other than this document. The only file
written by the reviewer is this document.

Working-tree note: concurrent out-of-scope working-tree changes by another session were observed
during the review (modifications/deletions under `benchmarks/raw/regression-benchmarks/`, docs,
`crates/nrea-cli/`, `crates/nrea-core/`, `scripts/regression-benchmarks.ps1`,
`scripts/test_java_reconstruct_prep.py`, and an untracked test file). All findings and line
numbers below were checked against committed `31ec4b2` blobs (using `git show`/`git cat-file`),
not the moving working tree. No repository snapshot was copied; probes used temporary
directories under the approved temp location and were removed after the review.

## Scope

1. Verify round-10 findings R10-1–R10-6 in `docs/security-review-round10.md` against `31ec4b2`.
2. Review cycle-11/12 additions:
   - `integrations/web/scan-web.mjs` + tests and `fixtures/web-demo/` (SRI, `crossorigin`, CSP,
     bundle-size/obfuscation-cost reporting, security-header guidance).
   - `integrations/android/scan-dex.mjs`, `scan-apk.mjs` + tests and Android fixture (Kotlin
     metadata marker fields and `NREA-DEX-005` advisory).
   - `crates/nrea-plan/src/lib.rs`, `platform.rs`, `schemas/plan.schema.json` and CLI tests
     (Tauri/IL2CPP mappings, `Platform::Tauri`, secret-category recognition).
   - `integrations/tauri/scan-tauri.mjs` + test (config-count and aggregate-byte caps).
   - `integrations/unity/scan-il2cpp.mjs` + test (`--max-strings` entry cap) and `.gitattributes`
     EOL pinning.
   - `integrations/dotnet/NreaVerifier.cs` and self-test (bounds, symlink/reparse changes).
   - `scripts/regression-benchmarks.ps1` partial-`-Scenario` behavior.
   - `crates/nrea-cli/src/completions.rs`, `crates/nrea-cli/src/main.rs`, CLI tests.
   - `Dockerfile`, `.dockerignore`, `.pre-commit-hooks.yaml`, `scripts/pre-commit-nrea.{sh,ps1}`,
     `integrations/github-actions/action.yml` + README/example, `docs/ci-integration.md`.
   - `scripts/evaluate-offline.py` + `scripts/test_offline_eval.py` and
     `docs/tool-assisted-evaluation.md`.
   - `scripts/large-build-benchmark.ps1`, raw evidence and `docs/large-build-benchmark.md`.
   - Cycle-11/12 docs, evidence counts and schema validation claims.

## Methodology

- Static reading of the cycle-11/12 diff (`a5d4ed8..31ec4b2`) and all in-scope files, plus
  targeted searches for execution/network/write patterns, path/secret leakage, integer bounds,
  recursion, memory amplification and fail-open error handling.
- Read-only probes in temporary directories under the approved temp location: crafted
  evaluate-offline artifact tree with a Windows directory junction pointing outside the artifact
  root; temporary .NET probe compiled against committed `NreaVerifier.cs` with an unexpected
  locked file; plan probes for `NREA-WEB-018/019/020`, `NREA-TAURI-047` and `NREA-IL2CPP-004`;
  `nrea scan --sarif` output probe; `nrea benchmark` functional-failure exit-code probe;
  committed-blob vs working-tree EOL and `bash -n` probe; committed-blob schema validation.
- Read-only Node/Python test suites and existing repository binaries (`nrea 0.7.0` release,
  `nrea 0.8.0` debug, existing .NET self-test binary). No cargo commands were run (per
  instruction), no temp repository copy was made, and no full `verify-all` was run.
- No commit, push, merge or source edit was performed by this reviewer.

## Round 10 findings verification

| # | Round 10 finding | Status at `31ec4b2` | Evidence / notes |
|---|---|---|---|
| R10-1 | Low: Unity IL2CPP fixture text files not EOL-pinned, default Windows fixture test failure | **Fixed** | `.gitattributes:2-3` adds `fixtures/unity-demo/il2cpp/** text eol=lf` and `fixtures/unity-demo/il2cpp/**/global-metadata.dat -text -eol`; `git check-attr` confirms text/LF for placeholder files and `-text -eol` for `global-metadata.dat`; `git ls-files --eol` shows `i/lf w/lf` on the working tree. `node fixtures/unity-demo/il2cpp/test-fixture.mjs` — 5 passed, 0 failed on the default Windows checkout. The `**/` binary override matches root-level `global-metadata.dat` as well as nested ones. |
| R10-2 | Low: .NET verifier unbounded reads/walk, symlink follow and docs overclaim | **Fixed with residual/new R11-1** | `integrations/dotnet/NreaVerifier.cs:84-92` adds manifest 16 MiB, signature 1 MiB, depth 32, 20,000 files, 2 GiB per-file, 4 GiB total, 10,000-issue and 1 MiB hash-chunk bounds; `ReadRegularBounded`/`HashFileBounded` (`:1051-1144`) stream with caps; `TryGetEntryExistsNoFollow`/`HasLinkTarget`/`IsReparseOrSymlink` reject linked roots/manifest/signature and skip linked walk entries; `WalkDir` caps depth/files and sets truncation; `walkTruncated` forces `Ok=false` (`:330-338`). Existing self-test binary run: 19 passed, 0 failed, 1 skipped (Windows file-symlink privilege; directory-junction/reparse tests passed). However a new fail-open remains for unexpected files whose bounded hash fails (R11-1), and docs overstate the unexpected-file guarantee in that case. |
| R10-3 | Low: planner missing Tauri/IL2CPP mappings, Tauri secret category recognition, platform signals | **Fixed** | `crates/nrea-plan/src/lib.rs:1165-1176` recognizes category `secret` and `NREA-TAURI-047..050`; `:1387-1392` dispatches `NREA-TAURI-*`/`NREA-IL2CPP-*`; `:2217-2560` adds truthful advisory mappings and adapter commands for all 38 Tauri rules (`001..018`, `030..037`, `040..050`, `060`) and all 8 IL2CPP rules; `:2644-2645` adds both prefixes to `is_non_js_rule`; `crates/nrea-plan/src/platform.rs:9,28,55,85-88,134-163,259,305` adds `Platform::Tauri`, rule/path/root signals and IL2CPP rule/path signals; `schemas/plan.schema.json:62-63` adds `tauri`. Probe with existing `nrea 0.8.0` debug binary: Tauri report selects/detects `tauri`, `NREA-TAURI-047` gets P0 `manual-review` rotation + `server-isolation` + Tauri adapter command; IL2CPP report selects/detects `unity`, `NREA-IL2CPP-004` gets P0 manual-review mapping + `scan-il2cpp.mjs` command. Cargo tests were not run per instruction; unit/CLI test source covers the mappings. |
| R10-4 | Low: Tauri config count/aggregate memory amplification | **Fixed** | `integrations/tauri/scan-tauri.mjs:40-41` adds `maxConfigs` 64 and `maxTotalConfigBytes` 1 MiB; `:1280-1390` checks config count before parsing, checks aggregate budget before reading, retains only base config values needed for overlays, clears the map after config parsing, and emits high fail-closed `NREA-TAURI-016` findings plus `configs_truncated`/`configs_skipped_*` counters/notes. `node --test integrations/tauri/scan-tauri.test.mjs` — 17 passed, 0 failed (includes 70-config and aggregate-byte cap tests); fixture 6/6 passed. |
| R10-5 | Low: IL2CPP string-table entry-count amplification | **Fixed** | `integrations/unity/scan-il2cpp.mjs:85,221,247,540-545` adds `--max-strings` default 100,000, maximum 1,000,000, and fails closed with `bounds-exceeded`/`NREA-IL2CPP-004` before parsing entry N+1; `node --test integrations/unity/scan-il2cpp.test.mjs` — 21 passed, 0 failed, including hostile 4 MiB all-NUL table test (57 ms in this run); fixture 5/5 passed. |
| R10-6 | Low: stale JS/UnityFS test counts in docs | **Fixed** | Committed `docs/support-matrix.md` now states JS verifier 18 passed / 1 skipped and UnityFS 18 adapter + 7 fixture tests; `docs/unity-assetbundle-auditing.md` states 18 adapter / 7 fixture tests. Verified by running the JS verifier suite (18 passed, 0 failed, 1 skipped) and UnityFS suite/fixture (18 passed / 7 passed). |

R9-4 remains partially fixed as recorded in round 10 (disclosed Java reconstruction self-test
literals; no artifact-hygiene test added); unchanged by cycles 11-12.

## New findings

| # | Severity | File:line | Issue | Impact / evidence | Fix |
|---|---|---|---|---|---|
| R11-1 | **Medium** (integrity-verifier fail-open on bounded/unreadable unexpected file) | `integrations/dotnet/NreaVerifier.cs:5-10,255-277,304-311,330-338,1097-1117`; `docs/sdk-verifiers.md:62-70` | The .NET verifier treats a hash/open failure for an artifact entry as only a `"missing"` issue and does not count it as unexpected or mark the walk incomplete. Because the unexpected-file loop only checks `present.Keys` (`:304-311`) and `result.Ok` only checks counters, `walkTruncated` and `manifest_invalid` issues (`:330-338`), an **unexpected** file that fails `HashFileBounded` is omitted from `FilesUnexpected` and `result.Ok` remains `true`. The new cycle-11 2 GiB per-file cap (`:1116-1117`) makes a regular unexpected file larger than 2 GiB take this path deterministically; unreadable/locked files take the same catch path (`:274-277`). `WalkDir` also silently returns on directory enumeration failure (`:944-951`) without truncation. | Temp probe compiled against committed `NreaVerifier.cs`: valid unsigned artifact with one listed file verified `ok=True`; adding an unexpected locked file (open with `FileShare.None`) produced `ok=True, verified=1, unexpected=0, missing=0, issues=1` with issue `kind=missing path=extra.bin detail=unreadable file: ...`; the primary result and `files_unexpected` reported success despite an unexpected file. A regular >2 GiB unexpected file follows the same catch path via `:1116-1117`. The header contract (`:5-6`) says "no unexpected files are present"; docs claim exceeding bounds forces `ok=false` (`docs/sdk-verifiers.md:62-70`). | For non-expected entries (or any `HashFileBounded` failure other than the handled total-byte case), increment `FilesUnexpected`/add an `unexpected` or `verification_incomplete` issue, set `walkTruncated`/force `ok=false`; treat per-file over-limit as incomplete rather than silently skipping; mark unreadable directories as truncated; add self-tests for unexpected >2 GiB/locked/unreadable entries and unreadable subdirectories. |
| R11-2 | **Low** (offline evaluator artifact metadata traversal and pre-cap enumeration) | `scripts/evaluate-offline.py:202-207`; `docs/tool-assisted-evaluation.md:94,103` | `collect_artifacts_metadata` iterates `sorted(root.rglob("*"))`, which materializes the entire directory tree before the 500-file cap is checked and descends through directory symlinks/junctions (the `entry.is_symlink()` check at `:203` only skips the link entry itself, not files reached through a linked directory). | Temp probe: artifact root containing `inside.txt` and a Windows directory junction `linked` to an outside directory with `secret-outside.txt` produced metadata listing and hashing both `inside.txt` and `linked/secret-outside.txt` (2 files, 13 bytes). This contradicts the "All inputs are bounded..." claim (`docs/tool-assisted-evaluation.md:94`) for artifact metadata and can hash/record file names outside the chosen artifact root; a huge outside tree is still fully enumerated before truncation. Answer-directory files do reject symlink candidates, but the artifact path does not. | Walk iteratively with `os.scandir(..., follow_symlinks=False)` (or `Path.walk` with symlink-dir rejection), enforce the file/byte caps during traversal instead of sorting a full `rglob` list, record/skip linked directories, and add a directory-junction/symlink regression test and doc note. |
| R11-3 | **Low** (new pre-commit shell hook breaks on default Windows checkout) | `scripts/pre-commit-nrea.sh:1,21`; `.gitattributes:1-8`; `.pre-commit-hooks.yaml:4-5`; `docs/ci-integration.md:68-73` | The new bash pre-commit entry script is committed LF (`i/lf`) but is not EOL-pinned in `.gitattributes`, so a default Windows checkout (`core.autocrlf=true`) materializes it as CRLF (`w/crlf`). Bash then fails at line 21 (`syntax error near unexpected token $'\r'`), breaking the hook exactly on the Git Bash/WSL path the docs recommend for Windows. | `git ls-files --eol scripts/pre-commit-nrea.sh` shows `i/lf w/crlf attr/`; `git cat-file blob 31ec4b2:scripts/pre-commit-nrea.sh` is LF (105 LF, 0 CRLF, 3,160 bytes) and passes `bash -n` (exit 0); the default working-tree file is CRLF (105 CRLF, 3,265 bytes) and `bash -n` fails with exit 2 at line 21. The committed executable bit is `100755`, and the YAML entry/always_run/pass_filenames settings are correct; the hook was not run through the `pre-commit` runner (not installed). | Add `scripts/pre-commit-nrea.sh text eol=lf` (or a broader `*.sh text eol=lf` pin) to `.gitattributes` and re-test on a fresh default Windows checkout; consider checking shell scripts in `verify-all`. |
| R11-4 | **Low** (large-build benchmark can pass with a failed memory-probe child) | `scripts/large-build-benchmark.ps1:234-261,516-546`; `docs/large-build-benchmark.md:88-100` | The scan memory probe explicitly accepts benchmark exit codes `0` **or** `1` (`:523`), even though `nrea benchmark` returns `1` when the child functional run fails (probe: failing child command produced benchmark exit 1 with `functional.failed=1`). `Get-MemoryProbeResult` records `functional_passed`/`functional_failed` but the script never asserts them for scan, protect or verify probes; a regression that makes the scan child exit 1 (e.g. a critical finding under `--fail-on critical` or a functional failure) is written into evidence while the script still exits successfully. | The recorded run's raw evidence currently shows exit 0 / 1 passed / 0 failed for all three probes and matches `docs/large-build-benchmark.md:98-100`, but the script does not enforce that invariant on future runs. `nrea benchmark` probe with a failing child returned exit 1 and `functional.failed: 1`. | Require benchmark exit `0` for all three probes (the scan probe already uses `--fail-on critical` to get child exit 0) and assert `functional.passed == 1` and `functional.failed == 0`, throwing on mismatch so partial/failed evidence is not written as a successful run. |
| R11-5 | **Low** (planner/CLI coverage drift for cycle-11 Web rules and Tauri platform hint) | `crates/nrea-plan/src/lib.rs:1828-1845,1873-1883`; `crates/nrea-cli/src/main.rs:106`; `crates/nrea-plan/src/platform.rs:43-45`; `docs/protection-planner.md:30,189` | Cycle-11 added `NREA-WEB-017` (link SRI), `NREA-WEB-018` (integrity without `crossorigin`), `NREA-WEB-019` (weak CSP meta) and `NREA-WEB-020` (`bundle-size-advisory`), but the planner has no rule/category mapping for `bundle-size-advisory` and reuses the older scripts-only SRI rationale for the new link/crossorigin rules. Separately, `nrea plan --help` still lists `--platform` without `tauri` even though `Platform::Tauri`/`Platform::all_names()` and `docs/protection-planner.md:30` include it. | Probe with existing `nrea 0.8.0` debug binary on a synthetic Web report: `NREA-WEB-020` fell back to `manual-review P3` with rationale "No automated NREA action mapping exists for rule NREA-WEB-020 (category bundle-size-advisory)"; `NREA-WEB-018` got title "Add Subresource Integrity to external scripts" / scripts-only rationale; `NREA-WEB-019` got generic CSP action. `nrea plan --help` printed the old platform list without `tauri`. Advisory-only planner impact (missing/misleading guidance, no execution), but a coverage gap analogous to R10-3 for the new Web rules. | Add an explicit `bundle-size-advisory` mapping (split/tree-shake/compress; obfuscation is cost, not secrecy), update the HTML integrity/CSP mappings or add Web rule mappings for `017..019` (links, `crossorigin`, weak CSP tokens, header guidance), add planner tests for `NREA-WEB-017..020`, and update the `main.rs:106` platform help string to include `tauri`. |

No High or Critical code security defect was identified in the reviewed cycle-11/12 additions.

## Earlier residuals and residual risks

- **R4-9 (unchanged):** historical tracked evidence/security-review docs contain a local repo path
  (no usernames or secrets). No new personal paths/usernames/emails were introduced by
  cycle-11/12 code/fixtures; `python tools/secret_scan.py --all` passes. Review probes used
  synthetic placeholders only and no key values were printed.
- **Round 3 residuals N2/N3/N7/N11 and round-5/7/8/9 residuals:** unchanged (Unix private archive
  permissions, cleanup edge cases, dry-run wording, external adapter probes, descendant process
  cleanup, `strip_root_prefix` edge cases, canonical parsed-manifest verification/local
  lstat/open TOCTOU windows, `--require-signature` trust `null`, legacy whole-file encryption
  memory cap, server-isolation limiter eviction, direct `scan_jar_file` symlink callers,
  third-party tool behavior, exported `readZipDirectory` cumulative byte budget, iOS
  `parseBinaryPlist` extreme date `RangeError`, Node/Python stat-then-read TOCTOU, paid-LLM
  approval provenance).
- **R9-4 residual:** Java reconstruction artifacts still contain disclosed self-test expected
  literals; no artifact-hygiene test; benchmark shortcutting on overlapping self-test cases
  remains a validity limitation.
- **R9-7 residual:** UnityFS discovery cap scales with `--max-bundles`; `validateLimits` does not
  cap that flag (default bounds are bounded and `bundles_found` is documented as a lower bound).
- **.NET verifier residuals:** no built-in Ed25519 (callback required; trusted key without
  callback fails closed); integer fields restricted to signed 64-bit values (Python accepts u64);
  no provenance verification; check-then-open TOCTOU remains for manifest/signature/files and
  linked ancestors of the root are not resolved (only the root leaf and entries are checked);
  on Unix, non-regular special files (FIFO/device) are not explicitly rejected by
  `FileAttributes` checks. See R11-1 for the unexpected-file fail-open.
- **Web adapter residuals:** HTML tag/attribute parsing remains regex-based heuristics (comments,
  attribute values and malformed HTML can confuse `readHtmlAttr`/`hasHtmlAttr`, e.g. a
  `crossorigin` token inside another quoted attribute value suppresses the new missing-crossorigin
  count; `isWeakCsp` detects standalone `*` but not host wildcards such as `https://*`); no
  browser/CSP evaluation, no SRI hash validation, no HTTP header inspection; advisory only.
- **Tauri adapter residuals:** heuristic static checks (no Tauri runtime/updater signature
  verification); broad-scope detection gaps; `walkDirectory` uses `readdirSync` and has no
  visited-entry cap beyond `maxFiles`/depth; single-file target and stat/read TOCTOU follow a
  replaced/symlink target; JSON.parse accepts duplicate keys; JSON5/TOML fail-closed findings;
  `--max-configs`/`--max-total-config-bytes` are user-overridable without upper caps (defaults are
  bounded and truncation is fail-closed).
- **IL2CPP adapter residuals:** best-effort literal redaction heuristic; single-file target
  follows symlinks; `readdirSync` loads full directory entries before visited-entry budget;
  metadata hash/parse TOCTOU; synthetic fixture only; `--max-strings` up to the documented
  1,000,000 maximum allows proportional memory/time if explicitly raised.
- **SDK verifier residuals:** JS `MAX_FILES` 100,000 / 2 GiB per file / 16 GiB total and 64 KiB
  signature cap differ from Java/Python (20,000 files / 4 GiB / 16 MiB manifest / 1 MiB
  signature), documented in `docs/sdk-verifiers.md`; JS/Java/Python/.NET lstat/open TOCTOU
  windows; Windows junction/reparse and file-symlink behavior not fully exercised on this host
  (JS file-symlink test skipped EPERM; .NET file-symlink test skipped privilege; .NET junction
  tests passed).
- **Developer/CI packaging residuals (documented, not counted as a new finding):** the new
  composite action still references `actions/upload-artifact@v4` and
  `github/codeql-action/upload-sarif@v3` by mutable tag
  (`integrations/github-actions/action.yml:85,94`) and the Dockerfile uses mutable base/frontend
  tags (`Dockerfile:1,8,18`); docs disclose these and that Docker/SARIF upload were NOT
  BUILT/TESTED locally (`docs/ci-integration.md`, `docs/support-matrix.md:70`). SARIF upload was
  not executed on GitHub Actions; no artifact attestations/SLSA provenance; runtime downloads
  remain unpinned as recorded in round 10. Pin action SHAs/image digests before using in a
  hardened CI environment.
- **Large-build/regression benchmark residuals:** single-machine synthetic timings are noisy
  samples, not real-app performance; memory is sampled at 5 ms on a separate one-run child;
  `scripts/regression-benchmarks.ps1` partial `-Scenario` runs intentionally leave
  `summary.json` and the dashboard unchanged and write `summary.partial.json`; full runs delete
  and regenerate all raw evidence. Large-build script accepts `-KeepTemp` (leaves synthetic temp
  workspace for inspection); Windows-first `.exe` path assumption remains in the script.
- **Offline evaluator residuals:** raw output intentionally stores full precomputed answer text
  and artifact paths/hashes; `_read_json_file_bounded` still does stat-then-`read_bytes` (TOCTOU
  if a local file is swapped/grown); manifest/tool/model/variant labels are bounded to 200 chars
  but control characters/markdown syntax are not stripped before the summarizer renders Markdown
  tables (local report only). See R11-2 for artifact traversal/enumeration.
- **Fixture/evidence residuals:** synthetic fixtures only (Tauri/IL2CPP no real CLI/runtime
  build; Unity IL2CPP adapter tested on synthetic metadata; Docker/SARIF upload untested).
  Cycle-11/12 raw evidence in the moving working tree was concurrently modified/deleted by
  another session; committed `31ec4b2` blobs are the review baseline. Committed-blob schema
  validation is 112 checked / 0 failed, matching `docs/support-matrix.md:18`; a working-tree run
  at review time reported 100 checked because of concurrent out-of-scope deletions.

## Verified-good controls

- **Secrets/hygiene:** `python tools/secret_scan.py --all` passes (`secret scan ok (--all)`).
  Cycle-11/12 adapters redact secrets/markers and emit only fixed Kotlin labels / sanitized
  samples; new docs/fixtures contain only synthetic placeholders; raw large-build evidence is
  path-scrubbed/asserted and contains no local user paths or secrets (grep of the evidence found
  none).
- **Web Shield (`integrations/web/scan-web.mjs`):** stdlib only, no execution/network, bounded
  text/bundle scanning; new `NREA-WEB-017` (external stylesheet/preload/modulepreload link SRI),
  `NREA-WEB-018` (integrity without `crossorigin`), `NREA-WEB-019` (weak CSP meta tokens),
  `NREA-WEB-020` (bundle >=256 KiB size/obfuscation-cost info) and companion security-header
  guidance are advisory and deterministic; `bundleSizeReport` buckets match docs
  (`small` <100 KiB, `medium` <256 KiB, `large` <1 MiB, `very-large` >=1 MiB); no policy echoed;
  tests 18 passed, fixture self-test 12/12 passed; fixture findings count matches docs (21).
- **Android DEX/Kotlin marker (`integrations/android/scan-dex.mjs`, `scan-apk.mjs`):**
  `typeDescriptorIndexes` is a `Uint8Array(stringIdsSize)` allocated only after `checkSection`
  enforces `maxDexStrings`/file bounds; marker detection piggybacks on the bounded string scan
  (no extra pass/payload decode/disassembly), emits fixed labels/counts only, `NREA-DEX-005`
  low advisory with incomplete-scan caveat; fixture/APK tests 36 passed total (16 DEX + 20 APK),
  Android fixture 8/8 passed; fixture findings 19 matching docs.
- **Planner Tauri/IL2CPP:** truthful advisory-only mappings (no execution/rewrite), secret
  rotation P0 handling verified by probe, `is_non_js_rule` prefixes, `Platform::Tauri` parsing/
  detection/schema enum, `schemas/plan.schema.json` validates committed plan outputs; R10-3
  fixed (R11-5 notes remaining Web-rule/help drift).
- **Tauri bounds:** `maxConfigs`/`maxTotalConfigBytes` caps are fail-closed high `NREA-TAURI-016`
  with honest counters/notes, base-only retention cleared after loop, deterministic reports;
  tests 17 passed, fixture 6/6 passed; R10-4 fixed.
- **IL2CPP cap and EOL:** `--max-strings` cap validated/limited to 1,000,000, fail-closed
  `bounds-exceeded`/`NREA-IL2CPP-004`, hostile all-NUL table test 57 ms; `.gitattributes` pins
  fixture text LF and `global-metadata.dat` binary; fixture 5/5 passed; R10-1/R10-5 fixed.
- **.NET verifier bounds/symlinks/canonicalization:** manifest/signature size caps and
  regular-file/no-follow checks, bounded streaming hash, depth/file/total/issue caps, strict JSON
  parser/canonical bytes/signature semantics unchanged; existing self-test 19 passed, 0 failed,
  1 skipped; R10-2 controls verified (R11-1 identifies remaining fail-open edge). The existing
  self-test binary was used without rebuilding; a temp probe compiled committed
  `NreaVerifier.cs` successfully.
- **JS/Python verifier suites:** JS verifier tests 18 passed, 0 failed, 1 skipped (EPERM);
  Python verifier unittest 16 passed; docs test counts match.
- **Regression partial-run:** partial `-Scenario` runs preserve other scenario raw dirs,
  `summary.json` and the dashboard; only selected dirs are replaced; `summary.partial.json` is
  written with `partial_run: true`/`dashboard: null`; hygiene checks are scoped to selected
  scenarios plus the partial summary; full runs remove/regenerate everything; no paid/network
  calls. Reviewed statically (not executed to avoid writing evidence).
- **CLI completions (`crates/nrea-cli/src/completions.rs`, `main.rs`):** generated from the clap
  command tree at runtime, no external crates/build-time scripts, stdout only, static
  compile-time names/help text quoted/escaped for fish/PowerShell; probe `nrea 0.8.0
  completions bash` emits a script; docs and 5 integration tests updated.
- **Pre-commit hooks and SARIF action:** both hook scripts run `nrea scan` read-only without
  report outputs, validate path/binary and propagate exit 0/1/2; committed shell script is mode
  100755 and LF-valid; PowerShell fake-binary/error probes returned expected non-zero codes;
  `.pre-commit-hooks.yaml` has `pass_filenames: false`/`always_run: true`; composite action
  passes inputs via environment (quoted, no shell interpolation), uses `always()` for report/SARIF
  upload, and example grants job-scoped `security-events: write`; local `nrea scan --sarif`
  produced SARIF 2.1.0 before policy gate exit 1; three integration YAML files parse. (R11-3
  covers Windows EOL; Docker build/run and SARIF upload are untested as documented.)
- **AI Shield offline evaluation (`scripts/evaluate-offline.py`):** stdlib only, imports the
  existing deterministic harness (no network at import; tests patch `urlopen`), never executes or
  shells out to artifacts/answers, bounds answer chars/manifest/tasks/answer reads, rejects
  unsafe task ids/path traversal in answer dir, records hashes/labels/MEASURED labels and
  `allow_nan=False`; 8 tests passed including no-network test; docs caveats honest. (R11-2
  identifies artifact metadata traversal/pre-enumeration.)
- **Large-build benchmark script:** bounded synthetic tree (4..512 MiB), disk-space precheck,
  deterministic generation, timed scan/protect/verify, memory probes, path scrubbing/assertions,
  cleanup in `finally`; recorded summary matches docs/support-matrix numbers (64 MiB, 873 files,
  scan 2,714.582 ms/86 findings, protect 4,859.616 ms/86→0, verify 83.987 ms/788/788, peaks
  10,712/11,872/7,088 KiB) and raw evidence contains no local paths. (R11-4 identifies probe
  assertion gap.)
- **Workflows/supply chain:** `.github/workflows/` was not modified by cycles 11-12; existing
  SHA pins/least-privilege/`persist-credentials: false` controls from round 10 remain. New
  integration action/Docker tag pinning is documented residual, not used by repo workflows.
- **Schema/docs:** committed-blob schema validation 112 checked / 0 failed matches
  `docs/support-matrix.md:18` and `docs/NEXUS-LOG.md:23`; cycle-11/12 test-count claims verified
  for Web (18+12), Android (16 DEX/20 APK/8 fixture), Tauri (17+6), IL2CPP (21+5), UnityFS
  (18+7), JS verifier (18 pass/1 skip), offline eval (8), .NET self-test (19 pass/1 skip).

## Checks and test results

Environment: Windows host, Node v24.14.1, Python 3.12.10, .NET SDK 10.0.300, WSL bash;
existing repository binaries `nrea 0.7.0` (`target/release`) and `nrea 0.8.0` (`target/debug`)
used for probes; temp tests directed to a temporary directory under the approved temp location
and removed after review. No cargo commands were run (per instruction), no temp repository copy
was made, no full `verify-all` was run, and no commit/push occurred.

- `node --test integrations/web/scan-web.test.mjs` — **18 passed, 0 failed**.
- `node fixtures/web-demo/fixture-self-test.mjs` — **12/12 checks passed**.
- `node --test integrations/android/scan-dex.test.mjs integrations/android/scan-apk.test.mjs` —
  **36 passed, 0 failed** (16 DEX + 20 APK).
- `node fixtures/android-demo/test-fixture.mjs` — **8 passed, 0 failed**.
- `node --test integrations/tauri/scan-tauri.test.mjs integrations/unity/scan-il2cpp.test.mjs` —
  **38 passed, 0 failed** (17 Tauri + 21 IL2CPP).
- `node fixtures/tauri-demo/test-fixture.mjs` — **6 passed, 0 failed**.
- `node fixtures/unity-demo/il2cpp/test-fixture.mjs` — **5 passed, 0 failed** on the default
  Windows checkout (R10-1 fixed).
- `node --test integrations/javascript/verify-manifest.test.mjs` — **18 passed, 0 failed,
  1 skipped** (file symlink EPERM on Windows).
- `node --test integrations/unity/scan-unityfs.test.mjs` — **18 passed, 0 failed**;
  `node fixtures/unity-demo/assetbundles/test-fixture.mjs` — **7 passed, 0 failed**.
- `python -m unittest integrations/python-verifier/test_verify_manifest.py` — **16 tests OK**.
- `python scripts/test_offline_eval.py` — **8 tests OK**.
- `python scripts/test_summarize_ai_runs.py` — **14 tests OK**.
- Existing .NET self-test binary (`NreaVerifierSelfTest.exe` with `nrea 0.7.0`) — **19 passed,
  0 failed, 1 skipped** (file-symlink privilege; junction/reparse tests passed).
- `python tools/secret_scan.py --all` — `secret scan ok (--all)`, exit 0.
- Committed-blob schema validation at `31ec4b2` (same mapping as `scripts/validate-schemas.py`,
  reading `git show` blobs) — **112 checked, 0 failed**; working-tree run at review time was
  100 checked / 0 failed due to concurrent out-of-scope raw-evidence deletions.
- YAML parse (PyYAML) of `.pre-commit-hooks.yaml`, `integrations/github-actions/action.yml`,
  `integrations/github-actions/examples/nrea.yml` — OK.
- `bash -n` on committed LF blob of `scripts/pre-commit-nrea.sh` — exit 0; on default Windows
  CRLF working-tree file — exit 2 at line 21 (R11-3).
- Existing `nrea 0.8.0` probes (temp only, removed): `plan` on synthetic Web report showed
  `NREA-WEB-020` fallback and scripts-only `NREA-WEB-018` action (R11-5); `plan --help` omits
  `tauri`; `plan` on synthetic Tauri/IL2CPP reports showed P0 rotation/server-isolation and
  IL2CPP mapping + adapter commands (R10-3 fixed); `completions bash` emitted script;
  `scan fixtures/generic-release --json ... --sarif ... --fail-on high` exited 1 and wrote a
  SARIF 2.1.0 file.
- `nrea benchmark` probe on a temp tree with a failing child command — benchmark exited 1 with
  `functional.failed=1` (basis for R11-4).
- Manual probes (temp only, removed):
  1. **.NET unexpected locked file:** valid unsigned artifact verified `ok=True`; with an
     unexpected locked file, `ok=True, verified=1, unexpected=0, missing=0, issues=1` (R11-1).
  2. **evaluate-offline junction traversal:** artifact root with a Windows junction to an
     outside directory listed/hashed `linked/secret-outside.txt` in metadata (R11-2).
  3. **Pre-commit EOL:** `git ls-files --eol` shows `i/lf w/crlf`; committed blob passes
     `bash -n`, worktree CRLF fails (R11-3).
  4. **Plan probes:** Tauri 047 P0 rotation + server-isolation; IL2CPP 004 P0 manual-review +
     `scan-il2cpp.mjs`; WEB-020 P3 "No automated..." fallback (R11-5).
- Not run: `cargo fmt/clippy/test` (instruction: no cargo against shared/temp target); Docker
  build/run (Docker unavailable); GitHub Actions workflow/SARIF upload; full `verify-all`
  (instruction: do not run full verify-all); Java verifier self-test (unchanged; existing
  evidence checked); .NET rebuild (existing self-test binary used; temp probe compiled committed
  source only).

## Overall verdict

The merged `31ec4b2` (v0.8.0) snapshot contains **no High or Critical code security defect** in
the reviewed cycle-11/12 additions. Round-10 remediation is verified: R10-1 fixed (fixture EOL
pins + 5/5 fixture test), R10-2 fixed in its stated controls (bounds/symlink/canonicalization;
self-test 19 pass/1 skip) but leaves the new R11-1 fail-open edge, R10-3 fixed (Tauri/IL2CPP
mappings and platform signals verified by probe/tests source), R10-4 fixed (Tauri config
count/byte caps + 17/17 tests), R10-5 fixed (IL2CPP `--max-strings` cap + hostile test), R10-6
fixed (docs counts match suites).

New cycle-11/12 controls are substantively sound: Web Shield advisories are bounded/redacted
and tested (18+12); Android Kotlin marker detection is bounded/redacted and tested (16+20+8);
planner Tauri/IL2CPP mappings are truthful advisory-only and schema-valid; Tauri/IL2CPP bounds
fail closed; .NET bounds/symlink controls work with R11-1 edge; regression partial runs are
non-destructive; CLI completions are static/stdout-only; pre-commit hooks are read-only and
propagate exit codes (R11-3 Windows EOL caveat); SARIF output is generated before the gate and
action inputs are env-quoted (upload untested as documented); offline evaluation is local-only
with honest bounds (R11-2 artifact traversal caveat); large-build benchmark evidence matches
docs and is path-scrubbed (R11-4 probe assertion caveat); committed schema validation 112/0 and
secret scan pass.

New findings: **one Medium** (R11-1 .NET verifier accepts unexpected unreadable/oversized files
with `ok=true`) and **four Low** (R11-2 offline evaluator artifact junction traversal/pre-cap
enumeration, R11-3 pre-commit shell hook CRLF on default Windows checkout, R11-4 large-build
memory-probe functional assertion gap, R11-5 planner/CLI drift for cycle-11 Web rules and
`tauri` help text). No commit, push, merge or source edit was performed by this reviewer; the
only file written is this document.

## Post-review remediation (cycle 13 development branch)

- **R11-1 fixed:** .NET verifier now records hash/read failures for unexpected entries as
  `FilesUnexpected++` with an `unexpected` issue, forcing `ok=false`; regression test
  `TestUnreadableUnexpectedFileFailsClosed` added (self-test 20 passed / 0 failed / 1 skipped;
  SDK verifier matrix PASS at 2026-12-16T19:55:01Z).
- **R11-2 fixed:** offline artifact metadata uses bounded top-down traversal with sorted entries,
  skips symlinks and Windows junctions/reparse points without descending, enforces an entry cap
  before full-tree enumeration, and records read errors; regression test added (9 tests pass).
- **R11-3 fixed:** `.gitattributes` pins `scripts/pre-commit-nrea.sh` to LF (`text eol=lf`).
- **R11-4 fixed:** large-build benchmark requires exit code 0 and asserts
  `functional.passed >= 1` / `failed == 0` for every memory probe.
- **R11-5 fixed:** planner maps `bundle-size-advisory` (`NREA-WEB-020`), emits a
  crossorigin/CORS-specific action for `NREA-WEB-018`, and `nrea plan --help` lists `tauri`;
  unit tests added (22 planner unit tests pass).
