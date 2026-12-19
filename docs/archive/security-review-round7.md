# Security review round 7 — cycle-6 merged code and round-6 remediation verification

Date: 2026-12-16 (UTC)
Reviewer: independent read-only subagent review of merged main commit `18a1b5b` (branch
`feat/protection-cycle7`; no commit/push/merge performed)
State reviewed: commit `18a1b5b8e442efbfcd86d534a148e97943402fd4` (`merge: protection R&D cycle 6
(native PE/ELF, iOS/Android/Python/Web auditing, chunked asset encryption, AI failure
classification)`), which merges cycle-6 feature commit `e049788` and docs/evidence commit `7ecd302`
on top of the v0.3.0 version-bump commit `ce950a2`. All findings and line numbers below were checked
against clean `git archive 18a1b5b` snapshots (one default and one with
`-c core.autocrlf=false`) extracted to the approved temp directory; both snapshots and all
reproduction files were removed after the review.
Status: review only; no source edits, no commit, no push. The only file written by the reviewer is
this document.

Snapshot note (line endings): the local Windows Git config has `core.autocrlf=true` and the repo has
no `.gitattributes`, so the default `git archive` extraction (and the local working tree) converts
committed LF text blobs to CRLF. The committed blobs are LF. This affects only local line-ending
bytes (for example the web fixture self-test and the human-harness fixture-hash test fail on CRLF
extractions and pass on the LF snapshot). Findings below cite committed-snapshot line numbers, which
are identical in both extractions.

Concurrent working-tree changes observed during the review (out of scope, not reviewed): modified
`Cargo.lock`, `Cargo.toml`, `crates/nrea-cli/Cargo.toml`, `crates/nrea-cli/src/main.rs`,
`crates/nrea-scan/src/native.rs`, `crates/nrea-scan/src/scan.rs`; new `crates/nrea-plan/`,
`integrations/architecture/`, `fixtures/architecture-demo/`, `benchmarks/raw/multi-model-research/`,
`scripts/multi-model-research.ps1`, `scripts/regression-benchmarks.ps1` and related untracked files
(Mach-O parser/planner work in progress). The working tree was clean when the review started; all
authoritative gates and reproductions were run on the clean `18a1b5b` snapshots.

Live repository state observed during the review (read-only GitHub API / `gh`):
- Tag `v0.3.0` is annotated tag `23755a86...` -> commit `ce950a20877881a1da17563a67ebb46e0854760e`
  (`chore: bump workspace version to 0.3.0`, 2026-12-16T18:05:40+02:00), which is the parent of
  cycle-6 feature commit `e049788`/merge `18a1b5b` (18:16:24+02:00). **v0.3.0 does not contain
  cycle 6.**
- GitHub release `v0.3.0` was published at 2026-12-16T16:07:29Z. At ~16:17Z the API showed the
  release with an empty asset list and the `release` workflow run for `ce950a2` still in progress;
  by 16:20:27Z–16:22:31Z the release showed all six expected assets (`nrea-{windows-x86_64.exe,
  linux-x86_64, macos-x86_64}` plus `.sha256`) and `release` workflow run `49841739667` was
  completed/success. The `ci` workflow on `18a1b5b` was also completed/success by 16:20Z. The live
  state moved during the review; findings below use the state observed at each timestamp.

## Scope

1. Verify round-6 findings R6-1–R6-8 and residuals in `docs/security-review-round6.md` against
   `18a1b5b`.
2. Review cycle-6 merged code:
   - Native PE/ELF metadata parser `crates/nrea-scan/src/native.rs` + `scan.rs` integration and
     `crates/nrea-cli/tests/native_audit.rs`.
   - Chunked AES-256-GCM streaming asset encryption `crates/nrea-assets/src/lib.rs`, CLI
     `crates/nrea-cli/src/main.rs` assets commands and `crates/nrea-cli/tests/assets.rs`.
   - New Node adapters `integrations/android/scan-apk.mjs`, `integrations/ios/scan-ipa.mjs`,
     `integrations/python/scan-python.mjs`, `integrations/web/scan-web.mjs` and their tests/fixtures.
   - AI Shield harness changes `scripts/run-ai-benchmark.py`, new `scripts/summarize-ai-runs.py` and
     Python tests.
   - QA/release scripts `scripts/verify-all.{ps1,sh}`, `scripts/verify-release.{ps1,sh}`,
     `.github/workflows/release.yml`, install scripts and docs accuracy.
3. Run read-only quality gates on clean snapshots and write this review.

## Methodology

- Static reading of the cycle-6 diff (`ce950a2..18a1b5b`, i.e. `e049788` + `7ecd302` + merge) and all
  in-scope files, plus targeted searches for path/secret leakage and dangerous patterns.
- Manual reproductions in temporary directories under the approved temp location: crafted ELF with
  oversized debug-section sizes; CRC-corrupt JAR budget probe; regex timing probes for Android/iOS/
  Web adapters; AI harness malformed-response probe; streaming asset CLI roundtrip/key-leak probe;
  iOS binary-plist extreme-date probe; summarizer run on committed raw evidence.
- Read-only gates on clean `18a1b5b` snapshots: Rust fmt/clippy/test with a separate temp
  `CARGO_TARGET_DIR`, Node adapter/fixture tests, Python tests, schema validation, secret scan,
  shell/PowerShell syntax checks, README link check, raw-evidence cross-checks.
- Live GitHub API/`gh` observation of tag/release/workflow state (read-only).

## Round 6 findings verification

| # | Round 6 finding | Status at `18a1b5b` | Evidence / notes |
|---|---|---|---|
| R6-1 | Medium: three public docs contradicted committed paid Nexus Auto runs | **Fixed** | `docs/js-large-benchmark.md:4-5,163-166`, `docs/dotnet-reconstruction.md:20-22,119-122,284`, `docs/js-hardening-research.md:6-7,114-124` now document the owner-authorized Nexus Auto runs, filenames, 3-run pass rates and reported costs. Independent sums of committed raw JSON match exactly: `js-protect-demo-large/llm-reconstruct-*.json` 12 files = `$0.67963923`; `dotnet-reconstruction/llm-*.json` 6 files = `$0.054832`; `js-protect-demo/llm-reconstruct-strong2*.json` 3 files = `$0.1517147`. Owner approval itself is stated in docs and cannot be independently verified from the repository. |
| R6-2 | Low: JAR read-error path bypassed decompression budget | **Fixed** (code; no read-error regression test added) | `crates/nrea-scan/src/jar.rs:508-524` now subtracts bytes actually read on `Err` (or sets `budget = 0` when over the cap); `:526-535` keeps the overflow guard. Independent probe: 12 stored 3 MiB `.class` entries (37,749,866-byte JAR, random data to stay under 100:1 ratio) with corrupted CRCs -> 10 entries (`C0`–`C9`) recorded `could not be read: Invalid checksum` (30 MiB charged against the 32 MiB budget), then `C10`/`C11` were skipped with `exceeds remaining inspection budget 2097152 bytes`; `complete=false`. Residual: no unit test was added specifically for a corrupt-CRC/read-error entry. |
| R6-3 | Low: WASM/server-isolation e2e evidence hygiene gaps | **Fixed** | `scripts/wasm-e2e.ps1:279-291,314-329` scrubs `.json/.txt/.html/.md/.js/.wat` and applies the generic drive-path regex (`[A-Z]:[\\/]`) to all of them; `scripts/server-isolation-e2e.ps1:63-76` checks user path, generic drive path, repo root and temp paths. |
| R6-4 | Low: asset key `create_new` TOCTOU/docs/test residual | **Fixed** | `crates/nrea-assets/src/lib.rs:753-795` creates the final key path with `create_new` (`0600` on Unix) and removes it on write failure (no pre-check + rename); `docs/asset-protection.md:288-291` describes `create_new`/race behavior accurately; unit test `asset_key_file_roundtrip_refuses_overwrite_and_rejects_bad_keys` (`:1919-1975`) includes `no-version.key` and `wrong-version.key` cases. |
| R6-5 | Low: benchmark sanitizer missed comma-joined linker flags | **Fixed** | `crates/nrea-benchmark/src/bench.rs:71-114` handles separator-joined flags; regression test `sanitize_command_strips_absolute_paths_including_flag_attached` (`:518-549`) covers `-Wl,-rpath,/home/alice/lib` -> `-Wl,-rpath,lib` and `-Xclang,/opt/private/inc` -> `-Xclang,inc`; `cargo test --workspace` passes. |
| R6-6 | Low: dotnet-reconstruction task-suite description overstated cases | **Fixed** | `benchmarks/tasks/dotnet-demo-reconstruction.json` has 2 tasks / 11 cases (F1 5 + F2 6); `docs/dotnet-reconstruction.md:202,210,291` describes 11 `function_io` cases / 2 tasks and documents F3 `Entitlements.Fingerprint` as self-test/CLI-only and excluded from the scored suite. |
| R6-7 | Low: release-state/stale-count docs at `0ea158e` | **Fixed for the original 0.2.0 items; new stale items found (R7-6)** | `CHANGELOG.md` has `[0.2.0] (released)` plus round-5/6 and PR #1 entries; `README.md:51` states latest release `v0.3.0`; `RELEASE-GATES.md` G10 and `STATUS.md` updated; `docs/support-matrix.md` has server-isolation 28/28 and peak-memory row MEASURED. However the same file still has stale cycle-6 rows/counts and release-state docs at `18a1b5b` contradict the live v0.3.0 tag/release — reported as R7-6. |
| R6-8 | Low: release workflow least-privilege/green-CI gate | **Fixed** (SHA-pinning residual) | `.github/workflows/release.yml:6-32,72-94` has workflow-level `contents: read`, `preflight` with `contents: read` + `actions: read` that requires a completed green `ci.yml` run for the tagged commit, `build` with `contents: read`, and `contents: write` only on `publish`. Live check: `release` workflow run `49841739667` for `v0.3.0` (`ce950a2`) completed success and all six assets are present (observed 16:20:27Z–16:22:31Z). Residual: actions remain tag-pinned (`@v4` etc.), not commit-SHA pinned. |

### Earlier residuals

- **R4-9 (unchanged, documented residual):** historical tracked evidence still contains local repo
  path `D:\Nrea` (no usernames/secrets): `benchmarks/raw/dotnet-demo/llm-baseline.json:186` (and the
  other dotnet-demo LLM files), `benchmarks/results/dotnet-demo-dashboard.html`, and
  `autopilot/MISSION.md`. Independent scan of the cycle-6 new evidence/fixtures/docs found no real
  personal paths, usernames or secrets; the only path-like hits in new files are the intentional
  synthetic `/home/ci/build/pricing_engine.py` fixture path and documentation examples.
- **Round 3 residuals N2/N3/N11/N7:** unchanged (Unix private archive permissions, cleanup edge
  cases, dry-run wording and external adapter probes).
- **Other round-5 residuals unchanged:** descendant processes not killed on timeout/drain detach;
  `strip_root_prefix` edge cases; asset verification/signing uses canonical parsed-manifest bytes
  and local lstat/open TOCTOU windows; `--require-signature` without pinned key reports
  `signature_trusted: null`; legacy whole-file encryption memory cap; server-isolation limiter
  cleanup/eviction; direct `scan_jar_file` symlink callers; third-party tool behavior.

## New findings

| # | Severity | File:line | Issue | Impact / evidence | Fix |
|---|---|---|---|---|---|
| R7-1 | **Medium** (supply-chain verification) | `scripts/verify-release.ps1:237-302`; `scripts/verify-release.sh:182-255` | Release verification scripts execute the downloaded binary **before/regardless of** SHA-256 verification. The checksum loop records failures in `$failures`/`FAILURES` but does not abort or gate the smoke section; `verify-release.ps1:295-352` runs the downloaded `nrea-windows-x86_64.exe` (`--version`, `doctor --json`, `scan`) even when `$shaStatus` is `MISMATCH`/`FAIL`, and `verify-release.sh:250-255` does `chmod +x` and executes the downloaded `nrea-linux-x86_64` even when its checksum status is not `MATCH`. | A tampered, corrupted or substituted release asset (the exact condition the script exists to detect) is executed on the verifier's Windows/Linux host before the script reports the mismatch. Preconditions: release asset/GitHub account compromise, mirror/MITM despite HTTPS, or local asset tampering, plus operator running the verifier. | Gate all smoke execution on every expected binary having `shaStatus == "MATCH"` and zero failures so far (or verify the specific binary immediately before executing it); fail closed without executing on any checksum/metadata failure. Add a test/negative check with a deliberately mismatched local fixture. |
| R7-2 | Low | `crates/nrea-scan/src/native.rs:1056` | Unchecked `u64` addition `debug_section_bytes += s.size` while summing untrusted ELF section sizes (each up to `u64::MAX`; out-of-bounds sections are only noted, not rejected). | Crafted 352-byte ELF64 with two `.debug_*` sections declaring size `0x8000000000000000`: debug `nrea scan` panics `attempt to add with overflow` at `native.rs:1056:13` (exit 101). Release profile (`Cargo.toml` `[profile.release]`, no `overflow-checks`) wraps silently and reports a wrong total debug-section byte count. Local DoS in debug/overflow-checked builds; incorrect evidence in release. | Use `checked_add`/`saturating_add` and mark the audit `incomplete` with a note on overflow (or reject sections whose `size`/`offset+size` exceed file length when summing); add a unit regression test with huge section sizes. |
| R7-3 | Low | `integrations/android/scan-apk.mjs:896-909`; `integrations/ios/scan-ipa.mjs:708-711` | Quadratic regex/parser behavior on hostile manifest/plist text within the default 2 MiB parse limits. Android `parsePlainManifest` global `componentRe = /<(activity-alias\|activity\|service\|receiver\|provider)\b([^>]*)>/gi` scans to end for `>` from each `<activity` when no `>` exists; iOS `parseXmlPlist` cleaning regexes `/<!--[\s\S]*?-->/g` and `/<\?[\s\S]*?\?>/g` scan to end for each unclosed `<!--`/`<?`. | Measured direct parser calls: Android 256 KiB of repeated `<activity ` (no `>`) = 2,269 ms (quadratic; 2 MiB `maxManifestBytes` modeled ~145 s); iOS 256 KiB of repeated `<!--` (no `-->`) inside `<plist>` = 2,856 ms (2 MiB `maxPlistBytes` modeled ~183 s). Reachable via `scanArchive` (`scan-apk.mjs:1164` -> `parseManifestBuffer`/`parsePlainManifest`; `scan-ipa.mjs:1594` -> `parsePlistBuffer`/`parseXmlPlist`) on a hostile APK/IPA; local/CI CPU DoS bounded by input caps. | Replace lazy-regex full-text scans with linear scanners (e.g., loop over `indexOf(">")` / `indexOf("-->")` with a step/work budget), or lower the manifest/plist byte caps and add a parse work/time limit; add adversarial repeated-open-token tests. |
| R7-4 | Low | `integrations/web/scan-web.mjs:297-307`; `integrations/web/scan-web.mjs:434-448` | Quadratic regex behavior on hostile HTML/JS within default text limits. `analyzeHtml` `scriptRe = /<script\b([^>]*)>([\s\S]*?)<\/script\s*>/gi` scans to end for `</script` from every unclosed `<script>`; `countInternalComments` `/(^\|[\s;{}])(?:\/\/[^\r\n]*\|\/\*[\s\S]*?\*\/)/gm` scans to end for `*/` from every unclosed `/*`. | Measured: `analyzeHtml` on 512 KiB of repeated `<script>` = 5,747 ms (single file at `maxTextBytes` 512 KiB; 8 such files within 4 MiB `maxTotalTextBytes` modeled ~46 s); `scanRelease` on a 512 KiB `.js` file of repeated ` /*` = 13,986 ms (8 files modeled ~112 s). Reachable by scanning a hostile web release directory; local/CI CPU DoS. | Rewrite HTML script/meta scanning and comment scanning as linear indexOf/state-machine loops with bounded iterations, or add a per-file scan work/time budget; add adversarial tests. |
| R7-5 | Low | `scripts/run-ai-benchmark.py:543-558,560-610,668-683` | Malformed provider JSON **shape** causes uncaught exceptions. `call_openai_compatible` does `choice["message"]["content"]` and `dict(data.get("usage", {}))`; `call_anthropic`/`call_google` index nested fields similarly. `main()` catches only `URLError, KeyError, IndexError, TimeoutError, OSError, JSONDecodeError` — not `TypeError`/`ValueError`. | Direct probe with monkeypatched `post_json`: response `{"choices":[{"message":{"content":"hi"}}],"usage":null}` -> `TypeError: 'NoneType' object is not iterable`; `{"choices":[{"message":null}],"usage":{}}` -> `TypeError: 'NoneType' object is not subscriptable`; `{"choices":"bad","usage":{}}` -> `TypeError: string indices must be integers`. Aborts the entire benchmark run mid-way and loses results of prior paid calls (output JSON is written only after all tasks). No key leakage observed. | Validate response shape (require dict/choices/message/usage) or catch `TypeError`/`ValueError` in `main()` and classify as `provider_error`; consider persisting partial results incrementally; add tests for `usage: null`, `message: null`, non-dict `choices`/`content`/`candidates`. |
| R7-6 | Low (documentation / release state) | `CHANGELOG.md:6-8`; `docs/support-matrix.md:18,38,49-50,64`; `docs/SUBMISSION-CHECKLIST.md:60-65`; `docs/launch-drafts.md:6`; `docs/release-candidate.md:5,15-22,111-112`; `docs/release-verification.md:15,93-95` | Release-state and coverage docs in `18a1b5b` are internally contradictory and stale. `CHANGELOG.md:6` labels `[0.3.0] — 2026-12-16 (released)` while `:8` adds cycle 6 under `(unreleased branch feat/protection-cycle6)`; tag `v0.3.0` points to `ce950a2` (parent of cycle 6), so the released 0.3.0 does not contain cycle 6. `SUBMISSION-CHECKLIST.md:60-65` still says v0.3.0 tag/release missing/404 and workspace version still 0.2.0; `launch-drafts.md:6` says published release is v0.2.0 and v0.3.0 not verified; `release-candidate.md:5,15-22` says latest verified v0.2.0, v0.3.0 candidate `b574537`, tag 404, version 0.2.0, and `:111-112` says Android/Python adapters are in progress. `docs/support-matrix.md` still lists `checked=50 failed=0` (actual 63), asset tests `11 unit + 10 CLI` (actual 15 + 12), AI harness `22 tests` (actual 27), and rows `Android / iOS / Swift / Kotlin / Java | Planned | ... no platform adapter` (`:49`) and `Python distributions / Godot | Planned | No adapter` (`:50`) despite the new Android/iOS/Python/Godot adapters in this same snapshot. `docs/release-verification.md:15,93-95` documents default `v0.2.0` and an assets-empty live note as of 16:13Z (honest then, now outdated: assets appeared by 16:20:27Z; script defaults remain `v0.2.0`). Cycle-6 raw summaries for python/web/native record toolchain `nrea 0.2.0` although workspace version is 0.3.0 at `18a1b5b` (evidence generated before the version-bump commit). | Readers/reviewers cannot tell what v0.3.0 contains or which adapters/tests are current; public docs contradict live release state and committed evidence (no code security impact). | Update `CHANGELOG.md` to separate released 0.3.0 (`ce950a2`, cycle 5) from unreleased cycle-6 changes (or retag next release); refresh `SUBMISSION-CHECKLIST.md`, `launch-drafts.md`, `release-candidate.md`, `release-verification.md` with live v0.3.0 assets/hashes (or a dated note); correct support-matrix rows/counts; note/re-generate evidence version. |
| R7-7 | Low (QA coverage) | `scripts/verify-all.ps1:386-397,438-447`; `scripts/verify-all.sh:239-248,270`; `docs/testing.md:90-104,111-118` | The documented one-command verification harness omits cycle-6 fixture self-tests and one e2e script: neither script runs `fixtures/ios-demo/test-fixture.mjs` (6 tests), `fixtures/web-demo/fixture-self-test.mjs` (12 checks), or `fixtures/native-audit-demo/self-test.ps1`/`.sh` (9/9 checks), and the `-RunE2E`/`--run-e2e` list omits `scripts/native-audit-e2e.ps1` (present in the tree). `docs/testing.md` lists the same incomplete sets. | Regressions in iOS/web fixture checks, native fixture self-tests and native-audit e2e would not be caught by `verify-all`, despite the docs saying it runs deterministic adapter and fixture tests. All listed suites pass when run manually. | Add the missing fixture tests and `scripts/native-audit-e2e.ps1` to both harness scripts (and docs); keep the per-file presence checks so absent optional files still skip cleanly. |
| R7-8 | Low (evidence validation) | `benchmarks/raw/android-demo/summary.json:1`; `benchmarks/raw/ios-demo/summary.json:1`; `scripts/validate-schemas.py:17,45` | New Android/iOS demo summaries start with a UTF-8 BOM (bytes `EF BB BF`). `validate-schemas.py` reads with `encoding="utf-8"` and skips files that fail JSON parse, printing `SKIP ... Unexpected UTF-8 BOM`. At `18a1b5b` schema validation reports `checked=63 failed=0` with 5 BOM skips: new `android-demo/summary.json` and `ios-demo/summary.json` plus pre-existing `electron-demo/summary.json`, `js-hardening-research/sizes.json`, `unreal-demo/summary.json`. | The new cycle-6 summary evidence is not schema-validated (the schema check reports success while silently skipping these files). No secret/path content issue found. | Write evidence JSON as UTF-8 without BOM (fix the e2e PowerShell writers) and/or make `validate-schemas.py` decode with `utf-8-sig`; regenerate the two new summaries and consider fixing the three pre-existing BOM files. |

## Verified-good controls

- **Secrets/personal paths:** `python tools/secret_scan.py --all` passes on the clean `18a1b5b`
  snapshot and on the working tree. Independent scans found no real personal paths/usernames, PEM/
  cloud/API tokens or key material in cycle-6 files; new evidence/fixtures/docs are clean (only
  intentional synthetic `/home/ci/build/...` fixture text and documentation examples). Only the
  documented historical R4-9 `D:\Nrea` mentions remain in old dotnet-demo evidence and
  `autopilot/MISSION.md`.
- **Native PE/ELF parser (apart from R7-2):** bounded file size (256 MiB), PE section/debug-entry
  caps (96/64), ELF section/shstrtab caps (4,096/4 MiB), 4 KiB CodeView/debuglink reads, checked
  offsets in `read_at`, validated magic/headers; PE/ELF debug paths reduced to sanitized basenames
  (drive/colon/control stripping, 128-char cap) and directory components never stored/echoed;
  corrupt/truncated/unsupported/Mach-O inputs fail closed with `complete=false`; `scan.rs` records
  native failures/truncation/incompleteness and updates `complete`; integration tests assert no local
  paths in reports; fixture baseline 5 native findings vs stripped 0 verified against raw JSON.
- **Chunked asset encryption:** per-chunk fresh random 96-bit nonces; AAD binds domain,
  SHA-256(exact header line), length-prefixed user AAD, chunk index and final flag; header hash binds
  magic/schema/algorithm/random 128-bit stream_id/chunk size/chunk count/plaintext length/AAD digest;
  strict total-length and trailing-byte checks; duplicate/reorder/splice/truncation/wrong-key/
  wrong-AAD fail closed; empty and exact-multiple chunk counts handled; partial output removed on
  failure; `create_new` outputs with `0600` on Unix; legacy JSON envelope decrypt preserved; O(chunk)
  buffers and checked size arithmetic; key loader requires `schema_version == "1.0"`, algorithm and
  64-hex key, never echoes key material. Manual CLI probe: stream encrypt/decrypt roundtrip matched,
  outcome JSON (`format: stream`, `nonce: null`, hashes) contained no key hex, wrong AAD exited 1
  with no output left, existing output refused with exit 2. Unit/CLI tests cover tamper/truncate/
  reorder/splice/wrong key/empty/multi-chunk/legacy (`crates/nrea-assets` 15, `assets.rs` 12).
- **Node adapters (apart from R7-3/R7-4):** ZIP parsing bounds (archive/CD/entry/name/ratio/byte
  budgets, single-disk, non-ZIP64, encrypted/unsupported/duplicate entries reported uninspected,
  bounded `inflateRawSync` with `maxOutputLength`, CRC-32 checked), no extraction to disk, no
  execution/eval/network; AXML/string-pool/XML/binary-plist parsers bounds-checked with node/depth/
  string/array limits; XML/binary plist dicts use null-prototype objects and fixed-key lookups
  (`hasOwnProperty`), AXML attribute keys whitelisted, so no prototype pollution found; hostile
  entry names normalized (drive/control/traversal stripped, colon replaced, 512-char cap), raw names
  are not emitted in scan reports, secrets/source-map content/PYC paths are redacted to labels/counts
  only; per-archive/global budgets enforced in `scanArchive`/`processFile`; CLI exit codes 0/1/2,
  report path hygiene, symlink skipping in directory walks, no temp files created by adapters; tests
  verify temp cleanup and hostile names. Counts: Android 20+6, iOS 20+6, Python 13 (+ fixture
  10/10), Web 15+12.
- **AI Shield harness:** `--confirm-spend` guard still required for all providers (including local);
  API keys only from environment; failure classification is deterministic and ordered
  (none -> timeout -> budget_exhausted -> provider_error -> wrong_answer/parse_error), with
  `finish_reason`/token usage/`failure_summary` recorded; older raw files supported by derived
  classification; summarizer skips malformed JSON with safe relative labels and ignores non-benchmark
  JSON; manual run on `benchmarks/raw/js-protect-demo` produced 12 runs/36 tasks/33 passed,
  cost `$0.28704809`, failure counts `budget_exhausted=3` (baseline 9/9, terser 9/9, obfuscated 8/9,
  strong2 7/9) matching docs, with no absolute paths in Markdown output. 27 + 4 Python tests pass.
- **QA/release/install scripts (apart from R7-1/R7-7):** install scripts verify SHA-256 before
  staging/executing and default to `v0.3.0`; `verify-all` scripts collect failures, capture logs to
  unique temp dirs cleaned in `finally`/`trap`, and use PowerShell process APIs; `verify-release`
  validates metadata/tag/draft/asset set/size/checksum format/API digest and cleans temp dirs;
  `release.yml` has least-privilege permissions and green-CI preflight; shell scripts pass `bash -n`,
  PowerShell scripts parse with 0 errors.
- **Docs/evidence spot checks:** README local links 29/29 resolve; benchmark-results counts match
  raw JSON (Android 15 findings, iOS 18, Python adapter 18, Web 21, native baseline 6 total/5 native,
  stripped 1 total/0 native); fixture sizes/hashes match (APK 4,713 B `0b6aeda1...050748b`, IPA
  4,046 B `f449a6ed...fe03bb4`, web 13 files 4,135 B LF, literature doc 63 unique URLs); all new
  auditing docs' limit defaults match code; asset-protection stream format/AAD layout matches code.
- **Workflows/hooks:** no `pull_request_target`; no `secrets.*` in workflows; CI/dogfood/secret-scan
  use `contents: read`; hooks call `secret_scan.py`; `.gitignore` secret patterns unchanged.

## Checks and test results

Snapshots: clean `git archive 18a1b5b` extractions to `<TEMP>\opencode\nrea-snap-18a1b5b` and
`nrea-snap-18a1b5b-lf` (`-c core.autocrlf=false`); temp target dir `nrea-target-18a1b5b`; all
removed after review. Free RAM ~16.7 GiB, D: free ~186 GiB before build.

- `cargo fmt --all -- --check` (snapshot, default and LF) — **exit 0 (pass)**.
- `cargo clippy --workspace --all-targets -- -D warnings` (snapshot) — **exit 0 (pass)**.
- `cargo test --workspace` (snapshot) — **exit 0: 189 passed; 0 failed; 0 ignored** across test
  binaries: `nrea-assets` 15, `nrea-benchmark` 5, `nrea-cli` main 0, `assets.rs` 12, `fuzz_like.rs` 5,
  `godot_audit.rs` 5, `harden.rs` 3, `harden_security.rs` 8, `integration.rs` 13, `jar_security.rs` 4,
  `java_audit.rs` 2, `native_audit.rs` 5, `provenance.rs` 4, `report_llm.rs` 5, `security_extra.rs`
  16, `nrea-core` 17, `nrea-harden` 3, `nrea-integrity` 5, `nrea-protect` 0, `nrea-report` 5,
  `nrea-scan` 57; doc-tests 0.
- Node tests (snapshot):
  - `node --test integrations/android/scan-apk.test.mjs` — 20 passed, 0 failed.
  - `node --test fixtures/android-demo/test-fixture.mjs` — 6 passed, 0 failed.
  - `node --test integrations/ios/scan-ipa.test.mjs` — 20 passed, 0 failed.
  - `node --test fixtures/ios-demo/test-fixture.mjs` — 6 passed, 0 failed.
  - `node --test integrations/python/scan-python.test.mjs` — 13 passed, 0 failed.
  - `node --test integrations/web/scan-web.test.mjs` — 15 passed, 0 failed.
  - `node fixtures/web-demo/fixture-self-test.mjs` (LF snapshot) — 12/12 checks passed.
  - `python fixtures/python-demo/build_fixture.py` + `python fixtures/python-demo/release/app.py
    --self-test` (LF snapshot) — 10/10 checks passed.
  - Native-audit fixture self-test (`fixtures/native-audit-demo/self-test.ps1`) was not re-run
    (requires the committed PE fixtures executed natively and WSL ELF run); committed raw
    `fixture-self-test.txt` records 9/9 checks and raw scan JSON counts were verified.
- Python tests (LF snapshot):
  - `python scripts/test_run_ai_benchmark.py` — 27 tests, OK.
  - `python scripts/test_summarize_ai_runs.py` — 4 tests, OK.
  - `python scripts/test_dotnet_reconstruct_prep.py` — 8 tests, OK.
  - `python benchmarks/human/test_human_harness.py` — 11 tests, OK (on the CRLF default extraction
    this one fixture-hash test fails due to line-ending conversion, not a repo defect).
  - `python scripts/human-benchmark.py --self-test` — self-test OK (2/5 as expected).
- `python tools/secret_scan.py --all` — snapshot: `secret scan ok (--all)`, exit 0; working tree:
  `secret scan ok (--all)`, exit 0.
- `python scripts/validate-schemas.py` — snapshot: `checked=63 failed=0`, exit 0, with 5 BOM skips
  (see R7-8); working tree run: `checked=63 failed=0` (4 BOM skips printed at that moment; concurrent
  files were appearing).
- Syntax checks (LF snapshot): `bash -n scripts/verify-all.sh`, `scripts/verify-release.sh`,
  `scripts/install.sh` — all exit 0; PowerShell parser on `verify-all.ps1`, `verify-release.ps1`,
  `install.ps1`, `android-e2e.ps1`, `ios-e2e.ps1`, `python-e2e.ps1`, `web-e2e.ps1`,
  `native-audit-e2e.ps1` — 0 parse errors each.
- README local link check — 29 local links, 0 missing.
- Manual reproductions (all in temp dirs under approved temp, cleaned up after review):
  1. ELF overflow probe (R7-2): 352-byte ELF64 with two `.debug_*` sections size
     `0x8000000000000000`; debug `nrea scan` panicked `attempt to add with overflow` at
     `crates/nrea-scan/src/native.rs:1056:13`, exit 101.
  2. JAR CRC budget probe (R6-2): 12 stored 3 MiB random-data `.class` entries, corrupted CRCs,
     37,749,866-byte JAR; `C0`–`C9` `could not be read: Invalid checksum`, `C10`/`C11` skipped with
     remaining budget 2,097,152 bytes; `complete=false`.
  3. Regex timing probes (R7-3/R7-4): Android 80 KiB -> 237 ms, 256 KiB -> 2,269 ms; iOS 32 KiB ->
     43 ms, 256 KiB -> 2,856 ms; Web `analyzeHtml` 64 KiB -> 83 ms, 512 KiB -> 5,747 ms; Web
     `scanRelease` 512 KiB JS unclosed comments -> 13,986 ms.
  4. AI harness malformed-response probe (R7-5): `usage: null`, `message: null`, non-object `choices`
     raised uncaught `TypeError`s from `call_openai_compatible`; `choices: []` raised `IndexError`.
  5. Streaming asset CLI probe: stream encrypt/decrypt roundtrip byte-identical; no key hex in
     JSON reports/stdout/stderr/ciphertext/plaintext; wrong AAD exit 1 with no partial output;
     existing output refused exit 2.
  6. iOS binary-plist extreme-date probe: `parseBinaryPlist` on a date object with seconds `1e30`
     threw `RangeError: Invalid time value` (not `PlistFormatError`); `scanArchive` catches generic
     errors and reports a fail-closed `Info.plist could not be parsed` finding (minor robustness
     residual).
  7. Summarizer probe on `benchmarks/raw/js-protect-demo`: 12 runs, 36 tasks, 33 passed, cost
     `$0.28704809`, `failure_counts {none:33, budget_exhausted:3}`, no absolute paths in Markdown.

## Residual risks

- R4-9 historical tracked evidence still contains local repo path `D:\Nrea` (no usernames/secrets).
- Round 3 residuals N2/N3/N7/N11 and the round-5 residuals listed above remain open/documented.
- R7-1: `verify-release` scripts execute unverified downloaded binaries before checking checksums.
- R7-2: unchecked ELF debug-section byte sum (debug panic, release wrap).
- R7-3/R7-4: bounded-but-quadratic parser/regex CPU cost on hostile Android manifest, iOS plist,
  and web HTML/JS inputs.
- R7-5: uncaught `TypeError` on malformed provider response shapes in `run-ai-benchmark.py`.
- R7-6/R7-7/R7-8: stale release-state/support-matrix docs, verify-all coverage omissions, BOM-skipped
  evidence summaries.
- Exported `readZipDirectory` helpers in the Android/iOS adapters (used for fixture self-tests) do not
  apply the cumulative inspected-byte budget that `scanArchive` enforces; library callers on hostile
  archives would be bounded per entry/ratio/archive size but not by a total decompression budget.
- iOS `parseBinaryPlist` throws `RangeError` instead of `PlistFormatError` on extreme finite date
  values (handled fail-closed by `scanArchive`).
- Node/Python adapters check file size via `stat` then read the file; a concurrent local growth/
  replacement race can allocate more than the configured cap before the post-read length check
  (local TOCTOU only; directory walks skip symlinks).
- Release workflow actions are tag-pinned rather than commit-SHA pinned; `verify-release.sh` default
  version remains `v0.2.0` after v0.3.0 assets became live; `verify-release` smoke checks trust
  GitHub-hosted downloads once checksum matches (no publisher signing).
- Cycle-6 raw evidence records toolchain `nrea 0.2.0` though the workspace version is `0.3.0` at
  `18a1b5b`.
- Paid-LLM evidence in the repository (now including cycle-6 runs) relies on owner approval stated in
  docs; approval cannot be independently verified from the repository.

## Post-review remediation (implementer, 2026-12-16, branch feat/protection-cycle7)

The review above is preserved as the snapshot verdict on `18a1b5b`. Fixes applied on
`feat/protection-cycle7` after the review:

| # | Status | Remediation |
|---|---|---|
| R7-1 | Fixed | `scripts/verify-release.ps1` and `scripts/verify-release.sh` now track per-binary SHA-256+size verification and refuse to execute the downloaded Windows/Linux binary unless verification passed; verified live against v0.3.0 (both scripts PASS, `nrea 0.3.0` smoke). Default version updated to `v0.3.0`. |
| R7-2 | Fixed | ELF and PE debug-section byte totals use `saturating_add` in `crates/nrea-scan/src/native.rs`, eliminating debug overflow panic / release wrap on crafted sizes. |
| R7-3 | Fixed | Android plain-manifest and iOS XML-plist prolog cleanup replaced with linear scans (no catastrophic regex); hostile inputs measured in milliseconds; existing adapter/fixture tests pass. |
| R7-4 | Fixed | Web comment scanning and HTML script/meta parsing replaced with linear index scans; existing adapter/fixture tests pass (fixture LF deterministic checkout enforced by `.gitattributes`). |
| R7-5 | Fixed | `call_openai_compatible` validates response object/choices/message/usage shapes and raises clear errors instead of uncaught `TypeError`; Python tests pass (27). |
| R7-6 | Fixed | CHANGELOG moved cycle-6 items to `## [0.4.0] — unreleased` and added cycle-7 entries; README/support-matrix updated (Mach-O, planner, architecture, regression, multi-model, current test counts); v0.3.0 release-state docs (`release-candidate.md`, `release-verification.md`, `SUBMISSION-CHECKLIST.md`, `launch-drafts.md`) updated with live verified assets/hashes; install scripts default v0.3.0. |
| R7-7 | Fixed | `scripts/verify-all.ps1`/`.sh` now include iOS/web fixture tests, architecture adapter/fixture tests, and architecture/native-audit/macho e2e scripts. |
| R7-8 | Fixed | Normalized all `benchmarks/**/*.json` to UTF-8 without BOM (5 files) and updated Android/iOS/Unreal/Electron e2e scripts to write UTF-8 no BOM; `validate-schemas.py` now checks 97 files with 0 failures and no BOM skips. |

Residual items not changed in this pass remain documented above (readZipDirectory cumulative budget,
iOS extreme-date RangeError handled fail-closed, local stat/read TOCTOU, actions tag-pinning, paid
LLM approval provenance, historical R4-9 paths).

## Overall verdict

The merged `18a1b5b` snapshot contains **no High or Critical code security defect** in the reviewed
cycle-6 code, and **all round-6 findings R6-1–R6-8 are fixed** (R6-7 for the original 0.2.0 items,
with new stale doc items in R7-6; R6-2 fixed in code with a minor missing regression test). The new
controls are substantially sound: native parser bounds/redaction/fail-closed behavior, chunked
AES-256-GCM format/AAD/cleanup/legacy compatibility, Node adapter ZIP/plist/AXML bounds and path/
secret hygiene, AI harness spend guard/classification/backward compatibility, and release workflow
least-privilege/green-CI gating all verified.

The main new finding is **R7-1 (Medium)**: `scripts/verify-release.ps1`/`.sh` execute downloaded
release binaries before/regardless of SHA-256 verification, defeating the verifier's purpose if an
asset is tampered with. Low findings are the native ELF overflow panic (R7-2), quadratic parser/regex
behavior in the Android/iOS/Web adapters (R7-3/R7-4), malformed provider-response handling in the AI
harness (R7-5), stale release-state/support-matrix docs (R7-6), verify-all fixture/e2e omissions
(R7-7), and BOM-skipped new evidence summaries (R7-8).

Release readiness: the **v0.3.0 tag/release (`ce950a2`) is published with all six assets and a green
release workflow** (observed 16:20:27Z–16:22:31Z), but it **does not contain cycle 6**; the cycle-6
merge `18a1b5b` is unreleased and its CI is green (observed 16:20Z). Recommend fixing R7-1 before
relying on the release-verification scripts, fixing R7-2–R7-5 in the next cycle, and correcting the
stale release-state/support-matrix docs and verify-all coverage before tagging a cycle-6 release.
No commit or push was performed by this reviewer.
