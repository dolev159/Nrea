# Security review round 10 — cycle-10 merged code and round-9 remediation verification

Date: 2026-12-16 (UTC)
Reviewer: independent read-only subagent review of merged branch `feat/protection-cycle11` at
commit `a5d4ed8921de0c41a7fcf7c812aacb049c89bdc6` (merged v0.7.0 release verification snapshot,
including release commit `3c465f9ea6acf21a338471807832bcf3e9936368`); no commit/push/merge performed
State reviewed: commit `a5d4ed8` (tree based on v0.7.0 release `3c465f9` plus live release
verification docs/evidence)
Status: review only; no source/test/evidence/doc edits other than this document. The only file
written by the reviewer is this document.

Working-tree note: concurrent out-of-scope working-tree changes by another session were observed
during the review (modifications under `crates/nrea-plan/`, `scripts/`, `fixtures/android-demo/`,
docs and deletion of regression-benchmark raw files). All findings and line numbers below were
checked against the committed `a5d4ed8` blobs (including `crates/nrea-plan` read via `git show
a5d4ed8:...`), not the moving working tree. In-scope cycle-10 files other than
`crates/nrea-plan/src/lib.rs` and `crates/nrea-plan/src/platform.rs` matched `a5d4ed8` at review
time. No repository snapshot was copied; probes used temporary directories under the approved temp
location and were removed after the review.

## Scope

1. Verify round-9 findings R9-1–R9-7 and residuals in `docs/security-review-round9.md` against
   `a5d4ed8`.
2. Review cycle-10 merged additions:
   - `integrations/tauri/scan-tauri.mjs` + tests and `fixtures/tauri-demo/`.
   - `integrations/unity/scan-il2cpp.mjs` + tests and `fixtures/unity-demo/il2cpp/`.
   - `integrations/javascript/verify-manifest.mjs` bounds/symlink/canonicalization changes and tests.
   - `integrations/dotnet/NreaVerifier.cs` canonicalization/bounds changes, demo and self-test.
   - `crates/nrea-plan` UnityFS mapping and platform integration.
   - `integrations/unity/scan-unityfs.mjs` discovery cap and test.
   - `scripts/verify-all.ps1` / `scripts/verify-all.sh` coverage changes.
   - `.github/workflows/*` action SHA pins and supply-chain docs.
   - New fixtures, evidence claims and docs updates for cycle 10.

## Methodology

- Static reading of the cycle-10 diff (`ebcb3e6..a5d4ed8`) and all in-scope files, plus targeted
  searches for execution/network/write patterns, path/secret leakage, integer bounds, recursion and
  memory amplification.
- Read-only probes in temporary directories under the approved temp location: crafted IL2CPP
  all-NUL string-table metadata timing/memory probe; crafted Tauri many-config retention probe;
  Windows default-checkout Unity IL2CPP fixture self-test reproduction; schema validation against
  committed `a5d4ed8` blobs; workflow pin/YAML checks; live GitHub release/tag/workflow checks.
- Read-only Node/Python test suites using existing repository scripts and existing `nrea` binaries
  (no cargo build/test was run, per instruction; no full `verify-all` run; no temp repo copy).
- No commit, push, merge or source edit was performed by this reviewer.

## Round 9 findings verification

| # | Round 9 finding | Status at `a5d4ed8` | Evidence / notes |
|---|---|---|---|
| R9-1 | Low: inaccurate v0.6.0 release-verification hashes/run and stale release-state docs | **Fixed** | `docs/release-verification.md:77-92` now records v0.7.0 tag commit `3c465f9`, release workflow run `49883501720`, and six assets. Live `gh release view v0.7.0` confirms not draft/prerelease, exactly 6 assets, sizes 5,852,672 / 7,447,456 / 5,990,960 matching `:81,83,85`, and GitHub API digests matching the documented hashes (`b30e50ff...`, `4313ed44...`, `f692bc03...`). Annotated tag object `235eb217...` dereferences to commit `3c465f9`; `gh run view` shows `49883501720`, CI `49883124285` and secret-scan `49883124111` all `success` for that commit. Default versions in `scripts/install.ps1:8`, `scripts/install.sh:5`, `scripts/verify-release.ps1:15`, `scripts/verify-release.sh:16` and `docs/installation.md:25` are `v0.7.0`; `docs/release-candidate.md` and `docs/launch-drafts.md` point at v0.7.0; `docs/SUBMISSION-CHECKLIST.md:42` says 90 sessions matching `docs/evidence/SESSIONS.md:5` and lists rounds 7–9/v0.7.0. Release checksums still rely on GitHub release access control (documented residual). |
| R9-2 | Low: `NREA-UNITYFS-*` planner mapping missing | **Fixed** | `crates/nrea-plan/src/lib.rs:1373-1374` dispatches UnityFS findings to `map_unityfs_finding` (`:2017-2076`) with truthful advisory mappings for `NREA-UNITYFS-001..005`, `scan-unityfs.mjs` command placeholders, `automated(false)`, no decompression/decryption/rewrite claims, and fallback for unknown UnityFS rules; `is_non_js_rule` includes `NREA-UNITYFS-` (`:2280`); `is_in_archive` includes it (`:1202`); `platform.rs:85` maps rules to Unity; unit test `unityfs_rules_map_to_truthful_actions` (`lib.rs:4089-4198`) covers all five rules and fallback avoidance. Cargo tests were not run per instruction; verified by code and test-source inspection. New cycle-10 families are not mapped (see R10-3). |
| R9-3 | Low: JS verifier missing size/file/depth/symlink bounds and stale docs | **Fixed** | `integrations/javascript/verify-manifest.mjs:41-46` adds manifest 16 MiB, signature 64 KiB, file-count 100,000, per-file 2 GiB and total 16 GiB caps plus 10,000-issue cap; `hashFileBounded` (`:67-88`) hashes in 1 MiB chunks and rejects symlinks/non-regular files; `walkFiles` (`:575-603`) skips symlinks and enforces file cap; manifest/signature reads use `lstat` and reject symlinks/oversize (`:655-672`, `:767-795`); issue cap installed at `:628-635`. Tests: 18 passed, 0 failed, 1 skipped (file symlink creation EPERM on this Windows host); linked-directory skip passed. Docs updated (`docs/sdk-verifiers.md:50-55`, `docs/sdk-verifiers.md` test table; Java/Python/JS READMEs). Residual: lstat-then-open/readFileSync TOCTOU windows remain; JS caps intentionally differ from Java/Python and are documented. |
| R9-4 | Low: Java artifacts contain self-test expected literals; doc claim false | **Partially fixed** | `docs/java-reconstruction.md:73-76` now explicitly discloses that artifacts naturally contain fixture self-test literals (for example `48804` in `Main.java`/`javap.txt` and self-test booleans), and `:143-146` keeps the limitation caveat. Artifacts were not changed: `benchmarks/raw/java-reconstruction/javap/javap.txt:400` still contains `long 48804l` and `benchmarks/raw/java-reconstruction/source/Main.java:28-29` still contains the q1 assertion/comment. No artifact-hygiene regression test was added (`scripts/test_java_reconstruct_prep.py` unchanged; 12 tests OK). Benchmark shortcutting risk on q1/e1–e4 remains a documented limitation rather than removed. |
| R9-5 | Low: summarizer aggregate cost overflow emits `Infinity` | **Fixed** | `scripts/summarize-ai-runs.py:333-357` adds finite-only `_finite_sum` using `math.fsum` and finite check; `_round_cost`/`_fmt_cost` handle `None` (`:360-365`); per-run and aggregate costs use them (`:519`, `:576`, markdown `:799+`); `json.dumps(..., allow_nan=False)` at `:963`. Tests: 14 tests OK, including `test_non_finite_costs_and_overflow_are_handled_without_invalid_json` (two `1e308` runs produce `null` cost, strict JSON parse without constants, markdown `n/a`; NaN/Infinity input values handled). |
| R9-6 | Low: native self-tests missing from default harnesses/docs | **Fixed** | `scripts/verify-all.ps1:460-470` now runs `fixtures/native-exports-demo/self-test.py` in addition to the PowerShell native-audit self-test; `scripts/verify-all.sh:287-299` now runs `fixtures/native-audit-demo/self-test.sh` and `fixtures/native-exports-demo/self-test.py`; both harnesses add the new cycle-10 Node/fixture tests; `docs/testing.md:100-112` updated. Manual checks: native-exports self-test 13/13 checks passed; native-audit PowerShell self-test 9/9 checks passed; `fixtures/native-audit-demo/self-test.sh` and `fixtures/native-exports-demo/self-test.py` exist. Bash syntax checks on committed LF blobs pass (`verify-all.sh`, `verify-release.sh`, `install.sh` exit 0). Note Windows CRLF issue for one new fixture test is R10-1. |
| R9-7 | Low: UnityFS discovery unbounded before `maxBundles` | **Fixed** | `integrations/unity/scan-unityfs.mjs:906-941` adds `maxCandidates = Math.max(64, maxBundles * 4)`, stops discovery once reached, returns `{found, truncated}`, and `scanRelease` (`:973-989`) records a candidate-cap note and sets `bundles_truncated` true. Test `bundle discovery is bounded before sorting with many candidates` (120 candidates, `maxBundles: 2`) expects 64 found / 2 scanned / truncated true and passes; UnityFS suite 18 passed, 0 failed; docs table updated (`docs/unity-assetbundle-auditing.md:95`). Residual: `--max-bundles` has no upper bound in `validateLimits`, so a deliberately huge user-supplied value scales the candidate cap linearly; `bundles_found` is a lower bound when capped (documented). |

## New findings

| # | Severity | File:line | Issue | Impact / evidence | Fix |
|---|---|---|---|---|---|
| R10-1 | **Low** (fixture determinism / default Windows test failure) | `.gitattributes:1-6`; `fixtures/unity-demo/il2cpp/build-fixtures.mjs:229,233-234,244-259`; `fixtures/unity-demo/il2cpp/test-fixture.mjs:39-44`; `scripts/verify-all.ps1:404`; `scripts/verify-all.sh:256`; `docs/testing.md:110` | New Unity IL2CPP text placeholder fixtures are stored LF in git but not EOL-pinned in `.gitattributes`; on a default Windows checkout (`core.autocrlf=true`) the working-tree files become CRLF while the builder emits LF, so the byte-for-byte fixture test fails. | Reproduced on the default Windows working tree: `node fixtures/unity-demo/il2cpp/test-fixture.mjs` → 4 passed, 1 failed (`fixture clean/GameAssembly.dll differs from builder output`, `1 !== 0`); `git ls-files --eol fixtures/unity-demo/il2cpp` shows `i/lf w/crlf` for the placeholder `.dll`/`.pdb`/`.cpp`/`.config`/`.dat` text files. `scripts/verify-all.ps1:404` and `scripts/verify-all.sh:256` run this test by default, so default Windows verification fails until the builder rewrites the fixture files (the e2e script runs the builder first, hiding the clean-checkout failure). Same class as round-8 R8-2. | Add `.gitattributes` pins such as `fixtures/unity-demo/il2cpp/** -text` (or explicit placeholder paths) or normalize CRLF in the fixture comparison; re-test on a fresh default Windows checkout. |
| R10-2 | **Low** (.NET verifier robustness / docs mismatch) | `integrations/dotnet/NreaVerifier.cs:158,167,671,701,834-869,192-199`; `docs/sdk-verifiers.md:51-55` | The .NET verifier still reads manifest and signature with unbounded `File.ReadAllBytes`, walks/hashes artifacts with no file-count/depth/total-byte or per-file caps, and does not reject symlinked/reparse manifest, signature or artifact files; docs state symlinked manifest/signature fail closed and describe bounds for JS/Java/Python only, which reads as a general verifier guarantee. | Static evidence: manifest `File.Exists`/`File.ReadAllBytes` (`:158,167`) and signature `File.Exists`/`File.ReadAllBytes` (`:671,701`) follow symlinks and have no size cap; `WalkFiles`/`WalkDir` (`:834-869`) checks `ReparsePoint` only for directories (`:860`), not files, and has no count/depth cap; hashing (`:192-199`) uses `FileInfo.Length` then unbounded `SHA256.HashData(stream)`. A hostile artifact directory can force large memory reads/walks/hashes or follow a symlink outside the root, unlike JS (`verify-manifest.mjs:41-46,67-88,575-603,655-672,767-795`), Java and Python. File-symlink creation was unavailable on this host (EPERM in JS test), so symlink behavior is by static inspection. | Add manifest/signature size caps and lstat/`FileAttributes.ReparsePoint` checks for manifest, signature and walked files; add file-count/depth/total-byte/per-file caps and bounded streaming hash; add negative tests (oversized manifest/signature, many files, symlink where permitted); align `docs/sdk-verifiers`/README wording. |
| R10-3 | **Low** (planner coverage gap for new adapters) | `crates/nrea-plan/src/lib.rs:1165-1171,1298,1369-1384,2275-2290`; `crates/nrea-plan/src/platform.rs:81-107,109-149`; `integrations/tauri/scan-tauri.mjs:69-108` (`:75,86,96` category `secret`); `integrations/unity/scan-il2cpp.mjs:829,863,1079,1096,1113,1280,1331`; `docs/protection-planner.md:9-14`; `docs/support-matrix.md:65` | Cycle-10 adapters emit `NREA-TAURI-*` and `NREA-IL2CPP-*` findings, but the planner has no `map_tauri_finding`/`map_il2cpp_finding` dispatch, no rule/platform detection for these prefixes, and omits them from `is_non_js_rule`. Tauri secret findings use category `"secret"`, which `is_secret_finding` (`lib.rs:1165-1171`) does not match (it expects `secret-exposure`/`embedded-secret-material`/`NREA-SEC-*`/etc.). | Static evidence: `map_finding` dispatch (`lib.rs:1369-1384`) handles EFUSE/DEX/IOSTORE/UNITYFS/NATIVE/ARCHA only, so all Tauri and IL2CPP findings fall to the generic `"No automated NREA action mapping exists for rule ..."` action; Tauri `NREA-TAURI-047/048/049/050` secret findings skip the urgent rotate-secret action because of their category string; `is_non_js_rule` (`lib.rs:2275-2290`) lacks both prefixes, so JS/Web platform actions can attach these rules; `platform.rs:81-107` has no rule signals for them and `path_signals` has no Tauri markers (Tauri reports can resolve to Web/JS via `frontend/index.html` and `app.js`; IL2CPP reports resolve to Unity via `il2cpp_data/` but get no IL2CPP-specific command/advisory). Planner is advisory only (no execution/rewrite), so impact is missing/misleading guidance, not code execution. Docs list only cycle-8 mappings (no false claim of cycle-10 mapping). | Add truthful advisory mappings and commands for `NREA-TAURI-001..060` and `NREA-IL2CPP-001..008` (including secret rotation for Tauri secret rules, fail-closed IL2CPP metadata, backup/source/PDB removal), include the prefixes in `is_non_js_rule`, add Tauri/IL2CPP rule/platform signals and tests. |
| R10-4 | **Low** (Tauri adapter memory/time bound) | `integrations/tauri/scan-tauri.mjs:36-44,1245-1246,1274-1305,1298,1331-1338` | Tauri config files have a per-file byte cap and capabilities are capped at 64, but config files have no count/aggregate-byte cap and every parsed config JSON value is retained in `parsedConfigValues` until the scan ends. | Static evidence: `configFiles = files.filter(...)` (`:1245-1246`) is parsed for every discovered config (`:1274-1305`), `parsedConfigValues.set(file.rel, value)` (`:1298`) retains each parsed object, while only capabilities are sliced to `maxCapabilities` (`:1333`). Probe with 200 synthetic `tauri.conf.json` files of 256 KiB each (51.2 MB input, under default `maxFiles: 5000`) completed in 292 ms with ~54 MB `heapUsed` growth and 200 parsed configs; extrapolated to the default 5,000-file cap (~1.28 GB input) this retains roughly >1 GB of parsed JSON and seconds of CPU, allowing a hostile release tree to cause memory pressure/OOM. | Add `maxConfigs` and/or `maxTotalConfigBytes` limits with fail-closed/truncation notes, and avoid retaining every parsed config (store only the sibling base configs needed for overlays or release values after use); add a bounded-many-configs test. |
| R10-5 | **Low** (IL2CPP string-table entry amplification) | `integrations/unity/scan-il2cpp.mjs:78-93,243-246,526-545,598-605` | IL2CPP metadata string table is bounded by bytes (4 MiB default, 64 MiB maximum) but not by entry count; each NUL byte creates a `Map` entry and a string value, so a compact all-NUL table causes large memory/time amplification. | Probe: crafted version-29 metadata with a 4 MiB all-NUL string table (4,194,560-byte file) parsed in `readIl2CppMetadata` with `string_count=4194304`, ~112 MB `heapUsed` growth and ~2.88 s wall time, within the default byte bound; raising `--max-string-table-bytes` to the allowed 64 MiB cap scales this ~16x (likely >1.5 GB and tens of seconds / OOM). The identifier-sample loop (`:598-605`) also scans all entries when none are identifiers. Docs describe the byte cap but not an entry cap. | Add a maximum string count (charge parsed entries to a bound and fail closed with `NREA-IL2CPP-004`/bounds-exceeded), and/or store string offsets lazily rather than a Map entry per offset; add a hostile many-empty-strings regression test. |
| R10-6 | **Low** (documentation test-count drift after R9 fixes) | `docs/support-matrix.md:31,51`; `docs/unity-assetbundle-auditing.md:197` | Test counts in support-matrix/UnityFS docs were not updated when R9-3/R9-7 added tests. | `docs/support-matrix.md:31` says JavaScript verifier `node --test` 15/15 passing, but the current suite runs 18 passed, 0 failed, 1 skipped (file symlink EPERM; docs/sdk-verifiers.md test table and this review's run); `docs/support-matrix.md:51` and `docs/unity-assetbundle-auditing.md:197` say 17 adapter tests for UnityFS, but the R9-7 test addition brings the suite to 18 passed, 0 failed (verified by running `node --test integrations/unity/scan-unityfs.test.mjs`). | Update the test counts/notes in `docs/support-matrix.md` and `docs/unity-assetbundle-auditing.md` (and re-check the measured fixture table if regenerated). |

No Medium, High or Critical code security defect was identified in the reviewed cycle-10 additions.

## Earlier residuals and residual risks

- **R4-9 (unchanged):** historical tracked evidence/security-review docs contain a local repo path
  (no usernames or secrets). Independent scan of the 155 changed files in `ebcb3e6..a5d4ed8` found
  only synthetic negative test assertion strings for user-profile path patterns in
  `crates/nrea-cli/tests/plan.rs`, historical security-review docs, and a Windows default install
  path expression in `scripts/install.ps1:58`; no new personal user-profile paths, usernames or
  secrets in cycle-10 code/fixtures. `python tools/secret_scan.py --all` passes on the working tree.
- **Round 3 residuals N2/N3/N7/N11 and round-5/7/8 residuals:** unchanged (Unix private archive
  permissions, cleanup edge cases, dry-run wording, external adapter probes, descendant process
  cleanup, `strip_root_prefix` edge cases, canonical parsed-manifest verification/local lstat/open
  TOCTOU windows, `--require-signature` trust `null`, legacy whole-file encryption memory cap,
  server-isolation limiter eviction, direct `scan_jar_file` symlink callers, third-party tool
  behavior, exported `readZipDirectory` cumulative byte budget, iOS `parseBinaryPlist` extreme date
  `RangeError`, Node/Python stat-then-read TOCTOU, paid-LLM approval provenance).
- **R9-4 residual:** Java reconstruction artifacts still contain self-test expected literals
  (`javap.txt:400`, `Main.java:28-29`), now disclosed; no artifact-hygiene test; benchmark
  shortcutting on overlapping self-test cases remains a validity limitation.
- **R9-7 residual:** UnityFS discovery cap scales with `--max-bundles` and `validateLimits` does not
  cap that flag; default bounds are bounded (64 candidates) and `bundles_found` is documented as a
  lower bound when capped.
- **Tauri adapter residuals:** heuristic static checks (no real Tauri runtime/updater signature
  verification); broad-scope detection misses some scope variants (for example `$APPDATA/**` or
  trailing-slash patterns); `walkDirectory` loads each directory with `readdirSync` and has no
  visited-entry cap beyond `maxFiles`/depth; single-file target and TOCTOU between `statSync` and
  `readFileSync` follow a replaced/symlink target; `JSON.parse` accepts duplicate keys; config/cap
  parsing is JSON-only (JSON5/TOML fail-closed findings).
- **IL2CPP adapter residuals:** best-effort literal redaction heuristic can miss path-like or
  secret-like literals embedded after punctuation (for example inside parentheses), as documented;
  single-file target follows symlinks; `readdirSync` loads full directory entries before the
  visited-entry budget; metadata hash-then-parse has a stat/hash/read TOCTOU window; no real IL2CPP
  build tested by this adapter (synthetic fixture only); `image_type_count_total` is declared, not
  verified against type definitions.
- **.NET verifier residuals:** no built-in Ed25519 (callback required; trusted key without callback
  fails closed with `signature_unverifiable`); integer fields restricted to signed 64-bit values
  (Python accepts u64); no provenance verification; no bounds/symlink rejection for manifest,
  signature, walk or hashing (R10-2).
- **SDK verifier residuals:** JS `MAX_FILES` 100,000 / 2 GiB per file / 16 GiB total and 64 KiB
  signature cap differ from Java/Python (20,000 files / 4 GiB / 16 MiB manifest / 1 MiB signature),
  documented in `docs/sdk-verifiers.md`; JS/Java/Python lstat-then-open TOCTOU windows; Windows
  junction/reparse behavior not exercised on this host; JS file-symlink test skipped with EPERM.
- **Release/workflow residuals:** release `.sha256` files are generated/uploaded by the same
  workflow (no publisher signing; trust relies on GitHub release access control); runtime downloads
  (`dtolnay/rust-toolchain` stable branch, setup-python/setup-node patch resolution, preinstalled
  `gh` CLI, crates/PyPI) are not SHA-pinned; `release.yml` publish job still runs an unused checkout
  (documented); no artifact attestations/SLSA provenance; branch protection is external to the repo.
- **Fixture/evidence residuals:** Unity IL2CPP fixture text placeholders are LF in git but CRLF on
  default Windows checkout (R10-1); Unity IL2CPP/tauri e2e evidence was produced with an existing
  `nrea 0.5.0` binary per their docs, while source version is `0.7.0` (core `nrea scan` not changed
  by those adapter additions); SDK verifier evidence records `nrea 0.6.0` while v0.7.0 is released
  (existing binary used, disclosed in `docs/sdk-verifiers.md`); schema validation against the
  committed `a5d4ed8` snapshot is 111 checked / 0 failed, matching `docs/support-matrix.md:18`
  (live working-tree run showed 93 because concurrent out-of-scope deletions removed regression raw
  files during the review).

## Verified-good controls

- **Secrets/hygiene:** `python tools/secret_scan.py --all` passes (`secret scan ok (--all)`).
  New Tauri/IL2CPP fixtures contain only synthetic placeholders (lowercase demo-only header and
  synthetic markers; no real credentials); adapter tests assert secret values/markers are redacted
  from reports/CLI output and no local absolute paths appear. No keys or secret values were printed
  in review probes.
- **Tauri adapter (`integrations/tauri/scan-tauri.mjs`):** Node stdlib only, no execution/network
  and no writes except optional `--json`; bounded walk (`maxFiles` 5000, depth 8, skips `.git`,
  `node_modules`, symlinks), per-config/capability byte cap 256 KiB with fail-closed
  `NREA-TAURI-016/037` on malformed/oversized/non-object/unreadable JSON, JSON5/TOML flagged
  uninspected, RFC 7396 overlay merge reports only overlay-introduced findings, path normalization
  strips drive prefixes/traversal/control/colons, secret findings redact matched values, CSP/
  capability/updater/asset-protocol/exposure rules match docs, deterministic sorted report; tests
  16 passed / 0 failed, fixture 6 passed / 0 failed, insecure fixture 35 findings vs hardened 0
  matching `docs/tauri-auditing.md`. Gap R10-4 (config retention).
- **IL2CPP adapter (`integrations/unity/scan-il2cpp.mjs`):** strict header magic/version/256-byte
  header, supported versions 27/29/31, checked section offset/size bounds against file size,
  negative size rejection, string-literal table/data/image table validation, safe-integer sums,
  bounded reads (256 B header, 4 MiB string/literal tables/data defaults, 100k literals, 4096
  images), fail-closed `NREA-IL2CPP-004` for corrupt/unsupported/oversized, bounded directory walk
  (depth 8, 50k entries, 8 metadata files) with `NREA-IL2CPP-008` on truncation, layout checks by
  filename only without opening native binaries, `.dSYM` not descended, symlinks skipped, samples
  sanitized/redacted, no execution/decompilation/decryption/rewriting; tests 20 passed / 0 failed;
  fixture 4 passed / 1 failed on the default Windows working tree only due to R10-1 CRLF byte
  comparison (5/5 on LF builder output in committed evidence). Gap R10-5 (entry-count amplification).
- **.NET verifier canonicalization (`integrations/dotnet/NreaVerifier.cs`):** strict JSON parser
  (`MaxDepth=64`, no trailing commas/comments, rejects BOM, duplicate keys, invalid UTF-8 and
  unpaired surrogates), non-negative integer fields validated from raw digits (rejects floats/
  exponents/negatives/leading zeros/overflow), UTF-8 byte-order sort, recomputed
  `file_count`/`total_bytes`, fixed field order, serde_json-compatible escaping (lowercase
  `\u00xx`, raw UTF-8), trailing newline, canonical bytes passed to Ed25519 callback and checked
  against signature `manifest_sha256`, `CanonicalManifestBytes` exported, trusted key without
  callback fails closed, malformed signature envelope/path traversal/unsafe path/reserved names
  rejected; evidence records demo 6/6 and self-test 15/15 PASS (not rebuilt during this review to
  avoid writing repository build outputs). Bounds/symlink gap is R10-2.
- **JS verifier (`integrations/javascript/verify-manifest.mjs`):** canonical bytes parity with
  Rust/.NET/Java/Python; strict bounded JSON parser (depth 64, duplicate-key rejection, safe-int
  checks, BOM/unpaired-surrogate rejection); manifest/signature size caps, symlink rejection,
  bounded streaming file hashing, file-count/total-byte caps, issue cap; signature trust pinning
  and fail-closed semantics; tests 18 passed / 0 failed / 1 skipped (EPERM), linked-dir skip
  passed; docs updated. Residual TOCTOU/cap differences documented.
- **Planner UnityFS mapping:** `map_unityfs_finding` produces truthful advisory actions and
  `scan-unityfs.mjs` commands for all five rules, `is_non_js_rule` and `platform.rs` include
  UnityFS, unit test added; R9-2 fixed. New adapter families remain unmapped (R10-3).
- **UnityFS discovery cap:** default discovery stops at `max(64, 4*maxBundles)` candidates before
  sorting, sets truncation note/flag, test 18 passed; R9-7 fixed with scaling residual.
- **`verify-all` harnesses:** both PowerShell and bash now include Unity IL2CPP, Tauri adapter and
  fixture tests, native-audit (PowerShell/bash) and native-exports Python self-tests, and the new
  e2e script list; PowerShell parser reports 0 errors for `verify-all.ps1`/`verify-release.ps1`;
  committed LF blobs pass `bash -n` for `verify-all.sh`, `verify-release.sh`, `install.sh`.
  Default Windows clean-checkout failure is limited to R10-1 fixture EOL.
- **Workflows/supply chain:** all 14 `uses:` entries across the four workflows are pinned to
  40-hex commit SHAs with tag comments and match upstream refs (`actions/checkout v4`,
  `setup-python v5`, `setup-node v4`, `upload-artifact v4`, `download-artifact v4`,
  `dtolnay/rust-toolchain stable` branch) via `git ls-remote`; all checkouts set
  `persist-credentials: false`; top-level permissions are `contents: read`, only release `publish`
  has `contents: write`, preflight has read-only `actions: read`; no `pull_request_target`,
  `workflow_run`, repository secrets or PATs; YAML parses; pin-check script reports 14 pinned /
  0 unpinned; `docs/supply-chain-hardening.md` accurately documents resolution method, residuals
  and update policy.
- **Live release:** v0.7.0 release assets, tag commit, workflow/CI/secret-scan conclusions match
  `docs/release-verification.md`; R9-1 fixed.

## Checks and test results

Environment: Windows host, Node v24.14.1, Python 3.12.10, OpenJDK 21.0.10, .NET SDK 10.0.300;
existing repository binaries `nrea 0.6.0` (`target/release` and `target/debug`) used where
needed; temp tests directed to a temporary directory under the approved temp location and removed
after review. No cargo commands were run (per instruction), no temp repository copy was made, no
full `verify-all` was run, and no commit/push occurred.

- `node --test integrations/tauri/scan-tauri.test.mjs` — **16 passed, 0 failed**.
- `node --test integrations/unity/scan-il2cpp.test.mjs` — **20 passed, 0 failed**.
- `node --test integrations/unity/scan-unityfs.test.mjs` — **18 passed, 0 failed**.
- `node --test integrations/javascript/verify-manifest.test.mjs` — **18 passed, 0 failed,
  1 skipped** (file symlink creation EPERM on Windows; linked-directory skip passed).
- `node fixtures/tauri-demo/test-fixture.mjs` — **6 passed, 0 failed**.
- `node fixtures/unity-demo/assetbundles/test-fixture.mjs` — **7 passed, 0 failed**.
- `node fixtures/unity-demo/il2cpp/test-fixture.mjs` — **4 passed, 1 failed** on default Windows
  working tree (`fixture clean/GameAssembly.dll differs from builder output`, CRLF vs LF; R10-1);
  committed evidence shows 5/5 on LF output.
- `python scripts/test_summarize_ai_runs.py` — **14 tests OK** (includes `1e308` overflow test).
- `python scripts/test_java_reconstruct_prep.py` — **12 tests OK**.
- `python -m unittest integrations/python-verifier/test_verify_manifest.py` — **16 tests OK**.
- `python fixtures/native-exports-demo/self-test.py` — **13/13 checks passed**.
- `powershell -ExecutionPolicy Bypass -File fixtures/native-audit-demo/self-test.ps1` — **9/9
  checks passed**.
- `python tools/secret_scan.py --all` — `secret scan ok (--all)`, exit 0.
- Schema validation against committed `a5d4ed8` blobs (in-memory `git show`, same schema mapping
  as `scripts/validate-schemas.py`) — **111 checked, 0 failed** (matches
  `docs/support-matrix.md:18`); working-tree run showed 93 due to concurrent out-of-scope deletions.
- Bash syntax on committed LF blobs via Python stdin — `scripts/verify-all.sh`,
  `scripts/verify-release.sh`, `scripts/install.sh` all `bash -n` exit 0. PowerShell parser on
  `scripts/verify-all.ps1`, `scripts/verify-release.ps1` — 0 parse errors.
- Workflow checks — YAML parse OK for all four workflows; pin-check script: 14 pinned, 0 unpinned;
  `git ls-remote` for all six upstream refs matches the pinned SHAs.
- Live GitHub checks — `gh release view v0.7.0` six assets, not draft/prerelease, sizes/digests
  match `docs/release-verification.md:81-85`; tag object `235eb217...` dereferences to commit
  `3c465f9`; runs `49883501720`, `49883124285`, `49883124111` conclusion `success` for `3c465f9`;
  v0.6.0 release run `49877182599` conclusion `success` for `3448081`.
- Manual probes (temp only, removed):
  1. **IL2CPP all-NUL string table:** crafted version-29 metadata, 4 MiB NUL string table
     (4,194,560 bytes) -> `readIl2CppMetadata` returned `string_count=4194304`, `complete=true`,
     ~112 MB heap growth, ~2.88 s wall time (R10-5).
  2. **Tauri many-config retention:** 200 synthetic 256 KiB `tauri.conf.json` files (51.2 MB) ->
     200 files/configs parsed, 0 findings, 292 ms, ~54 MB heap growth (R10-4).
  3. **Fixture CRLF reproduction:** default Windows working tree `git ls-files --eol` shows
     `i/lf w/crlf`; `node fixtures/unity-demo/il2cpp/test-fixture.mjs` fails 1/5 as above (R10-1).
  4. **Workflow/live release/schema probes:** listed above.
- Not run: `cargo fmt/clippy/test` (instruction: no cargo against shared/temp target); .NET demo/
  self-test rebuild (avoid writing repo build outputs; existing evidence checked); Java verifier
  self-test (existing evidence checked; Python/JS suites and Java prep tests run); full
  `verify-all` (instruction: do not run full verify-all).

## Overall verdict

The merged `a5d4ed8` (v0.7.0) snapshot contains **no High, Medium or Critical code security
defect** in the reviewed cycle-10 additions. Round-9 remediation is verified: R9-1 fixed and live
v0.7.0 release assets/hashes/run/tag confirmed; R9-2 fixed for UnityFS planner mappings; R9-3 fixed
for JS verifier bounds/symlinks with docs/tests updated; R9-5 fixed (finite sums/`allow_nan=False`
+ test); R9-6 fixed (both harnesses include native self-tests + docs); R9-7 fixed (bounded
discovery + test). R9-4 is only partially fixed: the inaccurate docs claim is corrected and the
self-test-literal overlap is disclosed, but the artifacts still contain expected literals and no
artifact-hygiene test was added.

New cycle-10 controls are substantively sound: Tauri and IL2CPP adapters are bounded, fail-closed,
read-only, redact secrets/samples and pass their suites (Tauri 16/16 + fixture 6/6; IL2CPP 20/20,
fixture 5/5 on LF / 4+1 CRLF failure R10-1); .NET canonicalization matches Rust/JS/Java/Python
with strict parsing and fail-closed callback semantics (with R10-2 bounds/symlink gap); JS verifier
bounds/symlink fixes hold (18 pass/1 skip); UnityFS discovery cap and planner mapping hold;
workflows are fully SHA-pinned with least-privilege permissions and verified upstream refs;
`verify-all` coverage and docs are updated; schema validation 111/0 and secret scan pass.

New findings are six Low items: R10-1 Unity IL2CPP fixture EOL pin (default Windows fixture test
failure), R10-2 .NET verifier unbounded reads/walk and symlink follow plus docs overclaim, R10-3
planner missing Tauri/IL2CPP mappings and Tauri secret-category recognition, R10-4 Tauri config
count/aggregate memory bound, R10-5 IL2CPP string-table entry-count amplification, R10-6 stale
test counts in support-matrix/UnityFS docs. No commit, push, merge or source edit was performed by
this reviewer; the only file written is this document.

## Post-review remediation (cycle 11 development branch)

- **R10-1 fixed:** `.gitattributes` pins `fixtures/unity-demo/il2cpp/**` text to LF while
  `global-metadata.dat` remains binary; fixture self-test passes 5/5 on the default Windows
  checkout.
- **R10-2 fixed:** .NET verifier now enforces 16 MiB manifest / 1 MiB signature reads, depth-32 /
  20,000-file / 4 GiB walk / 2 GiB per-file bounds, streaming 1 MiB hashing, 10,000-issue cap,
  `verification_incomplete` on truncation, and symlink/reparse rejection for root, manifest,
  signature and walked entries; self-test 19 passed / 0 failed / 1 skipped (Windows file-symlink
  privilege) and docs corrected.
- **R10-3 fixed:** planner adds `Platform::Tauri`, `NREA-TAURI-*` / `NREA-IL2CPP-*` mappings,
  non-JS prefixes, secret-category recognition and schema enum; 21 unit + 9 CLI tests pass.
- **R10-4 fixed:** Tauri adapter caps config count (`--max-configs` 64) and aggregate parsed
  config bytes (`--max-total-config-bytes` 1 MiB) with fail-closed `NREA-TAURI-016` and counters;
  17 adapter + 6 fixture tests pass.
- **R10-5 fixed:** IL2CPP adapter caps string-table entries (`--max-strings` 100,000, max
  1,000,000) with fail-closed `NREA-IL2CPP-004`; hostile all-NUL table bounded to ~87 ms in test;
  21 adapter + 5 fixture tests pass.
- **R10-6 fixed:** stale JS/UnityFS test counts corrected in `docs/support-matrix.md` and
  `docs/unity-assetbundle-auditing.md`.
- **R9-4 remains partially fixed** (disclosed self-test literals in Java reconstruction artifacts;
  no artifact-hygiene test added).
