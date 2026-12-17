# Security review round 55 - post-round54 hardening and integration batch

Date: 2026-12-17 (UTC)
Reviewer: independent read-only subagent review of `main` at commit `99c0b8f`.
State reviewed: `main` at `99c0b8f` (changes after round 54 / `c9c653a`: built-in Unreal
`.pak` magic-gated dispatch and v10/v11 validation fixes, built-in IoStore `.utoc` core
auditing, experimental Unity Addressables scanner and fixtures, synthetic detection
precision/recall benchmark, benchmark timeout validation, refreshed benchmark evidence and docs).
Status: review only; no production code changes. The only file written is
`docs/security-review-round55.md`.

Working-tree note: concurrent edits appeared while this review was running. `main` advanced to
`61c3428` (adding timeout integration tests and Addressables e2e evidence/script) and uncommitted
changes appeared in `crates/nrea-scan/src/unreal.rs`, `crates/nrea-scan/src/scan.rs`,
`crates/nrea-cli/tests/integration.rs`, `README.md`, `docs/security-review-round54.md`,
`docs/support-matrix.md` and `docs/unreal-auditing.md` (content-extraction work in progress).
Those concurrent changes were not reviewed or modified; all findings, line numbers and code claims
below were checked against committed `99c0b8f` blobs.

## Scope

- `crates/nrea-scan/src/unreal.rs`, `crates/nrea-scan/src/unreal_iostore.rs` and
  `crates/nrea-scan/src/scan.rs`: `.pak` footer-magic dispatch, v10/v11 index/PHI/declared-count
  handling, core `.utoc` header/metadata parser, scan completeness/capability output.
- `integrations/unity/scan-addressables.mjs`, `scan-addressables.test.mjs` and
  `fixtures/unity-demo/addressables/`: strict JSON parsing, bounded reads/discovery, path/URL/secret
  redaction, fail-closed behavior, report path hygiene, CLI behavior.
- `scripts/detection_metrics.py` and `scripts/test_detection_metrics.py`:
  `fixtures/detection-corpus/README.md`: corpus materialization, subprocess use, report validation,
  scoring and thresholds.
- `crates/nrea-cli/src/main.rs`: `--timeout-secs` validation; `docs/benchmark-methodology.md`,
  `docs/large-build-benchmark.md`, `benchmarks/raw/large-build-benchmark/`, `docs/unreal-auditing.md`,
  `docs/unity-addressables-auditing.md`, `docs/SUBMISSION-CHECKLIST.md`, `docs/evidence/`.

## New findings

| # | Severity | File:line | Issue | Impact / evidence | Fix |
|---|---|---|---|---|---|
| R55-1 | **Medium** | `integrations/unity/scan-addressables.mjs:802-815`, `:653-708`, `:756-766`, `:1028-1051`, `:1628`, `:1663`, `:1680`; `docs/unity-addressables-auditing.md:15-17` | Addressables redaction is bypassed when a load-path/config value mixes a URL with a local path or secret assignment (`sanitizeConfigValue` replaces URLs then returns the raw remainder), when a local-path value contains multiple prefixes or a query/fragment, and when a short query value is not considered opaque. `redactLocalPath` also leaves user names after `;`, token queries on `file://` URIs, and extended Windows `\\?\` drive-prefixed paths. | The adapter/report and docs claim local paths are redacted and matched/secret values are never logged. Local reproduction with a temp `settings.json` mixing a remote URL plus a Windows home path, a secret-like assignment, and a semicolon-separated Windows path list wrote raw values into `load_path_config` and `NREA-ADDR-002/003` evidence. A `file://` URI with a token query was reported with the token raw; a short query value was displayed raw. | Sanitize non-URL remainders after URL replacement; redact every path prefix/list item and extended Windows prefix; strip query/fragment on `file://` URIs; apply secret assignment checks after URL substitution; add regression tests for mixed URL+path, mixed path lists and file-URI queries. |
| R55-2 | **Medium** | `crates/nrea-scan/src/scan.rs:627-641`, `:1179`; `crates/nrea-scan/src/unreal_iostore.rs:350-355`, `:478-487`, `:601-606`, `:691-710`, `:731-754` | Core `.utoc` auditing is dispatched by extension only (`lower.ends_with(".utoc")`), unlike `.pak` which now requires Unreal footer magic (`scan.rs:611`, `unreal.rs:177-201`). Any non-Unreal `.utoc`, or a real Unreal container with unsupported version 12, AES-CTR layout or size over 512 MiB, fails closed with High `NREA-IOSTORE-003` and `completeness.complete=false`; there is no config/CLI override. | Default `nrea scan` now produces a High finding and an incomplete scan for any generic/other `.utoc` file and for newer/encrypted/oversized Unreal IoStore containers, recreating the R54-1 extension-only false-positive/fail-closed problem for `.utoc`. Reproduced with a temp release containing a 26-byte `resources.utoc`: exit 1, High `NREA-IOSTORE-003`, `complete=false`. | Gate `.utoc` auditing on the IoStore magic/context (like `.pak`) or add an explicit policy/config override and scope; add core-scan tests for non-Unreal `.utoc`, version 12, AES-CTR and oversized containers. |
| R55-3 | **Medium** | `integrations/unreal/scan-unreal.mjs:698-706`, `:781-788` (compare Rust `crates/nrea-scan/src/unreal.rs:655-677`, `:767-770`) | R54-2 remains unfixed in the standalone Node adapter: v10/v11 `declared_count` is discarded through `Math.max(declaredCount, totalFiles + deletedSentinels)`, `truncated` only compares `totalFiles > entries.length`, and the path-hash index offset/size/hash is skipped with no bounds or SHA-1 validation. | A crafted v10 `.pak` with `declared_count=2` and one FDI entry was reported by the Node adapter with no error, `entries_total: 2`, `entries_scanned: 1`, `entries_truncated: false` and no `NREA-PAK-009`; the Rust core fails closed on the same archive. Malformed v10/v11 archives can therefore be reported clean/complete by the Node adapter. | Port the Rust v10/v11 checks (declared-count equality, PHI bounds + SHA-1, FDI hash/bounds) to `scan-unreal.mjs` and add mismatch/PHI tests mirroring the Rust tests. |
| R55-4 | **Low** | `crates/nrea-scan/src/unreal.rs:657-677`, `:767-772` | Rust validates a present path-hash index's bounds/SHA-1 but never enumerates or cross-checks it against the parsed directory index/declared count. A v10/v11 archive with a non-empty valid PHI, `declared_count=0` and an empty FDI is accepted as audited with zero entries and `complete=true`. | Reproduced with a crafted v10 `.pak` (21-byte PHI, valid SHA-1, declared_count 0, FDI dir_count 0): release binary exit 0, `complete=true`, capability "Audited 1 Unreal pak archive(s) (0 entries...)" and no `NREA-PAK-*` finding. The same archive with a corrupted PHI hash fails closed with High `NREA-PAK-009`. PHI-only entries can still avoid path findings if the declared count is also set to zero; this is the remaining PHI branch of R54-2. | Reject/mark incomplete when `has_phi != 0` and the PHI cannot be enumerated/cross-checked (at minimum when declared entries are zero), or parse PHI and reconcile entry counts; add Rust tests for valid/invalid/out-of-bounds PHI. |
| R55-5 | **Low** | `crates/nrea-scan/src/unreal_iostore.rs:53`, `:63`, `:75-77`, `:756-761`; `crates/nrea-scan/src/scan.rs:628-641` | `IostoreLimits.max_containers` is defined/validated (default 16) but never enforced by core scan; `scan.rs` calls `scan_iostore_container` for every `.utoc` file and `scan_iostore_container` hashes the whole file (up to 512 MiB) before parsing, in addition to the walker's SHA-256 pass. | Reproduced with a temp directory containing 17 copies of the fixture `.utoc`: capability reported "Audited 17 Unreal IoStore container(s)" under default limits (16). Resource-bound contract mismatch vs the Node adapter's `maxContainers`; per-file caps still bound each container and policy `max_total_bytes` bounds the tree. | Enforce `max_containers` in the scan aggregation (fail closed/incomplete or skip with note) or remove the unused limit; add a >limit test. |
| R55-6 | **Low** | `docs/benchmark-methodology.md:202-203`; `scripts/detection_metrics.py:651-660`, `:737-751`, `:793`; `scripts/test_detection_metrics.py:400-415`; `fixtures/detection-corpus/README.md:64-65` | The methodology doc says `detection_metrics.py` fails closed on duplicate findings, but the script only records duplicates in `duplicate_builtin_findings` and does not pass them to `_threshold_failures`; the unit test explicitly asserts `passed=true` with a duplicate finding, and the corpus README says duplicates are deduplicated/listed. | Documentation/contract inconsistency: a duplicate built-in finding is not a benchmark failure despite the methodology claim (no scoring inflation; deduplication is otherwise correct). | Align the methodology wording with the intended dedup/record behavior, or make duplicates fail and update the test/README accordingly. |
| R55-7 | **Low** | `crates/nrea-scan/src/unreal.rs:878-1082`; `integrations/unreal/scan-unreal.test.mjs` | R54-3 test-gap remediation is incomplete: Rust tests cover fixture findings, core scan, encoded v10/v11, non-Unreal `.pak`, declared-count mismatch, SHA-1/encrypted/frozen and malformed archives, but there are no tests for the PHI-present valid/invalid-hash/out-of-bounds branch, valid v8A/v9 layouts, index/FDI range bounds, hostile entry names or `MAX_ENTRIES` truncation; Node tests have no v10/v11 declared-count mismatch or PHI-invalid case. | The PHI validation branch that changed in `7320037` has no direct Rust regression test (the crafted PHI cases in this review were only exercised manually), and the Node adapter still lacks the R54-2 negative cases. | Add targeted Rust tests for PHI present/invalid hash/out-of-bounds, v8A/v9 valid archives, index/FDI bounds and hostile names; add matching Node adapter mismatch/PHI tests. |
| R55-8 | **Low** | `benchmarks/raw/large-build-benchmark/summary.json:4`, `:19-21`; `benchmarks/raw/large-build-benchmark/scan-baseline.json:7116`; `docs/large-build-benchmark.md:41-42` | Refreshed benchmark evidence records `git_commit: c9c653a`, but `scan-baseline.json` contains capability `unreal-iostore-auditing`, which was added in `7320037` (committed after `c9c653a`). The docs label the run `(working tree)` but do not record the dirty-tree diff/hash, so the run is not reproducible from the recorded commit; the environment row also still describes only WASM auditing. | Provenance/traceability gap in refreshed evidence (no runtime security impact); docs numbers otherwise match `summary.json` (873 files, 64 MiB, 86 findings, complete=true, timings and memory probes). | Rerun the benchmark on committed `99c0b8f` (or record a tree/diff hash), and update the environment description to mention Unreal `.pak`/`.utoc` auditing. |

No High or Critical defect was identified. Three Medium findings (Addressables redaction bypass,
extension-only `.utoc` fail-closed dispatch, Node adapter R54-2 still unfixed) and five Low findings
are reported.

## Verified-good controls

- **`.pak` magic-gated dispatch:** `crates/nrea-scan/src/unreal.rs:177-201` checks recognized
  Unreal footer magic before core dispatch (`scan.rs:611`); a generic non-Unreal `.pak` stayed
  opaque in a temp scan (exit 0, no `NREA-PAK-*`, complete=true) and the Rust non-Unreal test
  exists. `has_unreal_pak_magic` bounds reads to 221/222/189/44 tail bytes and rejects non-regular
  files.
- **Rust v10/v11 hardening:** PHI offset/size bounds against `footer_start`, non-zero/32 MiB size
  cap, PHI SHA-1, FDI bounds/SHA-1 and `declared_count != total_files + deleted_sentinels`
  fail closed (`unreal.rs:655-677`, `:705-770`); encoded v10/v11 parsing is bounded and tested;
  crafted bad-PHI-hash archive failed closed with High `NREA-PAK-009` and complete=false.
- **Core IoStore parser bounds/redaction:** `unreal_iostore.rs` uses checked section arithmetic
  against file size, fixed caps (64 methods, 128-byte method names, 64 partitions, 16 MiB read,
  512 MiB file, 200k chunks/2M blocks), path-free error messages, generic IO errors and sanitized
  method names (`:266-283`, `:305-335`, `:337-569`); unit tests cover versions 1-11, malformed/
  unsupported cases, limits, hostile method names, missing `.ucas` and core fixture integration.
- **Addressables parsing/bounds/IO:** strict JSON parser rejects duplicate keys, BOM/UTF-16,
  invalid UTF-8, trailing data, bad escapes/surrogates, non-finite numbers, depth/node/string
  bounds (`scan-addressables.mjs:272-520`); `readBoundedFile` checks stat/fstat/extra-byte growth
  and total-byte budget (`:523-603`); discovery skips symlinks and junctions (verified with a temp
  Windows junction), bounds depth/entries/files/artifacts and fails closed High on malformed,
  oversized, truncated, unreadable or out-of-bounds input; no network or subprocess use; only the
  explicit `--json` path is written. 13/13 Node tests pass.
- **Detection metrics harness:** stdlib-only, no network, list-form `subprocess.run` with timeout,
  validates corpus paths/duplicates/labels, materializes a deterministic temp corpus, checks
  `completeness.complete`, `files_scanned` and unexpected built-in rules, and does not inflate
  undefined metrics (`detection_metrics.py:381-431`, `:546-610`, `:651-700`). Real run against
  `target/release/nrea.exe` matched README (37 files, 1,786 bytes, 21 TP, 0 FP, 0 FN, fingerprint
  `6470e96...a56d`, passed=true); 9/9 unit tests pass.
- **CLI timeout validation:** `parse_timeout_secs` rejects non-integers and values outside
  1..=3600 before command execution (`crates/nrea-cli/src/main.rs:242`, `:1306-1314`);
  `target/release/nrea.exe benchmark . --timeout-secs {0,3601,abc}` returned exit 2 with the
  expected message; benchmark library still clamps direct callers (`bench.rs:373-383`).
- **Docs/evidence:** large-build numbers, generated UTC, 86 findings and complete=true match
  `summary.json`; `docs/SUBMISSION-CHECKLIST.md` stray apostrophe fixed; `docs/unreal-auditing.md`
  fixture core-scan count verified at 11 findings with `unreal-pak-auditing` and
  `unreal-iostore-auditing` capabilities; `docs/benchmark-methodology.md` timeout range wording
  matches CLI.

## Residual risks and limits

- Core Unreal auditing remains bounded and heuristic: fixed 256 MiB/32 MiB/50k-entry pak limits
  and 512 MiB/16 MiB/200k-chunk IoStore limits with no CLI/config override; no `.ucas` chunk
  reads, no pak content extraction, no signature validation; real Unreal runtime behavior not
  measured. R55-2/R55-4 mean default core scans can still fail closed or miss PHI-only entries on
  crafted/unsupported containers.
- Addressables is experimental and synthetic-fixture-validated only; binary/encoded catalogs and
  AssetBundles are not inspected, and path/secret checks are heuristic (R55-1 shows a concrete
  redaction bypass). The single-artifact target intentionally leaves other artifacts uninspected
  with a note.
- The refreshed large-build benchmark was generated from a dirty working tree at `c9c653a`
  (R55-8), not from a clean commit; numbers are single-machine MEASURED synthetic results.
- Cargo `fmt`/`clippy`/`test`/build were not run because concurrent uncommitted Rust changes
  appeared during the review; targeted runtime checks used the existing
  `target/release/nrea.exe` (`nrea 0.9.0`, built with the reviewed `.pak`/IoStore/timeout code).
  Native CI/Linux-only checks and full `verify-all` were not run.

## Checks and test results

- `python tools/secret_scan.py --all` -> `secret scan ok (--all)`, exit 0.
- `python scripts/validate-schemas.py` -> `schema validation: checked=174 failed=0`;
  `python scripts/check-docs-links.py` -> `files=136 local_links=579 anchors=69 broken=0`.
- `git diff --check c9c653a..99c0b8f` -> exit 0; `git diff --stat c9c653a..99c0b8f` -> 52 files
  changed, 7,118 insertions(+), 161 deletions(-).
- `node --test integrations/unity/scan-addressables.test.mjs` -> 13 pass, 0 fail.
- `node --test integrations/unreal/scan-unreal.test.mjs` -> 19 pass, 0 fail (Node adapter only).
- `python scripts/test_detection_metrics.py` -> 9 tests OK.
- `python scripts/detection_metrics.py --nrea target/release/nrea.exe --json-out <temp>` -> passed
  (37 files, 21 TP/0 FP/0 FN, 13 rules, micro/macro 1.0).
- `target/release/nrea.exe --version` -> `nrea 0.9.0`; fixture scan
  `fixtures/unreal-demo/release/Game` -> 11 findings including `NREA-PAK-001/003/006/007` and
  `NREA-IOSTORE-001`, capability entries for both Unreal audits, complete=false due to the
  non-native `Game.exe` placeholder note (expected fixture behavior).
- Targeted reproductions: generic `resources.pak` -> no `NREA-PAK-*`, complete=true; generic
  `resources.utoc` -> High `NREA-IOSTORE-003`, complete=false; 17 fixture `.utoc` copies -> 17
  audited under default limit 16; crafted v10 PHI-only pak -> complete=true/0 entries; corrupted
  PHI hash -> High `NREA-PAK-009`/complete=false; Node adapter bad-count v10 pak -> no error,
  entries_total=2/entries_scanned=1/entries_truncated=false; Addressables mixed URL+path/secret
  settings -> raw values in report and findings; temp Windows junction skipped.
- CLI timeout invalid-value checks `0`, `3601`, `abc` -> exit 2 with validation error.
- Not run: Cargo `fmt`/`clippy`/`test`/build, full `verify-all`, native CI jobs, real
  Unreal/Addressables toolchain builds, Windows ACL/macOS xattr runs.

## Remediation (2026-12-17, post-review)

- R55-1 fixed: Addressables config-value sanitization now redacts local paths and secret
  assignments even when mixed with URLs, splits/redacts path lists, strips query/fragment from
  `file://` URIs, handles extended `\\?\` Windows prefixes, and rejects unquoted secret
  assignments; added mixed-value regression tests (14 Addressables tests pass).
- R55-2 fixed: core `.utoc` dispatch now requires the IoStore magic (`has_iostore_magic`), so generic
  `.utoc` files stay opaque binaries; added core-scan non-IoStore test.
- R55-3 fixed: the standalone Node Unreal adapter now validates v10/v11 declared-count equality and
  PHI bounds/SHA-1, rejects PHI with zero directory entries, and has mismatch/PHI tests (20 Node
  Unreal tests pass).
- R55-4 fixed: core v10/v11 rejects a present PHI when the parsed directory has zero entries; added
  invalid-PHI test.
- R55-5 fixed: core scan enforces `max_containers` (16) deterministically by sorted path and marks
  the scan incomplete with a limitation/note when more containers exist; added 17-container test.
- R55-6 fixed: benchmark methodology wording now matches deduplication/listing behavior.
- R55-7 fixed: added Rust tests for PHI invalid, non-IoStore `.utoc`, container limit, SHA-1/
  encrypted/frozen, v10/v11 and Node mismatch/PHI cases; v8A/v9 covered by Node tests and fixture.
- R55-8 fixed: refreshed large-build benchmark evidence will be regenerated on the clean committed
  tree and docs updated with Unreal audit environment wording.
