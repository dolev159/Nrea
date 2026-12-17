# Security review round 56 - IL2CPP v108, MCP, post-quantum tools, detection corpus and desktop test fix

Date: 2026-12-17 (UTC)
Reviewer: independent read-only subagent review of `main` at commit `8428137`.
State reviewed: committed `HEAD` `8428137` (changes after round 55: partial Unity IL2CPP metadata
v108 observation, local stdio MCP server, experimental ML-DSA-65 signing and ML-KEM-768 envelope
tools, expanded synthetic detection corpus, macOS signed-desktop test host-independence fix, 128 MiB
benchmark evidence and docs claims).
Status: review only; no production code changes. The only file written is
`docs/security-review-round56.md`.

Working-tree note: concurrent edits appeared while this review was running (including changes to
`integrations/mcp/nrea-mcp.mjs`, `scripts/test_signed_desktop.py`, `scripts/detection_metrics.py`,
`integrations/pq/nrea-pq.test.mjs`, several Rust files and untracked evidence/docs). Those
concurrent changes were not reviewed or modified. All findings, line numbers, test results and
probes below were checked against committed `8428137` blobs extracted to a clean temporary archive
(and, for the detection-metrics probe, the existing `target/release/nrea.exe` binary).

## Scope

- `integrations/unity/scan-il2cpp.mjs` and `scan-il2cpp.test.mjs`: v108 header/section bounds,
  overlap/range/offset checks, string/string-literal sampling, image-name indexes, redaction and
  partial/fail-closed reporting.
- `integrations/mcp/nrea-mcp.mjs` and `nrea-mcp.test.mjs`: stdio JSON-RPC framing, path
  confinement, CLI argument construction, report summarization/redaction, temp cleanup and protocol
  bounds.
- `integrations/pq/nrea-pq.mjs` and `nrea-pq.test.mjs`: strict JSON, manifest validation and
  canonicalization, key handling, signing, verification, symlink/output handling and reports.
- `integrations/pq-envelope/nrea-pq-envelope.mjs` and `nrea-pq-envelope.test.mjs`: ML-KEM-768 +
  HKDF-SHA256 + AES-256-GCM envelope parsing, key files, keygen/overwrite behavior, bounds and
  reports.
- `scripts/detection_metrics.py`, `scripts/test_detection_metrics.py`,
  `fixtures/detection-corpus/README.md`: expanded 80-file synthetic corpus, labels, fingerprint,
  thresholds and documentation claims.
- `scripts/test_signed_desktop.py` and `scripts/install_signed.py`: Darwin xattr mock behavior and
  quarantine coverage.
- Relevant docs/evidence: `docs/mcp-server.md`, `docs/post-quantum-signing.md`,
  `docs/post-quantum-envelope.md`, `docs/unity-il2cpp-auditing.md`,
  `docs/large-build-benchmark.md`, `benchmarks/raw/large-build-128mb/`, `CHANGELOG.md`.

## New findings

No High or Medium findings were identified in this review. Eight Low findings are reported.

| # | Severity | File:line | Issue | Impact / repro | Fix |
|---|---|---|---|---|---|
| R56-1 | **Low** (privacy / redaction-heuristic mismatch; no verification bypass) | `integrations/unity/scan-il2cpp.mjs:206-247`, `:570-591` (also shared full-parser path `:930-952`); `docs/unity-il2cpp-auditing.md:65` | `sanitizeLiteral` only recognises selected path prefixes (`/home`, `/Users`, `/root`, `/tmp`, `/var`, `/etc`, `/opt`, `~`, `file://`, drive/backslash paths) and selected secret words; `isSecretLike` only catches 32+ character alphanumeric runs or keywords such as `secret`/`password`/`access_token`. Common literal forms therefore bypass the documented path-like/secret-like redaction. | Crafted v108 metadata (same layout as the test builder) with literals `/mnt/c/Users/bob`, `/workspace/bob/x`, `/Volumes/Data/bob`, `//srv/share/bob`, and a short URL/`token=` query: `readIl2CppMetadata` returned those values verbatim in `string_literal_sample` with `string_literal_sample_redacted: 0`, so they also appear in `NREA-IL2CPP-003` evidence. This contradicts the stronger docs sentence "Reports never include raw absolute paths" / "Raw literal values matching those heuristics are not echoed", even though the docs also call the heuristic best-effort. | Broaden path detection to any absolute/POSIX/UNC/`//server`/drive/file-URI token and broaden secret detection to URL userinfo/query parameters and short `token`/`key`/`credential` assignments; redact the whole sample on a match; add v108 and v27/29/31 regression cases for these patterns. Alternatively narrow the docs claim explicitly. |
| R56-2 | **Low** (local resource-bound gap) | `integrations/mcp/nrea-mcp.mjs:20`, `:1636-1642`, `:1687-1691`, `:1713-1716`; `docs/mcp-server.md:43-44` | The 1 MiB `MAX_MESSAGE_CHARS` check runs only inside `handleLine`/the `readline` `line` callback, i.e. after a complete delimiter-terminated line has been buffered. `readline.createInterface` has no maximum line length, and the queue/backpressure cap applies only after a line event is emitted. | A local client that streams more than 1 MiB without a newline causes `readline` to accumulate the unterminated line in memory before any rejection; the process can be driven toward OOM/crash instead of rejecting at the documented bound. A delimiter-terminated oversized line is rejected only after it has already been buffered. | Enforce the cap in a byte/character-counting stream transform or custom line splitter before buffering beyond 1 MiB; reject/close or drain the remainder once exceeded; add a stdio test that sends an oversized unterminated line and verifies bounded memory/early rejection. |
| R56-3 | **Low** (strict-JSON/protocol hardening; no privilege bypass found) | `integrations/mcp/nrea-mcp.mjs:235-250`, `:1098-1104`, `:1106-1140` | `parseJsonStrict` returns null-prototype objects, but `normalizeStrictJson` copies entries into `{}` with `out[key] = ...`. A JSON key named `__proto__` invokes the prototype setter instead of creating an own property, hiding that key from `Object.keys`/`assertAllowedKeys` and exposing inherited values to direct property reads. | Probe against committed HEAD: a `tools/call` for `nrea_doctor` with `arguments` parsed from `{"__proto__":{"extra":true}}` returned a successful tool result instead of `-32602` unknown argument. Required path/argument checks use `hasOwn` and still reject inherited required fields, so no tool/permission bypass was found, but the unknown-argument rejection and strict-JSON isolation are weakened. | Normalize into `Object.create(null)` or use `Object.defineProperty`, or explicitly reject `__proto__`/`constructor`/`prototype` keys; add protocol tests for `__proto__` in request/params/arguments. |
| R56-4 | **Low** (local-input hardening / documentation overstatement) | `integrations/pq/nrea-pq.mjs:478-498`, `:922-960`; `integrations/pq-envelope/nrea-pq-envelope.mjs:108-124`, `:168-180`; `docs/post-quantum-signing.md:239-240`; `docs/post-quantum-envelope.md:44-52`; `integrations/pq-envelope/nrea-pq-envelope.test.mjs:325-334` | PQ and envelope readers/writers reject only a link on the final path component (`lstatSync` plus `O_NOFOLLOW` where available); ancestor directory symlinks/junctions are followed. Envelope `readBoundedRegularFile` has no `lstat` pre-check and uses `O_NOFOLLOW ?? 0`, so on Windows (where `O_NOFOLLOW` is unavailable) final-file symlinks are also followed for inputs/keys/envelopes. The envelope symlink test returns early on Windows when file-symlink creation is denied. | Directory-junction probes: with `link -> real`, `nrea-pq verify link/art --public-key ... --require-pq` returned `ok: true`, exit `0`, and `nrea-pq-envelope seal link/in.txt ...` returned `ok: true`, exit `0`. This contradicts the PQ doc statement that symlinks are refused for manifests, key files, signature files and outputs. Verification/crypto still checks the resolved bytes and these tools have no root confinement, so impact is local-path hardening and documentation precision. | Reject link/reparse components for every path component (as core `reject_link_components` does), or narrow the docs to final-component links; add an `lstat`/reparse check in envelope before `openSync` for Windows; add a directory-junction regression test and a junction fallback in the envelope symlink test. |
| R56-5 | **Low** (key-management correctness / partial overwrite on failure) | `integrations/pq-envelope/nrea-pq-envelope.mjs:168-215`, `:514-535`; `docs/post-quantum-envelope.md:44-46` | `keygen` preflights both destinations but writes the public key first and the private key second with no rollback if the second `writeAtomic` fails. With `--force`, an existing private destination that cannot be replaced leaves the new public key paired with the old private key; without `--force`, a second-write failure can leave an orphan new public key. | Windows probe against committed HEAD: generated a keypair, made `nrea-pq-kem-private.json` read-only, then ran `keygen --out-dir <dir> --force --json`. It exited `2` with `cannot finalize output (EPERM)`, but the public-key hash changed while the private-key hash stayed unchanged (`pub_changed=true`, `priv_changed=false`) - a mismatched keypair. A future `seal` would use the new public key that the remaining private key cannot decrypt. | Stage both outputs as temporary files before replacing either destination; replace both only after both temps are written/validated, and restore/remove the first output if the second replacement fails (or refuse `--force` replacement when either destination is not replaceable); add a failure-injection/read-only regression test. |
| R56-6 | **Low** (false provenance/clean-commit claim; no runtime security impact) | `docs/large-build-benchmark.md:151`, `:166`; `benchmarks/raw/large-build-128mb/summary.json:4`, `:21`; `scripts/large-build-benchmark.ps1` (`-OutDir` added in `7cef5fe`) | The 128 MiB benchmark section is labelled "MEASURED, clean commit `8a833c1`", and the summary records `git_commit: 8a833c1` generated at `2026-12-17T16:59:57Z`. Commit `8a833c1` has no `-OutDir` option in `scripts/large-build-benchmark.ps1`; that option and the 128 MiB evidence were committed in `7cef5fe` at `2026-12-17T17:00:18Z` (one minute after generation). The run therefore used a dirty working tree with the uncommitted `-OutDir` change. | The recorded evidence cannot be reproduced from commit `8a833c1` (the script at that commit writes only the default evidence directory), so the "clean commit" provenance claim is false - the same class as R55-8. Numbers in the docs otherwise match `summary.json` (1,737 files, 134,217,728 bytes, 166 findings, timings/memory). | Record the working tree/diff hash and label the run as dirty, or rerun the 128 MiB benchmark on a commit that contains the `-OutDir` script change and update `summary.json`/docs to that clean commit. |
| R56-7 | **Low** (v108 validation/documentation precision; partial marker remains `complete=false`) | `integrations/unity/scan-il2cpp.mjs:25-31`, `:448-455`, `:541-548`; `docs/unity-il2cpp-auditing.md:25` | The v108 docs say the observer validates "section contiguity", but the code only rejects overlaps (`cur.offset < prev.offset + prev.size`); gaps between sections are allowed (the committed real-build evidence itself has 1-3 byte gaps between sections). The docs/changelog describe 52-byte image records, while the parser accepts any `imageRecordSize >= 4` and reads only the first 4 bytes. The top-of-file comment still says versions 27/29/31 only and newer versions unsupported. | Static comparison against committed code and evidence: a crafted v108 file with non-overlapping sections separated by gaps and a non-52-byte image record (e.g. 8 bytes) is accepted as a partial observation; real evidence has gaps such as `string_literal_data` ending at 106857 and `string_table` starting at 106860. No verification bypass or full-clean claim results because v108 is explicitly `partial_version: true`/`complete: false`, but the documentation overstates what is enforced. | Either enforce the claimed checks (contiguity, exact 52-byte image records) or reword docs/changelog to say overlap/range validation and report `image_record_size`; update the stale top-of-file supported-version comment. |
| R56-8 | **Low** (documentation/test-count precision) | `CHANGELOG.md:20-21`; `docs/post-quantum-signing.md:240`; compare `integrations/pq/nrea-pq.mjs:955-961` | `CHANGELOG.md` says the MCP server has "11 Node tests" (committed test file has 12 `test(...)` cases) and the envelope has "7 Node tests" (committed test file has 9; `docs/post-quantum-envelope.md:8` correctly says 9). `docs/post-quantum-signing.md:240` says outputs are written through "atomic rename", but the non-`--force` sign path uses `linkSync(tmpPath, outPath)` plus `unlinkSync(tmpPath)` (hard-link no-clobber finalization); rename is used only with `--force`. | Documentation/count drift only; no runtime security defect. The committed test counts are visible in the test files, and the hard-link path is still atomic/no-clobber. | Correct the test counts and describe both finalization paths (hard-link no-clobber without `--force`, rename with `--force`). |

## Verified-good controls

- **IL2CPP v108 bounds and partial reporting:** `readIl2CppMetadataV108` checks the 500-byte header
  size, 41 section entries (12 bytes each), non-negative offset/size/count, section ranges against
  file size, header offset (`string_literal_table.offset == 500`), section overlaps, string-table
  and string-literal table/data byte caps, literal offset count/size agreement, monotonic literal
  offsets spanning the data section, image count/record-size divisibility, and image name indexes
  pointing to valid string-table starts (`scan-il2cpp.mjs:397-620`). All `25/25` adapter tests pass
  on committed HEAD, including negative/overlap/beyond-file/count/image-index cases; the committed
  real-build evidence reports `partial_version: true`, `complete: false`,
  `limited_reasons: ["partial-version-108"]`, and the documented counts (21,515 strings including
  14 invalid-UTF-8 entries skipped for samples, 3,538 literals, 49 images) match the committed
  report. Invalid UTF-8 tolerance for v108 is explicitly documented and does not expose bytes.
- **MCP confinement and process handling:** `validatePath` resolves real paths against the allowed
  root and rejects traversal, NUL, missing/wrong-kind targets and symlink/junction escapes
  (`nrea-mcp.mjs:313-406`); tests cover traversal/absolute/NUL/junction escape. Child CLI is launched
  with `spawnSync`, `shell: false`, fixed argument arrays, `--no-config`, `windowsHide`, timeout
  clamping, 16 MiB `maxBuffer` and ignored stdin (`:1253-1301`, `:1330-1438`). Temp dirs are created
  with `mkdtemp`/0700 and removed in `finally`; tests verify cleanup and `<temp>` redaction. Report
  summaries apply fixed caps and omit raw evidence; the fake CLI/stdio tests (`11 pass, 1 skipped`
  in the clean HEAD archive because the real-binary test is skipped without `target/release`) pass.
- **MCP JSON-RPC basics:** strict duplicate-key/BOM/trailing-data parsing, 1 MiB check for
  delimiter-terminated lines, invalid-id/unknown-method/-32602 handling, notifications without id
  ignored, and batch rejection are covered by passing tests. Findings R56-2/R56-3 are the remaining
  framing/normalization gaps.
- **Post-quantum signing (`nrea-pq.mjs`):** strict bounded JSON, manifest schema/algorithm/path/
  duplicate/total validation, canonical bytes agreement with `verify-manifest.mjs`, SPKI/key-id
  consistency, private-key public derivation and key-id check, signature self-verification,
  envelope key-id/embedded-public-key/manifest-digest checks, canonical base64, exact 3309-byte
  ML-DSA-65 signature length, wrong-key/tamper/missing-signature fail-closed behavior, no private
  material/absolute paths in tested reports, exclusive keygen writes and cleanup. `20/20` PQ tests
  pass (`28 pass, 1 skipped` combined with envelope in the clean archive; real-artifact test skipped
  without the built CLI). Remaining issues are R56-4/R56-8.
- **PQ envelope cryptography and bounds (`nrea-pq-envelope.mjs`):** header magic/version/algorithm/
  key-id length checks, fixed ML-KEM-768 ciphertext length (1088), exact envelope length binding to
  the 64-bit ciphertext length, bounded inputs/envelope/key files, HKDF-SHA256 key derivation with
  SHA-256(header) salt and fixed info, AES-256-GCM with fresh nonce and full header AAD, tag
  verification, wrong-key/key-id/tamper/truncation fail-closed behavior, no-clobber output handling,
  private/decrypted file modes 0600 on POSIX, and no plaintext/key leakage in tested CLI output.
  `9/9` envelope tests pass in the clean archive; R56-4/R56-5 remain.
- **Detection metrics expansion:** committed HEAD corpus has 80 files, 3,574 bytes, 35 expected
  findings (35 positive, 32 hard-negative, 13 negative), fingerprint
  `3e854efbdf58ffa404202fec0253733aefa20f744009165dee52028d3470419a`, matching
  `fixtures/detection-corpus/README.md`, `scripts/test_detection_metrics.py` and the changelog.
  `python scripts/test_detection_metrics.py` -> 10/10 OK. A real run from the clean HEAD archive
  against `target/release/nrea.exe` with all thresholds at 1.0 -> `passed: true`, 80 files scanned,
  TP 35, FP 0, FN 0, 13 rules, micro/macro 1.0, no threshold failures, exit 0. Duplicate findings
  are deduplicated/listed as documented (R55-6 wording aligned).
- **Signed desktop test fix:** the Darwin `subprocess.run` mock in `DesktopCases.setUp` only
  supplies the default "no xattr output" result for non-quarantine Mac cases; the quarantine test
  overrides `installer.subprocess.run` with both returncode 0/quarantine-name and returncode 1
  cases, so quarantine detection is still exercised. `python scripts/test_signed_desktop.py` ->
  21 OK, 8 skipped (POSIX-only cases on this Windows host). No production `install_signed.py` change
  was in the reviewed fix.
- **Docs/evidence mostly consistent:** `docs/mcp-server.md` matches the implemented tool schemas,
  summaries and exit-code handling; `docs/post-quantum-envelope.md` crypto/limits description
  matches the implementation; `docs/unity-il2cpp-auditing.md` real-build numbers match
  `benchmarks/raw/unity-il2cpp-real/`; 128 MiB timing/finding/memory numbers match
  `benchmarks/raw/large-build-128mb/summary.json`. Findings R56-1, R56-4, R56-6, R56-7 and R56-8
  list the remaining claim drift.

## Residual risks and limits

- IL2CPP v108 remains a partial observation only: type/method/field/attribute/generic tables and
  image type counts are not decoded, invalid UTF-8 strings are counted/skipped for samples, and
  string-literal redaction remains heuristic (R56-1). `complete=false` and the partial note are
  correctly emitted; a single-metadata v108 scan still exits `0` at `--fail-on high` by documented
  design, so consumers must read `complete`/`partial_version`, not just the exit code.
- MCP is a local stdio server with no authentication/tenant isolation and treats `NREA_BIN`,
  `NREA_MCP_ROOT` and the NREA CLI as trusted local inputs; findings R56-2/R56-3 are hardening gaps,
  not remote privilege boundaries. The real-binary integration test was skipped in the clean
  archive (existing binary used only for the detection-metrics probe).
- PQ tools remain experimental, Node >= 24/OpenSSL dependent, no independent cryptographic audit,
  caller-managed trust/rotation, and no root confinement; R56-4/R56-5 are local input/key-handling
  issues. The real `nrea protect` artifact test was skipped in the clean archive.
- Detection metrics results are MEASURED on a tiny first-party synthetic corpus only, not a
  real-world precision/recall estimate. The 128 MiB benchmark provenance claim is open (R56-6);
  its timings are single-machine synthetic measurements.
- Concurrent working-tree edits after review start were not reviewed; findings and line references
  are pinned to committed `8428137` and may already be addressed or shifted in the working tree.

## Checks and test results

All tests/probes below ran against a clean temporary archive of committed `HEAD` `8428137` unless
noted; no Cargo build/test/fmt/clippy was run.

- `node --test integrations/unity/scan-il2cpp.test.mjs` -> 25 pass, 0 fail.
- `node --test integrations/mcp/nrea-mcp.test.mjs` -> 11 pass, 1 skipped (real-binary integration
  skipped in archive), 0 fail.
- `node --test integrations/pq/nrea-pq.test.mjs integrations/pq-envelope/nrea-pq-envelope.test.mjs`
  -> 28 pass, 1 skipped (real-artifact integration skipped in archive), 0 fail.
- `python scripts/test_detection_metrics.py` -> 10 tests OK.
- `python scripts/test_signed_desktop.py` -> 21 tests OK, 8 skipped.
- `python scripts/detection_metrics.py --nrea D:\Nrea\target\release\nrea.exe ...` (clean archive
  corpus, thresholds all 1.0) -> passed, 80 files, TP 35 / FP 0 / FN 0, 13 rules, micro/macro 1.0,
  fingerprint `3e854ef...0419a`, exit 0.
- Targeted reproductions: crafted v108 metadata literal sample returned
  `/mnt/c/Users/bob`, `/workspace/bob/x`, `/Volumes/Data/bob`, `//srv/share/bob` and a short
  `token=` query verbatim (R56-1); directory-junction `nrea-pq verify` -> `ok: true`, exit 0 and
  `nrea-pq-envelope seal` -> `ok: true`, exit 0 (R56-4); Windows read-only private key
  `nrea-pq-envelope keygen --force` -> exit 2, public hash changed/private hash unchanged (R56-5);
  MCP `nrea_doctor` with `{"__proto__":{"extra":true}}` arguments returned tool success instead of
  `-32602` (R56-3); `git show` timestamps/script diff confirmed 128 MiB benchmark dirty-tree
  provenance (R56-6).
- Not run: Cargo `fmt`/`clippy`/`test`/build, full `verify-all`, native macOS/Unity tests, real
  Unity/Unreal/Addressables builds, network/web calls.

## Remediation status

At reviewed HEAD `8428137`, all findings below remain **open**; no code was edited in this review.

- **Open:** R56-1 IL2CPP literal sample redaction misses common path/secret forms; narrow docs or
  broaden redaction and add regression cases.
- **Open:** R56-2 MCP message limit is enforced only after newline; add pre-delimiter bounded
  framing and a large-unterminated-line test.
- **Open:** R56-3 MCP strict-JSON normalizer mishandles `__proto__`; preserve null-prototype/reject
  dangerous keys and test unknown-argument rejection.
- **Open:** R56-4 PQ/envelope symlink refusal is final-component only (and envelope Windows input
  symlinks are followed); check all link components or narrow docs and add junction tests.
- **Open:** R56-5 envelope `keygen --force` can leave a mismatched keypair when the second write
  fails; stage/rollback both outputs and add failure-injection coverage.
- **Open:** R56-6 128 MiB benchmark is labelled clean commit `8a833c1` despite dirty-tree `-OutDir`
  use; record dirty/diff hash or rerun on a clean commit containing `-OutDir`.
- **Open:** R56-7 v108 docs overstate contiguity/52-byte image-record enforcement and the top file
  comment is stale; align code/tests or wording.
- **Open:** R56-8 changelog test counts and PQ sign finalization wording need correction.

No finding was marked fixed by this review. Round 55 remediation (Addressables redaction, IoStore
dispatch, Unreal v10/v11/PHI/container-limit checks, duplicate-finding wording, benchmark refresh)
is present in the reviewed baseline; the findings above are new or residual issues in the
subsequent changes.

## Post-review remediation status (2026-12-17)

- **R56-1 ? FIXED in `a24ef9c`:** literal redaction now covers absolute/UNC/`//server`/drive/file-URI paths and short token/key/secret assignments and URL userinfo/query forms; regression test added for v108 metadata (26 adapter tests).
- **R56-2 ? FIXED in `c22a6dd`:** MCP stdio uses a bounded `StringDecoder` line splitter that rejects lines exceeding 1 MiB before buffering them beyond the bound and drains oversized segments; queue/backpressure preserved.
- **R56-3 ? FIXED in `c22a6dd`:** strict JSON normalization uses `Object.defineProperty`, preserving `__proto__` as an own property so unknown-argument validation rejects it; protocol regression test added.
- **R56-4 ? PARTIALLY FIXED / DOCUMENTED in `e451f45`:** envelope input reads now pre-check `lstat` for final-component symlinks (including Windows where `O_NOFOLLOW` is unavailable); docs for both PQ tools explicitly state only final-component links are checked and ancestor directory links are not checked by these standalone tools. Ancestor-junction rejection remains open.
- **R56-5 ? FIXED in `e451f45`:** envelope `keygen` snapshots existing destinations and rolls back the public/private pair if the second replacement fails, preventing mismatched keypairs; failure rollback covered by design/tests (Windows read-only failure path).
- **R56-6 ? FIXED:** 128 MiB benchmark evidence regenerated on clean commit `f59661a` containing the `-OutDir` script change (scan median 2,757.748 ms, protect 5,322.896 ms, verify 132.470 ms; peak 12,596/15,820/7,700 KiB); the 256 MiB benchmark was recorded on clean commit `8428137`.
- **R56-7 ? FIXED in `a24ef9c`:** docs now say overlap/range validation (alignment gaps allowed), declared image-record size (observed 52 bytes) with only first name index read, and the top-of-file supported-version comment is updated.
- **R56-8 ? FIXED in `e451f45` / `a24ef9c`:** changelog test counts and PQ finalization wording corrected.
