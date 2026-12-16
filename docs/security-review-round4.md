# Security review round 4 — round 3 fixes, new scripts, and uncommitted Java/Electron/assets work

Date: 2026-12-16 (UTC)
Reviewer: independent read-only subagent review of branch `feat/executable-protection`
State reviewed: HEAD `81d3481` (which contains all round 3 fixes) plus uncommitted
Java/Electron/assets/Unity-IL2CPP work that appeared in the working tree during this review
(observed 2026-12-16T15:30Z). The tree was clean at `81d3481` when the review started and changed
while it was running; the uncommitted work was also being edited concurrently. Results for that
work are a snapshot, not a verdict on its final state.
Status: review only; no source edits, no commit, no push. The only file written by the reviewer is
this document.

## Scope

1. Verification of every round 3 finding (N1–N13 and documentation accuracy notes) in
   `docs/security-review-round3.md` against the current tree:
   - harden mapping-dir boundary normalization/case handling and post-create canonical checks
   - protect private archive permissions and failure cleanup guards
   - `tools.rs` bounded normal-exit drainer grace and descendant test
   - `sanitize_version` embedded path rejection, `ai_benchmark` bounded second read,
     `write_atomic` cleanup/private mode, harden `write_manifest=false`, excluded-dir targets,
     dry-run wording
   - remaining Low items N11–N13 (cleanup, `strip_root_prefix`, benchmark sanitizer/process tree)
2. Review of new code/scripts/evidence present in the tree:
   - `scripts/dotnet-reconstruct-prep.py`, `fixtures/server-isolation-demo/server.mjs`,
     `tools/js-hardening/nrea-js-obfuscator.mjs` profile parsing,
     `scripts/js-hardening-research.ps1`, `scripts/dotnet-hardening-e2e.ps1`,
     `fixtures/dotnet-demo/build-hardening.ps1`, new tasks JSON and raw evidence
   - uncommitted Java scanner (`crates/nrea-scan/src/jar.rs`), asset manifest crate/CLI
     (`crates/nrea-assets`, `nrea assets`), Electron/ASAR adapter/tools/fixture, large JS fixture,
     and Unity IL2CPP script/evidence
3. Read-only checks (`cargo fmt`, `cargo clippy`, `cargo test`, Python and Node tests) and manual
   reproductions in temporary directories outside the repository.

Out of scope: third-party tool/library internals (`zip`, `@electron/asar`, `javascript-obfuscator`,
Obfuscar, Terser, gitleaks, syft, Unity, MSVC/IL2CPP), kernel/native binary protection, and
release/launch approval.

## Methodology

- Static reading of the files above, including boundary checks, permission handling, temp/cleanup
  guards, process spawning, path/version sanitization, manifest/signature verification, HTTP
  parsing/token verification, and report sanitization.
- Manual reproductions in temporary directories under the approved temp location using the debug
  binary built from `81d3481` and small first-party mock executables/scripts compiled in temp
  directories (no repository source modified).
- Read-only quality gates and test suites; exact results in the checks section. Because another
  session was editing and building uncommitted work concurrently, `fmt`/`clippy` were affected by
  those uncommitted files, while `cargo test --workspace` passed at the snapshot.

## Round 3 findings verification

| # | Round 3 finding | Status | Evidence / notes |
|---|---|---|---|
| N1 | High: harden mapping-dir case/`..` bypass and no post-create check | Fixed | `harden.rs:191-263` adds lexical normalization, canonical-or-lexical keys, and case-insensitive component comparison on Windows; `harden.rs:596-601` checks both overlap directions; `transform_dotnet` re-checks canonical containment after creating the mapping dir (`harden.rs:506-517`). Reproduced on Windows: `--mapping-dir <temp>\OUT\private` and `<temp>\missing\..\out2\private` both exited 2 with no output/mapping dir created; a valid dotnet run wrote `<temp>\out3-private\Mapping.txt`, manifest excluded it, `verify` returned `ok: true`. Windows case regression test added (`crates/nrea-cli/tests/harden.rs`). Residual: a mapping dir created outside the output is not removed if harden later fails (see N11). |
| N2 | Medium (Unix): protect private archive dir 0700 / files 0600 | Partial | `pipeline.rs:485-493` creates the private dir with `create_dir_all` then chmods 0700 only in the newly-created branch; an existing empty private dir is not chmodded 0700, and parent directories keep default permissions. Archived files are copied by `copy_file_within` (which preserves source mode) and chmodded 0600 afterwards (`pipeline.rs:559-565`); the chmod result is ignored and there is a window where the archived file has its source mode. `create_dir_all` also follows an existing directory symlink (boundary canonical checks mitigate escape). By code inspection (Windows host; no Unix permission test run). |
| N3 | Medium: protect has no failure cleanup/rollback | Partial | `pipeline.rs:409-446`, `458-519`, `679-680` add `DirCleanup` guards only for dirs created by this run. Reproduced: locking source `b.txt` made `protect` exit 2 with no `<temp>\out` and no `<temp>\out-private` (fixed); a pre-existing empty output dir remained (good). Residual: `--output <temp>\priv\out --private-dir <temp>\priv` exited 2 but left the implicitly created `<temp>\priv` parent behind; the post-create output overlap check (`pipeline.rs:434-439`) runs before `cleanup_output` is armed, so a failure there leaves a created output dir; harden still deletes a pre-existing empty output dir on failure (see N11). |
| N4 | Medium: normal-exit drainer join unbounded; descendants hold pipes | Fixed | `tools.rs:9-11` adds a shared 2 s `DRAIN_GRACE`; `tools.rs:160-172` uses one deadline for both streams; timeout/error paths detach readers (`tools.rs:140-156`). New test `descendant_holding_pipes_does_not_hang_normal_exit` (`tools.rs:225-241`) passes (`nrea-scan` 16 tests pass). Residual: descendants are still not killed; detached reader threads can remain blocked on inherited pipes until the descendant exits; the second stream can receive zero remaining grace if the first consumes the full 2 s (minor tail-loss race). |
| N5 | Medium/Low: `sanitize_version` leaks embedded absolute paths | Fixed | `external.rs:137-170` now rejects any `/`, `\`, `..`, and drive-colon path forms anywhere in the version string; test added (`external.rs:840-848`). Reproduced with fake `osv-scanner` printing `osv-scanner version /home/<user>/secret/osv-scanner`: scan report had no `/home/` string; capability became `unknown` ("version check failed"). Residual: any path-containing version is reported as unknown rather than sanitized; `tool_version_checked` tries a `version` subcommand for every tool (extra execution, 5 s timeout). |
| N6 | Low: `ai_benchmark` unbounded second tasks read | Fixed (bounded) | `ai.rs:197-209` now opens and reads at most 2 MiB + 1 byte for the digest and rejects over-limit. Residual: the file is still opened/read twice, so the digest can still differ from the validated tasks under concurrent modification (round 3 recommended returning bytes/hash from `load_tasks`). |
| N7 | Low: dry-run side effects and misleading wording | Partial | Harden CLI wording changed to "zero output/mapping writes" (`main.rs:566`); protect CLI stdout still says "zero filesystem writes" (`main.rs:484`). Reproduced: protect `--dry-run` ran gitleaks `detect`, syft, osv-scanner `--version`/`version` (marker file recorded all invocations) and printed the old claim; harden dotnet `--dry-run` executed `obfuscar.console --version` (marker recorded it) and also ran external adapters. Report rollback text now mentions optional external temp files but not adapter `--version` execution. Side effects are not fixed. |
| N8 | Low: target in excluded dir accepted by dry-run | Fixed | `harden.rs:632-643` rejects any target component matching `policy.scan.excluded_dirs` (case-insensitive); regression test added in `crates/nrea-cli/tests/harden.rs`. Reproduced: `--target .git/hook.js --dry-run` exits 2 before creating output. |
| N9 | Low: harden ignores `write_manifest=false` | Fixed | `harden.rs:827-841` honors `policy.protect.write_manifest` and adds a note; `--sign-key` is refused when manifest writing is disabled (`harden.rs:614-619`). Reproduced: `--profile audit` wrote no `nrea-manifest.json`, report `manifest_written: false`; audit + `--sign-key` exited 2. |
| N10 | Low: `write_atomic` temp leak and forced 0600 | Fixed | `fsutil.rs:498-551`: `write_atomic_mode` removes the temp file on write error, public writes use default mode, and `write_atomic_private` uses 0600 on Unix; `save_private_key` uses `write_atomic_private` (`manifest.rs:77`). Residual: rename failure removes temp; Windows private keys still rely on directory ACLs rather than mode 0600. |
| N11 | Low: cleanup/private-dir edge cases | Partial / not fixed | (a) Harden `DirCleanup` is always armed with `output_canon` (`harden.rs:713-715`), so a pre-existing empty output dir is removed on failure; reproduced with a failing JS tool (`preexistingStillExists=False`). (b) Harden creates output (`harden.rs:702`) before the guard and before the post-create overlap check (`:705-712`), so canonicalize/overlap failures leave the created dir. (c) The mapping dir is created inside `transform_dotnet` and is not cleaned if harden later fails; reproduced by making `write_manifest` fail (source contains `nrea-manifest.json/evil.txt`): harden exited 2, output was removed, but `out-private/Mapping.txt` remained. (d) `ensure_private_dir` still uses `create_dir_all` then chmod 0700 and follows an existing directory symlink (`harden.rs:431-451`). (e) Protect existing empty private dir is not chmodded 0700; protect early pre-check `absolutize(pd).starts_with(absolutize(&opts.output))` (`pipeline.rs:308`) is still case-sensitive/non-normalized (later `path_is_inside` at `:460` prevents the write bypass before private-dir creation, but only after output creation/scanning). |
| N12 | Low: `strip_root_prefix` can emit `..` segments | Not fixed | `external.rs:586-605` still returns the stripped relative string directly without `normalize_relative_path`/`..` rejection. Reproduced with a fake `gitleaks` report whose `File` was `<root>/../etc/passwd`: `nrea scan` exit 1 and finding path `../etc/passwd` in the report. Fix all fallbacks to normalize/reject `..` and add tests. |
| N13 | Low: benchmark sanitizer misses path tokens; `run_timed` child handling | Not fixed | `bench.rs` was not changed by `81d3481`. `looks_like_path_token`/`sanitize_token` (`bench.rs:52-96`) still miss single-backslash root-relative (`\Users\...`) and drive-relative (`C:foo`) tokens; `run_timed` (`bench.rs:276-294`) kills only the direct child on timeout and returns on `try_wait` error without kill/wait. |

### Documentation accuracy notes (round 3 claims)

- `docs/security-review.md` round 3 section says protect private archive dir is "now 0700 and archived
  files 0600 on Unix"; this is partial (existing empty dir not chmodded, copy-then-chmod window,
  parents default) — N2.
- The same section says failure cleanup guards remove created output/private dirs; protect's main
  path is fixed, but protect can still leave a created private-parent dir, and harden still deletes
  a pre-existing empty output dir and leaves a created mapping dir on later failure — N3/N11.
- The same section says dry-run wording is clarified; protect CLI stdout still claims "zero
  filesystem writes" and dry-run still executes tool `--version`/external adapters — N7.
- `docs/external-tools.md` "reports never include absolute personal paths" is still contradicted by
  traversal-like relative paths from `strip_root_prefix` (N12), though no absolute path is emitted.
- New docs reviewed: `docs/dotnet-reconstruction.md` claims decompiler output/personal paths are
  scrubbed and the script fails if any remains; the assertion only checks repo root, home, and
  user-profile patterns and does not scrub `decompile_info.stderr` or custom `--work-dir` paths
  (see R4-3). `docs/electron-auditing.md` contains mojibake replacement characters in tables and
  measured results; `docs/asset-protection.md` references `benchmarks/raw/asset-demo/` (not present
  at the snapshot) and has an empty `<!-- DEMO_OUTPUT -->` placeholder.

## New findings

| # | Severity | File:line | Issue | Impact / evidence | Fix |
|---|---|---|---|---|---|
| R4-1 | Medium (privacy hygiene) | `benchmarks/raw/electron-demo/adapter-scan-output.txt:13`, `benchmarks/raw/electron-demo/core-scan-output.txt:3`, `scripts/electron-e2e.ps1:41`, `:170-182` | New untracked raw evidence contains the local repo path (`<repo-root>\scripts\electron-e2e.ps1:41 char:15`) because `Invoke-Capture` captures native stderr with `2>&1` under PowerShell, which renders a PowerShell `ErrorRecord` with the script path when the adapter/scan exits 1; the script's hygiene check only looks for `C:\Users` and the temp root. | Public-repo privacy leak if committed; the hygiene gate passed despite the repo path. No username or secret was leaked. | Capture stderr without PowerShell ErrorRecord formatting (e.g., redirect to a file/`cmd /c` or unwrap `ErrorRecord.Exception.Message`), scrub the repo root and all drive-letter absolute paths, and make the hygiene check fail on any `[A-Za-z]:[\\/]` path (plus temp/root/home) before writing evidence. |
| R4-2 | Low | `tools/js-hardening/nrea-js-obfuscator.mjs:98-108` | `profiles[profileName]` reads inherited object properties; env values `__proto__`, `constructor`, `toString` pass validation. | Reproduced: each exited 0 and printed `profile` in the tool JSON instead of the documented exit 2; `profile.options` is undefined so the library receives `undefined` and uses javascript-obfuscator defaults, bypassing the wrapper's explicit option set (including the defensive-boundary options, which currently default false in the library). Also the unknown-profile error echoes raw env text without control-char filtering. | Validate with `Object.hasOwn(profiles, profileName)` or use a `Map`/null-prototype object; sanitize env value in errors; add tests for prototype keys. |
| R4-3 | Low | `scripts/dotnet-reconstruct-prep.py:186-224`, `:337-357`, `:448-503` | Path scrubbing is applied to decompiled text, but `decompile_info.stderr` (and any metadata fields built from it) is not passed through `scrub_personal_paths`; `assert_no_personal_paths` does not take/check `work_dir` and only matches repo root, home, and `Users` patterns, not arbitrary drive-letter absolute paths. | If a user supplies `--work-dir` outside the repo/home (for example a custom drive path) and ILSpy emits a warning containing the assembly path, `metadata.json`/`metrics.json` could include that path; the assertion would not catch it unless it matches repo/home/`Users`. Current committed/untracked evidence is clean (scanner found no absolute paths in `benchmarks/raw/dotnet-reconstruction/`). | Scrub the full metadata/metrics/README JSON text (including stderr) before writing, pass `work_dir` into the assertion, and reject generic `[A-Za-z]:[\\/]`/`/home`/`/Users` absolute paths; consider not emitting raw stderr at all. |
| R4-4 | Low | `fixtures/server-isolation-demo/server.mjs:240-245`, `:153-165`, `:110-121`, `:174-201` | Content-Type check uses `startsWith("application/json")`, accepting `application/jsonp`/`application/json-*`; token claims validation checks only `tier` string and `exp` number (not `v`/`sub`/`seats`/`iat` types or finite/positive bounded TTL; `issueToken` accepts arbitrary `sub` and non-positive/unbounded finite `ttlSeconds`); rate-limiter key map can grow with many distinct IP keys when bound beyond localhost (cleanup only triggers over 1000 keys and keeps active keys). | Reproduced: `Content-Type: application/jsonp; charset=utf-8` returned HTTP 200; `X-Forwarded-For` spoofing did not bypass the limit (31st request returned 429; server keys on `req.socket.remoteAddress`); chunked 20 KB body returned 413; malformed content-length was rejected by Node. Demo only (localhost, synthetic values); no secret/token bypass found. | Parse media type strictly (split `;`, trim, lowercase, exact `application/json`); validate/issue claims fields and bound TTL; cap limiter keys or expire entries on a timer. |
| R4-5 | Low | `integrations/electron/scan-asar.mjs:310-361`, `:365`, `:173-185`, `:224-229` | `maxEntries` is enforced only after `asar.listPackage` + per-entry `statFile` over the entire archive; the archive is hashed and read without an archive-size cap; entry labels are normalized only for slashes/leading slash and inserted unsanitized into finding `path`/evidence/CLI output (no `..`/control-char/drive-prefix removal, unlike `jar.rs`). | A large/malicious ASAR can force unbounded entry listing/stat work and hashing before limits apply, and archive entry names with control characters/`..`/drive-like paths can enter reports and terminal output. Experimental local adapter; fixture tests pass. | Bound archive size and header/entry count before `listPackage`/`statFile`/hashing; sanitize entry labels (same rules as `jar.rs`) before matching and display; add a test with hostile entry names. |
| R4-6 | Low | `crates/nrea-scan/src/scan.rs:415-424`, `:547`; `crates/nrea-scan/src/jar.rs:482-485` | A corrupt/unreadable `.jar`/`.war` increments `jar_failures` and adds a note, but `completeness.complete` is only `!walked.truncated && !jar_truncated`; `ZipArchive::new` parses the full central directory before the 10,000-entry cap can apply. | A release with a corrupt or hostile archive can pass scan as complete with no archive findings (fail-open for unreadable archives), and a very large archive central directory can consume memory/CPU before bounded entry inspection begins. `jar.rs` clippy also failed at the snapshot (`too_many_arguments`, see checks). | Include `jar_failures > 0` in completeness/limitations (or emit a finding/UNKNOWN), cap archive file size before opening, and document that central-directory parsing is outside the entry budget. |
| R4-7 | Low | `crates/nrea-assets/src/lib.rs:281-616`, `:564-582`; `crates/nrea-cli/src/main.rs:647-666` | `verify_asset_manifest` verifies the signature over canonical bytes recomputed from the parsed manifest (not the raw manifest bytes), so non-semantic mutations (asset order/whitespace/`asset_count`/`total_bytes` that still match entries) keep the signature valid; `--require-signature` without `--public-key` returns exit 0 with `signature_trusted: null` (documented/tested, but easy to read as authenticity); `cmd_assets_manifest` writes the manifest before loading/validating `--sign-key` (manifest side effect on error) and leaves a stale `nrea-assets.sig.json` when re-run unsigned (verify then fails closed); `read_regular_bounded` still has an lstat/open TOCTOU window. | Integrity semantics are documented, but byte-level signers/consumers may expect signature coverage of the exact file; an operator using `--require-signature` without pinning a key gets "OK" from a self-signed/attacker-replaced manifest; failed signing leaves a new unsigned manifest on disk. | Document canonical-signature semantics explicitly (or verify raw bytes); consider requiring a trusted key for authenticity or a separate flag; load/validate key before writing and remove stale signature on unsigned regeneration; reject symlinks on the opened handle where possible. |
| R4-8 | Low | `scripts/unity-il2cpp-e2e.ps1:68-79`, `:1062-1068`; `benchmarks/raw/unity-demo-il2cpp/feasibility.json:10,16,52,118-120` | Scrubber replaces only the temp project path and `C:\Users`; `Get-EditorFeasibility` records full `unityExe`/Unity Hub paths, and the hygiene check only greps `C:\Users`. | Current untracked evidence contains absolute machine install paths (`C:\Program Files\Unity\...`), not a username; if `NREA_UNITY_PATH` points at a personal non-`C:\Users` path (another drive), it would be emitted unscrubbed. | Replace `unityExe` with a version/basename label in evidence (or scrub all drive-letter absolute paths), and make the hygiene check reject generic absolute drive paths. |
| R4-9 | Low (pre-existing debt) | `benchmarks/raw/dotnet-demo/llm-baseline.json:186`, `llm-run2-baseline.json:186`, `llm-run3-baseline.json:186`, `benchmarks/results/dotnet-demo-dashboard.html:215`, `autopilot/MISSION.md:29,57` | Pre-existing tracked files (earlier commits, not introduced by `81d3481`) contain the local repo path in nested JSON-escaped form (`D:\\...`) or plain text. | Public-repo privacy debt; round 3 noted only the dashboard, but the raw LLM baseline files also contain the path. No usernames/secrets found. | Scrub/replace these historical evidence files with a placeholder (e.g., `<repo-root>`) in a separate hygiene change, and add a tracked-file absolute-path check to the secret/evidence scan. |

### Additional notes on new/uncommitted work

- **Java auditing (`jar.rs`, `scan.rs`)**: entry-name sanitization now drops a leading drive prefix
  and filters `..`/control/colon; class parser bounds/unknown-tag fail-closed look sound; fixture
  `fixtures/java-demo/release/app.jar` and `benchmarks/raw/java-demo/` contain no absolute paths or
  secrets at the snapshot. New CLI test `java_audit.rs` and unit tests pass; clippy failure and
  completeness observation above remain.
- **Assets CLI/crate**: `nrea assets manifest/verify` roundtrip, tamper/missing/unexpected,
  wrong/malformed key, and required-signature tests pass; manifest contains only relative paths and
  basename label. `schemas/assets.schema.json` is looser than `validate_rel` (`assetEntry.path`
  pattern permits `..` and leading `/`; `artifact_label` permits control characters) — tighten the
  schema or rely on explicit code validation and document that.
- **Electron/ASAR**: `@electron/asar` is pinned to 4.3.4 with lockfile integrity hashes;
  `fixtures/electron-demo` tests (4) and adapter tests (9) pass; committed `app.asar` contains no
  local absolute paths; adapter redacts secret matches. `asar-cli.mjs extract` relies on
  `@electron/asar`'s `ensureWithin`/link checks and caps archive bytes (256 MiB default) but not
  total extracted bytes or entry count; extraction failure can leave partial files in the
  destination (e2e cleans its temp dir in `finally`). Treat as experimental/upstream-dependent as
  documented.
- **Large JS fixture/e2e**: `fixtures/js-protect-demo-large/test.js` prints `SELF-TEST PASS
  checks=23`; raw evidence under `benchmarks/raw/js-protect-demo-large/` had no absolute paths or
  secrets at the snapshot; script scrubs paths and checks root/user/temp needles.
- **New tasks JSON**: `benchmarks/tasks/dotnet-demo-reconstruction.json` and
  `benchmarks/tasks/js-protect-demo-large.json` contain synthetic expected outputs only, no
  personal paths/secrets; harness tests cover `function_io` prompts without expected-value leaks.
- **Server demo**: all 11 Node tests pass; error responses are generic (no stack traces), `/health`
  exposes only public key/endpoints/limits, default bind is `127.0.0.1`, private key is read only
  from `NREA_DEMO_KEY_FILE`/option and never returned.

## Verified-good controls (no regression found)

- No-shell command execution, stdin null, bounded 4 MiB per-stream capture, `CREATE_NO_WINDOW`,
  timeout detaches readers promptly; shared 2 s normal-exit drain grace works (descendant test
  passes).
- Harden mapping-dir boundary: lexical normalization, canonical-or-lexical keys, case-insensitive
  component compare on Windows, both-direction checks, post-create canonical check (manual A1/A2/A3).
- Harden `write_manifest=false`, `--sign-key` refusal, excluded-dir target rejection, metadata
  prefix target rejection, Obfuscar XML escaping, no `SuppressIldasm`, manifest excludes root
  `nrea-*` metadata and `verify` ignores `nrea-harden.json`.
- Protect failure cleanup for newly created output/private dirs; pre-existing empty output dir
  preserved on protect failure; `ensure_within` symlink/reparse refusal and walk entry/file/byte caps.
- `sanitize_version` rejects embedded `/`, `\`, `..`, drive prefixes; gitleaks finding
  Match/Secret redaction, private 0700 temp dir, bounded report read, temp cleanup; syft/gitleaks
  roots canonicalized.
- `write_atomic` temp cleanup on write error, public default mode vs private 0600, private key save
  uses `write_atomic_private`.
- JS wrappers: default and `strong1..strong4` profiles keep `debugProtection: false`,
  `selfDefending: false`, `deadCodeInjection: false`, `disableConsoleOutput: false`; fixed seeds;
  no debugger traps.
- Server: per-socket-IP rate limiting (X-Forwarded-For ignored; manual 31st request 429), 16 KB
  body cap (chunked over-limit 413), content-type/method/JSON/field validation, Ed25519
  signature-before-claims verification, generic 500 errors, localhost default bind.
- Electron fixture/adapter tests pass; archive contains no local absolute paths; secret matches
  redacted; temp test dirs cleaned. Java fixture/raw evidence clean; `secret_scan.py --all` ok.

## Checks and test results

Snapshot: `feat/executable-protection`, HEAD `81d3481` plus uncommitted Java/Electron/assets work
appearing during review (observed 2026-12-16T15:30Z; tree actively changing).

- `cargo fmt --all -- --check` — **failed (exit 1)** at the snapshot on uncommitted
  `crates/nrea-cli/tests/java_audit.rs` and `crates/nrea-scan/src/scan.rs` formatting. An earlier
  run in the same review also failed on uncommitted `nrea-scan/src/jar.rs`,
  `nrea-assets/src/lib.rs`, and `nrea-cli/src/main.rs`; those were formatted by another session
  while the review ran. The committed `81d3481` state was formatted per round 3.
- `cargo clippy --workspace --all-targets -- -D warnings` — **failed (exit 101)** at the snapshot
  on uncommitted `crates/nrea-scan/src/jar.rs:241` (`too_many_arguments`, 8/7). An earlier run in
  this review also failed on uncommitted `crates/nrea-assets/src/lib.rs:854-855` (`manual_strip`);
  that one was fixed during the review. The committed `81d3481` state passed clippy per round 3.
- `cargo test --workspace` — **exit 0: 117 passed; 0 failed; 0 ignored** across test binaries:
  `nrea-assets` 6, `nrea-benchmark` 4, `nrea-cli` main 0, `assets` 5, `fuzz_like` 5, `harden` 3,
  `harden_security` 8, `integration` 13, `java_audit` 2, `provenance` 4, `report_llm` 5,
  `security_extra` 16, `nrea-core` 17, `nrea-harden` 3, `nrea-integrity` 5, `nrea-protect` 0,
  `nrea-report` 5, `nrea-scan` 16; doc-tests 0. Live gitleaks adapter tests were skipped because
  `gitleaks` is not installed on PATH; the new descendant-pipe test ran and passed (~2 s).
- Python tests:
  - `python scripts/test_run_ai_benchmark.py` — 22 tests, OK.
  - `python benchmarks/human/test_human_harness.py` — 11 tests, OK.
  - `python scripts/human-benchmark.py --self-test` — `self-test OK: 2/5 passed as expected ...`.
  - `python tools/secret_scan.py --all` — `secret scan ok`, exit 0.
  - `python scripts/validate-schemas.py` — `checked=38 failed=0`, exit 0 (skipped 2 JSON files
    with UTF-8 BOM: `benchmarks/raw/electron-demo/summary.json` and
    `benchmarks/raw/js-hardening-research/sizes.json`).
- Node tests:
  - `node --test fixtures/server-isolation-demo/test.mjs` — 11 passed, 0 failed.
  - `node --test fixtures/electron-demo/test-fixture.mjs` — 4 passed, 0 failed.
  - `node --test integrations/electron/scan-asar.test.mjs` — 9 passed, 0 failed.
  - `node --test integrations/javascript/verify-manifest.test.mjs` — 11 passed, 0 failed.
  - `node --test fixtures/js-protect-demo-large/test.js` — printed `SELF-TEST PASS checks=23`
    (1 pass).
- Manual reproductions (temporary directories, no repository edits):
  1. harden mapping-dir `OUT\private` (case variant) and `missing\..\out2\private`: exit 2, no
     output/mapping dirs created; valid dotnet run created `out3-private/Mapping.txt`, verify OK.
  2. harden with failing JS tool and pre-existing empty output dir: exit 2, pre-existing output dir
     deleted (`preexistingStillExists=False`).
  3. protect with locked source file: exit 2, created output/private dirs absent; pre-existing
     empty output dir preserved; `--output <temp>\priv\out --private-dir <temp>\priv`: exit 2,
     created `<temp>\priv` parent left behind.
  4. protect `--dry-run` with fake syft/gitleaks/osv-scanner: exit 0, marker logged gitleaks
     `detect`, syft, and osv-scanner executions; stdout still printed "zero filesystem writes".
  5. harden dotnet `--dry-run` with mock obfuscar: exit 0, marker logged `obfuscar.console
     --version`; external adapters also ran.
  6. fake osv-scanner version with embedded `/home/<user>/...` path: scan report contains no
     `/home/` path; capability is `unknown`.
  7. harden `--profile audit`: no manifest written, report `manifest_written: false`; audit +
     `--sign-key` exit 2; `.git/hook.js --dry-run` exit 2.
  8. fake gitleaks report with `File: <root>/../etc/passwd`: scan finding path is `../etc/passwd`
     (N12 reproduced).
  9. `NREA_JS_OBFUSCATOR_PROFILE=__proto__|constructor|toString`: wrapper exited 0 and used default
     library options (R4-2 reproduced).
  10. Server checks: varying `X-Forwarded-For` still 429 on 31st request; `Content-Type:
      application/jsonp` returned 200 (R4-4 reproduced); chunked 20 KB body returned 413.
  11. harden mapping-dir cleanup on later failure: source containing `nrea-manifest.json/evil.txt`
      made manifest rename fail; output removed but `out-private/Mapping.txt` remained.

## Residual risks

- Local unprivileged TOCTOU races remain for manifest/provenance/asset verification (lstat before
  open), and for private archive creation/copy-then-chmod permission windows (N2/N11).
- Descendant processes are not killed on timeout/normal-exit drain detach (N4 residual).
- Dry-run still executes external adapters and dotnet `--version` (N7 residual); protect stdout
  claim is still inaccurate.
- Benchmark path sanitizer and process-tree handling remain unchanged (N13).
- `strip_root_prefix` traversal-like paths remain in gitleaks reports (N12).
- New uncommitted Java/Electron/assets/Unity-IL2CPP work is incomplete and was being edited during
  review; its checks failed at the snapshot (`fmt`/`clippy`) and new evidence has a repo-path leak.
- Pre-existing public evidence contains local repo paths (R4-9); historical files are not fixed by
  this branch.
- Third-party tool behavior (gitleaks config/env, syft/osv/trivy/cosign, Obfuscar, Terser,
  javascript-obfuscator, `@electron/asar`, zip crate central-directory parsing) remains an
  accepted dependency risk; server demo remains localhost-only, HTTP, synthetic, in-memory.

## Overall verdict

The round 3 High/Medium fixes in commit `81d3481` are substantially effective: **N1 (High), N4
(Medium), N5, N6 (bounded), N8, N9, N10 are fixed**, verified by code reading, new tests, and manual
reproductions. Remaining round 3 items are **partial**: N2 (Unix private archive permissions still
have an existing-dir/copy-then-chmod gap), N3/N11 (protect main cleanup fixed, but edge leftover
and harden pre-existing-output/mapping-dir cleanup issues remain), and N7 (dry-run side effects and
protect CLI wording). **N12 and N13 are not fixed** (Low).

The uncommitted Java/Electron/assets work present in the tree was reviewed as a snapshot: its
functional tests pass (`cargo test --workspace` 117 passed; Node/Python tests pass), but at the
snapshot `cargo fmt --check` and `cargo clippy -D warnings` fail on the new uncommitted files, the
new Electron raw evidence leaks the local repo path, and several Low robustness/privacy findings
remain (R4-1 through R4-8). The working tree is **not yet ready to merge/release** until the
uncommitted work is finished and formatted/linted, R4-1/R4-2/R4-5 are addressed, and the remaining
round 3 partial/not-fixed items (N2, N3/N11, N7, N12, N13) are triaged. The committed `81d3481`
state itself has no open High finding from this round; the main committed-state residual is the
Unix private-archive permission gap (N2) and the Low items above.
