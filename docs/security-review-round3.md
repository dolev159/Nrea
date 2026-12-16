# Security review round 3 — executable-protection fixes and remaining defects

Date: 2026-12-16 (UTC)
Reviewer: independent read-only subagent review of branch `feat/executable-protection`
State reviewed: commit `be39afe` (on top of `2789abe`) plus the uncommitted working-tree change to
`tools/js-hardening/nrea-js-obfuscator.mjs` (optional `NREA_JS_OBFUSCATOR_PROFILE=strong1..strong4`
research profiles) and untracked research files present during the review.
Status: review only; no source edits, no commit, no push. The only file written by the reviewer is this document.

## Scope

1. Verification of every finding in `docs/security-review-round2.md` against current code:
   - truncated walk fail-closed (`crates/nrea-integrity/src/manifest.rs`)
   - relative-path boundary checks (`crates/nrea-protect/src/pipeline.rs`, `crates/nrea-harden/src/harden.rs`)
   - private mapping/key/temp permissions and exclusive creation (`harden.rs`, `nrea-core::fsutil`, manifest keys)
   - timeout detach (`nrea-scan::tools`), external path/version sanitization and canonicalized roots (`nrea-scan::external`),
     benchmark sanitization/spawn error (`nrea-benchmark::bench`), scan redaction (`nrea-scan::scan`), walk entry cap and
     Unix permission copy (`nrea-core::fsutil`)
   - harden report `tool_command` sanitization, fixed policy metadata prefix, bounded readers
2. New defects/regressions in executable-protection code:
   - harden multi-target handling, Obfuscar single run, mapping archive uniqueness/non-empty refusal
   - `DirCleanup` success vs error behavior, dry-run claims, harden with `--sign-key` / hardened policy
   - manifest written before `nrea-harden.json` and verify metadata ignore
   - absolute-path leakage in new raw evidence/scripts/fixtures/tasks, Unity/native e2e scripts, JS wrappers
   - JS wrapper options (no `debugProtection`, `selfDefending`, `deadCodeInjection`, `disableConsoleOutput`)
3. Read-only quality gates and manual reproductions in temporary directories outside the repository.

Out of scope: third-party tool internals (Terser, javascript-obfuscator, Obfuscar, gitleaks, syft, osv-scanner,
trivy, cosign, Unity), kernel/native binary protection, and launch/release approval.

## Methodology

- Static code reading of the files above, including boundary checks, temp-file handling, process spawning,
  path normalization, manifest/signature verification, policy enforcement, and report sanitization.
- Read-only repository checks (exact results in the test section):
  - `cargo fmt --all -- --check`
  - `cargo clippy --workspace --all-targets -- -D warnings`
  - `cargo test --workspace`
- Manual reproductions in temporary directories under the approved temp location, using the debug binary built
  from the current tree and small first-party mock executables compiled in the temp directory (no repository files
  modified):
  1. `harden --adapter dotnet-obfuscar --output <temp>\out --mapping-dir <temp>\OUT\private` (case variant of the
     output directory on Windows) with a mock Obfuscar that writes `Mapping.txt`: exited 0, created
     `<temp>\out\private\Mapping.txt` inside the public output, included it in `nrea-manifest.json`, and
     `nrea verify <temp>\out` returned exit 0 / `ok: true`.
  2. `protect` with a source file locked exclusively (`b.txt`): exited 2 after copying `a.txt`; left partial
     `<temp>\out\a.txt` and empty `<temp>\out-private` behind.
  3. Fake `syft` exiting 0 immediately while a descendant held inherited stdout/stderr for 4 s: `nrea scan` took
     4267 ms versus 75 ms with no descendant (normal-exit drainer join is still unbounded).
  4. Fake `osv-scanner --version` printing `osv-scanner version /home/alice/secret/osv-scanner`: scan report
     capability detail contained `version osv-scanner version /home/alice/secret/osv-scanner` (absolute Unix path
     leaked).
  5. `harden --adapter dotnet-obfuscar --dry-run` with a mock tool recording `--version` invocation: exit 0 and
     version marker file created (tool executed during dry-run); CLI stdout still printed "zero filesystem writes".
  6. `protect --dry-run` with fake `syft` on `PATH`: exit 0 and syft invocation marker created (external adapter ran
     during dry-run); CLI stdout still printed "zero filesystem writes".
  7. `harden --adapter js-terser --target .git/hook.js --dry-run`: exit 0 (target in excluded directory accepted);
     actual run exited 2 after output creation (output was cleaned up).
  8. `harden --profile audit --adapter js-terser`: exit 0 and `nrea-manifest.json` written with
     `manifest_written: true` although the audit profile sets `protect.write_manifest = false`.
- Note on concurrency: the working tree changed during the review (`be39afe` landed while the review was running,
  and an untracked research script/evidence set appeared). An intermediate `cargo fmt --check` run failed on the
  then-untracked, unformatted `crates/nrea-cli/tests/harden_security.rs`; the final check on the committed/formatted
  state passed. Final gate results below reflect the state described above.

## Round 2 findings verification

| # | Round 2 finding | Status | Evidence / notes |
|---|---|---|---|
| 1 | Verification ignores truncated walk | Fixed | `manifest.rs:274-284` records `verification_incomplete`; `manifest.rs:498` requires `!walked.truncated` for `ok`; `build_manifest` refuses truncated walks (`manifest.rs:147-151`). Tests `truncated_verify_walk_fails_closed` and `verify_limits_depth_and_file_count_fail_closed` pass (depth and file-count limits; byte limit shares the same `walked.truncated` flag). |
| 2 | Relative-path boundary bypass in protect/harden | Partially fixed | `absolutize()` now anchors relative paths to `current_dir()` (`pipeline.rs:175-192`, `harden.rs:191-208`); `relative_output_inside_source_is_refused` and `relative_mapping_dir_inside_output_is_refused` pass. Output/private dirs have post-create canonical checks. However `harden`'s mapping directory has no post-create canonical check and the pre-create lexical check is bypassable (finding N1); post-create failures leave created dirs behind (N3). |
| 3 | Private mapping/archive permissions, exclusive create, Obfuscar multi-target | Partially fixed | `harden.rs`: `create_private_temp_dir` 0700 + exclusive (`:262-290`), `ensure_private_dir` refuses non-empty and chmods 0700 (`:380-400`), `write_private_file` `create_new` + 0600 (`:402-416`), Obfuscar runs once for all modules (`:418-486`), `Mapping.txt` no longer overwritten per target. `protect`'s private archive dir still uses `fs::create_dir_all` with default permissions and no 0700 (N2). `ensure_private_dir` chmods after `create_dir_all` (race window, parent dirs not private) (N11). |
| 4 | Timeout only kills direct child; drainer join can block indefinitely | Partially fixed | Timeout path kills/waits direct child and drops reader handles instead of joining (`tools.rs:103-110`), so timeout returns promptly. Normal-exit path still unconditionally joins drainer threads (`tools.rs:123-128`); a descendant inheriting pipes can hang past the timeout, and descendants are not killed (N4; reproduced 75 ms -> 4267 ms). No descendant test was added. |
| 5 | Bounded readers stat-then-read TOCTOU; unbounded key loaders | Partially fixed | `manifest::read_regular_bounded`, `provenance::read_bounded`, `Policy::load`, `ai::load_tasks`, key loaders, CLI `load_json`, and gitleaks report read now use open-once + `take(limit+1)` / opened-handle size checks. Residual: `manifest`/`provenance`/gitleaks report still lstat before open without opened-handle link rejection (local symlink-swap race remains); `ai_benchmark` performs a second unbounded `fs::read(tasks_path)` (N6). |
| 6 | Private key/write_atomic permissions and predictable temp names | Fixed | `write_atomic` uses `create_new` unique retry names and mode 0600 on Unix (`fsutil.rs:498-535`); private key files use `write_atomic` -> 0600 on Unix. Low residuals: temp file is leaked if `write_all` fails (`fsutil.rs:523`), and all public reports/manifests written via `write_atomic` become 0600 on Unix (N10). |
| 7 | Harden report `tool_command` absolute path leak | Fixed | `find_adapter_tool` returns safe labels (`"node nrea-js-terser.mjs"`, `"obfuscar.console"`); `adapter_version` strips control chars, `/`, `\`, and caps length; test asserts no `tool_dir` leak in report/stdout. Low residual: `transform_js` copies the last stdout line verbatim into `changes[].detail` (up to captured 4 MiB) without sanitization (`harden.rs:354-359`). |
| 8 | Benchmark spawn error / `sanitize_command` path leaks | Fixed | Spawn error uses `basename_any(&command[0])` (`bench.rs:269`); `sanitize_token` sanitizes `=` values and cross-platform path forms (`bench.rs:53-96`). Low residuals: single-backslash root-relative and drive-relative tokens are not caught; `run_timed` still kills only direct child and does not kill/wait on wait error (N13). |
| 9 | External path/version sanitization; syft option injection | Partially fixed | `looks_like_path` rejects leading `/`, `\\`, `..`, drive letters; `safe_basename` normalizes backslashes cross-platform; syft/gitleaks roots are canonicalized before use (`external.rs:222`, `:353`). However `sanitize_version` only checks the whole string, so an embedded Unix absolute path after the tool prefix leaks (N5; reproduced). `strip_root_prefix` fallback can also emit `..` segments (N12). |
| 10 | Failure atomicity and temp-file safety | Partially fixed | Harden has `DirCleanup` removing created output on error (tests cover tool failure/no-output/partial multi-target failure and temp-dir cleanup); JS/dotnet temp work dirs are private, unique, and cleaned on all paths. Protect has no cleanup (N3; reproduced partial output/private dir). Harden post-create boundary failures occur before `DirCleanup` is armed, leaving created dirs; cleanup also deletes a pre-existing empty output dir on failure; mapping dir is not cleaned on later failure (N11). |
| 11 | Unix executable permission copy and destination race | Fixed | `copy_file_within` copies `mode & 0o777` from source on Unix (`fsutil.rs:487-494`). Destination check-then-create symlink race remains a documented local TOCTOU limitation. |
| 12 | `walk` unbounded directory entry collection | Fixed | Per-directory entry cap `max_files*2` clamped to 1024..200000; exceeding sets `truncated` and records a skipped entry (`fsutil.rs:177-192`). Memory is bounded; truncated walks fail closed in verify/manifest/protect/harden. |
| 13 | Dry-run side effects / "zero filesystem writes" claim | Partially fixed | Harden report rollback wording was updated in `be39afe` to say "zero output/mapping filesystem writes (optional external scanner adapters may still use OS temp files)". CLI stdout for protect and harden still prints "zero filesystem writes" (`main.rs:440`, `:522`); dotnet dry-run still executes `obfuscar --version` (`harden.rs:542`) and protect/harden dry-run still run external adapters via `scan_directory` (N7; both reproduced). |
| 14 | Target validation vs `copy_tree` skip; normalized change paths | Partially fixed | Metadata-prefix targets are rejected (`harden.rs:505-509`) and report `changes.path` uses normalized targets. Targets in excluded dirs (e.g. `.git/hook.js`) are still accepted by dry-run and fail in the actual run after output creation (N8; reproduced). |
| 15 | `ensure_within` dangling symlink / relative path handling | Fixed (in `be39afe`) | `ensure_within` now resolves relative candidates against `current_dir()`, walks components with `symlink_metadata`, rejects any symlink/reparse point including dangling links, and canonicalizes the existing ancestor (`fsutil.rs:382-429`). Unit test covers escape/missing ancestors; existing traversal tests pass. |
| 16 | Obfuscar `SuppressIldasm` anti-disassembly hint | Fixed | Removed from config generator; test asserts absence (`harden.rs:223-250`, `:827-828`). |
| 17 | Secret evidence redaction revealed first 3 chars | Fixed | `redact` returns only `[redacted N chars]` (`scan.rs:27-30`). |
| 18 | Clippy `type_complexity` failure | Fixed | Type alias `DotnetTransformResult` added (`harden.rs:378`); `cargo clippy --workspace --all-targets -- -D warnings` exits 0. |

## New findings

| # | Severity | File:line | Issue | Impact / evidence | Fix |
|---|---|---|---|---|---|
| N1 | High | `crates/nrea-harden/src/harden.rs:525-539`, `:455-459` | `mapping_dir` boundary check uses `absolutize()` + case-sensitive lexical `Path::starts_with` on a not-yet-existing path, and there is no post-create canonical containment re-check for the mapping directory. | Reproduced on Windows: `--output <temp>\out --mapping-dir <temp>\OUT\private` bypasses both pre-checks; after output creation `ensure_private_dir` creates `<temp>\out\private` (case-insensitive FS), writes `Mapping.txt` inside the public output, manifest includes it, and `verify` returns `ok: true`. On case-sensitive Unix-like hosts the analogous bypass is `--mapping-dir <temp>/missing/../out/private` (nonexistent component before `..` makes `absolutize` fail to canonicalize and lexical `starts_with` misses the overlap); by code inspection. Impact: private de-anonymization mapping is published in the public release and even signed/manifested. | Reject any boundary path that is not a normalized absolute path (or lexically normalize after resolving `current_dir()` and reject `..`), and canonicalize + re-check containment against canonical output/source after creating the mapping dir (both directions, case-insensitively on Windows). Add regression tests for case variants and nonexistent-component `..` paths. |
| N2 | Medium (Unix) | `crates/nrea-protect/src/pipeline.rs:398-433`, `:469-485` | `protect` creates its private archive directory with `fs::create_dir_all` and never sets 0700 on Unix; archived files are copied via `copy_file_within`, preserving source mode (often 0644). | By code inspection (Windows host): on Unix, archived debug symbols, source maps, and sensitive assets can be world-readable in the private archive directory, contradicting `docs/security-review.md` ("private mapping/archive directories now 0700 on Unix"). | Create the private archive dir with mode 0700 (and chmod existing empty dirs) and write archived files exclusively with 0600 (dedicated private-write helper, no symlink follow); add `#[cfg(unix)]` permission tests. |
| N3 | Medium | `crates/nrea-protect/src/pipeline.rs:345-433`, `:449-490`, `:543-586`; `crates/nrea-protect/src/pipeline.rs:366-375`, `:416-429`; `crates/nrea-harden/src/harden.rs:625-632` | Protect has no failure cleanup/rollback: copy, manifest, signing, or after-scan errors leave partial output and private archive dirs. Output/private dirs are also created before the post-create canonical overlap check; if that check fails, the created directory is left behind (same pattern in harden output before `DirCleanup` is armed). | Reproduced: locking source `b.txt` exclusively made `nrea protect` exit 2 after leaving `<temp>\out\a.txt` and an empty `<temp>\out-private`. Post-create-check leftover path is by code inspection (reachable via the Unix `missing/../` pre-check bypass). Impact: failed/refused runs modify the filesystem and leave partial releases (subsequent runs refuse non-empty output). | Stage into a private sibling temp directory and atomically publish on success, or arm cleanup guards immediately after creating each directory and remove only dirs created by this run; re-check boundaries before creating directories and clean up on post-check failure. |
| N4 | Medium | `crates/nrea-scan/src/tools.rs:99-128` | Normal-exit path still joins stdout/stderr drainer threads without a bound, and only the direct child is killed on timeout (descendants survive and keep pipes open). | Reproduced: fake `syft` exited 0 immediately after spawning a descendant that inherited stdout/stderr and slept 4 s; `nrea scan` took 4267 ms vs 75 ms baseline. A long-lived descendant can hang the CLI indefinitely despite the 60 s timeout because the timeout loop ends when the direct child exits and `join()` has no deadline. | Kill the process tree (Windows Job Object / Unix process group) on timeout, and bound drainer join after normal exit (wait with deadline, then close/detach pipes) or close child pipe handles on exit; add tests where a child spawns a background process holding stdout/stderr for both normal exit and timeout. |
| N5 | Medium/Low | `crates/nrea-scan/src/external.rs:137-165`, `:182-195` | `sanitize_version`/`looks_like_path` only reject paths when the whole version string starts with `/`/drive/UNC or contains `..`/backslash/`:/`. A version line with a Unix absolute path after text is accepted, and `version_suffix` strips the tool prefix, exposing the path. | Reproduced: fake `osv-scanner --version` printing `osv-scanner version /home/alice/secret/osv-scanner` produced capability detail `Found on PATH (version osv-scanner version /home/alice/secret/osv-scanner); ...` in the scan JSON. Impact: absolute personal path leakage in public reports, contradicting `docs/external-tools.md` ("Reports never include absolute personal paths"). | Validate token-by-token after stripping the tool prefix: accept only version-like tokens (semver/digits/letters, bounded) and drop/replace any token containing `/`, `\`, `:`, `..`, or path-like segments; add tests for embedded Unix and Windows paths. |
| N6 | Low | `crates/nrea-benchmark/src/ai.rs:37-68`, `:197-198` | `load_tasks` reads bounded (2 MiB) but `ai_benchmark` then calls unbounded `fs::read(tasks_path)` again to compute the digest. | By code inspection: a tasks file that grows/swaps between the two reads can be read without a byte cap (memory DoS) and the digest may not match the validated tasks; contradicts bounded-reader claims for tasks. | Have `load_tasks` return the bounded bytes (or their SHA-256) and reuse them; do not re-open/re-read the file. |
| N7 | Low | `crates/nrea-harden/src/harden.rs:542`, `:571-604`; `crates/nrea-cli/src/main.rs:440`, `:522`; `crates/nrea-scan/src/scan.rs:384` | Dry-run still executes `obfuscar --version` for dotnet and runs external scanner adapters (gitleaks temp dir / syft) through `scan_directory`; CLI stdout still claims "zero filesystem writes" even though report wording was softened. | Reproduced: dotnet dry-run created a version-invocation marker (tool executed); protect dry-run invoked fake syft (external adapter executed); both printed "zero filesystem writes". Impact: side effects and untrusted tool execution during a claimed zero-write dry-run; inaccurate user-facing claim. | Skip `tool_version_for` and external adapters in dry-run (pass a dry-run flag into scanning), or reword all CLI/report/doc claims to "no output/mapping writes" and document temp/tool side effects; add tests asserting no tool invocation in dry-run. |
| N8 | Low | `crates/nrea-harden/src/harden.rs:501-511`, `:556-564`, `:310-313` | Target validation does not reject targets inside excluded directories (or otherwise skipped by `copy_tree`). | Reproduced: `--target .git/hook.js --dry-run` exits 0; actual run exits 2 (`open ...\out-git\.git\hook.js` not found) after output creation (cleaned by `DirCleanup`). Impact: dry-run accepts an impossible target; actual run performs creation/copy work before failing. | Reject targets whose first/any component is in `policy.scan.excluded_dirs` (or validate against the same walk/skip rules) during pre-flight; add test. |
| N9 | Low | `crates/nrea-harden/src/harden.rs:739-746`, `:787` | `harden` ignores `policy.protect.write_manifest` and always builds/writes a manifest (and allows `--sign-key` even for audit policies), unlike `protect` which refuses signing when `write_manifest` is false. | Reproduced: `harden --profile audit --adapter js-terser` exits 0, writes `nrea-manifest.json`, report `manifest_written: true`. Impact: policy contract inconsistency; audit-profile expectations are violated. | Honor `policy.protect.write_manifest` (skip manifest/signature, refuse `--sign-key` when manifest disabled) or explicitly document that harden always emits a manifest; add policy tests. |
| N10 | Low | `crates/nrea-core/src/fsutil.rs:498-535` | `write_atomic` sets mode 0600 for every atomic write on Unix and leaks the temp file if `write_all` fails (early `?` before `tmp_opt` is set/cleanup). | By code inspection: public manifest/report files written via `write_atomic` become owner-only 0600 on Unix (functional regression for shared CI/web consumers); a failed write can leave a partial temp file (potentially containing private key material) in the target directory. | Remove the temp file on write error via a guard; parameterize permissions so private keys use 0600 while public outputs use default/0644. |
| N11 | Low | `crates/nrea-harden/src/harden.rs:78-88`, `:380-400`, `:606-635` | `DirCleanup` deletes a pre-existing empty output directory on failure; `ensure_private_dir` uses `create_dir_all` then chmod 0700 (race window; parent dirs not private) and follows an existing directory symlink. | By code inspection: user-supplied empty output directory is removed when harden fails; Unix private dir is briefly created with default permissions and nested parents keep default permissions; symlink at mapping dir is not rejected by `ensure_private_dir` itself (pre-create canonical check mitigates if link exists before check). | Track whether the output dir was created by this run and remove only then; create private dirs with `DirBuilder` mode 0700 + verify not a symlink; create missing parents privately or chmod as part of creation. |
| N12 | Low | `crates/nrea-scan/src/external.rs:563-606`, `:622-644` | `strip_root_prefix` lexical/string-prefix fallbacks do not normalize `..` segments (unlike `normalize_relative_path`), so an absolute gitleaks `File` containing `..` can yield a relative path with `..` in reports. | By code inspection: e.g. `/root/../etc/passwd` with canonicalize failure yields `../etc/passwd`. No file read occurs, but untrusted tool output can inject traversal-like paths into reports/HTML/SARIF. | Pass stripped results through `normalize_relative_path`/reject `..` and absolute-like values; add tests with `..` in absolute and prefix-matching paths. |
| N13 | Low | `crates/nrea-benchmark/src/bench.rs:53-96`, `:251-296` | Benchmark path sanitizer misses single-backslash root-relative (`\Users\...`) and drive-relative (`C:foo`) tokens; `run_timed` kills only the direct child on timeout and returns on `try_wait` error without killing/waiting the child. | By code inspection: edge-case path tokens can enter `functional.command`; timed-out benchmark command can leave descendant processes running; wait error can leak a child process. | Treat any token containing `/` or `\` or a drive colon as path-like (reduce to basename); kill process tree on timeout and kill/wait on wait error. |

### Documentation accuracy notes

- `docs/security-review.md` round 2 section says "private mapping/archive directories now 0700 on Unix", but
  `protect`'s private archive directory still uses `create_dir_all` with default permissions (N2).
- `docs/security-review.md` says "external tool timeout detaches pipe readers instead of joining indefinitely";
  only the timeout branch detaches, the normal-exit branch still joins without a bound (N4).
- `docs/security-review.md` says bounded readers cover tasks; `ai_benchmark` still has an unbounded second
  `fs::read` of the tasks file (N6).
- `docs/security-review.md` says "harden failures remove created output directory"; post-create boundary-check
  failures happen before `DirCleanup` is armed and leave the directory, and a pre-existing empty output directory
  is removed on failure (N3, N11).
- `docs/external-tools.md` says reports never include absolute personal paths; `sanitize_version` still leaks an
  embedded Unix absolute path after the tool prefix (N5).
- `docs/security-review.md` says report/benchmark tool paths are sanitized; `harden` copies the last adapter stdout
  line into `changes[].detail` without sanitization/cap (adapter-dependent Low residual).
- New committed evidence/scripts/fixtures/tasks inspected (`benchmarks/raw/*`, `benchmarks/results/*`,
  `scripts/run-harden-benchmarks.ps1`, `scripts/analyze-dotnet-metadata.py`, `scripts/native-e2e.sh`,
  `scripts/unity-hardened-e2e.ps1`, `fixtures/native-demo`, `fixtures/js-protect-demo`, `benchmarks/tasks/*`,
  `tools/js-hardening` wrappers) contain no new personal user paths. One pre-existing tracked dashboard
  (`benchmarks/results/dotnet-demo-dashboard.html:215`, from an earlier commit) contains a local repo path
  (`D:\Nrea\*`) in a PDB note; not introduced by `2789abe`/`be39afe` but still an absolute path in public evidence.
- `scripts/unity-hardened-e2e.ps1` scrubs the temp project path and `C:\Users\...`, but does not explicitly scrub
  the repository root or arbitrary drive-letter paths; current evidence is clean by grep, but the scrubber is
  narrower than the leakage rule. `scripts/native-e2e.sh` scrubs repo/work/tmp/mnt patterns and greps for two
  patterns (`/mnt/<drive>/Nrea`, `/tmp/nrea-native-`), which is also narrower than a general absolute-path check.

## Verified-good controls (no regression found)

- No-shell command execution with stdin null, concurrent bounded 4 MiB per-stream capture, `CREATE_NO_WINDOW`
  on Windows; timeout branch detaches readers promptly.
- Obfuscar XML values/module paths are XML-escaped; `SuppressIldasm` removed; no anti-disassembly options remain.
- JS wrappers: default and new optional `strong1..strong4` profiles keep `debugProtection: false`,
  `selfDefending: false`, `deadCodeInjection: false`, `disableConsoleOutput: false`; Terser wrapper has no debugger
  traps; fixed seeds; pinned dependency versions.
- Harden manifest excludes root `nrea-*` metadata; `nrea-harden.json` is written after the manifest and ignored by
  `verify` (confirmed by tests and by the N1 reproduction where verify still succeeded with metadata present).
- Hardened profile requires a signing key when `require_signature`/`sign_manifest` is set; signed harden output
  verifies with trusted key and tamper detection fails as expected (tests pass).
- `walk` entry cap, symlink/reparse refusal, relative-path validation (`validate_rel`), `ensure_within` component
  symlink rejection, and Unix mode preservation in `copy_file_within` are present.
- Built-in secret evidence redaction is full (`[redacted N chars]`); gitleaks adapter redacts Match/Secret,
  uses a 0700 private temp dir, bounded report read, and deletes the temp dir; syft/gitleaks roots canonicalized.
- Policy validation fixes metadata prefix to `nrea-` and validates private-dir suffix; bounded readers use
  `take(limit+1)` on manifest/provenance/policy/keys/tasks/CLI JSON.
- Native fixture and JS demo fixture are synthetic/first-party with no real secrets; JS wrapper options checked.

## Checks and test results

Final state: commit `be39afe` with the uncommitted `tools/js-hardening/nrea-js-obfuscator.mjs` research-profile
change (untracked research files present but not part of the crate build).

- `cargo fmt --all -- --check` — exit 0 (passed).
- `cargo clippy --workspace --all-targets -- -D warnings` — exit 0 (passed, no warnings).
- `cargo test --workspace` — exit 0: **97 passed; 0 failed; 0 ignored** across all test binaries
  (`nrea-benchmark` 4, `nrea-cli` main 0, `fuzz_like` 5, `harden` 3, `harden_security` 8, `integration` 13,
  `provenance` 4, `report_llm` 5, `security_extra` 16, `nrea-core` 17, `nrea-harden` 3, `nrea-integrity` 5,
  `nrea-protect` 0, `nrea-report` 5, `nrea-scan` 9; doc-tests 0). Live gitleaks adapter tests skipped because
  `gitleaks` is not installed on PATH; real Terser test ran with Node.js available.
- Manual reproductions (temporary directories, no repository edits) confirmed: N1 mapping leak (exit 0,
  `out/private/Mapping.txt`, verify `ok: true`), N3 partial protect output (exit 2, `out/a.txt` +
  `out-private` remain), N4 normal-exit hang (4267 ms vs 75 ms), N5 version path leak, N7 dry-run tool/external
  execution and misleading stdout claim, N8 excluded-dir target dry-run acceptance, N9 audit-profile manifest write.

## Overall verdict

The branch has substantially improved since round 2: the truncated-walk fail-closed fix is correct, common
relative-path boundary cases and `ensure_within` symlink handling are fixed, harden temp/cleanup/signing controls
are much better, clippy/fmt/tests are green (97 tests), and new regression tests cover many prior findings.

However, the executable-protection code is **not yet ready to merge/release** without addressing at least the
High/Medium findings above:

1. **High (N1):** harden can still place the private `Mapping.txt` archive inside the public output via a
   case-variant path on Windows (reproduced, verify reports OK) or a nonexistent-component `..` path on Unix-like
   hosts (by code inspection), because `mapping_dir` lacks a post-create canonical containment re-check and the
   lexical boundary check is not case/normalization safe.
2. **Medium (N2/N3):** `protect`'s private archive directory lacks Unix 0700/file 0600 permissions, and `protect`
   leaves partial output/private directories on failure (reproduced).
3. **Medium (N4):** external tool timeout is still bypassable on the normal-exit path by descendants holding
   stdout/stderr (reproduced), and descendants are not killed.
4. **Medium/Low (N5):** external version sanitization still leaks embedded absolute Unix paths into reports
   (reproduced).

Recommended order: fix N1 with tests for both Windows case-variant and Unix nonexistent-`..` paths; add protect
private-dir permissions and failure cleanup (N2/N3); bound normal-exit drainer join / kill process tree (N4);
tokenize version sanitization (N5); then address the Low items (N6–N13) and documentation accuracy notes.
Residual accepted risks remain: local unprivileged TOCTOU races, descendant process cleanup, third-party tool
behavior (including gitleaks reading `.gitleaks.toml`/env config), and dry-run side effects if not changed.
