# Security review round 2 — executable hardening and recent fixes

Date: 2026-12-16 (UTC)
Reviewer: independent read-only subagent review of branch `feat/executable-protection`
Status: review only; no source changes, no commit, no push.

## Scope

Reviewed the uncommitted executable-protection feature and recent hardening changes:

- New crate `crates/nrea-harden/src/harden.rs` and the `harden` CLI in `crates/nrea-cli/src/main.rs`.
- JavaScript wrappers in `tools/js-hardening/` (`nrea-js-terser.mjs`, `nrea-js-obfuscator.mjs`, `package.json`).
- Recent fixes in `nrea-scan::tools` (concurrent drainer/timeout), `nrea-scan::external` (temp dir,
  bounded report read, path normalization), `nrea-core` (`fsutil`, `glob`, `policy`), `nrea-integrity`
  (`manifest`, `provenance`), `nrea-protect` (`pipeline`), `nrea-benchmark` (`bench`, `ai`), and
  CLI `load_json` bounding.
- Documentation claims in `docs/security-review.md` and `docs/external-tools.md` checked against code.

Out of scope: third-party tool internals (Terser, javascript-obfuscator, Obfuscar, gitleaks, syft,
osv-scanner, trivy, cosign), kernel/native binary protection, and launch/release approval.

## Methodology

- Static code reading of the files above, including boundary checks, temp-file handling, process
  spawning, path normalization, manifest/signature verification, and report sanitization.
- Read-only local checks:
  - `cargo test --workspace --quiet` — all tests passed (86 tests reported across test binaries).
  - `cargo fmt --all -- --check` — passed.
  - `cargo clippy --workspace --all-targets -- -D warnings` — failed on two `clippy::type_complexity`
    errors in `crates/nrea-harden/src/harden.rs:328` and `:345` (new code).
- Manual reproduction in a temporary directory outside the repository (using the existing debug binary,
  no repository files modified):
  - `nrea protect . --output out` from inside the source directory exited 0 and created `out` and
    `out-private` inside the source directory.
  - `nrea verify` on a protected release with an extra file placed deeper than default `max_depth`
    returned exit 0, `ok: true`, `files_unexpected: 0` while only noting the truncated walk.
  - `nrea harden ... --output <absolute>/out --mapping-dir out/private` (relative mapping dir inside an
    absolute output dir) passed boundary checks and reached tool lookup instead of refusing.
- No source code was edited; only this review document was created.

## Findings

| # | Severity | File:line | Issue | Evidence / impact | Fix |
|---|---|---|---|---|---|
| 1 | High | `crates/nrea-integrity/src/manifest.rs:257-262`, `:474-480` | Verification ignores a truncated walk and can report `ok: true` while unexpected files were never scanned. | `walked.truncated` only appends a note; `ok` does not require a complete walk. Reproduced: adding a file at depth 33 (default `max_depth` 32) to a protected release still yields exit 0, `ok=true`, `files_unexpected=0`. Same bypass applies at `max_files`/`max_total_bytes` limits. Impact: attacker can hide extra payloads (or files beyond limits) from `verify`. | Treat `walked.truncated` as verification failure (`ok=false` plus a `verification_incomplete` issue or error). Add tests for extra files beyond depth/file/byte limits. |
| 2 | High | `crates/nrea-protect/src/pipeline.rs:175-189`, `:231-246`, `:374-411`; `crates/nrea-harden/src/harden.rs:173-187`, `:421-441` | Relative-path boundary bypass: `absolutize()` returns a relative path when `canonicalize()` fails on a nonexistent relative path, so comparisons against absolute `source_canon`/output return false. | Reproduced for `protect`: running from inside the source with `--output out` creates `out` and default `out-private` inside the source artifact (source modified; private archive under source). `protect` also has no post-create source/output overlap re-check. Reproduced for `harden`: relative `--mapping-dir out/private` with absolute `--output <temp>/out` bypasses the mapping boundary check and reaches tool lookup; with Obfuscar this would place `Mapping.txt` inside the public output. Impact: private mapping/source maps can leak into public/source trees; source-artifact immutability is violated. | Resolve relative paths against `current_dir()` before comparisons (reject relative output/mapping/private paths, or anchor and lexically normalize), and re-check canonicalized paths after creating output/mapping/private directories. Add tests with relative paths from the source cwd. |
| 3 | Medium | `crates/nrea-harden/src/harden.rs:361-375`, `:575-594`; `crates/nrea-protect/src/pipeline.rs:398-405` | Private mapping/archive handling: directories created with default permissions (no 0700 on Unix); `Mapping.txt` copied with `fs::copy` following an existing symlink/destination; non-empty mapping dir not refused; multiple `dotnet-obfuscar` targets overwrite the same `Mapping.txt` and earlier mappings are lost. | `create_dir_all` uses default umask; `dest = mapping_dir.join("Mapping.txt")` is overwritten per target in the `for t in &opts.targets` loop (`mapping_archive = map` keeps only the last). Impact: mapping file may be world-readable, overwritten, or lost; a pre-planted symlink at `Mapping.txt` can redirect the write. | Create private dirs with `0700` on Unix and files with `0600`; use exclusive/no-follow create; refuse non-empty mapping/private dirs; either run Obfuscar once for all modules or write per-target mapping files with unique names and preserve all archive labels. |
| 4 | Medium | `crates/nrea-scan/src/tools.rs:96-141` | Timeout/kill only terminates the direct child, then joins pipe drainer threads without a bound. If the child spawns a descendant that inherits stdout/stderr, `join()` can block indefinitely even after timeout (and on normal exit). | `child.kill(); child.wait();` then unconditional `h.join()`; same join on normal exit. The existing timeout test only sleeps in the direct process. Impact: external tools / harden tools / node / dotnet that spawn children can bypass the 60 s / 180 s timeout and hang the CLI. | Kill the process tree (Windows Job Object, Unix process group), or close/detach pipes with bounded drainer wait; add a test where the child spawns a background subprocess holding stdout/stderr. |
| 5 | Medium | `crates/nrea-integrity/src/manifest.rs:21-30`; `crates/nrea-integrity/src/provenance.rs:19-30`; `crates/nrea-core/src/policy.rs:320-333`; `crates/nrea-benchmark/src/ai.rs:37-48` | Bounded readers have a stat-then-read TOCTOU: size/symlink checks use `symlink_metadata`, then `fs::read`/`read_to_string` reads without a byte cap and can follow a swapped symlink. Key loaders (`manifest.rs:75-118`) are fully unbounded. | A manifest/provenance/policy/tasks file that grows or is swapped after the metadata check can exceed the 16 MiB / 1 MiB / 2 MiB limit or read an arbitrary symlink target. `load_signing_key`/`load_public_key` use `read_to_string` with no limit. Impact: memory exhaustion / local file-read race; contradicts bounded-read claims. | Open once, validate the opened handle metadata and reject links, then read with `take(limit + 1)` and fail if exceeded; apply the same to key, policy, and tasks loaders. |
| 6 | Medium | `crates/nrea-integrity/src/manifest.rs:47-63`; `crates/nrea-core/src/fsutil.rs:459-478` | Private signing keys are written through `write_atomic` with default file permissions; `write_atomic` uses predictable temp names and `fs::write` (follows a pre-existing symlink). | On Unix a typical umask produces a world-readable key file; local attacker or backup tooling can read the Ed25519 private key. Temp name is `pid-nanos-seq` and write is not exclusive. | Create key/temp files with `0600` on Unix (`OpenOptionsExt::mode`, exclusive create / no-follow), verify no symlink, and set permissions atomically before rename. |
| 7 | Medium | `crates/nrea-harden/src/harden.rs:125`, `:148`, `:443-444`, `:481`, `:664`; `crates/nrea-cli/src/main.rs:522-527` | `HardenReport.tool_command` contains the absolute path of the wrapper script or Obfuscar executable (`script.display()`, `c.display()`), and is printed and written to `--json`. | Contradicts `docs/security-review.md` (“Absolute paths in public reports ... Fixed to tool names, relative labels, and basenames”) and the project rule against personal paths in public reports. Impact: user directory/tool-install path disclosure in shared reports. | Store only a safe tool label (script basename or `obfuscar.console`); sanitize `adapter_version` (strip path/control chars, cap length); never place `tool_dir`/absolute exe paths in report fields or error details returned to reports. |
| 8 | Medium | `crates/nrea-benchmark/src/bench.rs:54-68`, `:239-241`, `:369-375` | Benchmark report can leak absolute paths on spawn failure; `sanitize_command` misses paths embedded after `=` and Windows/UNC absolute paths when running on Unix. | Spawn error embeds `command[0]` and is copied into report `notes` (`failed to execute: {errors[0]}`). `sanitize_command` only checks `Path::is_absolute()` on the host and whole tokens. Impact: absolute user path leak in `--json`/HTML reports on a common failure path; contradicts absolute-path fix claim. | Use a generic/sanitized command basename in spawn errors; sanitize values after `=` and recognize Windows drive/UNC/leading-slash paths on all hosts. |
| 9 | Medium | `crates/nrea-scan/src/external.rs:137-157`, `:599-620`, `:338-345` | External-adapter privacy/cross-platform gaps: `sanitize_version` accepts Unix absolute paths (leading `/` not rejected); `relative_finding_path` fallback uses host `Path::file_name()`, so on Unix a Windows absolute `File` value like `C:\...\x` is returned in full; `syft` positional root can be interpreted as an option if the path starts with `-`. | Code inspection: `looks_like_path` checks `\`, `:/`, `:\`, drive letter only; fallback `raw_path.file_name()` does not split backslashes on Unix. Impact: absolute personal path leakage in capability/finding reports on cross-platform scans; option injection into syft for relative paths beginning with `-`. | Reject leading `/` (and `..`) in `sanitize_version`; normalize slashes before basename fallback and reduce any drive/UNC/absolute-like value to its final segment; canonicalize/prefix root argument or pass `--` before positional root for syft. |
| 10 | Medium | `crates/nrea-harden/src/harden.rs:279-304`, `:329-344`, `:394`, `:505-532`, `:534-611`, `:633-683`; `crates/nrea-protect/src/pipeline.rs:338-471` | Failure atomicity and temp-file safety: output directory/copied files remain on tool failure, timeout, manifest/sign error, or after-scan error; harden creates output before `copy_tree` validates the walk; `transform_js` uses a predictable temp filename (`<target>.nrea-harden-tmp-<pid>`) and does not remove it if `fs::copy` fails; `transform_dotnet` creates a temp work dir with `create_dir_all` and leaks it on early `?` errors. | No cleanup/rollback path; output is left partial (and subsequent run refuses non-empty output). Predictable temp names in output dir allow local symlink race; `transform_dotnet` temp dir creation is not exclusive/0700 and cleanup at line 394 is skipped if config creation fails. | Stage into a private temp sibling directory and atomically rename/publish on success; remove staged output on failure; create temp files/dirs exclusively with random suffix and 0700, verify no symlink, clean up on every error path; validate source walk truncation before creating output. |
| 11 | Low/Medium | `crates/nrea-core/src/fsutil.rs:400-457` | `copy_file_within` does not preserve executable permission bits on Unix (uses `File::create` with default mode), and destination check-then-create is a local symlink race. | Hardened/protected releases on Linux/macOS can lose `+x` on runtime scripts/binaries; destination symlink swapped between `symlink_metadata` and `File::create` can redirect write. Impact: functional breakage and local race. | Copy permission bits (at least owner/group/other rwx, excluding setuid/setgid) from source metadata on Unix; open destination with `O_NOFOLLOW`/exclusive where applicable and re-check. |
| 12 | Low/Medium | `crates/nrea-core/src/fsutil.rs:175-180` | `walk` collects all entries of a directory into a `Vec` before enforcing `max_files`, so a directory with a huge number of entries can exhaust memory despite limits. | `for e in rd { entries.push(...) }` is unbounded; only files later count against `max_files`. Impact: memory DoS on untrusted artifacts. | Bound entry collection (e.g., cap entries per directory / total entries and mark truncated), or stream and sort bounded entries; add a test with a very large directory. |
| 13 | Low | `crates/nrea-harden/src/harden.rs:161-170`, `:444`, `:449`, `:469-503`; `crates/nrea-cli/src/main.rs:520-529` | Dry-run “zero filesystem writes” is not strictly true: dotnet dry-run executes `obfuscar --version`, and `scan_directory` runs external adapters (gitleaks creates a temp dir/report; syft runs) when enabled. | Dry-run path calls `tool_version_for` and `scan_directory` before returning. Impact: side effects/temp writes during a claimed zero-write dry run; executes tool in dry-run. | Skip tool version execution and external adapters in dry-run (or explicitly document/limit), or reword the claim to “no output writes”. |
| 14 | Low | `crates/nrea-harden/src/harden.rs:453-462`, `:256-258`, `:551-573` | Target validation does not ensure the target is included by `copy_tree` (e.g., top-level `nrea-*` metadata files are skipped, or targets in excluded dirs); dry-run accepts such targets, actual run fails after creating/copying output. Report `changes.path` uses original `--target` string while other paths use normalized relative paths. | `copy_tree` skips top-level `metadata_prefix` files; target check only checks source file existence/regularity. | Reject targets that would be skipped (metadata prefix/excluded dirs) before dry-run/creation; store normalized validated relative path in report. |
| 15 | Low | `crates/nrea-core/src/fsutil.rs:367-397` | `ensure_within` uses `Path::exists()` (follows symlinks, false for dangling symlinks), so a dangling symlink component can be treated as an unresolved tail and returned without rejection. | Callers that re-check destinations catch some cases, but `ensure_within` itself does not guarantee no symlink in the resolved path. | Walk components with `symlink_metadata`, reject any symlink/reparse point in candidate path, and resolve the nearest existing ancestor without following links. |
| 16 | Low | `crates/nrea-harden/src/harden.rs:218` | Obfuscar config sets `SuppressIldasm=true`, which emits `SuppressIldasmAttribute` (an anti-disassembly hint); review against project rule “no analyzer disruption” and adapter documentation (“no debug/self-defending tricks” is only stated for JS). | Config line 218; no test asserts absence of analyzer-disruption options. | Decide explicitly whether this is acceptable for the defensive-only policy; if not, disable and document; add a config test asserting allowed/disallowed options. |
| 17 | Low | `crates/nrea-scan/src/scan.rs:27-35` | Built-in secret evidence redaction reveals the first 3 characters of a matched secret (`format!("{head}…[redacted ...]")`). | Partial secret leakage in public scan reports; docs say raw secret values are never copied (partial is still leakage). | Redact fully or show only length/rule, not prefix characters. |
| 18 | Low | `crates/nrea-harden/src/harden.rs:328`, `:345` | `cargo clippy --workspace --all-targets -- -D warnings` fails on new code with `clippy::type_complexity` for the dotnet transform return type. | Observed clippy error; `cargo fmt` passes and tests pass. Impact: CI/quality gate red on this branch. | Add a type alias for `(Vec<(String, String)>, Option<String>)` (and `Result<..., String>`) and rerun clippy. |

### Documentation accuracy notes

- `docs/security-review.md:11` claims output-inside-source refusal; tests cover absolute paths, but the
  relative-path bypass above shows the claim is incomplete (`protect` can modify the source tree).
- `docs/security-review.md:12` claims missing/unexpected-file verification; verification can still
  return `ok: true` when the walk truncates (finding #1).
- `docs/security-review.md:14` and `:30-32` claim absolute paths are fixed in public reports; harden
  `tool_command`, benchmark spawn errors, and external version/path fallbacks still leak absolute
  paths (findings #7, #8, #9).
- `docs/security-review.md:33-34` says Linux clippy was fixed/CI green; on this branch clippy currently
  fails in the new `nrea-harden` crate (finding #18), independent of platform.
- `docs/external-tools.md:37-39` describes a temp report **file** named
  `nrea-gitleaks-<pid>-<nanos>-<seq>.json`; code creates a private temp **directory**
  `nrea-gitleaks-<pid>-<nanos>-<seq>/report.json` (minor documentation inaccuracy).
- `docs/external-tools.md:77-80` says syft output size is recorded; stdout capture is capped at 4 MiB
  per stream, so the reported byte count is the captured size, not actual output size when larger.
- `docs/external-tools.md:15-16`, `:23-24` (“Reports never include absolute personal paths”) are not
  true for the cross-platform external fallback and version sanitization gaps (finding #9).
- `docs/security-review.md:14` “timeout_kills_long_process” test passes, but it only verifies direct
  child termination; descendant pipe-holding processes are not covered (finding #4).

## Verified-good controls

- `--target` traversal validation uses `validate_rel` (rejects `..`, absolute paths, roots, Windows
  ambiguous/reserved names, ADS/control chars) and target existence/regular-file/symlink-reparse checks
  before transformation (`harden.rs:411-413`, `:453-462`).
- Harden refuses output equal to/inside source, output containing source, non-empty output directories,
  and (for absolute paths) mapping/private directories overlapping output/source (`harden.rs:421-441`,
  `:505-532`); protect validates its walk before creating output directories for absolute paths
  (`pipeline.rs:324-336`).
- Commands are invoked without a shell; stdin is null; stdout/stderr are drained concurrently and
  capture is capped at 4 MiB per stream; Windows uses `CREATE_NO_WINDOW`
  (`nrea-scan/src/tools.rs:8-10`, `:49-95`; `harden.rs:280-286`, `:344`).
- Obfuscar XML values and module paths are XML-escaped (`harden.rs:189-235`), with a unit test.
- JavaScript obfuscator wrapper explicitly disables `debugProtection`, `selfDefending`,
  `deadCodeInjection`, and `disableConsoleOutput` and uses a fixed seed; terser wrapper uses
  compress + toplevel mangle with comments removed and no debugger traps (`tools/js-hardening/*.mjs`).
  No analyzer-disruption options were found in the JS wrappers.
- Harden manifest excludes `nrea-*` metadata files, is written before the harden report, and verify
  ignores `nrea-harden.json`; mock-tool integration test confirms `verify` succeeds and `Mapping.txt`
  is not in public output for JS (`harden.rs:625-640`, `:679-683`; `crates/nrea-cli/tests/harden.rs:196-212`).
- Malformed trusted public key fails closed (`signature_invalid`, `signature_trusted=false`, exit 1);
  empty and oversized manifests are rejected; signature algorithm/hash/key/signature and provenance
  manifest-digest binding are checked (`manifest.rs:195-232`, `:388-400`; `provenance.rs:322-446`;
  `security_extra.rs:509-529`, `:1121-1173`).
- Manifest/provenance/verify symlink checks, `walk` symlink/reparse refusal, bounded walk limits, and
  `read_text_bounded` for scanner content reads are present; JSON CLI input uses `take(limit+1)`
  (`fsutil.rs:153-290`, `:64-71`; `main.rs:328-343`).
- Policy validation enforces schema, limit ceilings, fixed metadata prefix, and safe private-dir suffix
  (`policy.rs:339-383`); glob matching is iterative DP and avoids exponential recursion
  (`glob.rs:13-37`).
- gitleaks adapter uses a private temp dir (`0700` on Unix), bounded report read, deletes the temp dir
  after reading/failure, parses only selected fields, redacts Match/Secret, and normalizes `..`
  traversal in relative paths (`external.rs:103-135`, `:209-336`, `:391-519`).
- Dry-run test confirms no output directory and source unchanged for JS (`tests/harden.rs:86-112`);
  existing tests cover absolute-path output/private-dir refusals, junction skipping, truncated scan,
  tamper detection, malformed keys, and manifest size/empty cases.

## Test coverage gaps

- No test for relative `--output`, `--private-dir`, or `--mapping-dir` boundary bypass (all existing
  boundary tests use absolute temp paths).
- No test that `verify` fails on a truncated walk or on unexpected files beyond depth/file/byte limits.
- No test for `run_with_timeout` when a child spawns a descendant inheriting stdout/stderr.
- No live/success test for `dotnet-obfuscar` (only missing-tool and XML escaping tests); no test for
  multiple `.NET` targets and mapping preservation; no permission/symlink tests for mapping/private
  directories.
- No test for harden failure atomicity/cleanup (tool failure, timeout, manifest/sign failure, truncated
  walk), predictable temp/symlink attacks, or dry-run side effects with dotnet tool version/external
  adapters.
- No test for the real `tools/js-hardening` scripts/options (tests use mock wrappers only); no test
  asserting absence of analyzer-disruption options.
- No test for absolute path leakage in `HardenReport.tool_command`, benchmark spawn errors/embedded
  `=` paths, or cross-platform external path/version sanitization.
- No test for private key file permissions, bounded/TOCTOU reads on growing or swapped manifest/key
  files, executable-bit preservation in `copy_file_within`, large single-directory memory limits in
  `walk`, dangling-symlink handling in `ensure_within`, or Windows reserved names such as `COM¹`.
- No test for cross-platform path normalization behavior (Windows paths on Unix hosts, backslash
  components on Unix vs Windows).

## Overall verdict

The new hardening feature has several good foundational controls (no-shell execution, XML escaping,
safe JS obfuscator options, path validation for targets, manifest metadata exclusion, fail-closed
signature checks), and the existing test suite plus formatting pass. However, the review found two
high-severity boundary/completeness gaps confirmed by manual reproduction:

1. verification can report `ok: true` on a truncated walk while missing unexpected files, and
2. relative-path boundary checks can be bypassed, allowing `protect` to write into the source tree and
   `harden` to place private mapping data inside the public output.

There are also medium-severity issues around process-tree timeout handling, private mapping/key
permissions and overwrite/TOCTOU reads, and absolute-path leaks in reports, plus clippy currently
failing on the new crate. These should be fixed and covered by regression tests before this branch is
merged or released.
