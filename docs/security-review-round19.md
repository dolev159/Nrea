# Security review round 19 — cycle-20 additions and round-18 remediation verification

Date: 2026-12-16 (UTC)
Reviewer: independent read-only subagent review of merged snapshot `280b0a5` (merge
`merge: protection R&D cycle 20 (UnityFS regression scenario, security round 18 fixes)`,
branch `feat/protection-cycle21` working tree based on that commit); no commit/push/merge performed
State reviewed: commit `280b0a5` (tree includes cycle-20 code/scripts/docs/evidence)
Status: review only; no source/test/evidence/doc edits other than this document. The only file
written by the reviewer is this document.

Working-tree note: during this review another session made concurrent out-of-scope cycle-21
working-tree changes (`CHANGELOG.md`, `STATUS.md`, `TASKS.md`, `docs/nexus-build-log.md`,
`docs/release-candidate.md`, `docs/testing.md`, `scripts/check-docs-links.py`,
`scripts/verify-all.ps1`, `scripts/verify-all.sh`, and an untracked
`scripts/test_check_docs_links.py`). All findings, line numbers and probes below were verified
against committed `280b0a5` blobs (loaded via `git show`/in-memory compile), not the concurrent
working-tree edits. No repository snapshot was copied; probes used temporary directories under
the approved temp location and were removed after the review.

## Scope

1. Review cycle-20 additions and fixes:
   - `unity-assetbundle` scenario in `scripts/regression-benchmarks.ps1` (temp-copy fixture
     self-test helper LF-normalizing only `.mjs`, three variants, expected findings/rules,
     adapter version, notes, toolchain field), regenerated
     `benchmarks/raw/regression-benchmarks/` and
     `benchmarks/results/regression-benchmarks-dashboard.html`, and
     `docs/regression-benchmarks.md` / `docs/support-matrix.md` / `docs/leaderboard.md` counts
     (16 scenarios / 44 variants / 405 runs; 43 measured + 1 NOT MEASURED).
   - Cycle-20 remediation of round-18 findings R18-1..R18-3: `scripts/check-docs-links.py`
     (NUL-byte target/anchor rejection, `ValueError` resolution handling, 2 MiB anchor read
     bound, bounded Markdown link/image normalization in `slugify`),
     `crates/nrea-cli/src/main.rs` split/nested `--config`/`--no-config` conflict enforcement
     and `crates/nrea-cli/tests/config.rs`, `docs/security-review-round17.md` /
     `docs/security-review-round18.md` accuracy, and `docs/index.md` round-18 link.
2. Verify the R18-1..R18-3 remediation claims and refreshed evidence/doc consistency with
   snapshot `280b0a5`.
3. Identify new Low/Medium/High findings with file:line evidence, residual risks and
   verified-good controls.

## Methodology

- Static reading of the cycle-20 diff (`13cb810..280b0a5`) and in-scope files at `280b0a5`;
  committed blobs were used for all probes and line references.
- Read-only probes in temporary directories under the approved temp location (all removed):
  in-memory loading of committed `scripts/check-docs-links.py` against synthetic temp roots
  (NUL/escape/UNC/anchor cases, slugify samples, hostile-line timings, 2 MiB truncation);
  existing `target/release/nrea.exe` (`nrea 0.8.0`) in temporary working directories for
  `--config`/`--no-config` placement and JSON profile/policy probes; Python JSON/git/evidence
  consistency and path-hygiene probes over committed blobs and raw evidence; committed checker
  logic against repository docs; `node --test fixtures/unity-demo/assetbundles/test-fixture.mjs`;
  `python tools/secret_scan.py --all`; `python scripts/validate-schemas.py`.
- No cargo commands were run (per instruction: lead is building in the shared target), no temp
  repository copy was made, no full `verify-all` was run, no web tools or paid calls were used,
  and no commit/push occurred.

## Round 18 remediation verification (R18-1..R18-3)

| # | Round 18 finding | Status at `280b0a5` | Evidence / notes |
|---|---|---|---|
| R18-1 | Low: docs-link checker NUL crash, unhandled resolution errors, unbounded anchor read | **Fixed (residual Low R19-1 and minor bound semantics)** | `scripts/check-docs-links.py:167-171` rejects `\x00` in decoded `file_part`/`anchor` before resolution; `:178-184` catches `(OSError, RuntimeError, ValueError)`; `:192-196` guards `exists()`; `:38,94-95` bounds `anchors_for` reads. Probes with committed script in a synthetic temp root: `[x](bad%00name.md)`, `[x](%00)`, `[x](README.md#%00)` and `[x](README.md%00#r)` all exit 1 with `target contains NUL byte` and no traceback; escape/escape-anchor/backslash-UNC/encoded-UNC still exit 1 with `target escapes repository root` / `unsupported UNC/network target`; `//server/share/x.md` and `C:/Windows/win.ini` are skipped (exit 0, no resolution); valid self/duplicate/HTML-id/child-file anchors resolve (`files=1 local_links=5 anchors=4 broken=0`); missing anchor reports `missing anchor #nope`. Bound probe: a temp `.md` with `# Before`, >2 MiB filler line, `# After` returned only `before` from `anchors_for` (0.0038 s), confirming truncation at the cap. Minor wording: text-mode `handle.read(MAX_ANCHOR_FILE_BYTES)` caps 2 MiB **characters**, not strictly bytes (`docs/security-review-round18.md:241` says "2 MiB"). Residual regex CPU amplification is R19-1; `anchors_for` open/`is_file` OSError is still unguarded. |
| R18-2 | Low: split/nested `--config`/`--no-config` conflict bypass | **Fixed in code/tests (docs wording residual R19-2)** | `crates/nrea-cli/src/main.rs:1878-1880` rejects `no_config && config_path.is_some()` before `Config::load`, returning `Err("--config cannot be combined with --no-config")`; `main()` (`:2167-2174`) prints `nrea: error: ...` and exits `2`. Probes with existing `nrea 0.8.0` in a temp working dir: same-level before/after exit 2 (clap conflict); split `--config cfg scan release --no-config`, `--no-config scan release --config cfg`, nested `--config cfg ai scan release --no-config`, `--no-config ai scan release --config cfg`, `ai scan release --config cfg --no-config`, and `--config cfg init --dir ... --no-config` all exit 2 with `--config cannot be combined with --no-config` and no `--json` output written; `--no-config` alone still ignores auto-discovered config (`profile=standard`, `policy=nrea-standard`), while auto-discovered and explicit `--config` give `profile=audit`, `policy=nrea-audit`; explicit config still works; missing explicit path exits 2; `--no-config=true` and duplicate `--no-config` exit 2; `--no-config init` exits 0. `crates/nrea-cli/tests/config.rs` has 6 `#[test]` functions; the new loop at `:308-340` covers three split/nested placements (both split orders plus nested `--config ... ai scan ... --no-config`). Cargo tests were not re-run per instruction; static test reading and binary probes confirm behavior. Residual: `docs/cli-reference.md:151-158` and `README.md:80` still read as if `--config` and `--no-config` may be combined (R19-2). |
| R18-3 | Low: `slugify` lost Markdown link/image text normalization | **Fixed (quality residual only)** | `scripts/check-docs-links.py:72-86` caps input at `MAX_SLUG_INPUT=4096` then rewrites `!?[text](target)` to `text`. Probes: `slugify("[Foo](bar.md) Baz") == "foo-baz"`, `slugify("![Alt](img.png) Heading") == "alt-heading"`, `Plain \`code\` *em* heading` -> `plain-code-em-heading`. Nested-bracket/parenthesized-target approximations remain quality-only (`[a [b]](url) tail` -> `a-burl-tail`, `![x](y(1).png) end` -> `xpng-end`); no repository heading contains such syntax. Worst-case per-heading timing for 4096 `[` chars is ~0.040 s (quadratic inside the cap; folded into R19-1); 200k `[` input stays ~0.040 s because of the cap. |

No Medium, High or Critical code security defect was identified in the reviewed cycle-20
additions. Three Low findings are listed below.

## New findings

| # | Severity | File:line | Issue | Impact / evidence | Fix |
|---|---|---|---|---|---|
| R19-1 | **Low** (docs-link checker CPU amplification remains despite the 2 MiB read cap) | `scripts/check-docs-links.py:32,36,74,104,156` (bound at `:38,94-95`; unbounded scanned-file read at `:154`) | Regexes still exhibit quadratic backtracking/scanning on crafted lines: `HTML_ANCHOR_RE` (`:36`, applied per line at `:104`) on `<a ` repetitions; `LINK_RE` (`:32`, applied to each scanned doc line at `:156`) on `[` repetitions; and the newly restored `slugify` link regex (`:74`, applied after the 4096-char cap) on `[` repetitions within the cap. Measured with committed script loaded in memory: `HTML_ANCHOR_RE.finditer("<a " * n)` took 0.0073 s (n=500), 0.0295 s (1000), 0.1107 s (2000), 0.4627 s (4000), 2.0229 s (8000) — ~4× per doubling. `LINK_RE.finditer("[" * n)` took 0.00042 s (1000), 0.0015 s (2000), 0.0065 s (4000), 0.0270 s (8000). `slugify("[" * 4096)` took 0.0402 s vs 0.00057 s for 4096 `a` chars. | Low: local/verify-all availability only; the checker is not invoked by `.github/workflows/ci.yml`. `anchors_for` reads up to 2 MiB **characters** (`:94-95`) and runs `HTML_ANCHOR_RE` on each line, so a single ~2 MiB line of `<a ` without `>` (about 699k repeats) extrapolates to hours of CPU on a doc file targeted by any anchor link; a 64–100 KiB pathological line is ~8–20 s. Scanned doc lines (`:154-156`) have no size cap, so a 100k-char `[` line extrapolates to ~4 s and a 2M-char line to ~28 min; many 4096-char `[` headings in one anchor file can accumulate ~20 s. Extrapolations are MODELED from measured quadratic growth, not executed at 2 MiB. No write/network/escape side effect. | Replace `HTML_ANCHOR_RE`, `LINK_RE` and the `slugify` link regex with linear scanners, or cap per-line length and heading count before regex work; enforce a byte-exact anchor read bound (binary read or capped decode) and add hostile-line regression probes. |
| R19-2 | **Low** (incomplete R18-2 remediation: trust-boundary docs still suggest combining flags the CLI now rejects) | `docs/cli-reference.md:151-158` (esp. `:154-156`), `README.md:80`; compare `crates/nrea-cli/src/main.rs:1878-1880`, `docs/cli-reference.md:127-129` | `docs/cli-reference.md:154-156` says "Pass explicit `--fail-on`/`--profile`/`--policy` flags or a `--config` path from a trusted location in CI (and `--no-config` to guarantee auto-discovery is disabled)"; `README.md:80` says "pass explicit flags or a trusted `--config` path (and `--no-config` to disable auto-discovery)". Both read as if `--config` and `--no-config` can be combined, while `:127-129` says they conflict and the cycle-20 code now rejects every combination with exit 2 (`nrea: error: --config cannot be combined with --no-config`; probes in R18-2). `docs/security-review-round18.md:244-247` records the code/test fix but the finding's fix column also called for clarifying these doc lines. | Low: documentation/contract mismatch only; the behavior is fail-closed (exit 2, no command executed), so no security bypass or gate weakening. An operator or wrapper following the CI guidance with both flags gets a usage error instead of the intended scan. | Reword `docs/cli-reference.md:154-157` and `README.md:80` to state explicitly: use a trusted `--config` path **or** `--no-config` to ignore auto-discovery; the two cannot be combined. |
| R19-3 | **Low** (minor cycle-20 documentation/evidence accuracy drift; no runtime impact) | `TASKS.md:41` (T33) vs `TASKS.md:58` (T50); `TASKS.md:35` (T26); `docs/regression-benchmarks.md:543`, `docs/leaderboard.md:177`; `docs/security-review-round18.md:241` | (a) T33 says `415 local links / 22 anchors / 0 broken` while T50 and the committed checker run on the snapshot report `416 / 22 / 0`. (b) T26 still quotes `15 scenarios/41 variants/375 runs` (historical cycle-13 wording) while T54 and current suite docs report `16/44/405`. (c) `docs/regression-benchmarks.md:543` and `docs/leaderboard.md:177` state a `17.64 s` cargo build duration that is not present in committed `benchmarks/raw/regression-benchmarks/summary.json` (which records only `nrea_build: "built"`) or any committed raw file; it is narrative-only. (d) Round-18 remediation note `:241` calls the anchor read cap "2 MiB" although text-mode `read(MAX_ANCHOR_FILE_BYTES)` bounds 2 MiB characters (see R18-1). | Low: documentation/evidence accuracy only; no runtime or gate impact. All suite totals, raw findings/rules, memory range and medians cited in `docs/regression-benchmarks.md` and `docs/leaderboard.md` match `summary.json` and raw adapter/benchmark files (see verified-good controls). | Update T33/T26 counts (or mark T26 as historical), drop or source the `17.64 s` build duration from committed evidence, and say "2 MiB characters (text read)" or make the read byte-exact in `check-docs-links.py`. |

## Area assessment and verified-good controls

- **`unity-assetbundle` regression scenario (cycle 20, reviewed at `280b0a5`):**
  - Registered in `$allScenarioNames` (`scripts/regression-benchmarks.ps1:70`), implemented at
    `:2336-2402`, helper `Invoke-UnityAssetBundleFixtureSelfTest` at `:1011-1055`, toolchain
    field `unity_assetbundle_adapter` at `:3165`, summary notes at `:3235,:3237`.
  - Helper copies only `fixtures/unity-demo/assetbundles` and `integrations/unity` into the
    per-run temp work directory (`:1021-1028`), LF-normalizes only `.mjs` files (`:1029-1038`)
    so the committed `.bundle` binaries stay byte-exact, runs `node --test` from the temp root
    (`:1039-1053`), requires exit 0 and 7 passing tests, and writes scrubbed evidence. Direct
    probe `node --test fixtures/unity-demo/assetbundles/test-fixture.mjs` passed 7/7 on Node
    v24.14.1; committed raw `fixture-test.txt` also records 7 pass / 0 fail.
  - Scenario stages a copy of the 8-file fixture directory (6 bundles + builder/test, 18,506
    bytes) and single-file directories for `pricing-uncompressed.bundle` (373 bytes) and
    `lz4-compressed-info.bundle` (214 bytes). Expected gate exits/findings/rules are asserted
    for both gate and benchmark reports: fixture directory exit 0 with 7 findings (0 critical,
    0 high, 3 medium, 0 low, 4 info; `NREA-UNITYFS-001`:2, `NREA-UNITYFS-002`:4,
    `NREA-UNITYFS-004`:1); single uncompressed exit 0 with 1 medium `NREA-UNITYFS-001`; single
    LZ4 placeholder exit 0 with 1 info `NREA-UNITYFS-002`. Raw `adapter-*.json`,
    `benchmark-*.json` and `functional-*.txt` match these values and adapter
    `nrea-unity-assetbundle-adapter` version `0.1.0`; all three variants pass 6/6 checks and
    10/10 runs. Adapter scans only `.bundle` files (`bundles_found=6`, `bundles_scanned=6`);
    placeholder limitations (LZ4/LZMA not real compressed streams, data blocks never
    read/decompressed/decrypted, fixtures never rewritten) are stated in script notes, raw
    summary notes, and `docs/regression-benchmarks.md:116-141`.
  - Suite totals in committed `summary.json` match all refreshed docs: 16 scenarios executed /
    0 skipped / 0 failed, 44 variants / 0 failed / 0 skipped, 43 functionally measured + 1 NOT
    MEASURED (`python/protected`), 405/405 measured runs passed; `temp_cleanup: ok`,
    `nrea_build: built`, toolchains include `nrea 0.8.0` and `unity_assetbundle_adapter: 0.1.0`.
    `docs/regression-benchmarks.md:543-557,690-706,820-824`, `docs/support-matrix.md:67`,
    `docs/leaderboard.md:175-189`, `CHANGELOG.md:20-29`, `STATUS.md:42-45`, and `TASKS.md:62`
    (T54) agree on 16/44/405, 43 + 1 NOT MEASURED, 7/1/1 findings, 7/7 self-test, 6/6 checks
    and 10/10 runs; leaderboard memory range 53,684–55,492 KiB and medians 86/74/76 ms match
    `summary.json`; asset-vault medians 33/31/32/35/35 ms and AI 9/9 checks/10 runs match raw
    summary.
  - Dashboard (`benchmarks/results/regression-benchmarks-dashboard.html`) summary section
    reports `Scenarios executed: 16, skipped: 0, failed: 0`, includes all three
    `unity-assetbundle` variant rows (6/6 checks, 10/10 runs, findings 7/7, 1/1, 1/1, adapter
    version 0.1.0, details table), and escapes values via `ConvertTo-HtmlText`
    (`scripts/regression-benchmarks.ps1:3357,3392,3421`); raw/dashboard scrubbing and
    `Assert-Hygiene` are applied at `:3265-3282` and `:3441-3443`.
  - Minor evidence note: `summary.json` records `scan.files_scanned = 0` for `unity-assetbundle`
    variants because `Get-ScanData` (`scripts/regression-benchmarks.ps1:321-331`) does not map
    the adapter's `bundles_scanned` field; this is the same pre-existing pattern as
    tauri-v2/unity-il2cpp/web-shield/secure-architecture, and `total_bytes` falls back to the
    benchmark artifact bytes (18,506 includes the 8 staged files, not just 6 scanned bundles).
    Docs do not rely on these scan fields.
- **`scripts/check-docs-links.py` hardening (reviewed at `280b0a5`):**
  - Stdlib-only, read-only; code-fence/inline-code stripping retained; scheme and `//`
    protocol-relative targets skipped; backslash UNC/encoded-UNC rejected before resolution
    (`:172-177`); resolution errors including `ValueError` converted to broken-link messages
    (`:178-184`); `relative_to(ROOT)` confinement (`:185-191`); guarded `exists()`
    (`:192-196`); anchors only read for existing in-root `.md` files (`:203-208`) with the
    2 MiB-character cap (`:38,94-95`); NUL rejection covers both decoded path and anchor
    (`:164-171`).
  - Probes confirmed escapes/UNC/encoded-UNC/NUL/missing anchors all exit 1 cleanly without
    tracebacks or external reads; valid links, duplicate heading suffix `-1`, explicit HTML
    `id` and self anchors resolve; `slugify` link/image normalization and the 4096 cap work.
  - Residual non-security quality items: silent anchor truncation beyond the read cap
    (verified with `# Before` / >2 MiB filler / `# After`); unguarded `is_file()`/`open()` can
    still raise OSError on unreadable in-root `.md` files; raw control characters in echoed
    link targets; `--verbose` duplicate output; reference-style links/definitions and
    unquoted HTML attributes unchecked; GitHub slug approximation for nested links/emoji/HTML;
    regex amplification R19-1; checker is mandatory in `verify-all.ps1`/`verify-all.sh` but not
    invoked by `.github/workflows/ci.yml`.
- **CLI config conflict and docs (reviewed at `280b0a5`):**
  - `--no-config` auto-discovery opt-out still works in all probed placements when no explicit
    `--config` is passed (JSON profile `standard`, policy `nrea-standard` vs auto/explicit
    `audit`/`nrea-audit`); conflict enforcement is centralized after clap parsing, so all
    split/nested placements (including nested `ai scan` and `init`) exit 2 before loading
    config or running the command; explicit `--config` validation remains global; same-level
    conflicts are rejected by clap; duplicate/`=value` forms exit 2. Residual docs mismatch is
    R19-2.
- **Docs/evidence consistency (committed snapshot `280b0a5`):**
  - `docs/evidence/sessions.json` has 121 entries, 30,459,051 input / 7,952,695 output tokens,
    models `['nexus-fireworks/auto']` only; `docs/evidence/SESSIONS.md` has 121 session rows,
    header `Generated 2026-12-16 21:13 UTC`, matching token sums; `docs/SUBMISSION.md`,
    `docs/SUBMISSION-CHECKLIST.md` and `docs/leaderboard.md:255` mirror 121 sessions /
    30,459,051 in / 7,952,695 out / 21:13 UTC with no stale 119-session/21:04 UTC values
    (leaderboard's `119` substring hit is an unrelated table value).
  - `docs/evidence/COMMITS.md:3` states `83 of 88` with 83 unique rows, matching snapshot
    `8815e48` (88 commits / 83 with `Coding-Agent:` trailer); merged `280b0a5` has 90 commits
    / 85 trailer commits (the two post-evidence commits `9ed0f84` and `280b0a5` carry the
    trailer; five historical commits lack it). This is the expected generation-time snapshot
    lag; `docs/SUBMISSION.md` / `docs/leaderboard.md` / `docs/SUBMISSION-CHECKLIST.md` point to
    `COMMITS.md` rather than hardcoding counts.
  - `docs/index.md:122` links `security-review-round18.md` (file exists); round-18 review doc
    is 250 lines and its post-review remediation note `:237-250` matches code/probe results for
    R18-1..R18-3 except the minor wording in R18-1/R19-3. Round-17 remediation wording
    `docs/security-review-round17.md:233-239` now accurately distinguishes backslash UNC
    rejection from `//...` being skipped earlier and notes NUL-byte handling added in the
    follow-up (cycle 20); "after cycle-19 follow-up" is vague chronology but no longer
    overstates `//` as rejected.
  - Hygiene probe over all 155 files changed in `13cb810..280b0a5` at committed `280b0a5`:
    0 drive-user paths, 0 email addresses, 0 personal username matches, 0 private-key / API-key
    patterns; the only drive-letter hits are intentional `C:/...` placeholder mentions in
    round-17/round-18 review docs. `python tools/secret_scan.py --all` -> `secret scan ok
    (--all)` exit 0; `python scripts/validate-schemas.py` -> `schema validation: checked=112
    failed=0` exit 0 (both run on the working tree with the concurrent out-of-scope edits
    present).

## Residual risks

- **R19-1 residual:** docs-link checker regex CPU amplification remains in `HTML_ANCHOR_RE`,
  `LINK_RE`, and the restored `slugify` link regex (quadratic, bounded only by the 2 MiB-char
  anchor read cap for anchor files and the 4096-char slug cap per heading; scanned doc lines
  remain uncapped). Unguarded `is_file()`/`open()` OSError and silent truncation beyond the
  anchor read cap remain. `//...` protocol-relative and `C:/...` drive-letter targets are
  skipped rather than rejected; Windows backslash-relative paths are host-dependent; raw
  control characters in echoed targets remain.
- **R19-2 residual:** `docs/cli-reference.md:154-157` and `README.md:80` still imply
  `--config` + `--no-config` may be combined; code rejects the combination fail-closed, so
  this is a documentation/UX defect only.
- **R19-3 residual:** TASKS T33/T26 stale counts, unsourced `17.64 s` build duration in suite
  docs/leaderboard, and "2 MiB" character/byte wording in round-18 note. Also
  `summary.json` adapter `scan.files_scanned=0` field mapping for adapter scenarios
  (`scripts/regression-benchmarks.ps1:321-331`) is a pre-existing evidence nit shared by
  tauri-v2/unity-il2cpp/web-shield/secure-architecture/unity-assetbundle.
- **Evidence snapshot lag:** `docs/evidence/COMMITS.md` is a generation-time snapshot
  (`83 of 88` at `8815e48`) while `280b0a5` has 90 commits / 85 trailers; sessions evidence
  has 121 sessions and predates this review session. Expected by construction; refresh
  `docs/evidence/` once after final docs/merge commits before submission.
- **Cycle-20 scenario limitations:** `unity-assetbundle` is synthetic-fixture regression
  coverage only; LZ4/LZMA placeholder bundles are not real compressed streams, no real Unity
  AssetBundle build/runtime is exercised by this suite, and the adapter itself is unchanged
  from earlier cycles (prior review residuals apply: direct exported `lz4BlockDecompress`
  without internal cap, operator-raisable `--max-blocks-info-bytes`, format-6 non-numeric
  `unity_version` fixture edge, partial/uninspected behavior for encrypted/LZMA/LZHAM).
- **Pre-existing residuals from earlier rounds:** R15-1/R15-2 config symlink-follow and trusted
  auto-discovered config (mitigated by `--no-config` opt-out; default still trusts project
  config); R15-3 `SafeExceptionMessage` quote/newline redaction boundary; R15-4 non-atomic
  Unity e2e evidence publish and single-scan zero-severity gaps; .NET verifier/offline
  evaluator check-then-open/TOCTOU and path handling; earlier review-round residuals (Unix
  archive permissions, descendant process cleanup, external adapter probes, legacy encryption
  memory cap, server isolation limiter eviction, Node/Python TOCTOU, paid-LLM approval
  provenance, CI mutable tags). `scripts/verify-all.sh` CRLF checkout caveat on this Windows
  worktree (`core.autocrlf=true`, LF-only blob) remains pre-existing.
- **Release-state verification limitation:** live GitHub release/workflow/asset-hash claims
  were not independently verified live (local-only, no web tools); cargo checks and full
  `verify-all` were not re-run per instruction; Unity/MSVC e2e scripts were not re-run; CLI
  probes used existing `target/release/nrea.exe` reporting `nrea 0.8.0` (behavior matches the
  committed cycle-20 fix).

## Checks and test results

Environment: Windows host, Python 3.12.10, Node v24.14.1. Temp probes directed to temporary
directories under the approved temp location and removed after review (no leftovers). No cargo
commands were run, no temp repository copy was made, no full `verify-all` was run, no web
tools/paid calls were used, and no commit/push occurred.

- Committed `280b0a5:scripts/check-docs-links.py` logic against repository docs (working tree
  docs; before this document): `docs link check: files=94 local_links=416 anchors=22 broken=0`,
  exit 0. After adding this document (no local Markdown links): `files=95 local_links=416
  anchors=22 broken=0` (verified after writing).
- Python probes of committed `scripts/check-docs-links.py` in temp synthetic roots (removed):
  - NUL targets `bad%00name.md`, `%00`, `README.md#%00`, `README.md%00#r` -> exit 1,
    `target contains NUL byte`, no traceback;
  - escapes (`../../outside.md`, with anchor) -> `target escapes repository root`; backslash
    UNC and percent-encoded UNC -> `unsupported UNC/network target`; `//server/share/x.md` and
    `C:/Windows/win.ini` skipped (exit 0, no resolve); valid anchors/duplicate `-1`/HTML id/self
    -> exit 0; missing anchor -> `missing anchor #nope`, exit 1;
  - `slugify` samples `[Foo](bar.md) Baz` -> `foo-baz`, `![Alt](img.png) Heading` ->
    `alt-heading`, nested cases noted above; slugify timings 4096 `[` 0.0402 s, 4096 `[a`
    0.0191 s, 4096 `a` 0.00057 s, 200k `[` 0.0403 s; `strip_inline_code` 50k backticks + 50k
    `a` 0.00040 s, 50k `` `a `` 0.0236 s;
  - regex timings `HTML_ANCHOR_RE` 500/1000/2000/4000/8000 `<a ` repeats = 0.0073/0.0295/
    0.1107/0.4627/2.0229 s; `LINK_RE` 1000/2000/4000/8000 `[` = 0.00042/0.0015/0.0065/
    0.0270 s; `HEADING_RE` on `# ` + 100k `a` = 0.0039 s; `anchors_for` >2 MiB truncation probe
    0.0038 s returned only `before`.
- CLI probes with existing `target/release/nrea.exe` (`nrea 0.8.0`) in temp working dirs
  (removed): auto-discovered config scan JSON `profile=audit`, `policy=nrea-audit`;
  `--no-config` after subcommand JSON `profile=standard`, `policy=nrea-standard`; explicit
  `--config` JSON `profile=audit`, `policy=nrea-audit`; split `--config ... scan ... --no-config`
  exit 2 with `nrea: error: --config cannot be combined with --no-config` and no output file;
  same-level before/after exit 2 clap conflict; split both orders and nested `ai scan` both
  orders exit 2; nested both-after exit 2; conflict with `init` exit 2; missing explicit config
  exit 2; `--no-config=true` and duplicate `--no-config` exit 2; `--no-config init` exit 0.
- `node --test fixtures/unity-demo/assetbundles/test-fixture.mjs` — 7 tests, 7 pass, 0 fail.
- Evidence/consistency probes at `280b0a5`: `summary.json` totals 16/16 executed, 0 skipped,
  0 failed, 44 variants, 0 failed/skipped, 43 measured + 1 not measured, 405/405 runs;
  toolchains `nrea 0.8.0`, `unity_assetbundle_adapter 0.1.0`; raw unity adapter/benchmark/
  functional evidence matches 7/1/1 findings, rules `001:2/002:4/004:1`, 6/6 checks, 10/10
  runs, 7/7 self-test; dashboard summary shows 16 executed/0 skipped/0 failed and all three
  unity rows; `SESSIONS.md`/`sessions.json` 121 sessions, 30,459,051 in / 7,952,695 out,
  `['nexus-fireworks/auto']`, mirrored in SUBMISSION/checklist/leaderboard; `COMMITS.md`
  header `83 of 88` with 83 unique rows matching `8815e48`; changed-file hygiene probe 0
  personal paths/emails/usernames/keys (only intentional `C:/...` placeholders in review docs).
- `python tools/secret_scan.py --all` — `secret scan ok (--all)`, exit 0.
- `python scripts/validate-schemas.py` — `schema validation: checked=112 failed=0`, exit 0.
- Not run: `cargo fmt/clippy/test/build` (instruction: no cargo against shared target); full
  `scripts/verify-all.ps1` / `scripts/verify-all.sh` (instruction; component probes and static
  checks run); full Unity/MSVC e2e scripts; Docker/GitHub Actions/live GitHub release
  verification (no web tools).

## Overall verdict

The merged `280b0a5` snapshot contains **no High or Medium code security defect** in the
reviewed cycle-20 additions. R18-1 is fixed (NUL targets/anchors rejected cleanly, `ValueError`
and `exists()` guarded, 2 MiB-character anchor read cap; residual regex CPU issue R19-1);
R18-2 is fixed in code and tests (all split/nested `--config`/`--no-config` placements exit 2
before config load or command execution; residual docs wording R19-2); R18-3 is fixed
(`slugify` link/image text normalization restored within the 4096-char cap; quality-only nested
syntax residual). The new `unity-assetbundle` scenario is well-scoped, deterministic and
honestly labeled: temp-copy self-test LF-normalizes only `.mjs` with byte-exact `.bundle`
fixtures (7/7), three variants pass 6/6 checks and 10/10 runs with expected findings 7
(`001`:2, `002`:4, `004`:1) / 1 medium / 1 info and adapter version 0.1.0, and the refreshed
suite evidence/dashboard/docs consistently report 16 scenarios / 44 variants / 405 runs
(43 measured + 1 NOT MEASURED `python/protected`) with no path or secret leaks. Three Low
findings are reported: R19-1 (docs-link regex CPU amplification despite the anchor read cap),
R19-2 (trust-boundary docs still suggest combining `--config` and `--no-config`), and R19-3
(minor documentation/evidence count and wording drift). No commit, push, merge or source edit
was performed by this reviewer; the only file written is this document.

## Post-review remediation (cycle 21 development branch)

- **R19-1 fixed:** `scripts/check-docs-links.py` replaced `LINK_RE`, `HTML_LINK_RE`,
  `HTML_ANCHOR_RE` and the restored `slugify` regex with linear scanners
  (`extract_markdown_targets`, `extract_html_href_targets`, `extract_html_anchor_ids`,
  `strip_markdown_links`); hostile 8000x `<a ` line probe completes in ~0.000 s, link/image slug
  behavior preserved, 4 unit tests added (`scripts/test_check_docs_links.py`) and wired into
  both verify-all harnesses (43 steps: 42 pass, 1 opt-in e2e skip).
- **R19-2 fixed:** `docs/cli-reference.md` and `README.md` trust-boundary guidance now state that
  `--no-config` alone disables auto-discovery and cannot be combined with explicit `--config`.
- **R19-3 fixed:** `TASKS.md` T33/T50 link counts updated, T26 regression refs updated to
  16/44/405; unsourced `17.64 s` build duration removed from `docs/leaderboard.md` and
  `docs/regression-benchmarks.md`; round-18 anchor read bound clarified as 2,097,152-char
  text-mode bound in `docs/security-review-round18.md`/`CHANGELOG.md`; `docs/index.md` links
  round 19; clean tree checks 417 local links / 22 anchors / 0 broken.
