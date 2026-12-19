# Security review round 18 — cycle-19 additions and round-17 remediation verification

Date: 2026-12-16 (UTC)
Reviewer: independent read-only subagent review of merged snapshot `13cb810` (merge
`merge: protection R&D cycle 19 (--no-config opt-out, security round 17 fixes)`,
branch `feat/protection-cycle20` working tree based on that commit); no commit/push/merge performed
State reviewed: commit `13cb810` (tree includes cycle-19 code/scripts/docs/evidence)
Status: review only; no source/test/evidence/doc edits other than this document. The only file
written by the reviewer is this document.

Working-tree note: during this review another session modified `TASKS.md` out of scope
(updating T30/T33/T36 rows). All in-scope cycle-19 files were unchanged in the working tree;
findings, line numbers and committed-evidence checks below were verified against committed
`13cb810` blobs. No repository snapshot was copied; probes used temporary directories under the
approved temp location and were removed after the review.

## Scope

1. Review cycle-19 additions and fixes:
   - Global `--no-config` opt-out for `./nrea.config.json` auto-discovery in
     `crates/nrea-cli/src/main.rs` (`config`/`no_config` clap attributes, `run` config load
     condition), `crates/nrea-cli/tests/config.rs` (new integration test and existing config
     tests), trust-boundary guidance in `README.md` and `docs/cli-reference.md`, and status/docs
     updates in `docs/support-matrix.md`, `TASKS.md`, `STATUS.md`, `CHANGELOG.md`.
   - Cycle-19 remediation of round-17 findings R17-1..R17-3: `scripts/check-docs-links.py`
     (root confinement, UNC rejection, resolution errors, linear inline-code stripping, slug
     input cap), `docs/SUBMISSION.md` / `docs/leaderboard.md` / `docs/SUBMISSION-CHECKLIST.md`
     commit-count wording, `docs/testing.md` fast/full table, `docs/index.md` round-17 link, and
     the remediation note in `docs/security-review-round17.md`.
2. Verify the R17-1..R17-3 remediation claims and refreshed `docs/evidence/` consistency with
   snapshot `13cb810`.
3. Identify new Low/Medium/High findings with file:line evidence, residual risks and
   verified-good controls.

## Methodology

- Static reading of the cycle-19 diff (`bfd4d0b..13cb810`) and all in-scope files at `13cb810`,
  including clap argument definitions and conflict handling, `run` config-load logic, integration
  tests, docs-link checker path resolution/error handling/linear scanner/slug generation, and
  documentation/evidence wording.
- Read-only probes in temporary directories under the approved temp location (all removed):
  importing `scripts/check-docs-links.py` as a module and running `main()` against small synthetic
  temporary document trees (no temp repository copy) for escape/UNC/encoded/NUL/anchor/valid-link
  behavior, slug generation and hostile-line timing; running the existing repository CLI binary
  `target/release/nrea.exe` in temporary working directories for `--no-config` placement/conflict
  probes; a Python git/JSON evidence consistency and hygiene probe; `python
  scripts/check-docs-links.py` on the repository; Python AST parse and `py_compile` of the
  checker; `python tools/secret_scan.py --all`; `python scripts/validate-schemas.py`.
- No cargo commands were run (per instruction: lead is building in the shared target), no temp
  repository copy was made, no full `verify-all` was run, no web tools or paid calls were used,
  and no commit/push occurred.

## Round 17 remediation verification (R17-1..R17-3)

| # | Round 17 finding | Status at `13cb810` | Evidence / notes |
|---|---|---|---|
| R17-1 | Low: docs-link checker path confinement, Windows UNC side effect, crash on external anchor | **Partially fixed (residual Low: R18-1)** | Fixed parts verified by probes in a synthetic temp root: `[x](../../outside.md)`, `[x](../../outside.md#outside)`, `[x](..\..\outside.md)` and `[x](/etc/passwd)` now report `target escapes repository root` with exit 1 (no external file read, no anchor crash); `[x](\\server\share\x.md)` and percent-encoded `[x](%5C%5Cserver%5Cshare%5Cx.md)` report `unsupported UNC/network target` with exit 1 before resolution (`scripts/check-docs-links.py:163-168`); in-root valid/duplicate/HTML/self anchors are accepted and missing anchors are reported. Residual: an embedded-NUL target such as `[x](bad%00name.md)` or `[x](%00)` raises an uncaught `ValueError: stat: embedded null character in path` from `Path.resolve()` at `scripts/check-docs-links.py:170` because the handler at `:171` catches only `(OSError, RuntimeError)` (see R18-1). Also the remediation note's claim that `//` UNC/network targets are rejected before resolution is inaccurate: `//...` targets are skipped earlier at `:158` as protocol-relative links, so the `//` arm of `:164` is unreachable for them (safe — no resolve/network access — but not a rejection/error); `anchors_for` still reads in-root `.md` files without a size bound (`:91`); drive-letter `C:/...` targets are still skipped as schemes (`:158`). |
| R17-2 | Low: quadratic regex CPU amplification in docs-link checker | **Fixed** | `strip_inline_code` (`scripts/check-docs-links.py:40-68`) uses a linear backtick-run pass with next-same-length map; probes: 100k-char `` ` ``×50k + `a`×50k completed in 0.0007 s, alternating `` `a ``×50k in 0.0318 s; `slugify` caps input at `MAX_SLUG_INPUT = 4096` (`:37,71-72`) and completed 200k `[`/`a` chars in 0.0007 s and 500k `a` chars in 0.0008 s. No backtracking regex remains in inline-code stripping or `slugify`. Residual quality regression: removing the link-rewrite regex changed slug generation for headings containing Markdown links (see R18-3). |
| R17-3 | Low: residual commit-count/evidence wording drift and docs/testing table omission | **Fixed (snapshot-lag residual only)** | `docs/SUBMISSION.md:237-239`, `docs/leaderboard.md:254` and `docs/SUBMISSION-CHECKLIST.md:50-51` no longer state hardcoded commit counts and instead point to `docs/evidence/COMMITS.md` as a generation-time snapshot. `docs/evidence/COMMITS.md:3` states `80 of 85` with 80 unique rows, matching snapshot `d7f6723` (85 commits at that commit); the merged snapshot `13cb810` has 87 commits / 82 with the trailer, and the only absent trailer commits are `13cb810` and `1dd5e61` (expected post-evidence docs/merge commits). `docs/testing.md:45` default-harness row now includes the docs link check; `docs/index.md:121` links `security-review-round17.md` (file exists). Clean-tree checker result `files=93 local_links=415 anchors=22 broken=0` matches the round-17 remediation note `docs/security-review-round17.md:246`. Minor snapshot nit: committed `TASKS.md:38` (T30) still said `4 integration tests` while T47/support-matrix/STATUS say 6; the concurrent out-of-scope working-tree edit already updates it. `docs/security-review-round16.md:67` still says no `--no-config` opt-out was added, which is accurate as a round-16-time record. |

No Medium, High or Critical code security defect was identified in the reviewed cycle-19
additions. Three Low findings are listed below.

## New findings

| # | Severity | File:line | Issue | Impact / evidence | Fix |
|---|---|---|---|---|---|
| R18-1 | **Low** (incomplete R17-1 resolution-error handling; local docs-link checker crash) | `scripts/check-docs-links.py:169-175` (resolve at `:170`, except at `:171`; also `:183`) | The path-resolution error handler catches only `(OSError, RuntimeError)`. A link target containing a percent-encoded NUL (`%00`) decodes to `\x00` in `file_part` (`:161`); on Windows Python 3.12 `Path.resolve()` raises `ValueError: stat: embedded null character in path`, which escapes the handler. Probe in a synthetic temp root: `[x](bad%00name.md)` and `[x](%00)` both raised uncaught `ValueError` with a traceback through `scripts/check-docs-links.py:170` instead of reporting a broken link; `[x](README.md%00#r)` behaved similarly. | Low: local developer/verify-all tool (not invoked by `.github/workflows/ci.yml`); a malicious or accidental doc line can crash the mandatory `verify-all` docs-link step with a traceback exposing absolute host paths, and skip remaining link checks, instead of a clean broken-link failure. No file read/write or network side effect occurs because resolution fails first. | Reject `\x00` in `file_part`/`anchor` before resolution (report a broken target), or catch `ValueError` alongside `(OSError, RuntimeError)` at `:171` and report `cannot resolve target`; also guard `resolved.exists()` if needed. Add a regression probe/test and optionally bound `anchors_for` read size (`:91`). Update `docs/security-review-round17.md:233-238` wording for `//` and resolution errors. |
| R18-2 | **Low** (CLI option conflict validation gap / documented contract mismatch) | `crates/nrea-cli/src/main.rs:54-59,1872-1882`; `crates/nrea-cli/tests/config.rs:296-307` | `config` declares `conflicts_with = "no_config"` and `no_config` is a global flag, but clap does not reject the combination when one global flag is placed before the subcommand and the other after it (including nested `ai` subcommands). Probes with the existing `target/release/nrea.exe` in a temp working directory: `--config trusted.json scan release --no-config` exited 0 and loaded the explicit config (`profile=hardened`, `policy=nrea-hardened`); `--no-config scan release --config trusted.json` exited 0 with the explicit config loaded; `--config trusted.json ai scan release --no-config` and `--no-config ai scan release --config trusted.json` exited 0. Same-level placements (`--config ... --no-config ...` both before, both after, or interleaved around the subcommand token) correctly exited 2. `run()` loads the explicit config whenever `config_path.is_some()` (`:1878`), so `--no-config` is silently ignored in the split-placement cases. `tests/config.rs:296-307` only tests both flags before the subcommand. | Low: the documented usage error (`docs/cli-reference.md:127-129`) is not enforced for split global-flag placement; an operator/wrapper passing both gets explicit-config behavior instead of a rejection. Auto-discovery itself remains disabled whenever no explicit `--config` is present (probes confirmed `--no-config` before/after the subcommand and after nested `ai scan` all ignore `nrea.config.json`, including an invalid auto-discovered config, and produce `profile=standard`); explicit `--config` is operator-supplied trusted input, so no gate is weakened beyond the explicit config. | Enforce the conflict explicitly after parsing (for example in `run()` before `Config::load`, returning a usage error/exit 2 when `no_config && config_path.is_some()`) or make the clap conflict symmetric across global propagation; add integration tests for post-subcommand and nested-subcommand placements. Also clarify `docs/cli-reference.md:154-157` and `README.md:80` that `--no-config` is an alternative to explicit `--config`, not combinable with it. |
| R18-3 | **Low** (docs-link anchor correctness regression; no current repo impact) | `scripts/check-docs-links.py:71-72` | Removing the `re.sub` link-rewrite in `slugify` (to eliminate regex backtracking) also removed Markdown inline-link text normalization. Probe: `slugify("[Foo](bar.md) Baz")` now returns `foobarmd-baz` instead of the GitHub-style `foo-baz` (brackets/parentheses dropped, link target characters retained). A heading containing a Markdown link or image now generates a slug containing the link URL text, so links to its real GitHub anchor can be reported missing (false failure of verify-all) and the wrong slug can be accepted. No current repository heading contains `](` (grep found none), and the clean tree still reports 415/22/0. | Low: local docs-link checker correctness only; no current repo breakage, no security impact (the 4096-char cap intentionally bounds very long headings; truncation of headings longer than 4096 chars remains a residual). | Strip inline Markdown link/image syntax with a linear bounded scanner (within `MAX_SLUG_INPUT`) or restore the previous normalization with a non-backtracking implementation; add a slug test for headings containing `[text](url)` and `![alt](url)`. |

## Area assessment and verified-good controls

- **`--no-config` implementation (reviewed at `13cb810`):**
  - `crates/nrea-cli/src/main.rs:54-59` adds global `no_config` (`default_value_t = false`) and
    `conflicts_with = "no_config"` on `config`; `run()` at `:1872-1882` skips `Config::load`
    auto-discovery when `command_uses_config(&command)` is true and `no_config` is set, while
    keeping explicit `--config` validation global (`config_path.is_some()` branch).
  - Probes with `target/release/nrea.exe`: auto-discovered `{"profile":"audit","fail_on":"critical"}`
    made `scan release` exit 0; `--no-config scan release`, `scan release --no-config` and
    `ai scan release --no-config` exited 1 with standard/high defaults (`profile=standard`,
    `policy=nrea-standard` in JSON); an invalid auto-discovered config exited 2 without
    `--no-config` and was ignored (scan exit 1 from the policy gate) with `--no-config` after the
    subcommand; explicit `--config` still works and missing explicit path exits 2; `--no-config`
    with `init` succeeds; `--no-config=true`, `--no-config=false` and duplicate `--no-config` are
    rejected with exit 2. The only gap is the split-placement conflict bypass R18-2.
  - Integration test `crates/nrea-cli/tests/config.rs:263-308` covers auto-discovery pass vs
    `--no-config` standard-profile gate failure and the same-level conflict exit 2; existing
    tests cover config precedence/policy path/plan/verify/init/completions/invalid-oversized
    config (4 unit tests in `config.rs`, 6 integration tests in `tests/config.rs`).
  - Trust-boundary docs updated in `docs/cli-reference.md:127-129,151-158` and `README.md:80`;
    `docs/support-matrix.md:69`, `TASKS.md:55` (T47) and `STATUS.md:39` reflect 4 unit + 6
    integration tests and the `--no-config` opt-out. Note the wording ambiguity folded into R18-2
    (guidance reads as if `--config` and `--no-config` can be combined, while the same section
    says they conflict).
- **`scripts/check-docs-links.py` hardening (reviewed at `13cb810`):**
  - Confinement: after `unquote` (`:160-162`), backslash UNC/network targets are rejected before
    resolution (`:163-168`); `Path.resolve()` errors `(OSError, RuntimeError)` are converted to a
    broken-link message (`:169-175`); resolved paths are required to be under `ROOT` via
    `relative_to(ROOT)` with `ValueError` reported as `target escapes repository root`
    (`:176-182`); only existing in-root `.md` files are passed to `anchors_for` (`:183-195`).
    Probes confirmed escapes (relative, backslash-relative, root-absolute, with and without
    anchors) and UNC/encoded-UNC are rejected without external reads or anchor crashes; `//...`
    protocol-relative links are skipped at `:158` without resolution; drive-letter `C:/...` is
    skipped by `SCHEME_RE` at `:158`; valid in-root file/anchor links, duplicate `-1` anchors,
    explicit HTML `id` anchors and self anchors resolve, and missing anchors report file:line and
    exit 1. Residual: NUL `ValueError` crash (R18-1) and unbounded in-root `.md` read (`:91`).
  - Linear scanner/slug cap: `strip_inline_code` (`:40-68`) produced correct spans for sample
    strings (`a \`x\` b`, nested ```` ``a`b`` ````, unmatched backticks) and linear timing on
    100k-char hostile lines; `slugify` cap (`:37,71-72`) bounded 200k-char input to ~0.0007 s.
    Residual slug-link regression is R18-3; GitHub-slug approximation differences (inline HTML,
    emoji, punctuation), reference-style links/definitions, unquoted HTML `href`/`id`, fence
    marker mismatch, `--verbose` duplicate output and raw control characters in echoed targets
    remain non-security quality residuals from round 17.
  - Repository run: `python scripts/check-docs-links.py` — `docs link check: files=93
    local_links=415 anchors=22 broken=0`, exit 0 (matches `docs/security-review-round17.md:246`
    and `TASKS.md` T50). AST parse of committed `13cb810:scripts/check-docs-links.py` OK;
    `py_compile` OK (temporary bytecode cache removed).
- **R17-3 docs/evidence consistency (committed snapshot `13cb810`):**
  - `docs/evidence/sessions.json` has 119 entries, sums 29,934,059 input / 7,840,568 output
    tokens, models `['nexus-fireworks/auto']` only; `docs/evidence/SESSIONS.md` has 119 session
    rows, header `Generated 2026-12-16 21:04 UTC`, `119` sessions and matching token sums.
    `docs/SUBMISSION.md` (lines 237-239 and session/token/21:04 UTC claims),
    `docs/leaderboard.md:253-254` and `docs/SUBMISSION-CHECKLIST.md:45-51,163-164,168-169,186`
    mirror those values; no stale `77 of 82`, `118 sessions` or `20:59 UTC` claims remain in those
    files.
  - `docs/evidence/COMMITS.md` has 80 unique rows and header `80 of 85`, consistent with snapshot
    `d7f6723`; the two absent trailer commits are the post-evidence docs commit `1dd5e61` and
    merge `13cb810` (snapshot `13cb810`: 87 total / 82 trailer commits). Documentation now points
    to the file's generation-time snapshot instead of hardcoding counts; evidence snapshot lag by
    construction remains a residual, not a misstatement.
  - `docs/testing.md:45` default table row includes the docs link check; `docs/index.md:121`
    links round 17 and all docs links resolve. `docs/security-review-round17.md:231-246`
    remediation note matches the 415/22/0 clean-tree result but overstates R17-1 as fully fixed
    (see R18-1/`//` notes).
  - Evidence/path hygiene probe over cycle-19 docs/evidence/script/CLI files found no personal
    paths, drive-user paths or email addresses (only public repository URLs and the `C:/...`
    placeholder discussion in round-17 review); `python tools/secret_scan.py --all` —
    `secret scan ok (--all)`, exit 0; `python scripts/validate-schemas.py` — `schema validation:
    checked=112 failed=0`, exit 0.

## Residual risks

- **R18-1 residual:** docs-link checker still crashes with uncaught `ValueError` on percent-encoded
  NUL targets (`scripts/check-docs-links.py:170-171`); `anchors_for` reads in-root `.md` files
  without a size bound (`:91`); `//...` protocol-relative links are skipped rather than reported
  as unsupported UNC (safe, but the remediation note wording is inaccurate); drive-letter
  `C:/...` targets remain skipped as schemes; Windows backslash-relative paths are accepted as
  separators on Windows while treated literally on Unix (cross-platform checker behavior).
- **R18-2 residual:** clap conflict between global `--config` and `--no-config` is not enforced
  when the flags are split across the subcommand boundary (including nested `ai` subcommands);
  explicit config silently wins there. Auto-discovery opt-out works in all probed placements when
  no explicit `--config` is passed. Docs wording `(and --no-config ...)` next to trusted
  `--config` guidance is ambiguous.
- **R18-3 residual:** `slugify` no longer strips Markdown link syntax in headings, and truncates
  headings beyond 4096 chars; no current repo heading with inline link exists. GitHub slug
  approximation differences and checker coverage gaps from round 17 remain non-security quality
  residuals; the checker is still not invoked by `.github/workflows/ci.yml`, only by
  `verify-all.ps1`/`verify-all.sh`.
- **Evidence snapshot lag:** `docs/evidence/COMMITS.md` `80 of 85` is a `d7f6723` snapshot while
  merged `13cb810` is 87 commits / 82 trailer commits; docs now avoid hardcoded counts and label
  the snapshot, so this is expected generation-time lag. Committed `TASKS.md:38` (T30) stale
  `4 integration tests` was fixed by the concurrent out-of-scope working-tree change.
- **Pre-existing / unchanged residuals from round 17:** R15-1/R15-2 config symlink-follow and
  trusted auto-discovered config (now mitigated by `--no-config` opt-out, but default behavior
  still trusts project config); R15-3 `SafeExceptionMessage` quote/newline redaction boundary;
  R15-4 non-atomic Unity e2e evidence publish and single-scan zero-severity gaps; direct
  `lz4BlockDecompress` export without internal cap and operator-raisable
  `--max-blocks-info-bytes`; UnityFS format-6 non-numeric `unity_version` fixture-builder edge;
  .NET verifier and offline evaluator check-then-open/TOCTOU and path-handling residuals; earlier
  review-round residuals (Unix archive permissions, descendant process cleanup, external adapter
  probes, legacy encryption memory cap, server isolation limiter eviction, Node/Python TOCTOU,
  paid-LLM approval provenance, CI mutable tags). `scripts/verify-all.sh` CRLF checkout caveat on
  this Windows worktree (`core.autocrlf=true`, LF-only blob) remains pre-existing.
- **Release-state verification limitation:** live GitHub release/workflow/asset-hash claims were
  not independently verified live (local-only, no web tools); cargo checks and full `verify-all`
  were not re-run per instruction; Unity/MSVC e2e scripts were not re-run; CLI probes used the
  existing `target/release/nrea.exe` binary built from the reviewed cycle-19 code.

## Checks and test results

Environment: Windows host, Python 3.12.10, Node v24.14.1. Temp probes directed to temporary
directories under the approved temp location and removed after review. No cargo commands were run,
no temp repository copy was made, no full `verify-all` was run, no web tools/paid calls were used,
and no commit/push occurred.

- `python scripts/check-docs-links.py` — `docs link check: files=93 local_links=415 anchors=22
  broken=0`, exit 0.
- Python module probes of `scripts/check-docs-links.py` in temp synthetic roots (removed):
  - escape/escape-anchor/backslash-relative/root-absolute -> `target escapes repository root`,
    exit 1; `\\server\share\x.md` and percent-encoded `%5C%5Cserver...` -> `unsupported
    UNC/network target`, exit 1; `//server/share/x.md` and `C:/...` skipped (exit 0, no resolve);
  - NUL targets `bad%00name.md`, `%00`, `README.md%00#r` -> uncaught `ValueError: stat: embedded
    null character in path` at `scripts/check-docs-links.py:170`;
  - valid in-root file/anchor, duplicate `dup-1`, explicit HTML id and self anchors -> exit 0;
    missing anchor -> `missing anchor #nope in README.md`, exit 1;
  - `slugify("[Foo](bar.md) Baz")` -> `foobarmd-baz`; linear timings for `strip_inline_code`
    (0.0007 s / 0.0318 s on 100k-char lines) and `slugify` (0.0007 s / 0.0008 s on 200k/500k
    chars); inline-code stripping samples correct.
- CLI probes with existing `target/release/nrea.exe` in temp working dirs (removed):
  `--help` lists `--no-config`; auto-config scan exit 0 vs `--no-config` before/after subcommand
  and nested `ai scan` exit 1 with `profile=standard`/`policy=nrea-standard`; same-level conflict
  cases exit 2 with clap conflict error; split placement `--config trusted.json scan release
  --no-config` and `--no-config scan release --config trusted.json` exit 0 with
  `profile=hardened`/`policy=nrea-hardened`; nested `--config ... ai scan ... --no-config` exit
  0; invalid auto config exit 2, ignored with `--no-config` after subcommand (exit 1); explicit
  missing config exit 2; `--no-config=true`/`=false` and duplicate `--no-config` exit 2;
  `--no-config init` exit 0.
- Python evidence/consistency probe at `13cb810`: 87 commits / 82 trailer commits; `COMMITS.md`
  header `80 of 85`, 80 unique rows, absent trailer commits `13cb810`/`1dd5e61`; `d7f6723` has
  85 commits; `sessions.json` 119 entries, sums 29,934,059 in / 7,840,568 out, models
  `['nexus-fireworks/auto']`; `SESSIONS.md` 119 rows and matching header; SUBMISSION/
  leaderboard/checklist mirror 119 sessions and 21:04 UTC with no stale `77 of 82`/`118
  sessions`/`20:59 UTC` values; hygiene probe 0 personal paths/emails in reviewed cycle-19 files.
- Python AST parse and `py_compile` of `scripts/check-docs-links.py` — OK (bytecode cache removed).
- `python tools/secret_scan.py --all` — `secret scan ok (--all)`, exit 0.
- `python scripts/validate-schemas.py` — `schema validation: checked=112 failed=0`, exit 0.
- Not run: `cargo fmt/clippy/test/build` (instruction: no cargo against shared target); full
  `scripts/verify-all.ps1` / `scripts/verify-all.sh` (instruction; component probes and static
  checks run); full Unity/MSVC e2e scripts; Docker/GitHub Actions/live GitHub release
  verification (no web tools).

## Overall verdict

The merged `13cb810` snapshot contains **no High or Medium code security defect** in the reviewed
cycle-19 additions. Cycle-19 remediation is verified for R17-2 (linear inline-code stripping and
4096-char slug cap, hostile 100k-char lines near-instant) and R17-3 (commit-count claims removed
in favor of the evidence snapshot, docs/testing default row and docs/index round-17 link updated,
415 local links / 22 anchors / 0 broken). R17-1 is only partially fixed: root confinement,
backslash-UNC rejection and escape error reporting work, but percent-encoded NUL targets still
crash the checker via uncaught `ValueError` (R18-1); the clap `--config`/`--no-config` conflict
is bypassed by split global-flag placement (R18-2); and `slugify` lost Markdown link-text
normalization (R18-3). All three are Low findings; session/token/evidence consistency and
secret/schema hygiene checks pass. No commit, push, merge or source edit was performed by this
reviewer; the only file written is this document.

## Post-review remediation (cycle 20 development branch)

- **R18-1 fixed:** `scripts/check-docs-links.py` rejects NUL bytes in decoded `file_part`/`anchor`
  before path resolution (reports `target contains NUL byte`), catches `ValueError` alongside
  `OSError`/`RuntimeError` for resolution, guards `exists()`, and bounds `anchors_for` reads to
  2,097,152 characters (text-mode read bound). Probe `[bad](bad%00name.md)` / `[x](%00)` now reports clean broken-link failures (exit 1)
  instead of an uncaught traceback; probe removed and clean tree passes. (Cycle-21 follow-up
  replaced link/HTML/slug regexes with linear scanners; see round-19 remediation.)
- **R18-2 fixed:** `crates/nrea-cli/src/main.rs` now rejects `no_config && config_path.is_some()`
  after clap parsing (`--config cannot be combined with --no-config`, exit 2) for all placements
  including split before/after subcommand and nested `ai scan`; integration test covers split and
  nested placements (6 config integration tests pass).
- **R18-3 fixed:** `slugify` restores bounded Markdown link/image text normalization
  (`[Foo](bar.md) Baz` -> `foo-baz`, `![Alt](img.png) Heading` -> `alt-heading`) after the 4096-char
  cap, keeping the linear backtick pass and bounded runtime.
