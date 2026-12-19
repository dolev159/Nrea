# Security review round 17 — cycle-18 additions and round-16 remediation verification

Date: 2026-12-16 (UTC)
Reviewer: independent read-only subagent review of merged snapshot `bfd4d0b` (merge
`merge: protection R&D cycle 18 (docs link checker, security round 16 fixes)`,
branch `feat/protection-cycle19` working tree based on that commit); no commit/push/merge performed
State reviewed: commit `bfd4d0b` (tree includes cycle-18 code/scripts/docs/evidence)
Status: review only; no source/test/evidence/doc edits other than this document. The only file
written by the reviewer is this document.

Working-tree note: concurrent out-of-scope working-tree changes by another session were observed
(`CHANGELOG.md`, `README.md`, `STATUS.md`, `TASKS.md`, `crates/nrea-cli/src/main.rs`,
`crates/nrea-cli/tests/config.rs`, `docs/cli-reference.md`, `docs/release-candidate.md`,
`docs/support-matrix.md`). All in-scope cycle-18 files reviewed here were unchanged in the working
tree; findings, line numbers and committed-evidence checks were verified against committed
`bfd4d0b` blobs (line-ending-normalized byte comparison). No repository snapshot was copied; probes
used temporary directories under the approved temp location and were removed after the review.

## Scope

1. Review cycle-18 additions and fixes:
   - `scripts/check-docs-links.py` (stdlib-only Markdown local link/anchor checker): link/HTML
     regexes, code fence/inline code stripping, URL scheme and protocol-relative skipping, path
     resolution/escape behavior, anchor slug generation, duplicate headings, HTML `name`/`id`
     anchors, error reporting, exit codes.
   - Integration in `scripts/verify-all.ps1` and `scripts/verify-all.sh` (mandatory step, missing
     Python/script handling, step numbering/summary, bash syntax) and documentation updates in
     `docs/testing.md`; `docs/index.md` security review links 11–16.
2. Verify cycle-18 remediation of round-16 finding R16-1:
   `docs/unity-assetbundle-auditing.md` 0.8.0 measurement/punctuation, refreshed `docs/evidence/`
   (`COMMITS.md`, `SESSIONS.md`, `sessions.json`), `docs/SUBMISSION.md`,
   `docs/SUBMISSION-CHECKLIST.md`, `docs/leaderboard.md` counts versus merged snapshot `bfd4d0b`,
   and the accuracy of the remediation note in `docs/security-review-round16.md`.
3. Re-verify cycle-17/18 UnityFS real/synthetic evidence consistency and security review links.

## Methodology

- Static reading of the cycle-18 diff (`58b6e80..bfd4d0b`) and all in-scope files at `bfd4d0b`,
  with targeted review of regexes for catastrophic backtracking, path resolution and root
  confinement, URL scheme handling, file reading/special files, error output, harness step
  accounting, and evidence/doc numeric consistency.
- Read-only probes in temporary directories under the approved temp location (all removed):
  importing `scripts/check-docs-links.py` as a module and running `main()` against small synthetic
  temporary document trees (no temp repository copy) to test valid/broken links, anchors, code
  stripping, schemes, path escape, crash behavior and regex timing; `python
  scripts/check-docs-links.py` on the repository; a Python git/JSON evidence consistency and
  path-hygiene probe; PowerShell parser check of `scripts/verify-all.ps1`; Python AST parse of
  `scripts/check-docs-links.py`; `bash -n` on the committed `verify-all.sh` blob via stdin;
  `python tools/secret_scan.py --all`; `python scripts/validate-schemas.py`.
- No cargo commands were run (per instruction: lead is building in the shared target), no temp
  repository copy was made, no full `verify-all` was run, no web tools or paid calls were used,
  and no commit/push occurred.

## Round 16 remediation verification (R16-1)

| # | Round 16 finding | Status at `bfd4d0b` | Evidence / notes |
|---|---|---|---|
| R16-1 | Low: `docs/unity-assetbundle-auditing.md` stale NREA 0.4.0 reference and stray `?`; `docs/evidence/COMMITS.md` and mirrored counts stale vs snapshot `58b6e80` | **Fixed for doc/evidence content; residual commit-count drift** | (a) `docs/unity-assetbundle-auditing.md:209` now says `target/release/nrea.exe` `(NREA 0.8.0)`, matching `benchmarks/raw/unity-demo-assetbundle/summary.json` (`core_scan_fixture_dir.version: "0.8.0"`) and `scan-fixture.json` (`tool.version: "0.8.0"`, 8 files, 18,506 bytes). Line 265 now reads `info 0 -` (stray `?` removed). (b) Refreshed `docs/evidence/SESSIONS.md` (generated 2026-12-16 20:59 UTC) has 118 session rows, all `nexus-fireworks/auto`, 29,734,622 input / 7,783,335 output tokens; `docs/evidence/sessions.json` has 118 entries with sums 29,734,622 / 7,783,335 and only `nexus-fireworks/auto`; `docs/SUBMISSION.md:19,228-237,424-425,481`, `docs/SUBMISSION-CHECKLIST.md:45-48,163-164,168-169,186`, `docs/leaderboard.md:253-254` mirror those session/token numbers and 20:59 UTC with no stale 117-session/20:53 UTC values. (c) `docs/evidence/COMMITS.md` table has 77 unique rows including `a2b569a`, `58b6e80`, `b8b6684`, and header `77 of 82`; however the merged snapshot `bfd4d0b` has 84 commits and 79 with a `Coding-Agent:` trailer (the docs commit `940049f` and merge commit `bfd4d0b` both carry trailers and are absent), see R17-3. (d) `docs/security-review-round16.md:279-285` remediation note accurately states the 0.8.0/punctuation fixes and that the checker reports 413 local links / 22 anchors / 0 broken (verified exactly); its wording "regenerated on cycle 18 (based on `58b6e80`)" is imprecise because the committed evidence snapshot also includes `a2b569a` (generated at 20:59 UTC after `a2b569a` at 20:59:16 UTC, before `940049f` at 20:59:31 UTC and `bfd4d0b` at 20:59:32 UTC) — see R17-3. |

No Medium, High or Critical code security defect was identified in the reviewed cycle-18
additions. Three Low findings are listed below.

## New findings

| # | Severity | File:line | Issue | Impact / evidence | Fix |
|---|---|---|---|---|---|
| R17-1 | **Low** (local docs-link checker path confinement; Windows UNC side effect) | `scripts/check-docs-links.py:133-146` (also `:55-60`, `:127-131`) | Local link targets are resolved with `(path.parent / file_part).resolve()` and checked with `resolved.exists()` without verifying the result stays inside `ROOT`. `SCHEME_RE` skips `http:`/`https:`/`mailto:`/`javascript:`/`data:`/`file:` and Windows drive-absolute `C:/...` (treated as a scheme), and `//...` protocol-relative targets are skipped, but relative escapes (`../../outside.md`), root-relative paths (`/etc/passwd`) and Windows UNC/backslash targets (`\\server\share\x.md`) pass to `resolve()`/`exists()`. Probes in a synthetic temp root: a doc link to an existing `.md` outside the root returned exit 0 with `local_links=1 broken=0` (escape accepted); the same external link with a missing anchor raised an uncaught `ValueError: '<absolute path>' is not in the subpath of '<root>'` from `resolved.relative_to(ROOT)` at line 145, printing an absolute host path in the traceback. `anchors_for` (`:55-60`) reads any `.md` target outside the root with no size limit. Static Windows path-join probe: `(doc.parent / '\\\\server\\share\\x.md')` produces a UNC path with drive `\\\\server\\share`; on Windows `resolve()`/`exists()` on such a target can trigger SMB/network access or hang (not executed in the probe to avoid network I/O). | Low: local-only developer/verify-all tool; `.github/workflows/ci.yml` does not invoke `verify-all` or the checker, so exposure requires running `verify-all.ps1` (or the checker) on untrusted docs. An untrusted doc link can probe arbitrary host paths (existence oracle in pass/fail output), crash the mandatory step with a traceback exposing absolute paths, read external `.md` files, or on Windows cause an outbound UNC/SMB connection attempt. | Reject targets containing backslashes, absolute/drive-rooted paths, UNC paths and symlinks escaping the repository; after resolving, require `resolved.is_relative_to(ROOT.resolve())` (catch `ValueError` and report a broken link instead of crashing); only read regular `.md` files inside `ROOT` with a bounded read size. |
| R17-2 | **Low** (CPU amplification / local DoS in docs-link checker) | `scripts/check-docs-links.py:31,40,92,120` (also `:59-60`) | `INLINE_CODE_RE = (\`+)(?:(?!\1).)*\1` applied to every line by `strip_code` (`:92,120`) and the link-stripping regex in `slugify` (`:40`) exhibit quadratic backtracking on crafted lines. Probe timings: `INLINE_CODE_RE.sub` on a line of n backticks followed by n non-backtick characters took 0.0017 s (n=200), 0.0105 s (500), 0.0585 s (1000), 0.2721 s (2000) — ~4.6× per doubling; `slugify` on n `[` characters followed by n `a` characters took 0.0007 s (200), 0.0037 s (500), 0.0144 s (1000), 0.0621 s (2000), 0.1405 s (4000). `HEADING_RE`, `LINK_RE` and `HTML_ANCHOR_RE` stayed near-linear in probes. | Low: a malicious or accidental long Markdown line/heading (e.g. tens of thousands of backticks or `[` characters) can consume CPU or stall the mandatory `verify-all` docs-link step (local harness; not currently run in CI). No hang was observed at tested sizes; only local/CI availability impact, no memory corruption or data exposure. | Replace inline-code stripping with a linear scanner/state machine (or bound line length before regex work); replace the `slugify` bracket regex with a linear scan; bound per-line and per-file input size. |
| R17-3 | **Low** (residual R16-1 evidence/doc accuracy at merged snapshot) | `docs/evidence/COMMITS.md:3`; `docs/SUBMISSION.md:237`; `docs/leaderboard.md:254`; `docs/security-review-round16.md:281-285`; `docs/testing.md:45` | (1) At merged snapshot `bfd4d0b`, `git rev-list --count HEAD` is 84 and 79 commits carry a `Coding-Agent:` trailer; `docs/evidence/COMMITS.md:3` and mirrored `docs/SUBMISSION.md:237` / `docs/leaderboard.md:254` state `77 of 82` and the `COMMITS.md` table (77 rows) omits the docs commit `940049f` and merge commit `bfd4d0b`, both of which carry the trailer. Evidence was generated at 20:59 UTC from snapshot `a2b569a` (commit time 20:59:16 UTC) before `940049f` (20:59:31 UTC) and `bfd4d0b` (20:59:32 UTC); `docs/security-review-round16.md:281` describes it as "based on `58b6e80`" although the table also includes cycle-18 commit `a2b569a`. (2) `docs/testing.md:45` default-harness summary row still omits the docs link check, while `:66` documents it in the step table and `:182` lists it in the manual command sequence. | Low: documentation/evidence accuracy only; no runtime security impact. Session/token numbers are consistent with `sessions.json`/`SESSIONS.md`, the UnityFS/IL2CPP/SDK evidence matches docs, and the cycle-18 remediation note's 413/22/0 checker result matches the current run. The commit-count drift is the same by-construction docs/merge snapshot lag class as R16-1, but the counts remain stale relative to the merged snapshot. | Regenerate and commit `docs/evidence/` after the final docs/merge commits before submission, or label counts with the exact evidence snapshot commit (`a2b569a`); adjust the round-16 remediation wording to name the actual snapshot; add the docs link check to the `docs/testing.md:45` default row. |

## Area assessment and verified-good controls

- **`scripts/check-docs-links.py` (reviewed at `bfd4d0b`):**
  - Stdlib-only imports (`re`, `sys`, `unicodedata`, `pathlib`, `urllib.parse.unquote`); no
    network libraries, subprocess, eval, or file writes; read-only checker with exit 0 when clean
    and exit 1 when broken. `ROOT` is derived from `__file__`; scanned set is `README.md`,
    `CONTRIBUTING.md`, `SECURITY.md`, and sorted `docs/**/*.md` (`:22-28`).
  - Code stripping: fenced lines toggle off and are skipped in both `strip_code` and `anchors_for`;
    inline code spans are removed before link extraction (`:83-93,120`). Probe confirmed links in
    inline code and fenced blocks are ignored; valid local file links, anchors, duplicate heading
    anchors (`dup-1`), HTML `id` anchors, self anchors, quoted-title targets and angle-bracket
    targets were accepted; missing files and missing anchors were reported with file:line and exit
    code 1. `parse_target` (`:96-105`) strips optional titles and angle brackets; `unquote` handles
    percent-encoded paths/anchors.
  - Scheme skipping: `SCHEME_RE` (`:34,127`) skips any `scheme:` target (`http`, `https`, `mailto`,
    `javascript`, `data`, `file`, etc.) and `//` protocol-relative targets; no external fetch
    exists. Probe confirmed `https`, `javascript`, `mailto` and `//host` targets are not checked.
    Note the `C:/...` drive-letter skip and non-skipped UNC/root-relative paths in R17-1.
  - Anchor generation: `slugify` (`:39-52`) lowercases, strips link syntax/backticks/asterisks,
    converts spaces to hyphens, preserves `-`/`_` and Unicode letters/numbers/`Mn`, drops other
    punctuation; duplicate headings get `-1`, `-2` suffixes; HTML `name`/`id` anchors and headings
    inside fences are handled (`:55-80`). Probe verified `Section One`, duplicate `Dup`/`dup-1`,
    explicit `id="explicit"`, and self `#top`. GitHub-slug approximation differences (inline HTML,
    emoji, some punctuation) remain a minor false-positive/negative residual, not a security issue.
  - Error reporting: first 80 broken entries printed plus `... and N more`, summary line
    `files=... local_links=... anchors=... broken=...`, exit 1 (`:147-160`). Minor non-security
    defects: `--verbose` prints broken entries twice (loop at `:147-149` then again at `:154-159`);
    raw link targets are echoed without control-character sanitization; reference-style links,
    link reference definitions and unquoted HTML `href`/`id` attributes are not checked; fence
    toggling treats `~~~` and triple backticks interchangeably.
- **Harness integration (`scripts/verify-all.ps1`, `scripts/verify-all.sh`):**
  - `verify-all.ps1:324-357`: mandatory section now titled `Repository hygiene, schema validation
    and docs links (mandatory)`; `$linksScript` path checked; missing Python calls `Add-Fail` for
    the docs link step (`:334`), missing script calls `Add-Fail` (`:355`), otherwise `Invoke-Step`
    runs `scripts/check-docs-links.py` from the repo root and records PASS/FAIL from the exit code
    in `$script:Results`. Summary dynamically counts `$script:Results` and prints all rows
    (`:536-567`); step indices come from `$script:StepCounter`. PowerShell parser check on
    `scripts/verify-all.ps1`: **0 parse errors**. Cosmetic: section-number comments are stale
    (`:360` still labels Python tests `# 7)` after `# 5-7)` at `:325`); summary behavior unaffected.
  - `verify-all.sh:172-197`: docs link check added to the mandatory-when-Python block; missing
    Python records SKIP for the new step (`:180`, matching `docs/testing.md:68-70` bash behavior);
    missing script records FAIL (`:195`); otherwise `run_step` captures exit code and arrays feed
    the summary (`:335-370`). Committed `bfd4d0b:scripts/verify-all.sh` blob is LF-only and passes
    `bash -n` via stdin (exit 0); the LF-normalized working tree also passes (exit 0). Cosmetic:
    comment at `:173` still says `# 5-6)`. Working-tree caveat: this Windows checkout has
    `core.autocrlf=true` and `.gitattributes` pins `eol=lf` only for `scripts/pre-commit-nrea.sh`,
    so the checked-out `scripts/verify-all.sh` has CRLF and raw `bash -n scripts/verify-all.sh`
    fails at line 19 (`usage() {`); pre-existing checkout/attribute issue, not introduced by the
    cycle-18 blob change.
  - `docs/testing.md`: `:66` documents the docs link check command and scope (README/CONTRIBUTING/
    SECURITY/`docs/**/*.md`, external URLs skipped); `:182` adds it to the manual command list.
    `:45` default-table omission is noted in R17-3. `docs/index.md:115-120` adds links to security
    review rounds 11–16; all six target files exist and the link checker reports 0 broken links.
- **UnityFS / cycle-17/18 evidence consistency (committed raw inspected):**
  - Real AssetBundle summary: 3/3 bundles scanned and complete, 0 partial, 3 findings (0
    critical/high/medium 3/low 0/info 0), `NREA-UNITYFS-001` ×3, `--fail-on high` exit 0; bundles
    `nrea-demo-default.bundle` 67,477 bytes `488e2caa...`, `nrea-demo-lz4.bundle` 156,524 bytes
    `9c6da927...`, `nrea-demo-uncompressed.bundle` 643,024 bytes `9b35a754...`, all format 8,
    `5.x.x` / `6000.6.11f1`, flags `0x243`, blocks-info `lz4hc`, block counts 1/5/1, 2 nodes each;
    build Unity exit 0, 0 compile errors/warnings, 15.2 s wall clock. Matches
    `docs/unity-assetbundle-auditing.md:243-289`.
  - Synthetic AssetBundle summary: 6 bundles/1,361 bytes, 2 complete + 4 partial, 7 findings
    (0/0/3/0/4), rules `001` ×2, `002` ×4, `004` ×1; `--fail-on high` exit 0, `--fail-on medium`
    exit 1; `lz4-compressed-info.bundle` partial with `blocks-info-decompression-failed`; adapter
    tests 20 passed/0 failed, fixture self-test 7 passed/0 failed; core scan `nrea 0.8.0`, 8 files,
    18,506 bytes, 1 finding `NREA-INT-001` low. Matches `docs/unity-assetbundle-auditing.md:207-239`.
  - IL2CPP real summary: build exit 0, 53.897 s wall clock, metadata version 108, 2 high findings
    (`NREA-IL2CPP-004`/`005`, gate exit 1), metadata scan 1 high; SDK verifier summary overall PASS,
    self-test 22 passed/0 failed, generated 2026-12-16T20:50:09Z. Matches docs.
  - Evidence path-hygiene probe over refreshed `benchmarks/raw/unity-*` and `docs/evidence/` found
    0 drive/user/temp/repo/email matches; no secrets or personal paths in the reviewed cycle-18
    code/docs/evidence. Temp probe directory removed (no leftovers).
- **Secrets/schema hygiene:** `python tools/secret_scan.py --all` — `secret scan ok (--all)`,
  exit 0; `python scripts/validate-schemas.py` — `schema validation: checked=112 failed=0`,
  exit 0.

## Residual risks

- **R17-1/R17-2 residuals:** docs link checker is not invoked by `.github/workflows/ci.yml`
  (CI runs secret scan, schema validation and cargo commands directly), so the mandatory step is
  enforced only through `verify-all.ps1`/`verify-all.sh`; path escape/UNC handling and quadratic
  regex work remain until fixed as above. Checker coverage gaps (reference-style links, link
  definitions, unquoted HTML `href`/`id`, fence marker mismatch, GitHub slug approximation,
  `--verbose` duplicate output, raw control characters in echoed targets) are non-security quality
  residuals. `anchors_for` reads target files without a size bound.
- **R17-3 residual:** evidence snapshot lag (committed evidence generated before the cycle's docs
  and merge commits) recurs each cycle by construction; current counts `77 of 82` do not match
  merged snapshot `bfd4d0b` (`79 of 84`).
- **Worktree/line-ending residual:** `core.autocrlf=true` checkout gives `scripts/verify-all.sh`
  CRLF despite an LF blob, breaking raw `bash -n`/bash execution on this Windows worktree until
  normalized or `.gitattributes` pins `*.sh eol=lf`; pre-existing.
- **Pre-existing / unchanged residuals from round 16:** R15-1/R15-2 config symlink-follow and
  trusted auto-discovered config; R15-3 `SafeExceptionMessage` quote/newline redaction boundary;
  R15-4 non-atomic Unity e2e evidence publish and single-scan zero-severity gaps; direct
  `lz4BlockDecompress` export without internal cap and operator-raisable
  `--max-blocks-info-bytes`; UnityFS format-6 non-numeric `unity_version` fixture-builder edge;
  .NET verifier and offline evaluator check-then-open/TOCTOU and path-handling residuals;
  earlier review-round residuals (Unix archive permissions, descendant process cleanup, external
  adapter probes, legacy encryption memory cap, server isolation limiter eviction, Node/Python
  TOCTOU, paid-LLM approval provenance, CI mutable tags).
- **Release-state verification limitation:** live GitHub release/workflow/asset-hash claims were
  not independently verified live (local-only, no web tools); cargo checks and full `verify-all`
  were not re-run per instruction; Unity/MSVC e2e scripts were not re-run (static/committed
  snapshot evidence inspected); concurrent out-of-scope cycle-19 working-tree changes were not
  reviewed.

## Checks and test results

Environment: Windows host, Python 3.12.10, Node v24.14.1. Temp probes directed to temporary
directories under the approved temp location and removed after review. No cargo commands were run,
no temp repository copy was made, no full `verify-all` was run, no web tools/paid calls were used,
and no commit/push occurred.

- `python scripts/check-docs-links.py` — `docs link check: files=92 local_links=413 anchors=22
  broken=0`, exit 0 (matches `docs/security-review-round16.md:285`). Run against the working tree
  with concurrent out-of-scope docs changes; the checker script itself is unchanged from
  `bfd4d0b`.
- Python module probe of `scripts/check-docs-links.py` in temp synthetic roots (removed):
  - parse/target handling for plain path, quoted title, angle brackets, `#anchor`, `https:`,
    `mailto:`, `javascript:`, `//host`, `C:/Windows/win.ini`, UNC string; slugify sample;
  - in-root valid/broken links and anchors: `local_links=6 anchors=5 broken=2`, exit 1; code-fenced
    and inline-code links skipped; duplicate/HTML/self anchors accepted;
  - path escape: `../../outside.md` existing -> exit 0, `local_links=1 broken=0`; same with
    `#nope` -> uncaught `ValueError` from `resolved.relative_to(ROOT)` including absolute paths;
  - regex timings as listed in R17-2; Windows path-join classification of UNC/root-relative
    targets (static, no network access performed).
- Python AST parse of committed `scripts/check-docs-links.py` blob — OK.
- PowerShell parser check of `scripts/verify-all.ps1` — **0 parse errors**.
- `bash -n` on committed `bfd4d0b:scripts/verify-all.sh` blob via stdin — exit 0; LF-normalized
  worktree — exit 0; raw CRLF worktree — syntax error at line 19 (pre-existing checkout artifact,
  see residuals).
- Python evidence/consistency probe at `bfd4d0b`: `git log` 84 commits / 79 trailer commits;
  `docs/evidence/COMMITS.md` header `77 of 82`, 77 unique table rows (top rows `a2b569a`,
  `58b6e80`, `b8b6684`; missing `940049f`, `bfd4d0b`); `sessions.json` 118 entries, sums
  29,734,622 in / 7,783,335 out, models `['nexus-fireworks/auto']`; `SESSIONS.md` 118 rows and
  matching header; SUBMISSION/CHECKLIST/leaderboard session claims consistent with no stale
  117/20:53 values; UnityFS/IL2CPP/SDK JSON values matched docs as listed above; evidence hygiene
  0 matches; `docs/unity-assetbundle-auditing.md:209` `NREA 0.8.0` and `:265` `info 0 -` confirmed.
- `python tools/secret_scan.py --all` — `secret scan ok (--all)`, exit 0.
- `python scripts/validate-schemas.py` — `schema validation: checked=112 failed=0`, exit 0.
- Not run: `cargo fmt/clippy/test/build` (instruction: no cargo against shared target); full
  `scripts/verify-all.ps1` / `scripts/verify-all.sh` (instruction; integration statically checked
  and component probes run); full Unity/MSVC e2e scripts (require Unity Editor/MSVC); Docker/
  GitHub Actions/live GitHub release verification (no web tools).

## Overall verdict

The merged `bfd4d0b` snapshot contains **no High or Medium code security defect** in the reviewed
cycle-18 additions. Cycle-18 remediation of R16-1 is verified for the 0.8.0 measurement reference,
punctuation fix, refreshed session/token evidence, security-review index links, and the checker's
413 local links / 22 anchors / 0 broken result, with residual commit-count/doc-wording drift
reported as R17-3. The docs link checker and its harness integration are functionally sound
(stdlib-only read-only tool, code stripping, scheme skipping, anchors, error reporting, mandatory
steps with correct dynamic summary accounting, valid committed bash blob syntax, updated
`docs/testing.md` and `docs/index.md` links 11–16), with two Low hardening findings: R17-1
(unconfined local path resolution/read and Windows UNC side effect) and R17-2 (quadratic regex
CPU amplification). UnityFS real/synthetic and IL2CPP/SDK evidence remains consistent with docs,
and secret/schema hygiene checks pass. No commit, push, merge or source edit was performed by this
reviewer; the only file written is this document.

## Post-review remediation (cycle 19 development branch)

- **R17-1 fixed:** `scripts/check-docs-links.py` now rejects backslash UNC/network targets
  (`\\\\`) before path resolution (`//...` protocol-relative targets are skipped earlier as
  external), resolves targets with `Path.resolve()`, rejects any resolved path that escapes the
  repository root (`relative_to(ROOT)` check), catches resolution errors (including NUL-byte
  targets after cycle-19 follow-up), and only checks anchors for files inside the repository.
  Probe with a temporary `docs/_linkcheck_probe.md` containing `[escape](../../outside.md)` failed
  with `target escapes repository root` (exit 1); probe removed and clean tree passes.
- **R17-2 fixed:** replaced the tempered inline-code regex with a linear backtick-run pass
  (`strip_inline_code`) and capped `slugify` input at 4096 chars without link-rewrite regex
  backtracking. Probe on 100k-char hostile Markdown lines completed in ~0.001 s.
- **R17-3 fixed:** removed hardcoded commit-count claims from `docs/SUBMISSION.md` and
  `docs/leaderboard.md` (they now refer to `docs/evidence/COMMITS.md` for the generation-time
  snapshot, avoiding unavoidable post-evidence commit drift); `docs/testing.md` fast/full table
  now mentions the docs link check; `docs/index.md` links security review round 17. Clean tree
  checks 415 local links / 22 anchors / 0 broken.
