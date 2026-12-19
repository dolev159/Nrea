# Security review round 20 — cycle-21 additions and round-19 remediation verification

Date: 2026-12-16 (UTC)
Reviewer: independent read-only subagent review of merged snapshot `7d08224` (merge
`merge: protection R&D cycle 21 (docs link checker tests, security round 19 fixes)`,
branch `feat/protection-cycle22` working tree based on that commit); no commit/push/merge performed
State reviewed: commit `7d08224` (tree includes cycle-21 code/scripts/docs/evidence)
Status: review only; no source/test/evidence/doc edits other than this document. The only file
written by the reviewer is this document.

Working-tree note: during this review another session added an untracked
`crates/nrea-cli/src/baseline.rs` (not reviewed, out of scope). All findings, line numbers and
probes below were verified against committed `7d08224` blobs (loaded via `git show`/in-memory
compile); the tracked scope relevant to this review matched `7d08224` at probe time. No repository
snapshot was copied; probes used temporary directories under the approved temp location and were
removed after the review.

## Scope

1. Review cycle-21 additions and fixes:
   - `scripts/check-docs-links.py` refactor to `check_files(files, root)` and replacement of
     `LINK_RE`, `HTML_LINK_RE`, `HTML_ANCHOR_RE` and the `slugify` link regex with linear scanners
     (`extract_markdown_targets`, `extract_html_href_targets`, `extract_html_anchor_ids`,
     `strip_markdown_links`); `scripts/test_check_docs_links.py` (4 stdlib unittest tests);
     integration into `scripts/verify-all.ps1` and `scripts/verify-all.sh` (43 steps: 42 pass,
     1 opt-in e2e skip); `docs/testing.md` updates.
   - Cycle-21 remediation of round-19 findings R19-1..R19-3: linear scanners and hostile-line
     behavior, trust-doc clarification in `docs/cli-reference.md` / `README.md`, TASKS counts and
     T26 refs, removal of the unsourced build duration, round-18 anchor-bound wording
     clarification, `docs/index.md` round-19 link, and `docs/security-review-round19.md`
     post-review remediation section.
2. Verify R19-1..R19-3 remediation and docs/evidence consistency at `7d08224`.
3. Identify new Low/Medium/High findings with file:line evidence, residual risks and
   verified-good controls.

## Methodology

- Static reading of the cycle-21 diff (`280b0a5..7d08224`, 24 changed files) and in-scope files at
  `7d08224`; committed blobs were used for all line references and probe inputs.
- Read-only probes in temporary directories under the approved temp location (all removed):
  in-memory compilation of committed `scripts/check-docs-links.py` at `7d08224` and the prior
  `280b0a5` version for hostile-line timings and old-vs-new behavior comparison; synthetic temp
  roots through `check_files`; `python scripts/test_check_docs_links.py`;
  `python scripts/check-docs-links.py` on the repository docs; Python JSON/git/evidence and
  path-hygiene probes over committed blobs; `python tools/secret_scan.py --all`;
  `python scripts/validate-schemas.py`.
- No cargo commands were run (per instruction: lead is building in the shared target), no temp
  repository copy was made, no full `verify-all` was run, no web tools or paid calls were used,
  and no commit/push occurred.

## Round 19 remediation verification (R19-1..R19-3)

| # | Round 19 finding | Status at `7d08224` | Evidence / notes |
|---|---|---|---|
| R19-1 | Low: docs-link checker regex CPU amplification on crafted lines | **Fixed (residual Low R20-1 anchor-scanner regression; bounded `strip_markdown_links` quadratic residual)** | At `7d08224` `scripts/check-docs-links.py:30-36` no longer defines `LINK_RE`, `HTML_LINK_RE` or `HTML_ANCHOR_RE`; Markdown targets are scanned by `extract_markdown_targets` (`:39-58`), HTML hrefs by `extract_html_href_targets` (`:61-79`), HTML anchors by `extract_html_anchor_ids` (`:82-102`), and slug link stripping by `strip_markdown_links` (`:105-131`) called from `slugify` after the 4096-char cap (`:166`, `MAX_SLUG_INPUT` at `:35`). Measured with committed `7d08224` blob in memory: `extract_html_anchor_ids("<a " * 8000)` = 0.000006 s (prior `280b0a5` `HTML_ANCHOR_RE.finditer` = 1.914 s; round 19 measured 2.02 s); `"<a " * 8000 + ">"` = 0.000369 s; `extract_markdown_targets("[" * 200000)` = 0.000014 s (prior `LINK_RE.finditer("[" * 200000)` = 16.03 s); `"[a]" * 50000` = 0.0109 s; `"[a](b)" * 20000` = 0.0074 s; `extract_html_href_targets("href=x" * 50000)` = 0.0074 s; `'href="a"' * 20000` = 0.0101 s; `extract_html_anchor_ids("<a" * 100000)` = 0.0138 s; `slugify("[" * 4096)` = 0.00154 s (and 100k `[` input stays 0.00151 s because of the cap). Other remaining regex probes stayed linear: `HEADING_RE` on `# ` + 100k `a` = 0.0033 s; `HTML_ATTR_RE` on `id` + 100k spaces = 0.0019 s. Slug behavior preserved: old `280b0a5` vs new `7d08224` `slugify` matched on all samples (`[Foo](bar.md) Baz` -> `foo-baz`, `![Alt](img.png) Heading` -> `alt-heading`, nested cases, unlinked brackets) and on exhaustive fuzz over `[]()!ab ` for lengths 1..6 (0 differences). 4 unit tests pass (`Ran 4 tests in 0.012s`, OK). Both harnesses register the test (`scripts/verify-all.ps1:367` `Optional = $true`; `scripts/verify-all.sh:225` optional flag `1`); static step count is 43 (4 cargo + 3 mandatory checks + 8 Python + 22 Node + 2 wasm + 1 Godot + 1 native-audit self-test + 1 native-exports self-test + 1 opt-in e2e skip), consistent with documented 43 steps / 42 pass / 1 skip; full verify-all was not re-run per instruction. Residual: `strip_markdown_links` is quadratic on unclosed `[` (`text.find("]", open_idx + 1)` repeated at `:116`; measured 1000/2000/4000/8000 `[` = 0.000202/0.000442/0.000999/0.002406 s, 100k `[` = 0.138 s) but only called after `text[:4096]` in `slugify` (`:166`), bounding it to ~1.5 ms per heading (~0.8 s modeled for ~511 such headings in a 2 MiB-character anchor file). Anchor scanner regression is R20-1. Anchor read remains text-mode characters (`anchors_for` `:186-187`) with wording clarified under R19-3. |
| R19-2 | Low: trust-boundary docs still suggested combining `--config` and `--no-config` | **Fixed** | `docs/cli-reference.md:151-158` now reads: "Pass explicit `--fail-on`/`--profile`/`--policy` flags, or a `--config` path from a trusted location, or `--no-config` alone to disable auto-discovery (`--config` and `--no-config` cannot be combined)"; it agrees with the conflict statement at `:127-129`. `README.md:80` now says "in CI pass explicit flags, a trusted `--config` path, or `--no-config` alone to disable auto-discovery (`--config` and `--no-config` cannot be combined)". No CLI source or tests changed in cycle 21 (`git diff --stat 280b0a5..7d08224` has no `crates/` files), so the cycle-20 fail-closed conflict behavior and round-19 probes still apply; docs now match the enforced contract. |
| R19-3 | Low: minor documentation/evidence count and wording drift | **Fixed (residual Low R20-2 `docs/testing.md` optional/mandatory prose)** | (a) `TASKS.md:35` (T26) now says `16 scenarios/44 variants/405 runs`; `TASKS.md:41` (T33) and `:58` (T50) now say `417 local links / 22 anchors / 0 broken`, matching the committed checker run (`files=95 local_links=417 anchors=22 broken=0`). (b) The unsourced `17.64 s` build duration is gone from `docs/leaderboard.md:177` and `docs/regression-benchmarks.md:542-544`; repository grep finds no remaining build-duration claim (only changelog/journal notes that it was removed; the old `15 scenarios/41 variants/375 runs` text remains only in historical cycle-13 entries such as `STATUS.md:15` and `docs/NEXUS-LOG.md:25`, not in current suite claims). (c) `docs/security-review-round18.md:241-244` and `CHANGELOG.md:37-39` now state the anchor read bound as 2,097,152 characters (text-mode read bound), matching `scripts/check-docs-links.py:36` (`MAX_ANCHOR_FILE_BYTES = 2 * 1024 * 1024`) and the text-mode `handle.read(MAX_ANCHOR_FILE_BYTES)` at `:186-187`. (d) `docs/index.md:123` links `security-review-round19.md` and resolves. `docs/security-review-round19.md:289-303` post-review remediation claims match probes (hostile timing ~0.000 s, 4 tests, 43 steps, 417/22/0, doc clarifications), except it does not note the anchor-scanner regression R20-1; `docs/testing.md` prose inconsistency is R20-2. |

No Medium, High or Critical code security defect was identified in the reviewed cycle-21
additions. Two Low findings are listed below.

## New findings

| # | Severity | File:line | Issue | Impact / evidence | Fix |
|---|---|---|---|---|---|
| R20-1 | **Low** (anchor scanner regression from the R19-1 regex replacement; fail-closed docs-check quality only) | `scripts/check-docs-links.py:87` (`line.find("<a", i)` case-sensitive), `:96-98` (single `HTML_ATTR_RE.search(tag)` captures only the first `name`/`id` attribute), `:34`; compare prior `280b0a5:scripts/check-docs-links.py:36` (`HTML_ANCHOR_RE` had `re.IGNORECASE` and greedily captured the last attribute) | `extract_html_anchor_ids` replaced `HTML_ANCHOR_RE` but lost case-insensitive tag matching and changed multi-attribute handling: uppercase `<A id="x">` is no longer recognized as an anchor (HTML tag/attribute names are case-insensitive), and `<a id="x" name="y">` now records only `x` whereas the old regex recorded only `y`; links to the unrecognized anchor report a false missing-anchor failure. Probe in a synthetic temp root with committed `7d08224` `check_files`: `[u](t.md#upper)`, `[f](t.md#first)`, `[s](t.md#second)` against `<A id="upper"></A>` and `<a id="first" name="second"></a>` reported `missing anchor #upper` and `missing anchor #second`, while `#first` resolved. No current repository Markdown uses uppercase `<A ...>` or multi-attribute anchor tags (the only real `<a id=...>` tag is the test fixture in `scripts/test_check_docs_links.py:33`; other hits are inline code text), and the committed docs check is 417/22/0 clean, so current docs are unaffected. No runtime, gate-bypass or network impact; the checker still fails closed on missing anchors. | Make `extract_html_anchor_ids` match the `<a` tag name case-insensitively (e.g. compare a lower-cased slice) and collect every `name`/`id` attribute in the tag rather than only the first `search` match; add unit tests for uppercase `<A id=...>` and multi-attribute anchors (and hostile-line tests for the new scanners, see residual risks). |
| R20-2 | **Low** (documentation accuracy after adding an optional test step) | `docs/testing.md:79` (table row labels docs link checker "(optional path)"), `:85-86` (prose says only `scripts/test_summarize_ai_runs.py` and `scripts/test_offline_eval.py` are skipped if not present and "The other files are mandatory (`FAIL` if missing)"); compare `scripts/verify-all.ps1:367` (`Optional = $true`), `scripts/verify-all.sh:225` (optional flag `1`); also pre-existing `docs/testing.md:81` Java row vs optional harness registration | `scripts/test_check_docs_links.py` is registered as optional in both verify-all harnesses: if the file is missing the harness records a SKIP, not a FAIL. The table correctly labels it "(optional path)", but the prose at `:85-86` still lists only two skipped-if-missing tests and says the other files are mandatory (`FAIL` if missing), contradicting the new row and harness registration (the Java row had the same pre-existing prose omission). In this snapshot the test file exists and the step runs/passes, so there is no gate weakening; the defect is documentation/contract accuracy only. | Add `scripts/test_check_docs_links.py` (and the pre-existing `scripts/test_java_reconstruct_prep.py`) to the skipped-if-missing list in `docs/testing.md:85`, or reword the prose to match the table/harness optional flags. |

## Area assessment and verified-good controls

- **`scripts/check-docs-links.py` refactor and hardening (reviewed at `7d08224`):**
  - `check_files(files, root)` (`:235-307`) keeps the round-18/19 safety controls: NUL rejection in
    decoded path and anchor (`:264-266`), backslash UNC/encoded-UNC rejection (`:268-270`),
    resolution errors including `ValueError` converted to broken-link messages (`:271-275`),
    `relative_to(root)` confinement (`:276-280`), guarded `exists()` (`:281-285`), anchors read
    only for existing in-root `.md` files (`:292-301`) with the 2,097,152-character text-mode cap
    (`:36`, `:186-187`), and scheme/`//` skipping (`:259-260`). Labels use `path.resolve()` with
    fallback (`:247-250`), and missing-anchor target labels are confined (`:295-298`).
  - Code-fence and inline-code stripping are retained (`strip_code` `:210-220`,
    `strip_inline_code` `:134-162`), so links inside inline/fenced code are ignored.
  - `scripts/test_check_docs_links.py` has 4 tests (`:27`, `:63`, `:93`, `:105`) covering valid
    links/anchors/duplicate `-1`/explicit HTML id/self/image/external/mail/inline-code/fence
    skipping, missing target/anchor/escape/UNC/NUL targets (6 broken messages), slugify
    link/image/inline-code normalization plus hostile `strip_inline_code` line and 4096-char slug
    cap, and external-anchor no-read (`../../outside.md#missing` reports escape only). All 4 pass
    (`Ran 4 tests in 0.012s`, OK).
  - Hostile-line behavior: the three replaced regex paths are now linear in direct probes (see
    R19-1 row); old-vs-new behavior comparison found only intentional/bounded differences:
    empty Markdown/HTML targets `[]()` / `href=""` are returned as empty and skipped by
    `check_files` (same net result), HTML href quoting is stricter (matching quote required; new
    correctly handles embedded opposite quotes, ignores mismatched-quote invalid HTML), and the
    anchor changes in R20-1. Slugify old/new comparison had 0 differences on samples and fuzz.
  - Integration: `scripts/verify-all.ps1:367` and `scripts/verify-all.sh:225` add the test step;
    static step count is 43 (42 pass + 1 opt-in e2e skip documented in `CHANGELOG.md:24`,
    `STATUS.md:48`, `TASKS.md:63`, `docs/NEXUS-LOG.md:33`, `docs/nexus-build-log.md:318-319`,
    `docs/security-review-round19.md:296`). Full verify-all was not re-run per instruction; the
    cycle-21 journal records a full PASS at 43/42/1. The checker is still not invoked by
    `.github/workflows/ci.yml` (pre-existing residual; grep found no workflow references).
  - Repository check: `python scripts/check-docs-links.py` -> `docs link check: files=95
    local_links=417 anchors=22 broken=0`, exit 0. After adding this document (no local Markdown
    links) the check remains `files=96 local_links=417 anchors=22 broken=0`, exit 0.
- **Trust-boundary docs and CLI contract:** `docs/cli-reference.md:127-129` and `:151-158` plus
  `README.md:80` now state consistently that `--no-config` alone disables auto-discovery and
  cannot be combined with `--config`; `docs/cli-reference.md` example lines `:160-162` remain
  consistent. Cycle 21 changed no files under `crates/`; the cycle-20 code/tests and round-19
  probes remain the behavior baseline. No CLI binary probe was repeated this round (no cargo and
  no shared-target rebuild; existing binary not needed to confirm unchanged source).
- **Docs/evidence consistency at `7d08224`:**
  - `docs/evidence/sessions.json` has 122 entries, token sums 30,754,903 input / 8,036,293 output,
    models `['nexus-fireworks/auto']` only; `docs/evidence/SESSIONS.md` header is
    `Generated 2026-12-16 21:19 UTC`, 122 session rows, every model cell `nexus-fireworks/*`;
    `docs/SUBMISSION.md`, `docs/SUBMISSION-CHECKLIST.md` and `docs/leaderboard.md:255` mirror
    122 sessions / 30,754,903 in / 8,036,293 out / 21:19 UTC; no stale 121-session / 21:13 UTC /
    30,459,051 / 7,952,695 values remain in current claims (remaining occurrences are historical
    cycle-20 journal/NEXUS-LOG entries and the round-19 snapshot section).
  - `docs/evidence/COMMITS.md:3` states `86 of 91` with 86 unique rows, matching generation
    snapshot `537f05f` (91 commits, 86 with `Coding-Agent:` trailer); merged `7d08224` has 93
    commits / 88 trailer commits (the two post-evidence commits carry the trailer). This is the
    expected generation-time snapshot lag; submission docs point to `COMMITS.md` rather than
    hardcoding counts.
  - `TASKS.md` T26/T33/T50/T55/T56, `docs/security-review-round18.md:237-251`,
    `CHANGELOG.md:19-41`, `docs/index.md:123`, `docs/regression-benchmarks.md:542-544`,
    `docs/leaderboard.md:177,255` and the round-19 post-review remediation section agree with
    committed data and probes except R20-1/R20-2 above.
  - Hygiene probe over all 24 files changed in `280b0a5..7d08224` at committed `7d08224`: 0
    drive-user paths, 0 Unix user-home paths, 0 private-key / API-key patterns, 0 personal
    username matches; one `mailto:` test target using the reserved `.invalid` placeholder domain
    in `scripts/test_check_docs_links.py:46` (not a real address; `secret_scan.py` passes).
  - `python tools/secret_scan.py --all` -> `secret scan ok (--all)`, exit 0;
    `python scripts/validate-schemas.py` -> `schema validation: checked=112 failed=0`, exit 0.

## Residual risks

- **R20-1 residual:** uppercase `<A ...>` anchors and secondary `name`/`id` attributes on the same
  `<a>` tag are not recognized by `extract_html_anchor_ids`; no current repository docs are
  affected. **R20-2 residual:** `docs/testing.md:85-86` prose still describes optional tests as
  mandatory (new docs-link test plus pre-existing Java test).
- **Bounded quadratic in `strip_markdown_links`:** if reused later without the 4096-char `slugify`
  cap, unclosed `[` input is quadratic (100k `[` = 0.138 s); current call path is capped at 4096
  characters (`scripts/check-docs-links.py:166`) at ~1.5 ms per heading.
- **Docs-link checker residuals:** anchor read is a 2,097,152-character text-mode bound rather
  than byte-exact; `anchors_for` `is_file()`/`open()` (`:185-187`) and `check_files`
  `path.is_file()`/`read_text()`/`resolved.is_file()` (`:244`, `:251`, `:292`) are still
  unguarded OSError on unreadable in-root files; silent anchor truncation beyond the read cap
  remains; raw control characters in echoed targets remain; `--verbose` duplicate output;
  reference-style links/definitions and unquoted HTML attributes are unchecked; GitHub slug
  approximation for nested links/emoji/HTML; the checker remains mandatory in verify-all but not
  invoked by `.github/workflows/ci.yml`.
- **Hostile-line test coverage gap:** `scripts/test_check_docs_links.py:100-103` exercises only
  `strip_inline_code` and the `slugify` cap on hostile input, not the new
  `extract_markdown_targets`/`extract_html_href_targets`/`extract_html_anchor_ids` scanners, and
  no test covers uppercase/multi-attribute anchors (R20-1 was not caught). Add direct hostile-line
  and anchor-variant tests.
- **Evidence snapshot lag:** `docs/evidence/COMMITS.md` is a generation-time snapshot (`86 of 91`
  at `537f05f`) while `7d08224` has 93 commits / 88 trailers; sessions evidence has 122 sessions
  and predates this review session. Expected by construction; refresh `docs/evidence/` once after
  final docs/merge commits before submission. `docs/index.md` links round 19; a round-20 index
  link was not added because this review was restricted to writing this document.
- **Pre-existing residuals from earlier rounds:** R15-1/R15-2 config symlink-follow and trusted
  auto-discovered config (mitigated by `--no-config` opt-out); R15-3 `SafeExceptionMessage`
  quote/newline redaction boundary; R15-4 non-atomic Unity e2e evidence publish and single-scan
  zero-severity gaps; .NET verifier/offline evaluator check-then-open/TOCTOU and path handling;
  earlier review-round residuals (Unix archive permissions, descendant process cleanup, external
  adapter probes, legacy encryption memory cap, server isolation limiter eviction, Node/Python
  TOCTOU, paid-LLM approval provenance, CI mutable tags). `scripts/verify-all.sh` CRLF checkout
  caveat on this Windows worktree (`core.autocrlf=true`, LF-only blob) remains pre-existing.
- **Release-state verification limitation:** live GitHub release/workflow/asset-hash claims were
  not independently verified live (local-only, no web tools); cargo checks, full `verify-all`,
  Unity/MSVC e2e scripts and CLI binary probes were not re-run per instruction (cycle-21 changed
  no Rust/CLI source; round-19 probes remain the baseline).

## Checks and test results

Environment: Windows host, Python 3.12.10. Temp probes were directed to temporary directories
under the approved temp location and removed after review (no leftovers). No cargo commands were
run, no temp repository copy was made, no full `verify-all` was run, no web tools/paid calls were
used, and no commit/push occurred.

- `python scripts/test_check_docs_links.py` — `Ran 4 tests in 0.012s`, `OK`, exit 0.
- `python scripts/check-docs-links.py` — `docs link check: files=95 local_links=417 anchors=22
  broken=0`, exit 0 before this document; `files=96 local_links=417 anchors=22 broken=0`, exit 0
  after adding this document.
- In-memory probes of committed `7d08224:scripts/check-docs-links.py` vs
  `280b0a5:scripts/check-docs-links.py` (temp dirs removed):
  - hostile timings at `7d08224`: `<a ` x8000 = 0.000006 s; `<a ` x8000 + `>` = 0.000369 s;
    `<a` x100000 = 0.0138 s; `[` x200000 = 0.000014 s; `[a]` x50000 = 0.0109 s; `[a](b)` x20000 =
    0.0074 s; `href=x` x50000 = 0.0074 s; `href="a"` x20000 = 0.0101 s; `slugify("[" x4096)` =
    0.00154 s; `slugify("[" x100000)` = 0.00151 s; `slugify("a" x100000)` = 0.000813 s;
    `strip_markdown_links("[" x1000/2000/4000/8000/100000)` =
    0.000202/0.000442/0.000999/0.002406/0.138 s; `HEADING_RE` `# ` + 100k `a` = 0.0033 s;
    `HTML_ATTR_RE` `id` + 100k spaces = 0.0019 s;
  - prior `280b0a5` timings: `HTML_ANCHOR_RE` `<a ` x8000 = 1.914 s; `LINK_RE` `[` x200000 =
    16.03 s;
  - old/new `slugify` sample and fuzz comparison: 0 differences; old/new link/HTML extraction
    differences limited to empty targets, stricter href quote matching, and R20-1 anchors;
  - synthetic `check_files` probe: `<A id="upper"></A>` / `<a id="first" name="second"></a>`
    reported `missing anchor #upper` and `missing anchor #second`, resolved `#first`.
- Evidence/consistency probes at `7d08224`: sessions 122 entries, 30,754,903 in / 8,036,293 out,
  models `['nexus-fireworks/auto']`; SESSIONS.md 122 rows, header 21:19 UTC, all rows
  `nexus-fireworks/*`; COMMITS.md `86 of 91` with 86 unique rows; `537f05f` = 91 commits /
  86 trailers, `7d08224` = 93 commits / 88 trailers; `git diff --stat 280b0a5..7d08224` = 24 files
  with no `crates/` changes; changed-file hygiene probe = 0 personal paths/usernames/keys and one
  reserved `.invalid` placeholder mailto target.
- `python tools/secret_scan.py --all` — `secret scan ok (--all)`, exit 0.
- `python scripts/validate-schemas.py` — `schema validation: checked=112 failed=0`, exit 0.
- Not run: `cargo fmt/clippy/test/build` (instruction: no cargo against shared target); full
  `scripts/verify-all.ps1` / `scripts/verify-all.sh` (instruction; static step count and component
  probes run); full Unity/MSVC e2e scripts; CLI binary probes (cycle-21 changed no CLI source);
  Docker/GitHub Actions/live GitHub release verification (no web tools).

## Overall verdict

The merged `7d08224` snapshot contains **no High, Medium or Critical code security defect** in
the reviewed cycle-21 additions. R19-1 is fixed: the quadratic `LINK_RE`, `HTML_LINK_RE`,
`HTML_ANCHOR_RE` and `slugify` regexes were replaced with linear scanners (measured `<a ` x8000
dropped from 1.914 s to 0.000006 s, `[` x200000 from 16.03 s to 0.000014 s), slugify behavior is
preserved (samples + fuzz 0 differences), 4 unit tests pass, and the test step is wired into both
verify-all harnesses (43 steps: 42 pass, 1 opt-in e2e skip). R19-2 is fixed: `docs/cli-reference.md`
and `README.md` now state that `--no-config` alone disables auto-discovery and cannot be combined
with `--config`. R19-3 is fixed: TASKS T33/T50 counts (417/22/0) and T26 refs (16/44/405) match
evidence, the unsourced `17.64 s` duration is removed, the round-18 anchor bound is clarified as
2,097,152 characters text-mode, and `docs/index.md` links round 19; `docs/security-review-round19.md`
post-review claims are accurate against probes. Two new Low findings are reported: R20-1 (anchor
scanner is case-sensitive for `<a>` and captures only the first `name`/`id` attribute, a
fail-closed docs-check quality regression with no current repository impact) and R20-2
(`docs/testing.md:85-86` still describes optional tests as mandatory after adding the optional
docs-link-checker test). Residual risks and verified-good controls are listed above. No commit,
push, merge or source edit was performed by this reviewer; the only file written is this document.

## Post-review remediation (cycle 22 development branch)

- **R20-1 fixed:** `scripts/check-docs-links.py` `extract_html_anchor_ids` now matches
  `<a` case-insensitively (`line.lower()` scan) and records every `name`/`id` attribute in
  the tag via `HTML_ATTR_RE.finditer`; `strip_markdown_links` also exits early when no `]`
  remains, removing the unclosed-`[` quadratic residual. `scripts/test_check_docs_links.py`
  adds uppercase/multi-attribute anchor cases and direct hostile-line scanner coverage
  (5 tests pass; docs check `files=96 local_links=417 anchors=22 broken=0` before adding
  this index link).
- **R20-2 fixed:** `docs/testing.md` now lists `scripts/test_check_docs_links.py` and
  `scripts/test_java_reconstruct_prep.py` among the skipped-if-missing optional tests,
  matching both verify-all harnesses. `docs/index.md` links this round-20 review.
- **Residual CI note (cycle 23):** `.github/workflows/ci.yml` now runs
  `scripts/check-docs-links.py` and `scripts/test_check_docs_links.py` in the
  `schemas-and-secrets` job (and a baseline smoke test in `rust`), closing the earlier residual
  that the checker was only wired into the local verify-all harnesses.
