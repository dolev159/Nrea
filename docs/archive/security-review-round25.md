# Security review round 25 - cycle-26 additions and round-24 remediation verification

Date: 2026-12-16 (UTC)
Reviewer: independent read-only subagent review of merged snapshot `03916f4` (merge
`merge: protection R&D cycle 26 (precise baseline counts, CI AI smoke, security round 24 fixes)`,
branch `feat/protection-cycle27`); no commit/push/merge performed
State reviewed: commit `03916f4` (tree includes cycle-26 precise baseline capability counts, CI
AI baseline smoke test, R24-1 docs remediation, docs/index/testing/CLI-reference updates, and
refreshed evidence)
Status: review only; no source/test/evidence/doc edits other than this document. The only file
written by the reviewer is this document.

Working-tree note: when this review started, `HEAD` was `03916f4` and the working tree was clean.
Another session later modified tracked files for cycle 27 while this review was in progress
(observed at the time of writing: `CHANGELOG.md`, `STATUS.md`, `TASKS.md`, `docs/FAQ.md`,
`docs/nexus-build-log.md`, `docs/release-candidate.md`, `scripts/check-docs-links.py`,
`scripts/test_check_docs_links.py`). Those cycle-27 working-tree changes are not reviewed here.
All findings, line numbers and code/doc quotes below were verified against committed `03916f4`
blobs via `git show` and in-memory Python reads; no repository snapshot was copied. Read-only
probes used temporary directories under the approved temp location and the existing release
binary `target/release/nrea.exe` (version `0.8.0`, which exhibited the cycle-26 precise-baseline
behavior); all temp probes were removed after use. No cargo commands, no full `verify-all`, no web
tools and no paid calls were used.

## Scope

1. `crates/nrea-cli/src/baseline.rs`: precise post-baseline embedded counts for
   `native-binary-metadata` and `external-gitleaks` capability details, fallback appended global
   note for other finding-count capabilities, and unit tests including precise replacements.
2. `.github/workflows/ci.yml`: incremental baseline smoke test now also runs
   `nrea ai scan --baseline` with `benchmarks/tasks/generic-release.json` on
   `fixtures/generic-release`, asserting 0 findings, 8 exposed logic markers, and the marker-aware
   recommendation; `docs/testing.md` CI mapping and test-layout list updated.
3. Cycle-26 remediation of round-24 finding R24-1: review-round counts, untagged cycle range, and
   scan-vs-AI baseline wiring accuracy in `docs/roadmap.md`, `CHANGELOG.md`,
   `docs/nexus-build-log.md`; `docs/index.md` round-24 link; `docs/testing.md` latest round;
   `docs/security-review-round24.md` remediation appendix; `docs/cli-reference.md` wording.
4. Evidence/submission count refresh in the cycle-26 merge diff (20 changed files total).

## Round 24 remediation verification (R24-1)

| # | Round 24 finding | Status at `03916f4` | Evidence / notes |
|---|---|---|---|
| R24-1 | Low: review-round count, untagged cycle range, and AI-baseline wiring wording drift in cycle-25 roadmap/changelog/build-log docs | **Fixed** | (a) `docs/roadmap.md:63` says "Twenty-four internal security review rounds"; snapshot contains `docs/security-review.md` plus `docs/security-review-round2.md` through `docs/security-review-round24.md` (24 rounds total). `CHANGELOG.md:23` and `docs/nexus-build-log.md:327` cycle-25 entries now say twenty-three review rounds (accurate historical state at cycle 25); cycle-26 entries at `CHANGELOG.md:9-18` and `docs/nexus-build-log.md:314-323` describe the new cycle accurately. (b) `docs/roadmap.md:72` now says "post-release development cycles 13 onward are untagged", covering cycle 26 and later untagged cycles; `docs/release-candidate.md:44-45` lists cycle 26 as untagged. (c) `docs/roadmap.md:12-17` now separates `nrea scan --baseline` (wired through GitHub Action, pre-commit scripts, CI smoke test) from `nrea ai scan --baseline` (CLI support covered by the cycle-26 CI smoke test); the new CI line `.github/workflows/ci.yml:40-41` matches that statement. `docs/testing.md:275` CI mapping matches the workflow; `docs/testing.md:297` names `docs/security-review-round24.md` as latest; `docs/index.md:128` links round 24; `docs/security-review-round24.md:237-244` remediation appendix matches the committed docs. `docs/cli-reference.md:180-185` updated to distinguish precise `exposure-scan`/`native-binary-metadata`/`external-gitleaks` updates from the appended note fallback. |

No residual R24-1 discrepancy was found in the committed snapshot. Expected follow-up after this
review is noted under residual risks (the reviewer was instructed to write only this document).

## New findings

| # | Severity | File:line | Issue | Impact / evidence | Fix |
|---|---|---|---|---|---|
| R25-1 | **Low** (capability metadata accuracy only; no runtime/security/gate impact) | `crates/nrea-cli/src/baseline.rs:39-48`, `crates/nrea-cli/src/baseline.rs:73-103`; `crates/nrea-scan/src/scan.rs:535`, `:686`, `:709-717`, `:789`, `:794`; `crates/nrea-scan/src/external.rs:287-315` | Cycle-26 precise replacement assumes the capability detail's embedded count equals the current report finding count. With policy `scan.ignore_globs` suppressing native or gitleaks findings, the embedded capability count is computed before ignore-glob filtering (`scan.rs:535,686` native counter; `external.rs:287-315` gitleaks count), while `baseline.rs` counts findings after filtering (`scan.rs:709-717` retain). When the strings differ, the exact-match replacement at `baseline.rs:73-101` does not match, `updated` stays false, and the fallback at `baseline.rs:103-107` appends a global note while leaving the stale pre-ignore embedded count in place. | Probe on committed `fixtures/native-audit-demo/release/baseline` with a temporary policy whose `scan.ignore_globs` was `["linux/native-audit-debug.elf"]`: baseline scan exit 1, 4 findings of which 3 native (2 findings suppressed by ignore globs per completeness note); `native-binary-metadata` detail said "Inspected 4 native binary/binaries (1 PE, 3 ELF; 0 could not be inspected) with 5 native metadata finding(s)..."; after `--baseline`, current report had 0 findings but capability detail still said "with 5 native metadata finding(s)" plus "Baseline suppressed 4 finding(s); 0 total findings remain." Expected per cycle-26 docs: embedded count updated to 0 native metadata finding(s) (3 suppressed by baseline). Normal path without ignore globs works precisely (probe: 5 native findings replaced with "with 0 native metadata finding(s) (5 suppressed by baseline)"). Gitleaks has the same structural risk when ignore globs remove gitleaks findings (source-derived; gitleaks not installed, no live probe): `external.rs` detail uses pre-ignore `findings.len()`, `baseline.rs:44-48,83-101` counts post-ignore findings, so fallback leaves the pre-ignore count. `CHANGELOG.md:10-12`, `docs/nexus-build-log.md:315-317` and `docs/cli-reference.md:180-184` state the embedded counts are replaced without noting this exception. Summary, exit gate and findings remain correct; only informational capability text is stale/misleading. | Compute the native/gitleaks capability detail counts from findings after `scan.ignore_globs` in `scan.rs`/`external.rs` (or annotate ignored counts there), so `pre_native`/`pre_gitleaks` and the embedded detail count agree; alternatively make the baseline update match/update the embedded count robustly. Add a unit/integration test combining `ignore_globs` with `--baseline` for native (and gitleaks where available). |

No Medium, High or Critical code security defect was identified in the reviewed cycle-26
additions. No other new Low finding was identified.

## Area assessment and verified-good controls

- **Precise baseline capability updates (`crates/nrea-cli/src/baseline.rs:37-108`):**
  - `pre_total`/`post_total` are measured before/after one-for-one stable-id filtering
    (`filter_findings`, `:15-32`), and `report.summary` is recomputed from remaining findings
    (`:61`). `suppressed == 0` leaves capability details untouched (`:62`).
  - `pre_native`/`post_native` filter `rule_id.starts_with("NREA-NATIVE-")`, matching the native
    rules emitted by `crates/nrea-scan/src/native.rs` (`NREA-NATIVE-001`..`007`). `pre_gitleaks`/
    `post_gitleaks` filter `rule_id == "NREA-EXT-GITLEAKS" || origin == "external:gitleaks"`,
    matching `crates/nrea-scan/src/external.rs:30-31,466-472`.
  - Replacement strings match the actual detail formats: native
    `with {n} native metadata finding(s)` (`scan.rs:789,794`); gitleaks exit-code-1
    `{n} finding(s) reported` (`external.rs:314`) and exit-code-0-with-findings
    `report contained {n} finding(s)` (`external.rs:294`). Replacements use `replacen(..., 1)`
    with numeric counts only; guarded `pre > post` differences prevent underflow; no baseline
    text is interpolated into capability details. The `exposure-scan` exact replacement
    (`:65-72`) and appended fallback (`:103-107`) remain bounded and count-only.
  - Unit test `precise_native_and_gitleaks_capability_counts_are_updated`
    (`baseline.rs:225-265`) asserts exact post-baseline strings for both native and gitleaks
    capability details, including the suppressed count, and keeps a remaining source finding;
    existing tests cover id-only suppression/summary recompute/fallback note
    (`:161-223`), duplicate baseline entries (`:267-279`) and empty baseline (`:281-288`).
- **CI AI baseline smoke test (`.github/workflows/ci.yml:31-41`):**
  - Workflow keeps least-privilege `permissions: contents: read` (`:5-6`), SHA-pinned
    `actions/checkout`/`dtolnay/rust-toolchain` (`:11,14`), `persist-credentials: false` (`:13`),
    and no untrusted `${{ }}` interpolation in the new shell/Python lines.
  - Added line 40 runs `nrea ai scan fixtures/generic-release --baseline /tmp/baseline.json
    --tasks benchmarks/tasks/generic-release.json --json /tmp/ai-current.json`; line 41 asserts
    `summary.findings_total == 0`, `summary.logic_markers_exposed == 8`, and a recommendation
    containing `logic marker(s) remain exposed`. The recommendation wording matches
    `nrea_benchmark::ai_scan_recommendations` (`crates/nrea-benchmark/src/ai.rs:380-388`).
  - Release-binary probe on `fixtures/generic-release`: baseline scan exit 1; `scan --baseline`
    exit 0 with `summary.total == 0` and completeness note `Suppressed 7 finding(s) matching
    baseline report 'baseline.json' (matched by finding id).`; `ai scan --baseline --tasks`
    exit 0 with `findings_total=0`, `logic_markers_exposed=8`, `logic_markers_total=8`,
    recommendation `No policy finding matched, but 8/8 logic marker(s) remain exposed in the
    artifact; review runtime logic and move authoritative decisions server-side.`, and
    limitations note recording 7 suppressed findings. `benchmarks/tasks/generic-release.json`
    contains 8 tasks, matching the asserted 8 exposed markers.
- **Docs and test layout at `03916f4`:**
  - `docs/testing.md:235` test-layout list names 17 files; `git ls-tree` of
    `crates/nrea-cli/tests/` contains exactly those 17 files (`assets.rs`, `baseline.rs`,
    `completions.rs`, `config.rs`, `fuzz_like.rs`, `godot_audit.rs`, `harden.rs`,
    `harden_security.rs`, `integration.rs`, `jar_security.rs`, `java_audit.rs`,
    `native_audit.rs`, `plan.rs`, `presets.rs`, `provenance.rs`, `report_llm.rs`,
    `security_extra.rs`).
  - `docs/testing.md:275` CI mapping describes both `scan --baseline` and `ai scan --baseline`
    smoke behavior and the marker recommendation check, matching `.github/workflows/ci.yml:31-41`;
    `:297` names round 24 as latest at snapshot; `docs/index.md:128` links
    `docs/security-review-round24.md`.
  - `docs/security-review-round24.md` appendix (`:237-244`) matches the committed roadmap,
    changelog, build-log, testing and index state. `docs/cli-reference.md:180-185` matches the
    implemented precise/fallback behavior except the R25-1 ignore-globs exception.
- **Evidence and hygiene at `03916f4`:**
  - `docs/evidence/sessions.json` has 127 rows; token sums are 31,898,341 input / 8,411,093 output
    and all models are `nexus-fireworks/auto`, matching `docs/evidence/SESSIONS.md:5-7`,
    `docs/SUBMISSION.md`, `docs/SUBMISSION-CHECKLIST.md` and `docs/leaderboard.md` (generated
    21:55 UTC).
  - `docs/evidence/COMMITS.md:3` reports 101 of 106 commits with the trailer, consistent with
    commit `918abba` (106 commits, 101 trailers) where evidence was generated; merge `03916f4`
    has 108 commits / 103 trailers, so evidence commit-count lag is the expected post-evidence
    commit/merge lag (session counts and file lists refreshed as expected).
  - Changed-file hygiene over the 20 files in `03916f4^1..03916f4`: 0 email, user-home path or
    private/API-key pattern matches; `git diff --check` clean.

## Residual risks

- **R25-1 ignore-globs capability-count mismatch:** pre-existing capability detail counts for
  native/gitleaks are computed before `scan.ignore_globs`; cycle-26 precise baseline replacement
  can leave the pre-ignore embedded count in place when ignore globs removed findings. Informational
  only; no gate effect. Gitleaks branch not live-probed (tool not installed).
- **Cycle-26 test coverage gaps:** the new unit test covers only the gitleaks exit-code-1
  `finding(s) reported` branch, not the exit-code-0 `report contained {n} finding(s)` branch, the
  fallback append path, partial suppression of duplicate ids, or the ignore-globs case. CI asserts
  `logic_markers_exposed == 8` but not `logic_markers_total == 8`; a future tasks-file change with
  9 total/8 exposed would still pass despite the "8/8" docs wording.
- **Docs follow-up after this review:** at `03916f4` `docs/roadmap.md:63` says 24 rounds,
  `docs/testing.md:297` names round 24 latest, and `docs/index.md:128` is the last round link;
  this round-25 document is not yet linked or counted. Update the roadmap count to 25, name round
  25 as latest in `docs/testing.md`, link it from `docs/index.md`, and add a round-25 remediation
  appendix in the next cycle; the reviewer was instructed to write only this document.
- **Working-tree cycle-27 changes not reviewed:** `docs/FAQ.md`, `scripts/check-docs-links.py`,
  `scripts/test_check_docs_links.py`, and later working-tree doc edits by the other session
  (including non-regular listed-file handling mentioned in the brief) are outside this snapshot
  review. Working-tree link-check output (`files=100 local_links=424 anchors=23 broken=0`) reflects
  those uncommitted changes, not `03916f4`; snapshot doc links were verified via committed blobs
  and the new round-24 link resolves.
- **Pre-existing residuals from earlier rounds:** R15-1/R15-2 config symlink-follow and trusted
  auto-discovered config (mitigated by `--no-config`); R15-3 `SafeExceptionMessage`
  quote/newline redaction boundary; R15-4 non-atomic Unity e2e evidence publish and single-scan
  zero-severity gaps; .NET verifier/offline evaluator check-then-open/TOCTOU and path handling;
  baseline id-only matching/trusted-baseline semantics (documented in `docs/cli-reference.md`);
  AI logic markers advisory and task-derived, HTML `--html` second `scan_directory` TOCTOU
  (`crates/nrea-cli/src/main.rs:1735,1762`); docs-link checker pre-existing approximations and
  non-regular path handling (being addressed in cycle 27 working tree, not verified here);
  Unix archive permissions, descendant process cleanup, external adapter probes, legacy
  encryption memory cap, server isolation limiter eviction, Node/Python TOCTOU, paid-LLM approval
  provenance, and tag-pinned composite action upload actions.
- **Verification limitations:** cargo fmt/clippy/test/build, full `verify-all`, Unity/MSVC e2e,
  Docker/GitHub Actions/live GitHub release verification and the paid LLM harness were not run per
  instruction. The existing release binary was not rebuilt by this reviewer; source behavior was
  verified by committed-blob reads and release-binary probes.

## Checks and test results

Environment: Windows host, Python 3.12.10, existing release binary `target/release/nrea.exe`
version `0.8.0`. Temp probes were directed to temporary directories under the approved temp
location and removed after review (no leftovers). No cargo commands were run, no temp repository
copy was made, no full `verify-all` was run, no web tools/paid calls were used, and no commit/push
occurred.

- Committed-blob inspection (`git show`/`git grep`/in-memory Python) of `03916f4`:
  `baseline.rs`, `scan.rs`, `external.rs`, `main.rs`, `ai.rs`, `.github/workflows/ci.yml`,
  `docs/testing.md`, `docs/roadmap.md`, `docs/index.md`, `CHANGELOG.md`,
  `docs/nexus-build-log.md`, `docs/cli-reference.md`, `docs/security-review-round24.md`,
  `docs/evidence/*`, and `crates/nrea-cli/tests/` tree.
- Release-binary probe on `fixtures/generic-release` with `benchmarks/tasks/generic-release.json`
  (temp dir removed): baseline scan exit 1; `scan --baseline` exit 0, `summary.total=0`, note
  `Suppressed 7 finding(s)...`, `exposure-scan` detail `Scanned 11 files (2605 bytes) with 0
  findings (7 suppressed by baseline).`; `ai scan --baseline --tasks` exit 0, `findings_total=0`,
  `logic_markers_exposed=8`, `logic_markers_total=8`, marker-aware recommendation present,
  limitations note records 7 suppressed findings.
- Release-binary probe on `fixtures/native-audit-demo/release/baseline` (temp dir removed):
  baseline exit 1, 6 findings (5 native + 1 integrity); `--baseline` exit 0, 0 findings,
  `native-binary-metadata` detail precisely updated to `... with 0 native metadata finding(s)
  (5 suppressed by baseline) ...`; `exposure-scan` `... 0 findings (6 suppressed by baseline).`
- Release-binary probe on `fixtures/native-audit-demo/release/baseline` with temporary policy
  `scan.ignore_globs=["linux/native-audit-debug.elf"]` (temp dir removed): baseline exit 1,
  4 findings (3 native), 2 ignore-glob suppressed, capability detail still `with 5 native metadata
  finding(s)`; `--baseline` exit 0, 0 findings, capability detail still `with 5 native metadata
  finding(s)` plus appended `Baseline suppressed 4 finding(s); 0 total findings remain.` (R25-1
  evidence).
- Working-tree read-only checks while cycle-27 edits were present:
  `python scripts/check-docs-links.py` -> `docs link check: files=100 local_links=424 anchors=23
  broken=0`, exit 0 (not snapshot-exact; see working-tree note);
  `python tools/secret_scan.py --all` -> `secret scan ok (--all)`, exit 0;
  `python scripts/validate-schemas.py` -> `schema validation: checked=112 failed=0`, exit 0.
- Evidence/hygiene checks: `sessions.json` 127 entries, sums 31,898,341 in / 8,411,093 out,
  models `['nexus-fireworks/auto']`; `SESSIONS.md` header matches; changed-file hygiene over 20
  files in `03916f4^1..03916f4` = 0 personal paths/emails/keys; `git diff --check` exit 0.
- Not run: `cargo fmt/clippy/test/build` (instruction: no cargo against shared target); full
  `scripts/verify-all.ps1` / `scripts/verify-all.sh`; full Unity/MSVC e2e scripts;
  Docker/GitHub Actions/live GitHub release verification (no web tools); cycle-27 working-tree
  changes.

## Overall verdict

The merged `03916f4` snapshot contains **no High, Medium or Critical code security defect** in the
reviewed cycle-26 additions. R24-1 is fixed in the committed docs (roadmap/changelog/build-log
counts, untagged cycle range, scan-vs-AI wiring wording, docs index round-24 link, testing latest
round, round-24 remediation appendix, CLI-reference wording), and the cycle-26 precise baseline
replacement and CI AI baseline smoke test work as described in the normal path (unit test plus
release-binary probes verified). One new Low capability-metadata accuracy finding (R25-1) was
identified: with policy `scan.ignore_globs` suppressing native/gitleaks findings, precise
baseline replacement falls back to an appended global note and leaves the pre-ignore embedded
capability count stale; summary, findings and exit gate are unaffected. Docs follow-up for round
25 (roadmap count, testing latest, index link) remains for the next cycle, and cycle-27
working-tree edits were not reviewed. No commit, push, merge or source edit was performed by this
reviewer; the only file written is this document.

## Post-review remediation (cycle 27 development branch)

- **R25-1 fixed:** `crates/nrea-cli/src/baseline.rs` now replaces the embedded capability count by
  parsing the integer before ` native metadata finding(s)`, ` finding(s) reported`, or
  ` finding(s).` and rewriting it to the post-baseline count (with baseline-suppression note when
  baseline removed some), so pre-ignore-glob counts are corrected rather than left stale. Unit
  test `embedded_counts_replace_robustly_when_ignore_globs_prefiltered` covers pre-filtered
  native/gitleaks counts; docs/cli-reference remains accurate.
- **Cycle 27 extra hardening:** `scripts/check-docs-links.py` reports `not a regular file` for
  non-regular listed paths (7 tests); `docs/FAQ.md` adds baseline adoption guidance; docs index
  links this round.
