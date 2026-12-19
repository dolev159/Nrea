# Core lane journal

## 2026-12-16 19:35 UTC — cycle 11 (branch feat/protection-cycle11)
- Baseline: main `a5d4ed8` (v0.7.0 verified live; release workflow 49883501720).
- Plan: integrate 6 parallel workstreams: (1) security review round 10 of v0.7.0 (read-only doc),
  (2) Web Shield SRI/CSP/crossorigin/bundle-size advisories + tests, (3) planner Tauri/IL2CPP
  mappings + platform detection + tests/schema, (4) regression benchmark scenarios for Tauri v2 and
  Unity IL2CPP, (5) Android DEX Kotlin metadata advisory + tests/docs, (6) local research doc.
- Notes: headless run must not use web search/fetch tools; regression partial run must not delete
  tracked raw evidence; verify full suite after integration; no release bump for this batch.
- Progress: Web Shield done (18 adapter tests, `NREA-WEB-017..020`, e2e raw refreshed);
  Android DEX Kotlin marker done (16 DEX + 20 APK + 8 fixture = 44 tests, 19 fixture findings,
  `NREA-DEX-005`, e2e raw refreshed, e2e summary low-count fixed); planner Tauri/IL2CPP done
  (Platform::Tauri, 21 unit + 9 CLI tests, schema `tauri`); the Firecrawl research draft was moved
  out of the repo to the approved temp folder because this headless run forbids web tools.
- Regression: partial run deleted tracked raw evidence and unity-il2cpp self-test failed in temp
  copy; follow-up sent to restore/regenerate full suite with non-destructive partial runs.
- Security review round 10 done: no High/Medium/Critical code defect; R10-1..R10-6 Low findings.
  R10-3 fixed in planner (Tauri/IL2CPP mappings, secret category, clippy explicit-auto-deref);
  R10-1/R10-5 fixed (IL2CPP `--max-strings` 100,000 cap, fixture LF `.gitattributes`, 21 adapter +
  5 fixture tests pass); R10-4 fixed (Tauri `--max-configs` 64, `--max-total-config-bytes` 1 MiB
  fail-closed, 17 adapter + 6 fixture tests pass); R10-6 stale counts corrected. R10-2 (.NET verifier
  bounds/symlink) still in progress.
- Regression follow-up done: full suite 13 scenarios / 36 variants / 325 functional runs passed
  (35 measured variants + 1 python/protected NOT MEASURED); partial `-Scenario` runs non-destructive;
  raw evidence restored/regenerated; `docs/regression-benchmarks.md` updated.
- Web/Android/Tauri/IL2CPP e2e raw evidence refreshed; cargo test workspace + clippy + schema 111/0 pass.
- .NET verifier R10-2 fixed (bounds/symlink/reparse; self-test 19 pass/1 skip; demo 6 pass); SDK
  verifier matrix PASS at 19:35:37Z; docs updated. Security review round 10 remediation appendix
  written. Full `verify-all.ps1` PASS (40 steps: 39 pass, 1 opt-in e2e skip); schema 111/0;
  secret scan clean.
- Cycle 11 committed at `27a0d6f`; evidence refreshed at 19:38 UTC (99 sessions, 21,823,667 in /
  6,539,011 out, 53/58 tagged commits); NEXUS-LOG/build-log updated.
- Next: commit evidence docs, merge to main and push; verify CI green; then continue backlog
  (T29 AI Shield tool-assisted mode, T30 CLI polish, T31 Docker/hook/SARIF, etc.).

## 2026-12-16 19:40 UTC — cycle 12 (branch feat/protection-cycle12)
- Baseline: main `2ca6099` (cycle 11 merge; CI/secret-scan/dogfood in progress; no version bump).
- Plan: 6 parallel local-only workstreams: (1) CLI shell completions + docs/tests,
  (2) Dockerfile + pre-commit hook + GitHub Action SARIF support/docs, (3) docs index/FAQ/leaderboard,
  (4) docs/SUBMISSION.md submission write-up, (5) AI Shield offline/tool-assisted evaluation mode,
  (6) large-build performance benchmark + measured doc. No web tools; no paid LLM calls.
- Progress: CLI completions (5 tests), Docker/pre-commit/SARIF action (local hook/SARIF checks;
  Docker/SARIF upload NOT TESTED), docs index/FAQ/leaderboard (296 links/17 anchors), SUBMISSION.md,
  offline evaluation mode (8 tests), large-build benchmark (64 MiB/873 files: scan 2,714.582 ms,
  protect 4,859.616 ms, verify 83.987 ms; memory 10,712/11,872/7,088 KiB).
- Full `verify-all.ps1` PASS (41 steps: 40 pass, 1 skip); schema checked=112 failed=0; secret scan
  clean.
- Cycle 12 committed at `7c574f8`; evidence refreshed at 19:44 UTC (105 sessions, 23,211,672 in /
  6,767,484 out, 56/61 tagged commits); SUBMISSION/leaderboard counts updated.
- Next: commit evidence docs, merge to main and push; verify CI green; then continue backlog
  (security review round 11, config/policy presets, real-toolchain validation, parallel scanning).

## 2026-12-16 19:47 UTC — v0.8.0 release + cycle 13 (branch feat/protection-cycle13)
- v0.8.0 tag pushed from main `31ec4b2` (CI 49888217361 green); release workflow 49888689753 running.
- Plan: 4 parallel local-only workstreams: (1) security review round 11 of merged snapshot,
  (2) regression scenarios for Web Shield + Secure Architecture adapters, (3) CLI policy presets for
  `nrea init`, (4) Java reconstruction artifact hygiene / R9-4 residual test + docs. Lead: verify
  v0.8.0 release assets/hashes, update release-state docs, run full checks, evidence/NEXUS-LOG, push.
- Security review round 11 found 1 Medium R11-1 + 4 Low R11-2..R11-5; all fixed and
  `docs/security-review-round11.md` remediation appended. Regression expanded to 15 scenarios/41
  variants/375 runs; CLI presets (6 tests); Java hygiene (18 tests); full verify-all PASS (41
  steps: 40 pass, 1 skip); SDK matrix PASS at 19:55:01Z (dotnet self-test 20 pass/1 skip).
- v0.8.0 verified live (tag 31ec4b2, release workflow 49888689753, Windows smoke nrea 0.8.0) and
  release-state docs updated.
- Cycle 13 committed at `50f7226`; v0.8.0 release docs committed at `db1dd4b`; evidence refreshed
  at 19:58 UTC (109 sessions, 24,352,012 in / 7,006,945 out, 62/67 tagged commits); NEXUS-LOG,
  SUBMISSION and leaderboard counts updated.
- Next: commit evidence docs, merge to main and push; verify CI green; continue backlog
  (real-toolchain validation, parallel scanning, config file, docs/site polish).

## 2026-12-16 19:59 UTC — cycle 14 (branch feat/protection-cycle14)
- Baseline: main `5c55f99` (cycle 13 merge; CI/secret-scan/dogfood in progress).
- Plan: (1) real Unity 6000.6.11f1 IL2CPP build validation of `scan-il2cpp.mjs` on a real
  `global-metadata.dat` + sanitized evidence/docs; (2) security review round 12 of merged cycle-13
  snapshot; (3) deterministic offline/tool-assisted evaluation demo evidence + docs. Lead: update
  README/docs/evidence/NEXUS-LOG, run full checks, commit and push.
- Completed: real Unity 6000.6.11f1 IL2CPP Release build (exit 0, 54.037 s, 237,554,295 bytes/233
  files) -> real `global-metadata.dat` 2,168,570 bytes reports version 108 (unsupported) so adapter
  fails closed `NREA-IL2CPP-004` high and parses no metadata; layout 244 entries, 2 high findings
  (`NREA-IL2CPP-004`, `NREA-IL2CPP-005` backup/PDB/159 sources). Evidence under
  `benchmarks/raw/unity-il2cpp-real/`, script `scripts/unity-il2cpp-real-e2e.ps1`.
- Offline synthetic demo: 1/3 tasks, 7/12 cases, failure classes none/wrong_answer/parse_error,
  provider offline, cost $0.0, deterministic, 0 path-hygiene hits; evidence
  `benchmarks/raw/offline-eval-demo/`, manifest `benchmarks/tasks/offline-eval-demo-answers.json`.
- Security review round 12 (`docs/security-review-round12.md`): R12-1 Medium .NET unreadable
  directory fail-open + R12-2 Low offline evaluator residuals + R12-3 Low release-state docs +
  R12-4 Low test-count/bounds drift, plus R11-4 missing-functional residual; all fixed. .NET
  self-test 21 passed/0 failed/1 skipped (new unreadable-subdirectory test); offline eval 9 tests;
  verify-all 41 steps 40 pass 1 skip; schema 112/0; secret scan clean; SDK verifier matrix PASS
  at 2026-12-16T20:16:06Z (JS 18/1 skip, .NET demo 6, .NET self-test 21/1 skip, Java 19, Python 16,
  cross-check 3/3).
- Cycle 14 committed at `421be40`; evidence refreshed at 20:16 UTC (112 sessions, 27,015,659 in /
  7,213,431 out, 65/70 tagged commits); NEXUS-LOG, SUBMISSION/CHECKLIST/leaderboard updated.
- Next: commit evidence docs, merge to main and push; verify CI green; continue backlog
  (version 108 IL2CPP metadata layout research without overclaiming, parallel scanning, generic
  config file, docs/site polish, final submission artifacts).

## 2026-12-16 20:18 UTC — cycle 15 (branch feat/protection-cycle15)
- Baseline: main `88300f5` (cycle 14 merge; CI/secret-scan/dogfood in progress; secret-scan green).
- Plan: (1) bounded deterministic parallel scanning in `nrea-scan` + honest large-build benchmark
  refresh; (2) real Unity 6000.6.11f1 AssetBundle build validation for `scan-unityfs.mjs` + script
  and path-hygienic evidence/docs; (3) security review round 13 of merged cycle-14 snapshot.
  Lead: integrate docs/TASKS/CHANGELOG/NEXUS-LOG, run full verify-all, evidence refresh, merge/push.
- Completed parallel scanning: `nrea-scan` `std::thread::scope` pool up to 8 workers with
  index-addressed deterministic folding and `catch_unwind` panic containment; 3 new unit tests
  (nrea-scan 72 tests); large-build raw refreshed on final binary: scan median 1,778.275 ms
  (fresh pre-change 2,249.202 ms, -20.9%), protect 3,520.289 ms (4,072.125 -> -13.6%), verify
  69.287 ms (noise); sampled peak memory 11,212/12,436/8,716 KiB; noisy single-machine caveats
  documented.
- Completed real Unity AssetBundle validation: `scripts/unity-assetbundle-real-e2e.ps1` builds
  `fixtures/unity-demo` scene bundles in a temp copy (Unity 6000.6.11f1, exit 0, 13.776 s) ->
  uncompressed 643,024 B / default 67,477 B / LZ4 156,524 B; all format 8, flags 0x243, blocks-info
  LZ4HC even for UncompressedAssetBundle -> adapter header facts only, 0 complete/3 partial, 3
  `NREA-UNITYFS-002` info, exit 0, no block/node metadata parsed; evidence under
  `benchmarks/raw/unity-assetbundle-real/` (10 files, hygiene clean).
- Security review round 13 (`docs/security-review-round13.md`): no High/Medium/Critical; 5 Low
  R13-1..R13-5 all fixed (path-redacted .NET issue details + self-test restore checks; offline
  demo raw/default metadata regenerated with listing_errors/entry_errors/max_entries; offline
  evaluator per-entry stat errors tracked + unlistable-dir test -> 10 tests; Unity real e2e
  scripts copy package to temp, clear raw evidence, scope leftover checks, UNC/email hygiene;
  STATUS/README/support-matrix/TASKS/SUBMISSION drift fixed). Both Unity real scripts rerun
  exit 0 with clean hygiene; verifier SDK matrix PASS at 2026-12-16T20:25:30Z (self-test 21
  pass/1 skip); full verify-all PASS (41 steps: 40 pass, 1 skip); schema 112/0; secret scan clean.
- Cycle 15 committed at `ec46848`; evidence refreshed at 20:28 UTC (115 sessions, 28,469,328 in /
  7,407,760 out, 68/73 tagged commits); NEXUS-LOG, SUBMISSION/CHECKLIST/leaderboard updated.
- Next: commit evidence docs, merge to main and push; verify CI green; continue backlog
  (generic config file, docs/site polish, final submission artifacts, more real-toolchain
  validation where installed).

## 2026-12-16 20:30 UTC — cycle 16 (branch feat/protection-cycle16)
- Baseline: main `f2bcb4e` (cycle 15 merge; CI/secret-scan/dogfood green).
- Completed project CLI config: global `--config <PATH>` or auto-discovered `./nrea.config.json`
  (CWD only) with `schema_version` 1.0, optional `profile` (audit/standard/hardened), `policy`
  (relative to config file dir), `fail_on`; CLI flags override config; fail-closed validation
  (regular UTF-8 <= 64 KiB, unknown fields rejected, valid profile/severity, non-empty policy);
  applies to scan/plan/protect/harden/assets manifest/attest/verify/compare/benchmark/sbom/ai
  scan/benchmark/compare; `schemas/config.schema.json`; 4 unit + 4 integration tests; docs
  `docs/cli-reference.md`, README, support-matrix, TASKS T30/T47.
- Security review round 14 (`docs/security-review-round14.md`): no High/Medium/Critical; 6 Low
  R14-1..R14-6 all fixed:
  - R14-1: docs AssetBundle wall clock 13.309 s + offline demo 294 bytes/aggregate cf5d9851...
    aligned to committed raw; removed unverifiable two-run claim.
  - R14-2: leaderboard/index/benchmark-results/support-matrix (72 nrea-scan tests) docs updated;
    STATUS cycle 15 bullet added; T45 note updated.
  - R14-3: AssetBundle real e2e dynamic status/note from actual bundle records, asserts exit 0 and
    no high/critical findings + shared header fields, async stdout/stderr drain + backslash-aware
    quoting, scrubbed cleanup failure, removes raw evidence on hygiene failure; IL2CPP script same
    cleanup/hygiene hardening; both scripts rerun exit 0 (IL2CPP 7 files, AssetBundle 10 files).
  - R14-4: `nrea-scan` uses `Builder::spawn_scoped` with sequential fallback on spawn failure.
  - R14-5: .NET `SafeExceptionMessage` broad POSIX path redaction + reflection self-test
    (`/root`, `/srv`, `/home`, drive, UNC, preserved text); self-test 22 passed/0 failed/1 skipped;
    SDK matrix PASS at 2026-12-16T20:40:46Z; docs counts 23 checks.
  - R14-6: offline unlistable-dir test restore checks/original mode + simulated entry_errors test;
    offline eval 11 tests; validation.json tests_run 11.
- Full verify-all PASS (41 steps: 40 pass, 1 skip); schema 112/0; secret scan clean.
- Cycle 16 committed at `0684439`; evidence refreshed at 20:40 UTC (116 sessions, 28,996,136 in /
  7,541,484 out, 71/76 tagged commits); NEXUS-LOG, SUBMISSION/CHECKLIST/leaderboard updated.
- Next: commit evidence docs, merge to main and push; verify CI green; continue backlog
  (docs/site polish, final submission artifacts, more real-toolchain validation where installed).

## 2026-12-16 20:45 UTC — cycle 17 (branch feat/protection-cycle17)
- Baseline: main `51b1c84` (cycle 16 merge).
- Implemented bounded pure-JS LZ4 block decoder in `integrations/unity/scan-unityfs.mjs` for
  LZ4/LZ4HC blocks-info (modes 2/3), output capped at header uncompressed size/16 MiB; malformed
  stream -> partial/uninspected `blocks-info-decompression-failed`; LZMA/LZHAM/encrypted/unknown
  remain partial; data blocks never read/decompressed/decrypted. Unity 6 `unity_version: "5.x.x"`
  falls back to numeric `unity_revision` for archive-flag semantics (real flags 0x243 ->
  unencrypted). `NREA-UNITYFS-001` wording + planner mappings updated.
- Real Unity 6000.6.11f1 AssetBundle validation: 3/3 real bundles parsed completely via bounded
  LZ4HC blocks-info decompression (output 121/121/161 B; blocks 1/1/5; 2 nodes each
  `BuildPlayer-Demo.sharedAssets`, `BuildPlayer-Demo`), 3 `NREA-UNITYFS-001` medium findings,
  exit 0 at high; synthetic placeholder LZ4 fixtures remain partial; adapter tests 20 + fixture
  tests 7; docs/evidence refreshed.
- Security review round 15 (`docs/security-review-round15.md`): no High/Medium/Critical; R15-1..R15-4
  fixed: config profile scoped to profile commands/plan, explicit --config validated for every
  command, strict lowercase/non-null config fields, symlink_metadata auto-discovery, trust-boundary
  CI docs; .NET whitespace path redaction + self-test 22 pass/1 skip (SDK matrix PASS at
  20:50:09Z); AssetBundle + IL2CPP real e2e scripts stage evidence under tempRoot and publish
  only after hygiene, dynamic partial note + rule/severity assertions; both scripts rerun exit 0
  (10/7 clean files; walls 15.2 s / 53.897 s).
- Full verify-all PASS (41 steps: 40 pass, 1 skip); schema 112/0; secret scan clean.
- Cycle 17 committed at `e39a463`; evidence refreshed at 20:53 UTC (117 sessions, 29,405,101 in /
  7,690,788 out, 74/79 tagged commits); NEXUS-LOG, SUBMISSION/CHECKLIST/leaderboard updated.
- Next: commit evidence docs, merge to main and push; verify CI green; continue backlog
  (docs/site polish, final submission artifacts).

## 2026-12-16 20:55 UTC — cycle 18 (branch feat/protection-cycle18)
- Baseline: main `58b6e80` (cycle 17 merge; CI green).
- Added `scripts/check-docs-links.py` (stdlib-only local Markdown link/anchor checker across
  README/CONTRIBUTING/SECURITY/docs; skips external URLs/code blocks/inline code; GitHub-style
  heading slugs + HTML anchors; 413 local links / 22 anchors / 0 broken). Integrated as mandatory
  step in `verify-all.ps1` and `verify-all.sh` (harness 42 steps: 41 pass 1 skip); docs/testing
  updated; docs/index links security review rounds 11-16.
- Security review round 16 (`docs/security-review-round16.md`): no High/Medium/Critical; R15-1..R15-4
  verified fixed; one Low R16-1 (doc/evidence drift) fixed: unity-assetbundle-auditing NREA 0.8.0
  measurement + punctuation; evidence regenerated on cycle 18 (includes snapshot 58b6e80 + docs
  commit).
- Full verify-all PASS (42 steps: 41 pass, 1 skip); schema 112/0; secret scan clean.
- Cycle 18 committed at `a2b569a`; evidence refreshed at 20:59 UTC (118 sessions, 29,734,622 in /
  7,783,335 out, 77/82 tagged commits); NEXUS-LOG, SUBMISSION/CHECKLIST/leaderboard updated.
- Next: commit evidence docs, merge to main and push; verify CI green; continue backlog
  (final submission artifacts).

## 2026-12-16 21:00 UTC — cycle 19 (branch feat/protection-cycle19)
- Baseline: main `bfd4d0b` (cycle 18 merge; CI in progress/green).
- Added global `--no-config` opt-out for `./nrea.config.json` auto-discovery (conflicts with
  explicit `--config` exit 2); config integration tests 6 + unit 4; docs/cli-reference/README
  trust-boundary guidance updated.
- Security review round 17 (`docs/security-review-round17.md`): no High/Medium; 3 Low R17-1..R17-3
  fixed: check-docs-links.py confines resolved targets to repo root, rejects UNC/network targets
  and resolution errors (escape probe failed as expected); linear backtick-run inline-code
  stripping + slug input cap (100k-char hostile line ~0.001 s); hardcoded commit-count claims
  removed from SUBMISSION/leaderboard (refer to evidence snapshot), docs/testing fast-mode table
  mentions link check, docs/index links round 17; link check 415 local links/22 anchors/0 broken.
- Full verify-all PASS (42 steps: 41 pass, 1 skip); schema 112/0; secret scan clean.
- Cycle 19 committed at `d7f6723`; evidence refreshed at 21:04 UTC (119 sessions, 29,934,059 in /
  7,840,568 out); NEXUS-LOG, SUBMISSION/CHECKLIST/leaderboard updated.
- Next: commit evidence docs, merge to main and push; verify CI green; continue backlog
  (final submission artifacts).

## 2026-12-16 21:07 UTC — cycle 20 (branch feat/protection-cycle20)
- Baseline: main `13cb810` (cycle 19 merge; CI green).
- Added `unity-assetbundle` regression benchmark scenario (fixture self-test 7/7; variants
  `fixture-release` 7 findings 0 high/3 medium/4 info rules 001x2/002x4/004x1 exit 0,
  `single-uncompressed` 1 medium 001 exit 0, `single-lz4-placeholder` 1 info 002 exit 0; 6/6
  checks + 10/10 runs each). Full regression suite rerun: 16 scenarios / 44 variants / 405
  measured functional runs passed (43 measured + 1 NOT MEASURED python/protected); raw evidence
  and dashboard refreshed; docs/regression-benchmarks/leaderboard/support-matrix updated.
- Security review round 18 (`docs/security-review-round18.md`): no High/Medium; R18-1..R18-3 Low
  fixed: docs-link checker rejects NUL-byte targets/anchors, catches ValueError, bounds anchor
  reads 2 MiB (probe cleanly reports broken links); --config/--no-config conflict enforced for
  split/nested placements (exit 2, tests); slugify restores bounded Markdown link/image text
  normalization (probe foo-baz/alt-heading). Link check 416 local links/22 anchors/0 broken.
- Full verify-all PASS (42 steps: 41 pass, 1 skip); schema 112/0; secret scan clean.
- Cycle 20 committed at `8815e48`; evidence refreshed at 21:13 UTC (121 sessions, 30,459,051 in /
  7,952,695 out); NEXUS-LOG, SUBMISSION/CHECKLIST/leaderboard updated.
- Next: commit evidence docs, merge to main and push; verify CI green; continue backlog
  (final submission artifacts).

## 2026-12-16 21:14 UTC — cycle 21 (branch feat/protection-cycle21)
- Baseline: main `280b0a5` (cycle 20 merge; CI green).
- Refactored `scripts/check-docs-links.py` with testable `check_files(files, root)`; added
  `scripts/test_check_docs_links.py` (4 tests: valid links/anchors/code skipping,
  missing/escape/UNC/NUL targets, slug + linear hostile line, external-anchor no-read); wired
  into verify-all.ps1/verify-all.sh (43 steps: 42 pass, 1 skip); docs/testing updated.
- Security review round 19 (`docs/security-review-round19.md`): no High/Medium; R19-1..R19-3 Low
  fixed: linear scanners for Markdown targets/HTML href/HTML anchors/slug link stripping
  (hostile 8000x `<a ` line ~0.000 s, 4 tests pass); trust docs clarify --no-config cannot be
  combined with --config; TASKS T26/T33/T50 counts, unsourced 17.64 s removed, anchor bound
  wording clarified, docs/index round 19; link check 417 local links/22 anchors/0 broken.
- Full verify-all PASS (43 steps: 42 pass, 1 skip); schema 112/0; secret scan clean.
- Cycle 21 committed at `537f05f`; evidence refreshed at 21:19 UTC (122 sessions, 30,754,903 in /
  8,036,293 out); NEXUS-LOG, SUBMISSION/CHECKLIST/leaderboard updated.
- Next: commit evidence docs, merge to main and push; verify CI green; continue backlog
  (final submission artifacts).

## 2026-12-16 21:22 UTC ? cycle 22 (branch feat/protection-cycle22)
- Baseline: main `7d08224` (cycle 21 merge; CI green).
- Added incremental scan baselines: `nrea scan --baseline <REPORT.json>` matches stable finding ids
  (one baseline occurrence per suppressed finding), recomputes summary, adds completeness note with
  suppressed count + basename, gates only new findings across JSON/SARIF/HTML, fail-closed on
  unsupported schema/missing file; 3 unit + 2 integration tests; wired through GitHub Action
  `baseline` input, pre-commit `--baseline`/`NREA_PRECOMMIT_BASELINE`, completions and docs.
- Security review round 20 (`docs/security-review-round20.md`): no High/Medium; R20-1..R20-2 Low
  fixed: case-insensitive `<A>`/multi-attribute anchor scanning, early exit for unclosed Markdown
  brackets (hostile-line scanner tests added, 5 tests pass), docs/testing optional-test prose
  matches both harnesses, docs/index round 20; link check 418 local links/22 anchors/0 broken.
- Full verify-all PASS (43 steps: 42 pass, 1 skip); schema 112/0; secret scan clean.
- Cycle 22 committed at `ef8bd6c`; evidence refreshed at 21:27 UTC (123 sessions, 31,074,997 in /
  8,126,364 out); NEXUS-LOG, SUBMISSION/CHECKLIST/leaderboard updated.
- Next: commit evidence docs, merge to main and push; verify CI green; continue backlog
  (final submission artifacts).

## 2026-12-16 21:30 UTC ? cycle 23 (branch feat/protection-cycle23)
- Baseline: main `a0140df` (cycle 22 merge; CI green).
- CI workflow integration: `.github/workflows/ci.yml` runs docs link checker + tests in
  `schemas-and-secrets` and incremental `--baseline` smoke test in `rust`; docs/testing mapping
  updated; docs link checker OSError guards added.
- Security review round 21 (`docs/security-review-round21.md`): no High/Medium; R21-1..R21-2 Low
  fixed: baseline updates `exposure-scan` capability detail to remaining/suppressed counts with
  unit + integration JSON/HTML assertions; Unicode-safe HTML anchor scanning without whole-line
  lowercasing (U+0130 regression, 6 checker tests); docs index round 21; link check 419/22/0.
- Full verify-all PASS (43 steps: 42 pass, 1 skip); schema 112/0; secret scan clean.
- Cycle 23 committed at `46b6a2d`; evidence refreshed at 21:34 UTC (124 sessions, 31,297,891 in /
  8,211,750 out); NEXUS-LOG, SUBMISSION/CHECKLIST/leaderboard updated.
- Next: commit evidence docs, merge to main and push; verify CI green; continue backlog
  (final submission artifacts).

## 2026-12-16 21:37 UTC ? cycle 24 (branch feat/protection-cycle24)
- Baseline: main `c33dc69` (cycle 23 merge; CI green).
- Extended incremental baselines to `nrea ai scan --baseline`: shared `ai_scan_summary`/
  `ai_scan_recommendations` helpers in nrea-benchmark; CLI filters findings, recomputes summary and
  recommendations, keeps task-derived logic markers, filters HTML scan, adds limitations note;
  integration test covers suppression/recompute/new-finding gate.
- Security review round 22 (`docs/security-review-round22.md`): no High/Medium; R22-1..R22-3 Low
  fixed: baseline annotates every capability detail mentioning findings (exposure/native/gitleaks);
  docs-link checker reports cannot stat file/target on OSError (7 tests with OSError mocks);
  docs/testing CI mapping/checklist corrected; docs index round 22; link check 420/22/0.
- Full verify-all PASS (43 steps: 42 pass, 1 skip); schema 112/0; secret scan clean.
- Cycle 24 committed at `0c38039`; evidence refreshed at 21:41 UTC (125 sessions, 31,535,588 in /
  8,286,697 out); NEXUS-LOG, SUBMISSION/CHECKLIST/leaderboard updated.
- Next: commit evidence docs, merge to main and push; verify CI green; continue backlog
  (final submission artifacts).

## 2026-12-16 21:44 UTC ? cycle 25 (branch feat/protection-cycle25)
- Baseline: main `26a4444` (cycle 24 merge; CI green).
- Refreshed `docs/roadmap.md` to current verified state (removed stale v0.2.0/v0.3.0 and
  working-tree Android/Python notes; added baselines, CI checks, current adapters/verifiers,
  16/44/405 suite, 23 review rounds, v0.8.0 release status and current gaps).
- Security review round 23 (`docs/security-review-round23.md`): no High/Medium; R23-1..R23-3 Low
  fixed: AI HTML title em dash restored (no U+FFFD, test assertion); marker-aware AI
  recommendation when findings suppressed but markers exposed (task-based integration test);
  docs-link checker Path.stat/stat.S_ISREG fail-closed for missing/stat-error files and targets
  (Path.stat mocks, 7 tests); docs index round 23; link check 421/22/0.
- Full verify-all PASS (43 steps: 42 pass, 1 skip); schema 112/0; secret scan clean.
- Cycle 25 committed at `9b61fca`; evidence refreshed at 21:49 UTC (126 sessions, 31,750,709 in /
  8,354,440 out); NEXUS-LOG, SUBMISSION/CHECKLIST/leaderboard updated.
- Next: commit evidence docs, merge to main and push; verify CI green; continue backlog
  (final submission artifacts).

## 2026-12-16 21:51 UTC ? cycle 26 (branch feat/protection-cycle26)
- Baseline: main `54460a6` (cycle 25 merge; CI green).
- Refined baseline capability details: native-binary-metadata and external-gitleaks embedded
  counts replaced with post-baseline/suppressed counts (global note fallback retained for other
  finding-count capabilities); unit test covers precise replacements.
- CI baseline smoke now also runs `nrea ai scan --baseline` with tasks on generic-release and
  asserts 0 findings, 8/8 markers, marker-aware recommendation; docs/testing mapping/test layout
  updated.
- Security review round 24 (`docs/security-review-round24.md`): no High/Medium; R24-1 Low fixed
  (review counts, untagged cycle range, scan-vs-AI wiring wording in roadmap/changelog/build-log;
  docs index round 24; link check 422/22/0).
- Full verify-all PASS (43 steps: 42 pass, 1 skip); schema 112/0; secret scan clean.
- Cycle 26 committed at `918abba`; evidence refreshed at 21:55 UTC (127 sessions, 31,898,341 in /
  8,411,093 out); NEXUS-LOG, SUBMISSION/CHECKLIST/leaderboard updated.
- Next: commit evidence docs, merge to main and push; verify CI green; continue backlog
  (final submission artifacts).

## 2026-12-16 21:58 UTC ? cycle 27 (branch feat/protection-cycle27)
- Baseline: main `03916f4` (cycle 26 merge; CI green).
- Docs-link checker fails closed on non-regular listed documentation paths (`not a regular file`)
  with regression test; FAQ adds incremental-baseline adoption guidance and trust caveats.
- Security review round 25 (`docs/security-review-round25.md`): no High/Medium; R25-1 Low fixed:
  baseline capability updates parse and replace embedded native/gitleaks counts so
  `scan.ignore_globs` pre-filtered counts are corrected (unit test for pre-filtered counts);
  docs index round 25; link check 425 local links/23 anchors/0 broken.
- Full verify-all PASS (43 steps: 42 pass, 1 skip); schema 112/0; secret scan clean.
- Cycle 27 committed at `c04b244`; evidence refreshed at 22:02 UTC (128 sessions, 32,057,181 in /
  8,466,304 out); NEXUS-LOG, SUBMISSION/CHECKLIST/leaderboard updated.
- Next: commit evidence docs, merge to main and push; verify CI green; continue backlog
  (final submission artifacts).

## 2026-12-16 22:07 UTC ? cycle 28 (branch feat/protection-cycle28)
- Baseline: main `155df72` (cycle 27 merge; CI green).
- Policy files now reject unknown fields fail-closed at top level and in limits/scan/protect/
  assets/architecture/verification (serde deny_unknown_fields on 7 structs); core unit test and
  CLI integration test (exit 2); policy schema tightened with full nested properties and
  additionalProperties false; CLI reference documents validation.
- Security review round 26 (`docs/security-review-round26.md`): no new Low/Medium/High/Critical
  findings; R25-1 and docs-link non-regular hardening verified fixed; docs index round 26; link
  check 427 local links/23 anchors/0 broken.
- Full verify-all PASS (43 steps: 42 pass, 1 skip); schema 112/0; secret scan clean.
- Cycle 28 committed at `241e503`; evidence refreshed at 22:11 UTC (129 sessions, 32,263,008 in /
  8,521,852 out); NEXUS-LOG, SUBMISSION/CHECKLIST/leaderboard updated.
- Next: commit evidence docs, merge to main and push; verify CI green; continue backlog
  (final submission artifacts).

## 2026-12-16 22:18 UTC ? cycle 29 (branch feat/protection-cycle29)
- Baseline: main `710c762` (cycle 28 merge; CI green).
- Added CLI integration test combining policy scan.ignore_globs with --baseline on native audit
  fixture (embedded count corrected to 0 native metadata finding(s) (3 suppressed by baseline),
  no stale pre-ignore count); added unit test for gitleaks exit-code-0 contained branch.
- Security review round 27 (`docs/security-review-round27.md`): no High/Medium; R27-1 Low fixed
  (policy schema/loader parity: top-level schema_version/name/profile required, nested defaults;
  limit ceilings, metadata_prefix const nrea-, private_dir_suffix pattern; loader tests; CLI
  reference; docs index round 27; link check 428/23/0).
- Full verify-all PASS (43 steps: 42 pass, 1 skip); schema 112/0; secret scan clean.
- Cycle 29 committed at `802e127`; evidence refreshed at 22:23 UTC (130 sessions, 32,446,356 in /
  8,574,212 out); NEXUS-LOG, SUBMISSION/CHECKLIST/leaderboard updated.
- Next: commit evidence docs, merge to main and push; verify CI green; continue backlog
  (final submission artifacts).

## 2026-12-16 22:34 UTC ? cycle 30 (branch feat/protection-cycle30)
- Baseline: main `6ac38c6` (cycle 29 merge; CI green).
- Strict UTF-8 JSON loaders: policy files, CLI JSON loader (`--baseline`, report inputs) and AI
  task files reject invalid UTF-8 instead of lossy replacement; core unit + CLI integration tests
  for invalid-UTF-8 policy/baseline; CLI reference updated.
- Security review round 28 (`docs/security-review-round28.md`): no High/Medium; R28-1..R28-2 Low
  fixed: suffix schema pattern covers C0/C1/DEL controls and uses [\s\S] for ECMA parity;
  fractional-number limitation documented; omitted policy sections now inherit declared profile
  defaults via RawPolicy deserialization (core + CLI tests); docs index round 28; link check
  429 local links/23 anchors/0 broken.
- Full verify-all PASS (43 steps: 42 pass, 1 skip); schema 112/0; secret scan clean.
- Cycle 30 committed at `4d6c8f0`; evidence refreshed at 22:39 UTC (131 sessions, 32,670,485 in /
  8,645,798 out); NEXUS-LOG, SUBMISSION/CHECKLIST/leaderboard updated.
- Next: commit evidence docs, merge to main and push; verify CI green; continue backlog
  (final submission artifacts).

## 2026-12-16 22:44 UTC ? cycle 31 (branch feat/protection-cycle31)
- Baseline: main `30ff971` (cycle 30 merge; CI green).
- Added automated policy schema/loader drift unit test in nrea-core (field names, required,
  additionalProperties, bounds, metadata_prefix const, suffix control/ECMA pattern).
- Security review round 29 (`docs/security-review-round29.md`): no High/Medium; R29-1..R29-2 Low
  fixed: explicit null policy sections rejected via deserialize_present + object check; partial
  sections merge missing fields from declared profile defaults (core + CLI tests for hardened
  signature requirement and audit partial protect); docs index round 29; link check 430/23/0.
- Full verify-all PASS (43 steps: 42 pass, 1 skip); schema 112/0; secret scan clean.
- Cycle 31 committed at `62be49e`; evidence refreshed at 22:50 UTC (132 sessions, 32,815,906 in /
  8,701,469 out); NEXUS-LOG, SUBMISSION/CHECKLIST/leaderboard updated.
- Next: commit evidence docs, merge to main and push; verify CI green; continue backlog
  (final submission artifacts).

## 2026-12-16 22:56 UTC ? cycle 32 (branch feat/protection-cycle32)
- Baseline: main `084b405` (cycle 31 merge; CI green).
- Config/policy loaders reject symlink/reparse points (auto-discovered/explicit config, policy
  regular file); integration test creates symlinks where supported.
- Added nrea-core json::parse_unique_json/UniqueValue duplicate-key rejection for policy/config/
  CLI JSON/AI tasks; R30-2 schema drift test strengthened for root/section types, field types,
  enums, schema_version const and exact suffix pattern.
- Security review round 30 (`docs/security-review-round30.md`): no High/Medium; R30-1..R30-2 Low
  fixed; docs index round 30; link check 431/23/0.
- Full verify-all PASS (43 steps: 42 pass, 1 skip); schema 112/0; secret scan clean.
- Cycle 32 committed at `4ee3707`; evidence refreshed at 23:02 UTC (133 sessions, 33,001,617 in /
  8,761,347 out); NEXUS-LOG, SUBMISSION/CHECKLIST/leaderboard updated.
- Next: commit evidence docs, merge to main and push; verify CI green; continue backlog
  (final submission artifacts).

## 2026-12-16 23:22 UTC ? cycle 33 (branch feat/protection-cycle33)
- Baseline: main `b8f0769` (cycle 32 merge; CI green).
- Hardened manifest/signature/provenance/Ed25519 key JSON loaders with strict UTF-8 and
  duplicate-key rejection via nrea_core::json::parse_unique_json.
- Security review round 31 (`docs/security-review-round31.md`): no High/Medium; R31-1..R31-3 Low
  fixed: reject_link_components checks all existing config/policy path components + opened-handle
  metadata re-check (parent junction integration test); nrea plan uses parse_unique_json with
  duplicate-key test; config pre-open regular-file/metadata checks + error propagation; docs index
  round 31; link check 432/23/0.
- Full verify-all PASS (43 steps: 42 pass, 1 skip); schema 112/0; secret scan clean.
- Cycle 33 committed at `0c26b6e`; evidence refreshed at 23:28 UTC (134 sessions, 33,879,235 in /
  8,840,277 out); NEXUS-LOG, SUBMISSION/CHECKLIST/leaderboard updated.
- Next: commit evidence docs, merge to main and push; verify CI green; continue backlog
  (final submission artifacts).

## 2026-12-16 23:38 UTC ? cycle 34 (branch feat/protection-cycle34)
- Baseline: main `f05ae9e` (cycle 33 merge; CI green).
- Extended strict UTF-8/duplicate-key JSON handling to asset manifest/signature/key/envelope/
  stream-header loaders, gitleaks reports and source-map JSON detection; added helper tests and
  gitleaks duplicate-key regression test.
- Security review round 32 (`docs/security-review-round32.md`): no High/Medium; R32-1..R32-2 Low
  fixed: integrity key/metadata readers reject ancestor symlink/reparse points (parent-junction
  test for --sign-key/--public-key); strict JSON regression test for duplicate manifest/signature/
  provenance keys + invalid UTF-8 key; docs index round 32; link check 433/23/0.
- Full verify-all PASS (43 steps: 42 pass, 1 skip); schema 112/0; secret scan clean.
- Cycle 34 committed at `1ca535b`; evidence refreshed at 23:46 UTC (135 sessions, 37,481,551 in /
  8,886,515 out); NEXUS-LOG, SUBMISSION/CHECKLIST/leaderboard updated.
- Next: commit evidence docs, merge to main and push; verify CI green; continue backlog
  (final submission artifacts).

## 2026-12-17 04:34 UTC ? cycle 35 (branch feat/protection-cycle35)
- Baseline: main `13a1c62` (cycle 34 merge; CI green).
- Godot PCK source-map JSON detection uses parse_unique_json with regression test.
- Security review round 33 (`docs/security-review-round33.md`): R33-1 Medium fixed (duplicate-key
  or JSON-like unparseable .map files flagged fail-closed; lenient shape fallback; integration
  tests), R33-2 Low fixed (asset manifest/signature/key/keyring/envelope readers reject ancestor
  symlink/reparse points), R33-3 Low fixed (docs precision + invalid-UTF-8 manifest/signature/
  provenance/public-key tests, nested duplicate manifest, asset key/envelope tests); docs index
  round 33; link check 434/23/0.
- Full verify-all PASS (43 steps: 42 pass, 1 skip); schema 112/0; secret scan clean.
- Cycle 35 committed at `818cdd9`; evidence refreshed at 04:40 UTC 2026-12-17 (136 sessions,
  38,568,042 in / 8,969,005 out); NEXUS-LOG, SUBMISSION/CHECKLIST/leaderboard updated.
- Next: commit evidence docs, merge to main and push; verify CI green; continue backlog
  (final submission artifacts).

## 2026-12-17 04:55 UTC ? cycle 36 (branch feat/protection-cycle36)
- Baseline: main `90eb79e` (cycle 35 merge; CI green).
- Manifest verification rejects duplicate file paths fail-closed; CLI reference adds provenance
  attestation/verify options section.
- Security review round 34 (`docs/security-review-round34.md`): R34-1/R34-2 Medium fixed (Godot
  PCK + directory BOM/duplicate/malformed JSON-like maps flagged fail-closed with tests); R34-3
  Low fixed (asset stream/plain inputs reject ancestor symlink/reparse via open_regular_input);
  R34-4 Low fixed (docs/test precision, gitleaks invalid-UTF-8/duplicate test, asset
  parent-junction test); docs index round 34; link check 436/23/0.
- Full verify-all PASS (43 steps: 42 pass, 1 skip); schema 112/0; secret scan clean.
- Cycle 36 committed at `5f840cf`; evidence refreshed at 05:00 UTC (137 sessions, 38,811,119 in /
  9,042,369 out); NEXUS-LOG, SUBMISSION/CHECKLIST/leaderboard updated.
- Next: commit evidence docs, merge to main and push; verify CI green; continue backlog
  (final submission artifacts).

## 2026-12-17 05:07 UTC ? cycle 37 (branch feat/protection-cycle37)
- Baseline: main `81a0a2c` (cycle 36 merge; CI green).
- `nrea attest` validates manifest schema_version/algorithm/duplicate file paths before signing;
  integration test covers duplicate path, schema 9.9, algorithm md5 and no provenance file written.
- Security review round 35 (`docs/security-review-round35.md`): no High/Medium; R35-1..R35-2 Low
  fixed: attest manifest validation; asset manifest/signature/stream-header strict JSON tests;
  BOM map severity/evidence + BOM malformed assertions; docs index round 35; link check 437/23/0.
- Full verify-all PASS (43 steps: 42 pass, 1 skip); schema 112/0; secret scan clean.
- Cycle 37 committed at `1b89749`; evidence refreshed at 05:12 UTC (138 sessions, 39,020,082 in /
  9,110,560 out); NEXUS-LOG, SUBMISSION/CHECKLIST/leaderboard updated.
- Next: commit evidence docs, merge to main and push; verify CI green; continue backlog
  (final submission artifacts).

## 2026-12-17 05:17 UTC ? cycle 38 (branch feat/protection-cycle38)
- Baseline: main `1acdaf2` (cycle 37 merge; CI green).
- Shared manifest semantic validator (schema_version, algorithm, duplicate paths,
  file_count/total_bytes consistency) used by verify and attest; integration test covers tampered
  file_count.
- Security review round 36 (`docs/security-review-round36.md`): no High/Medium; R36-1 Low fixed
  (asset envelope invalid-UTF8, duplicate asset path, extended asset parent-junction cases, repeated
  no-provenance assertions, docs precision; docs index round 36; link check 438/23/0).
- Full verify-all PASS (43 steps: 42 pass, 1 skip); schema 112/0; secret scan clean.
- Cycle 38 committed at `b7202ea`; evidence refreshed at 05:22 UTC (139 sessions, 39,162,299 in /
  9,160,989 out); NEXUS-LOG, SUBMISSION/CHECKLIST/leaderboard updated.
- Next: commit evidence docs, merge to main and push; verify CI green; continue backlog
  (final submission artifacts).

## 2026-12-17 05:37 UTC ? cycle 39 (branch feat/protection-cycle39)
- Baseline: main `74a53e7` (cycle 38 merge; CI green).
- Shared manifest semantic validator detects normalized-path alias duplicates (`./`/`//`) for
  verify and attest; integration test covers alias duplicate.
- Manifest/asset totals use checked u64 arithmetic; overflow rejected fail-closed with tests.
- SDK parity: JS/.NET/Java/Python verifiers reject mismatched file_count/total_bytes like
  `nrea verify`; SDK tests/demo/docs refreshed; `verifier-sdk-tests.ps1` PowerShell precedence bug
  fixed; JS verifier test added to default verify-all (44 steps: 43 pass, 1 skip).
- Security review round 37 (`docs/security-review-round37.md`): no High/Medium; R37-1..R37-3 Low
  fixed (SDK parity/evidence, checked totals, test/docs precision; docs index round 37; link check
  439/23/0).
- Full verify-all PASS (44 steps: 43 pass, 1 skip); schema 112/0; secret scan clean.
- Cycle 39 committed at `c31373f`; evidence refreshed at 05:37 UTC (140 sessions, 39,582,584 in /
  9,255,844 out); NEXUS-LOG, SUBMISSION/CHECKLIST/leaderboard updated.
- Next: commit evidence docs, merge to main and push; verify CI green; continue backlog.

## 2026-12-17 05:46 UTC ? cycle 40 (branch feat/protection-cycle40)
- Baseline: main `53fbf18` (cycle 39 merge; CI green).
- Shared manifest semantic validation rejects unsafe/non-canonical paths (interior `./`, `//`,
  trailing slash, Windows backslash) in verify (`manifest_invalid`) and attest (pre-sign error, no
  provenance); single-alias integration tests added.
- Closed test-precision residuals: BOM+malformed source-map severity/evidence, gitleaks
  duplicate-key error detail, PCK map severity/evidence, `//` alias and unsafe-path attest tests.
- Security review round 38 (`docs/security-review-round38.md`): no High/Medium; R38-1 docs
  classification precision and R38-2 canonical paths fixed; docs index round 38; link check
  440/23/0.
- Full verify-all PASS (44 steps: 43 pass, 1 skip); schema 112/0; secret scan clean.
- Cycle 40 committed at `ba993af`; evidence refreshed at 05:46 UTC (141 sessions, 39,918,252 in /
  9,341,908 out); NEXUS-LOG, SUBMISSION/CHECKLIST/leaderboard updated.
- Next: commit evidence docs, merge to main and push; verify CI green; continue backlog.

## 2026-12-17 05:49 UTC ? cycle 40 CI fix
- CI failed on Linux because backslash alias is rejected as unsafe path (not canonical) there;
  test now accepts either fail-closed reason while still requiring manifest_invalid and no
  provenance. Fix commit `7427fde`, merge `0e91143`; CI, secret-scan and dogfood green.
- Evidence refreshed 05:49 UTC (141 sessions, 39,930,383 in / 9,344,733 out).

## 2026-12-17 05:53 UTC ? cycle 41 (macOS arm64 CI smoke)
- Added CI `macos-smoke` job (macos-latest): release build + doctor + scan generic-release
  (7 findings, expected exit 1) + keygen/protect/signed verify. Run `49986917131` passed on
  macOS 26.7.3 arm64 (macos-26-arm64), Rust 1.100.1; `docs/macos-verification.md` records MEASURED
  output and limits (published x86_64 binary and full macOS test suite NOT MEASURED).
- Updated support matrix (macOS row, stale Java/Python/provenance counts), roadmap,
  release-candidate and testing CI mapping; docs link check 441/23/0.
- Evidence refreshed 05:53 UTC (141 sessions, 39,966,058 in / 9,357,729 out).

## 2026-12-17 06:11 UTC ? cycle 42 (macOS full tests + x86_64 cross-build, SDK C1 parity, round 39)
- `macos-smoke` now runs full `cargo test --workspace` with canonical `TMPDIR` and cross-compiles
  x86_64 (`lipo -archs == x86_64`); CI run `49988798017` passed on macOS 26.7.3 arm64/Rust 1.100.1.
- Release workflow cross-builds/asserts macOS x86_64 before/after packaging; no new release.
- SDK path predicates reject C1 controls U+0080-U+009F matching Rust; tests added; SDK matrix
  re-ran PASS (generated 06:04:07Z).
- Security review round 39 (`docs/security-review-round39.md`): R39-1 Medium (macOS artifact
  architecture) + R39-2..R39-3 Low fixed; stale macOS docs updated across docs; supply-chain
  inventory and roadmap date aligned; docs index round 39; link check 443/23/0.
- Full verify-all PASS (44 steps: 43 pass, 1 skip); schema 112/0; secret scan clean.
- Evidence refreshed 06:11 UTC (142 sessions, 40,234,514 in / 9,442,589 out).

## 2026-12-17 06:21 UTC ? cycle 43 (strict Syft CycloneDX validation, round 40)
- Syft adapter strictly validates CycloneDX JSON (duplicate keys, bomFormat/specVersion,
  components array objects capped at 20,000) and reports component count/spec in capability
  detail; unit test; docs/external-tools/support-matrix/roadmap updated.
- Security review round 40 (`docs/security-review-round40.md`): no High/Medium; R40-1 Java/Python
  C1 tests made discriminating (consistent counts/totals + path detail), R40-2 RELEASE-GATES G24,
  supply-chain 16 pinned uses inventory, support-matrix and installation caveat fixed; docs index
  round 40; link check 444/23/0.
- SDK matrix re-ran PASS (generated 06:18:41Z); full verify-all PASS (44 steps: 43 pass, 1 skip);
  schema 112/0; secret scan clean.
- Evidence refreshed 06:21 UTC (143 sessions, 40,443,273 in / 9,506,803 out).

## 2026-12-17 06:38 UTC ? cycle 44 (asset canonical paths, Syft specVersion, round 41)
- Asset manifest verification rejects non-canonical/alias duplicate asset paths as
  `manifest_invalid`; unit tests.
- Syft `specVersion` now requires dotted numeric 2-3 components (1-3 digits each); malformed-input
  tests for root/bomFormat/specVersion/BOM/trailing/nested duplicate keys.
- Security review round 41 (`docs/security-review-round41.md`): no High/Medium; R41-1..R41-2 Low
  fixed; Syft summary wording aligned in README/roadmap/architecture/protection-audit; docs index
  round 41; link check 445/23/0.
- Full verify-all PASS (44 steps: 43 pass, 1 skip); schema 112/0; secret scan clean.
- Evidence refreshed 06:38 UTC (144 sessions, 40,618,012 in / 9,563,248 out).

## 2026-12-17 06:50 UTC ? cycle 45 (external_sbom summary, schema paths, round 42)
- Optional `external_sbom` scan-report field (`tool`, `spec_version`, `component_count`) set only
  for validated Syft CycloneDX output; omitted otherwise; HTML renders escaped summary; report
  schema updated; tests.
- Security review round 42 (`docs/security-review-round42.md`): no High/Medium; R42-1
  release-candidate Syft wording/cycle history, R42-2 canonical path patterns for assets/manifest
  schemas + validate-schemas path self-check fixed; docs index round 42; link check 446/23/0.
- Full verify-all PASS (44 steps: 43 pass, 1 skip); schema 112/0; secret scan clean.
- Evidence refreshed 06:50 UTC (145 sessions, 40,820,368 in / 9,634,184 out).

## 2026-12-17 07:01 UTC ? cycle 46 (schema reserved names, external_sbom docs, round 43)
- Asset/manifest schema path patterns reject reserved device names with spaces before extension
  (`con .txt`, `COM1 .txt`); validate-schemas self-check adds these invalid forms and console.txt
  control; docs mention optional `external_sbom` report field; disabled adapter test asserts no
  sbom.
- Security review round 43 (`docs/security-review-round43.md`): no High/Medium; R43-1..R43-2 Low
  fixed; docs index round 43; link check 447/23/0.
- Full verify-all PASS (44 steps: 43 pass, 1 skip); schema 112/0; secret scan clean.
- Evidence refreshed 07:01 UTC (146 sessions, 41,031,822 in / 9,705,107 out).

## 2026-12-17 07:11 UTC ? cycle 47 (Syft output summary test, round 44)
- Factored `syft_output_result` with unit test: valid CycloneDX output => supported +
  ExternalSbomSummary; invalid => unknown + none.
- Security review round 44 (`docs/security-review-round44.md`): no High/Medium; R44-1
  release-candidate cycle history includes cycles 46-47; docs index round 44; link check 448/23/0.
- Full verify-all PASS (44 steps: 43 pass, 1 skip); schema 112/0; secret scan clean.
- Evidence refreshed 07:11 UTC (147 sessions, 41,200,675 in / 9,755,631 out).

## 2026-12-17 07:15 UTC ? cycle 48 (security review round 45, no findings)
- Security review round 45 (`docs/security-review-round45.md`): no High/Medium/Low new findings;
  R44-1 verified fixed; docs index round 45; link check 449/23/0; schema 112/0; secret scan clean.
- Evidence refreshed 07:15 UTC (148 sessions, 41,350,446 in / 9,781,657 out).

## 2026-12-17 07:27 UTC ? cycle 49 (dry-run wording, round 46)
- Protect dry-run CLI wording now matches report: zero output/archive writes + optional external
  adapters may use OS temp files; integration test assertion; docs SUBMISSION/roadmap/
  protection-audit updated (F10 wording fixed).
- Security review round 46 (`docs/security-review-round46.md`): no High/Medium; R46-1
  release-candidate cycle history includes cycles 48-49; docs index round 46; link check 450/23/0.
- Full verify-all PASS (44 steps: 43 pass, 1 skip); schema 112/0; secret scan clean.
- Evidence refreshed 07:27 UTC (149 sessions, 41,509,177 in / 9,816,524 out).

## 2026-12-17 07:55 UTC ? cycle 50 (harden schema, dry-run wording, round 47)
- Added `schemas/harden.schema.json`; validate-schemas now validates 14 committed harden reports
  (checked=126 failed=0); canonical path patterns for targets/changes/mapping archive.
- Security review round 47 (`docs/security-review-round47.md`): no High/Medium; R47-1 HTML/harden
  CLI/tests/docs dry-run wording completed; docs index round 47; link check 451/23/0.
- Full verify-all PASS (44 steps: 43 pass, 1 skip); schema 126/0; secret scan clean.
- Evidence refreshed 07:55 UTC (150 sessions, 42,366,330 in / 9,867,443 out).

## 2026-12-17 08:25 UTC ? cycle 51 (harden schema self-check, wording tests, round 48)
- validate-schemas.py path self-check extended to harden.schema.json; HTML/protect/harden dry-run
  wording assertions added; historical pre-cycle-49 raw dry-run snapshots annotated in
  benchmarks/raw/README.md and RELEASE-GATES G07; R48-1..R48-3 fixed; docs index round 48.
- Full verify-all PASS (44 steps: 43 pass, 1 skip); schema 126/0; link check 452/23/0.
- Evidence refreshed 08:25 UTC (151 sessions, 42,558,391 in / 9,928,377 out).

## 2026-12-17 08:45 UTC ? cycle 52 (protect schema, path checks, round 49)
- Added schemas/protect.schema.json; validate-schemas validates 39 committed protect reports
  (checked=165 failed=0) with protect path self-check.
- Harden schema path self-check now tests targets/changes/mapping_archive independently; protect
  integration test asserts stdout/HTML temp-file caveats; benchmarks/raw/README exact assertions;
  R49-1..R49-2 fixed; docs index round 49; link check 453/23/0.
- Full verify-all PASS (44 steps: 43 pass, 1 skip); schema 165/0; secret scan clean.
- Evidence refreshed 08:45 UTC (152 sessions, 42,724,861 in / 9,978,417 out).

## 2026-12-17 09:17 UTC ? cycle 53 (provenance schema, protect path hardening, round 50)
- validate-schemas now validates 6 committed provenance envelope reports (checked=171 failed=0);
  protect schema destination/private_archive_dir canonical path patterns + independent self-check;
  protection-audit harden/protect field lists split; R50-1..R50-2 fixed; docs index round 50;
  link check 454/23/0.
- Full verify-all PASS (44 steps: 43 pass, 1 skip); schema 171/0; secret scan clean.
- Evidence refreshed 09:17 UTC (153 sessions, 42,884,496 in / 10,033,370 out).

## 2026-12-17 09:45 UTC ? cycle 54 (provenance verify schema, hardening, round 51)
- Added schemas/provenance-verify.schema.json; validate-schemas validates 3 committed
  verify-provenance reports (checked=174 failed=0); provenance matcher broadened + self-check;
  provenance schema metadata/negative self-checks hardened; R51-1..R51-3 fixed; docs index round
  51; link check 455/23/0.
- Full verify-all PASS (44 steps: 43 pass, 1 skip); schema 174/0; secret scan clean.
- Evidence refreshed 09:45 UTC (154 sessions, 43,062,853 in / 10,093,985 out).

## 2026-12-17 10:05 UTC ? cycle 55 (strict schemas, provenance matcher, round 52)
- protect/harden schemas reject unknown extra fields at root/tool/action-or-change/findings levels
  with negative self-checks; shared provenance classifier covers verification-result names; added
  provenance/provenance-verify negative self-checks; R52-1..R52-3 fixed; docs index round 52;
  link check 456/23/0.
- Full verify-all PASS (44 steps: 43 pass, 1 skip); schema 174/0; secret scan clean.
- Evidence refreshed 10:05 UTC (155 sessions, 43,226,127 in / 10,149,083 out).

## 2026-12-17 11:30 UTC - AgentRun integration batch
- Merged AgentRun PRs #2-#27 in order via GitHub merge commits after review; resolved README/CHANGELOG/STATUS/SUBMISSION/support-matrix conflicts keeping both sides; all non-macOS checks green, macos-smoke queued in a GitHub runner backlog (documented in merge bodies).
- Fixed Windows portability of integrations/python/test_verify_wheel.py backslash path test; local verify-all PASS (48 steps: 47 pass, 1 skip); schema 174/0; docs links 527/58/0; secret scan clean.
- Prepared release v0.9.0 bump (version, CHANGELOG, installer/verifier defaults, AI disclosure table, docs).

## 2026-12-17 13:05 UTC - v0.9.0 release
- Tagged v0.9.0 at ffe178a after green CI 50053869816 and secret-scan 50053869847; release workflow 50057537514 green; live assets + SHA-256 verified with scripts/verify-release.ps1 (Windows smoke nrea 0.9.0); verify-all 49 steps 48 pass 1 skip; schema 174/0; docs links 563/65/0; evidence refreshed 13:01 UTC (155 sessions, 44,789,753 in / 10,311,064 out); security review round 53; all merged AgentRun branches deleted (only main remains).

## 2026-12-17 13:35 UTC - post-release integration
- Merged #36 desktop path replay and #38 signed desktop install; authored/merged #37 bounded header diagnostics for unsupported IL2CPP metadata versions (23 adapter tests); CI desktop signed-install test + nexus/* macOS push skip; all remote branches removed except main.

## 2026-12-17 16:20 UTC - post-release integration batch 2
- Merged #39 (benchmark timeout + WASM placeholders), #40 (native checkout proposal), #41 (Rust Wasm replay), #43 (Unity receipts), #44 (config guidance), #45 (archive inventory), #46 (release review docs), #47 (Java runtime replay), #48 (Android D8 replay), and authored/merged #49 (built-in Unreal pak path/metadata audit) plus #37/#39 earlier; #42 still open on macOS runner capacity.
- Added bounded Unreal pak parser in nrea-scan (sha1 index/FDI checks, NREA-PAK-001..007/009, fixture + v10/v11 tests), benchmark --timeout-secs, valid WASM placeholders; cargo test workspace pass; verify-all 49 steps 48 pass 1 skip.
