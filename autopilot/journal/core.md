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
