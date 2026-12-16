# Submission checklist — Fireworks Ultra-fast Buildathon

Deadline: **Mon Dec 21, 2026, 07:59 UTC**. Build window: **Dec 14–20, 2026**.
Submission platform: **HackerSquad**.
**Status: NOT SUBMITTED.** Nothing has been submitted or published to HackerSquad yet; the
remaining owner actions below are open and explicitly marked NOT DONE.

Rules checked on 2026-12-16 against the buildathon page (recorded in
`docs/nexus-build-log.md`): new project built during the build window; public repository;
meaningful Fireworks Nexus usage with usage proof; demo video with a human speaker (native
language allowed, AI-generated voiceover prohibited); track **Indie**; coding agent **OpenCode**
with model option **Nexus Auto** (`nexus-fireworks/auto`).

## Verified requirements

- [x] **Public GitHub repository**: https://github.com/dolev159/Nrea (visibility PUBLIC verified
      2026-12-16 via GitHub API; default branch `main`).
- [x] **New project started in the build window**: repository history starts 2026-12-15/16 UTC
      (`docs/nexus-build-log.md`, `docs/evidence/COMMITS.md`).
- [x] **Coding agent, model option and track disclosed**: OpenCode 1.19.6 + Fireworks Nexus Auto
      (`nexus-fireworks/auto`), track Indie — `docs/AI-DISCLOSURE.md`.
- [x] **AI assistance disclosure**: `docs/AI-DISCLOSURE.md` (includes the non-Nexus setup/scaffolding
      note for Claude Code).
- [x] **Meaningful Nexus usage evidence** (generated 2026-12-16 16:03 UTC):
      - `docs/evidence/SESSIONS.md`: 49 sessions, all 49 ran only on `nexus-fireworks/*`;
        8,367,967 input tokens and 2,720,003 output tokens. Private full session records are
        available to judges on request; the public summary is `docs/evidence/SESSIONS.md` +
        `docs/evidence/sessions.json`.
      - `docs/evidence/COMMITS.md`: commits carrying the `Coding-Agent: OpenCode (Fireworks Nexus,
        nexus-fireworks/auto)` trailer.
      - `docs/NEXUS-LOG.md`: per-task Nexus usage log with commit hashes.
      - `docs/nexus-build-log.md`: build timeline and rules notes.
      - `docs/nexus-dashboard-note.md`: note on what Nexus was used for + redaction checklist for
        the private dashboard screenshot.
      - Raw LLM benchmark runs through Nexus Auto: `benchmarks/raw/*/llm-*.json`,
        `benchmarks/raw/llm-budget-research/` (`docs/benchmark-results.md`,
        `docs/llm-budget-research.md`).
- [x] **Release gates and verification records**: `RELEASE-GATES.md`, `docs/support-matrix.md`,
      `docs/benchmark-results.md`, `docs/security-review.md`,
      `docs/security-review-round2.md`, `docs/security-review-round3.md`,
      `docs/security-review-round4.md`, `docs/security-review-round5.md`,
      `docs/security-review-round6.md`, `docs/competitor-comparison.md`,
      `docs/unreal-auditing.md`, `docs/godot-auditing.md`, `docs/server-isolation.md`,
      `docs/llm-budget-research.md`.
- [x] **Raw benchmark evidence and dashboards**: `benchmarks/raw/` (generic, .NET, JavaScript,
      Unity 6000.7.0f1 + 6000.6.11f1 + hardened + IL2CPP, Java/JAR + hardening, Electron/ASAR,
      WASM, native, Godot, Unreal, server isolation, asset encryption, LLM runs including
      `benchmarks/raw/llm-budget-research/summary.json`); rendered dashboards in
      `benchmarks/results/` (18 HTML files); summary in `docs/benchmark-results.md`.
- [x] **Verified live GitHub releases** (checked 2026-12-16 UTC with `gh release view/list` and
      `git ls-remote --tags origin`):
      - **v0.1.0** — https://github.com/dolev159/Nrea/releases/tag/v0.1.0, published
        2026-12-16T14:26:44Z, tag commit `d9c475cc2090a166c9b006a3b441d55d41865ab3`. Assets:
        `nrea-windows-x86_64.exe`, `nrea-linux-x86_64`, `nrea-macos-x86_64` and a `.sha256` for
        each. Release workflow run 49819283575: success.
      - **v0.2.0** — https://github.com/dolev159/Nrea/releases/tag/v0.2.0, published
        2026-12-16T15:53:39Z, annotated tag `9d77a1073ed098d30b212ba9949e3c975bc4c22d` → commit
        `0ea158ec71e8a2897fc2f492134d84897babd5b8`. Assets: the same three binaries + `.sha256`
        files. Release workflow run 49838076975: success.
      - **v0.3.0** — https://github.com/dolev159/Nrea/releases/tag/v0.3.0, tag commit `ce950a2`
        (workspace version `0.3.0`), published 2026-12-16T16:07:29Z. Release workflow run
        49841739667 succeeded (preflight green-CI gate, Windows/Linux/macOS builds, publish);
        `ci` 49841361603 and `secret-scan` 49841361630 green on `ce950a2`. Assets: the same three
        binaries + `.sha256` files. Verified with `scripts/verify-release.ps1` and
        `scripts/verify-release.sh` (hashes and smoke output in `docs/release-verification.md`);
        Windows and Linux binaries report `nrea 0.3.0`.
- [x] **CI evidence observed** (GitHub Actions):
      - `372e901` — `ci` run 49819818697: success (v0.1.0 line).
      - `0ea158e` — `ci` run 49837633535 success, `secret-scan` run 49837633465 success;
        tag `v0.2.0`: `ci` run 49838077124 success, `secret-scan` run 49838077547 success,
        `dogfood` run 49838077018 success, `release` run 49838076975 success.
      - `00ad85c` — `ci` run 49840341708 success, `secret-scan` run 49840341765 success,
        `dogfood` run 49840342075 success.
      - `b574537` — `secret-scan` run 49840829524 success; `ci` run 49840829378 success.
      - `ce950a2` (v0.3.0 tag commit) — `ci` run 49841361603 success, `secret-scan` run
        49841361630 success, release workflow 49841739667 success.
      - `18a1b5b` (cycle 6 merge) — `ci` 49843790358 success, `secret-scan` 49843790359 success,
        `dogfood` 49843790353 success.
- [x] **Secret scan on the working tree**: `python tools/secret_scan.py --all` (run before
      handoff; hooks also guard commits/pushes).

## Pending owner actions — NOT DONE

- [ ] **Demo video** — NOT DONE. Must include a human speaker explaining the project; AI-generated
      voiceover is prohibited. Script: `docs/demo-video-script.md` (updated to reflect measured
      Nexus Auto LLM runs, honest limits, v0.3.0 release and server-side authority).
- [ ] **Final project overview / submission write-up** — NOT DONE in HackerSquad. Draft material
      exists in `README.md` and `docs/launch-drafts.md` (drafts only, NOT PUBLISHED, owner approval
      required before posting anywhere).
- [ ] **Redacted Nexus dashboard screenshot** — NOT DONE. Capture the dashboard showing models,
      usage and estimated savings; hide email, API keys and billing details. Add the short note
      from `docs/nexus-dashboard-note.md`. Submitted privately with the entry, not committed.
- [ ] **Final `python tools/evidence.py` run and commit of `docs/evidence/`** — NOT DONE for the
      final submission commit (the checked-in evidence was generated 2026-12-16 16:03 UTC).
- [x] **v0.3.0 tag / release verification** — DONE: version bumped to `0.3.0` (`ce950a2`), CI green,
      tag pushed, release workflow 49841739667 green, live assets + SHA-256 verified by
      `scripts/verify-release.ps1`/`.sh` (Windows/Linux smoke `nrea 0.3.0`); documented in
      `docs/release-candidate.md` and `docs/release-verification.md`. Cycle 6/7 changes remain
      untagged on development branches pending a later release.
- [ ] **HackerSquad submission** — NOT DONE. Submit before Mon Dec 21, 2026, 07:59 UTC with the
      public repo, demo video, track Indie, coding agent OpenCode + Nexus Auto, AI disclosure and
      private Nexus proof.
- [ ] **Optional booster posts (LinkedIn / X) with link + screenshot** — NOT DONE; owner approval
      required; nothing has been published.

## Notes for reviewers

- All claims above are either verified live (GitHub API/release/tag/CI queries on 2026-12-16 UTC)
  or point to committed evidence in this repository.
- Honest gaps are listed in `docs/benchmark-results.md` and `docs/release-candidate.md`: human
  software-understanding benchmark NOT MEASURED; macOS binary published but not runtime-verified;
  external tools other than gitleaks not installed (UNKNOWN/SKIPPED); Unreal/Electron adapters
  tested on synthetic fixtures only; Godot PCK tested on a synthetic fixture; binary
  rewriting/virtualization not implemented.
