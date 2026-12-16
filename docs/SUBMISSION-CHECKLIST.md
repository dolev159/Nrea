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
      - **v0.3.0** — **NOT VERIFIED / PENDING**. At the 2026-12-16 check time there is no remote
        `v0.3.0` tag and `gh release view v0.3.0` returns "release not found"; GitHub API
        `git/ref/tags/v0.3.0` returns 404. Candidate commit is `b574537` on `main` /
        `feat/protection-cycle6`. Also note `Cargo.toml` workspace version is still `0.2.0` at
        `b574537` (a binary built there reports `nrea 0.2.0`), so a version bump is needed before
        tagging a 0.3.0 release. Leave this box unchecked until the tag, release assets and
        checksums are verified live.
- [x] **CI evidence observed** (GitHub Actions):
      - `372e901` — `ci` run 49819818697: success (v0.1.0 line).
      - `0ea158e` — `ci` run 49837633535 success, `secret-scan` run 49837633465 success;
        tag `v0.2.0`: `ci` run 49838077124 success, `secret-scan` run 49838077547 success,
        `dogfood` run 49838077018 success, `release` run 49838076975 success.
      - `00ad85c` — `ci` run 49840341708 success, `secret-scan` run 49840341765 success,
        `dogfood` run 49840342075 success.
      - `b574537` — `secret-scan` run 49840829524 success; `ci` run 49840829378 success
        (completed 2026-12-16T16:05:04Z; `schemas-and-secrets` and `rust` jobs both success).
- [x] **Secret scan on the working tree**: `python tools/secret_scan.py --all` (run before
      handoff; hooks also guard commits/pushes).

## Pending owner actions — NOT DONE

- [ ] **Demo video** — NOT DONE. Must include a human speaker explaining the project; AI-generated
      voiceover is prohibited. Script: `docs/demo-video-script.md` (note: the script still contains
      stale lines about "no paid model calls were made" and "clean OS/VM install test is pending";
      align those with `docs/benchmark-results.md` and `docs/release-candidate.md` before recording).
- [ ] **Final project overview / submission write-up** — NOT DONE in HackerSquad. Draft material
      exists in `README.md` and `docs/launch-drafts.md` (drafts only, NOT PUBLISHED, owner approval
      required before posting anywhere).
- [ ] **Redacted Nexus dashboard screenshot** — NOT DONE. Capture the dashboard showing models,
      usage and estimated savings; hide email, API keys and billing details. Add the short note
      from `docs/nexus-dashboard-note.md`. Submitted privately with the entry, not committed.
- [ ] **Final `python tools/evidence.py` run and commit of `docs/evidence/`** — NOT DONE for the
      final submission commit (the checked-in evidence was generated 2026-12-16 16:03 UTC).
- [ ] **v0.3.0 tag / release verification (if releasing v0.3.0 before submission)** — NOT DONE:
      bump version, tag from a green-CI commit, wait for the `release` workflow, verify live
      release URL + assets + checksums, then update this checklist and `docs/release-candidate.md`.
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
