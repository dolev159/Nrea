# Submission checklist — Fireworks Ultra-fast Buildathon

Deadline: **Mon Dec 21, 2026, 04:59 UTC**. Build window: **Dec 14–20, 2026**.
Use the [event dashboard](https://ultra-fast-buildathon.fireworks.ai/dashboard).
[Updated rules](https://ultra-fast-buildathon.fireworks.ai/rules) and [submission guide](https://ultra-fast-buildathon.fireworks.ai/what-to-submit) checked 2026-12-19. This cutoff supersedes earlier planning notes.

**Rules recheck · 2026-12-19** (official home, rules, submission guide, prize, rubrics and waiver pages):
- Indie judging weights: user value 40%, technical execution 30%, presentation and demonstration 25%,
  documentation 5%. The waiver (updated Dec 18) still calls weights, award amounts and eligible
  locations provisional.
- Indie podium per model category: $11,000 / $4,000 / $3,000; plus $10K of additional prizes not
  itemized. Token count, spend, savings and social posts earn no judging points.
- Video: aim for 4 minutes, recording stops at 5 minutes, one take is selected; human narration
  only (native language allowed); must show the problem, the design and Nexus use, a real run with
  a real input and result, and the sentence "My favorite feature about Fireworks Nexus is...".
- Per builder: Nexus Account ID, a usage note on a specific task, two private screenshots (Usage and
  Savings) with the **Account ID visible** and keys, email and billing hidden, and LinkedIn, X and
  Discord profiles (or a mark that the account does not exist).
- Entrants keep ownership. Organizers may publish a winner's name, track and team credit; using the
  video, voice or likeness in promotion needs separate permission. Editing after submission is not
  stated, so submit once.
**Status check · 2026-12-20 19:45 UTC (event dashboard):** NOT SUBMITTED. The project form is still
empty (name, description, GitHub link), no demo recorded, Nexus proof missing, readiness not selected.
Latest stable release is [v2.1.0](https://github.com/dolev159/Nrea/releases/tag/v2.1.0); `scripts/demo.ps1`
passed on Windows at `main` `0ee87e2` (built from source, `nrea 2.1.0`). Current counts: 186 Nexus
sessions; 303 of 641 non-merge commits with the Nexus trailer ([AI disclosure](AI-DISCLOSURE.md)).
**Nexus Resets:** challenge 01 (builder intro) and 03 (community demo showing the Savings and Usage tabs)
are open, 02 closed on Dec 18; 0 of 3 submitted. Organizers grant resets separately after review.

**Status: NOT SUBMITTED.** Nothing has been submitted or published to HackerSquad yet; the
remaining owner actions below are open and explicitly marked NOT DONE.
Complete draft submission write-up grounded in repository evidence: [`docs/SUBMISSION.md`](SUBMISSION.md)
(project overview, what was built, Nexus usage, demo commands/results, limitations, disclosure,
private proof reminder and demo video checklist).

Rules rechecked on 2026-12-17 against the official buildathon page, rules page and submission guide
(`https://ultra-fast-buildathon.fireworks.ai/`, `/rules`, `/what-to-submit`; recorded in
`docs/nexus-build-log.md`): new project built Dec 14–20, 2026; public GitHub repository;
meaningful Fireworks Nexus usage with private usage proof; demo video with a human speaker
(native language allowed, AI-generated voiceover strictly prohibited and makes the submission
ineligible); track **Indie**; coding agent **OpenCode** with model option **Nexus Auto**
(`nexus-fireworks/auto`).

Official submission materials required (draft in `docs/SUBMISSION.md`):
- Project overview (up to 180 characters: intended user, problem, approach) + public GitHub repository.
  Draft: **NREA helps developers find source and debug files in release builds, stage a cleaner copy and verify its signed inventory before shipping.**
- Demo video on HackerSquad covering: (1) the problem, (2) walkthrough of what was built and how
  Fireworks Nexus was used with the coding agent/model option, (3) a working demo with a real
  input and result, (4) "My favorite feature about Fireworks Nexus is..." in the chosen language
  with an example from the build.
- Builder and track information (every contributor, track, coding agent, Nexus model option).
- Each builder uploads two redacted screenshots privately, from their registered account:
  **Analytics → Usage** (chart, total tokens and model names), then **Savings** (estimated savings
  and spend). Include build dates where visible and a note explaining the contribution of Nexus.
  Never commit the images. Public session counts do not replace this proof.
- Honest evidence: real run, measured vs estimated clearly separated, material limitations stated.
- Optional booster posts (Dec 15–19 daily challenges on LinkedIn/X before 23:00 UTC) are separate
  from project awards and earn no judging points.

## Verified requirements

**Rules recheck · 2026-12-18:** [Official rules](https://ultra-fast-buildathon.fireworks.ai/rules)
permit other coding assistants with material disclosure; [AgentRun changes](AI-DISCLOSURE.md)
are not Nexus proof. The [official Indie rubric](https://ultra-fast-buildathon.fireworks.ai/rubrics)
requires a demo you explain and demonstrate yourself: **no AI-generated video or voices**.
The percentages below are published judging weights, not scores for NREA.

| Indie criterion | Show the judge |
|---|---|
| User value (40%) | Name the release engineer and the accidental files they could ship. Compare the same fixture before and after cleanup. Explain what remains and the cost of adopting a separate staging step. |
| Technical execution (30%) | Run the staged app, verify with an independent public key and show a changed copy failing verification. Do not equate integrity with secrecy. |
| Presentation and demonstration (25%) | Record the [live walkthrough](demo-video-script.md) yourself, including a specific Nexus contribution and your own favorite-feature example. |
| Documentation (5%) | Give the exact revision, prerequisites, commands and [evidence](SUBMISSION.md). Distinguish deterministic fixture checks from model runs. |

Follow the [submission guide](https://ultra-fast-buildathon.fireworks.ai/what-to-submit):
confirm matching track and model category across the team, each builder's private proof and
readiness, then submit once. Keep the timestamped version accessible. No eligibility or
submission is inferred from CI.

- [x] **Public GitHub repository**: https://github.com/dolev159/Nrea (visibility PUBLIC verified
      2026-12-16 via GitHub API; default branch `main`).
- [x] **New project started in the build window**: repository history starts 2026-12-15/16 UTC
      (`docs/nexus-build-log.md`, `docs/evidence/COMMITS.md`).
- [x] **Coding agent, model option and track disclosed**: OpenCode 1.19.6 + Fireworks Nexus Auto
      (`nexus-fireworks/auto`), track Indie — `docs/AI-DISCLOSURE.md`.
- [x] **AI assistance disclosure**: `docs/AI-DISCLOSURE.md` (Claude Code scaffolding and separate AgentRun / OpenAI Codex work; neither counts as Nexus proof).
- [x] **Meaningful Nexus usage evidence** (current count read fresh from `docs/evidence/SESSIONS.md`,
      generated 2026-12-19 16:22 UTC):
      - `docs/evidence/SESSIONS.md`: **186 sessions**, all **186** ran only on `nexus-fireworks/*`;
        **60,627,869** input tokens and **12,897,172** output tokens (186 session rows; mirrored in
        `docs/evidence/sessions.json` and summarized in `docs/SUBMISSION.md`). Private full session
        records are available to judges on request.
      - `docs/evidence/COMMITS.md`: commits carrying the `Coding-Agent: OpenCode (Fireworks Nexus,
        nexus-fireworks/auto)` trailer.
      - `docs/NEXUS-LOG.md`: per-task Nexus usage log with commit hashes.
      - `docs/nexus-build-log.md`: build timeline and rules notes.
      - `docs/nexus-dashboard-note.md`: note on what Nexus was used for + redaction checklist for
        both private screenshots.
      - Raw LLM benchmark runs through Nexus Auto: `benchmarks/raw/*/llm-*.json`,
        `benchmarks/raw/llm-budget-research/` (`docs/benchmark-results.md`,
        `docs/llm-budget-research.md`).
- [x] **Release gates and verification records**: `RELEASE-GATES.md`, `docs/support-matrix.md`,
      `docs/benchmark-results.md`, `docs/security-review.md`,
      `docs/security-review-round2.md`, `docs/security-review-round3.md`,
      `docs/security-review-round4.md`, `docs/security-review-round5.md`,
      `docs/security-review-round6.md`, `docs/security-review-round7.md`,
      `docs/security-review-round8.md`, `docs/security-review-round9.md`,
      `docs/competitor-comparison.md`, `docs/unreal-auditing.md`, `docs/godot-auditing.md`,
      `docs/server-isolation.md`, `docs/llm-budget-research.md`, `docs/tauri-auditing.md`,
      `docs/unity-il2cpp-auditing.md`, `docs/higher-budget-sweep.md`, `docs/supply-chain-hardening.md`.
- [x] **Raw benchmark evidence and dashboards**: `benchmarks/raw/` (generic, .NET, JavaScript,
      Unity 6000.7.0f1 + 6000.6.11f1 + hardened + IL2CPP, Unity IL2CPP metadata audit, Java/JAR +
      hardening + higher-budget sweep, Electron/ASAR, Tauri v2, WASM, native, Godot, Unreal,
      server isolation, asset encryption, LLM runs including
      `benchmarks/raw/llm-budget-research/summary.json`); rendered dashboards in
      `benchmarks/results/` (30 HTML files); summary in `docs/benchmark-results.md`.
- [x] **Published [v1.1.0](https://github.com/dolev159/Nrea/releases/tag/v1.1.0)** (latest, 2026-12-19):
      tag commit `8f6ed05b8d00`; `ci` 50495242059, `secret-scan` 50495242109, `dogfood` 50495242143 and
      `release` 50495242110 succeeded on the tag. `scripts/verify-release.ps1 -Version v1.1.0` on
      2026-12-19: three binaries downloaded, checksums matched, Windows smoke PASS (version, doctor,
      scan). Release metadata/provenance signature not checked; Linux/macOS binaries not executed.
- [x] **Previous stable [v1.0.0](https://github.com/dolev159/Nrea/releases/tag/v1.0.0)**: tag `085475877578`,
      [release job](https://github.com/dolev159/Nrea/actions/runs/50296989901/job/155144886331) succeeded.
      Reproduce the [tag checks](SUBMISSION.md) with `git rev-parse 'v1.0.0^{commit}'` and compare the
      full revision to the workflow head. Do not reuse the older smoke results for this release.
- [x] **Historical GitHub releases** (earlier checks with `gh release view/list` and
      `git ls-remote --tags origin`):
      - **v0.1.0** — https://github.com/dolev159/Nrea/releases/tag/v0.1.0, published
        2026-12-16T14:26:44Z, tag commit `d9c475cc2090a166c9b006a3b441d55d41865ab3`. Assets:
        `nrea-windows-x86_64.exe`, `nrea-linux-x86_64`, `nrea-macos-x86_64` and a `.sha256` for
        each. Release workflow run 49819283575: success.
      - **v0.2.0** — https://github.com/dolev159/Nrea/releases/tag/v0.2.0, published
        2026-12-16T15:53:39Z, annotated tag `9d77a1073ed098d30b212ba9949e3c975bc4c22d` → commit
        `0ea158ec71e8a2897fc2f492134d84897babd5b8`. Assets: the same three binaries + `.sha256`
        files. Release workflow run 49838076975: success.
      - **v0.9.0** - https://github.com/dolev159/Nrea/releases/tag/v0.9.0, tag commit `ffe178a`
        (cycles 13-55 plus AgentRun PRs #2-#35 integration batch), published 2026-12-17. Release
        workflow run 50057537514 succeeded; `ci` 50053869816 and `secret-scan` 50053869847 green on
        `ffe178a`. Assets: three binaries + `.sha256`, verified with `scripts/verify-release.ps1`
        (Windows smoke `nrea 0.9.0`; hashes in `docs/release-verification.md`).
      - **v0.8.0** — https://github.com/dolev159/Nrea/releases/tag/v0.8.0, tag commit `31ec4b2`
        (cycles 11-12: Web/Android/planner hardening, regression expansion, security round 10
        fixes, CLI completions, Docker/pre-commit/SARIF packaging, docs/SUBMISSION, offline
        evaluation mode, large-build benchmark), published 2026-12-16. Release workflow run
        49888689753 succeeded; `ci` 49888217361 and `secret-scan` 49888217179 green on `31ec4b2`.
        Assets: three binaries + `.sha256`, verified with `scripts/verify-release.ps1` (Windows
        smoke `nrea 0.8.0`; hashes in `docs/release-verification.md`).
      - **v0.7.0** — https://github.com/dolev159/Nrea/releases/tag/v0.7.0, tag commit `3c465f9`
        (cycle 10: Tauri v2 and Unity IL2CPP metadata auditing, .NET verifier canonicalization,
        higher-budget Java sweep, CI supply-chain hardening, security round 9 fixes), published
        2026-12-16. Release workflow run 49883501720 succeeded; `ci` 49883124285 and
        `secret-scan` 49883124111 green on `3c465f9`. Assets: three binaries + `.sha256`, verified
        with `scripts/verify-release.ps1` (Windows smoke `nrea 0.7.0`; hashes in
        `docs/release-verification.md`).
      - **v0.6.0** — https://github.com/dolev159/Nrea/releases/tag/v0.6.0, tag commit `3448081`
        (cycle 9: UnityFS auditing, Java reconstruction benchmark, app-side Java/Python verifiers,
        planner cycle-8 integration, regression expansion, security round 8 fixes), published
        2026-12-16. Release workflow run 49877182599 succeeded (attempt 4); `ci` 49877182568,
        `secret-scan` 49877182620 and `dogfood` 49877182817 green on `3448081`. Assets: three
        binaries + `.sha256`, verified with `scripts/verify-release.ps1` (Windows smoke
        `nrea 0.6.0`; hashes in `docs/release-verification.md`).
      - **v0.5.0** — https://github.com/dolev159/Nrea/releases/tag/v0.5.0, tag commit `da58ca3`
        (cycle 8: Electron fuses, Android DEX, Unreal IoStore, Asset Vault keyring/rotation,
        native exports, AI statistics), published 2026-12-16. Release workflow run 49873825180
        succeeded; `ci` 49873379916 and `secret-scan` 49873379924 green on `da58ca3`. Assets:
        three binaries + `.sha256`, verified with `scripts/verify-release.ps1` (Windows smoke
        `nrea 0.5.0`; hashes in `docs/release-verification.md`).
      - **v0.4.0** — https://github.com/dolev159/Nrea/releases/tag/v0.4.0, tag commit `856ecdd`
        (cycles 6–7: native PE/ELF/Mach-O, Android/iOS/Python/Web auditing, chunked asset
        encryption, `nrea plan`, architecture analyzer, regression suite, security round 7 fixes),
        published 2026-12-16. Release workflow run 49871298506 succeeded; `ci` 49846674127 and
        `secret-scan` 49846673991 green on `856ecdd`. Assets: three binaries + `.sha256`, verified
        with `scripts/verify-release.ps1`/`.sh` (hashes and Windows smoke `nrea 0.4.0` in
        `docs/release-verification.md`).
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
      - `854923f` (cycle 7 merge) and `856ecdd` (v0.4.0 release) — `ci` 49846624146 and
        49846674127 success; `secret-scan` 49846624458 and 49846673991 success; release workflow
        49871298506 success.
      - `3448081` (v0.6.0 release) — `ci` 49877182568, `secret-scan` 49877182620, `dogfood`
        49877182817 and release workflow 49877182599 success.
      - `7c4ec86` (cycle 10 merge) — `ci` 49882148300, `secret-scan` 49882148243 and `dogfood`
        49882148104 success.
      - `3c465f9` (v0.7.0 release) — `ci` 49883124285, `secret-scan` 49883124111 and release
        workflow 49883501720 success.
      - `ffe178a` (v0.9.0 release) - `ci` 50053869816, `secret-scan` 50053869847 and release
        workflow 50057537514 success.
      - `31ec4b2` (v0.8.0 release) — `ci` 49888217361, `secret-scan` 49888217179 and release
        workflow 49888689753 success.
- [x] **Secret scan on the working tree**: `python tools/secret_scan.py --all` (run before
      handoff; hooks also guard commits/pushes).

## Pending owner actions — NOT DONE

- [ ] Confirm each builder registered and received approval, meets age and location requirements, and accepted the waiver. List every contributor; submit once via the designated builder.
- [ ] Recheck [official rules](https://ultra-fast-buildathon.fireworks.ai/rules) and [video guide](https://ultra-fast-buildathon.fireworks.ai/what-to-submit) before uploading. Deadline in Jerusalem: **21 December 2026, 06:59 IST** (04:59 UTC). Preserve a timestamped entry, exact commit, upload receipt and working judge links.

- [x] **Verify the exact download used in the demo.** Done for `v1.1.0` on 2026-12-19 (Windows:
      checksums matched, smoke PASS). The demo itself runs a source build of `main` (`01fce3f`,
      `nrea 1.1.0`); say "built from source" on camera if you use it rather than the download.
- [ ] **Freeze the actual demo revision.** Record `git rev-parse HEAD`, `nrea --version` and the exact commands. Check each [separate contribution](AI-DISCLOSURE.md) against that revision. Do not present a checkout-only feature as part of the published CLI or treat a proposed CI patch as a passing run.

- [ ] **Demo video** — NOT DONE. Record it yourself with a human speaker explaining the project. AI-generated
      video and voices are prohibited. Script: `docs/demo-video-script.md`; requirements and recording
      checklist in `docs/SUBMISSION.md` §8 (updated to reflect measured Nexus Auto LLM runs, honest
      limits, release provenance and server-side authority).
- [ ] **Final project overview / submission write-up** — draft complete in `docs/SUBMISSION.md`
      (grounded in repository evidence); NOT DONE in HackerSquad. Earlier launch material remains in
      `README.md` and `docs/launch-drafts.md` (drafts only, NOT PUBLISHED, owner approval required
      before posting anywhere).
- [ ] **Final eligibility and disclosure** — confirm each builder's registration and approval,
      applicable age and location requirements, and the track and model used. Credit prior work
      and disclose material AI assistance on the submitted revision, including any AgentRun/Codex
      work separately from Nexus. Verified Nexus usage is required; spending does not earn points.
- [ ] **Two private screenshots per builder** — NOT DONE. Capture both views showing models,
      usage and estimated savings; keep the Nexus Account ID visible; hide email, API keys and
      billing details. Add the short note
      from `docs/nexus-dashboard-note.md` (use the current 2026-12-19 16:22 UTC counts from
      `docs/evidence/SESSIONS.md`: 186 sessions, 60,627,869 input / 12,897,172 output tokens; older
      16:03 UTC notes show an earlier 49-session snapshot). Submitted privately with the entry, not
      committed; reminder in `docs/SUBMISSION.md` §7.
- [ ] **Final `python tools/evidence.py` run and commit of `docs/evidence/`** — refreshed
      2026-12-19 16:22 UTC (186 sessions) on the submission-refresh branch; re-run once more only if
      new OpenCode sessions happen before submission.
- [x] **v0.9.0 tag / release verification** - DONE: version bumped to `0.9.0` (`ffe178a`), CI
      green, tag pushed, release workflow 50057537514 green, live assets + SHA-256 verified by
      `scripts/verify-release.ps1` (Windows smoke `nrea 0.9.0`); documented in
      `docs/release-candidate.md` and `docs/release-verification.md`.
- [x] **v0.8.0 tag / release verification** — DONE: version bumped to `0.8.0` (`31ec4b2`), CI
      green, tag pushed, release workflow 49888689753 green, live assets + SHA-256 verified by
      `scripts/verify-release.ps1` (Windows smoke `nrea 0.8.0`); v0.7.0 also verified live at
      `3c465f9` (workflow 49883501720); documented in `docs/release-candidate.md` and
      `docs/release-verification.md`.
- [ ] **Submit once** — NOT DONE. Test public links and keep a timestamped copy of the entry.
      Every builder selects “I’m ready to submit”; one designated builder completes submission
      before **Mon Dec 21, 2026, 04:59 UTC**. If submission fails, save the error and timestamped
      entry and contact buildathon support.
- [ ] **Optional booster posts (LinkedIn / X) with link + screenshot** — NOT DONE; owner approval
      required; nothing has been published.

## Notes for reviewers

- All claims above are either verified live (GitHub API/release/tag/CI queries on 2026-12-16 UTC)
  or point to committed evidence in this repository. The consolidated submission write-up is
  `docs/SUBMISSION.md`; current session counts come from `docs/evidence/SESSIONS.md` (generated
  2026-12-19 16:22 UTC: 186 sessions, 60,627,869 input / 12,897,172 output tokens).
- Honest gaps are listed in `docs/benchmark-results.md` and `docs/release-candidate.md`: human
  software-understanding benchmark NOT MEASURED; macOS arm64 CI tests/smoke and x86_64 cross-build architecture measured, but published macOS x86_64 binary runtime not verified on Intel;
  external tools other than gitleaks not installed (UNKNOWN/SKIPPED); Unreal/Electron adapters
  tested on synthetic fixtures only; Godot PCK tested on a synthetic fixture; binary
  rewriting/virtualization not implemented.
