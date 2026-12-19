# NREA AUTOPILOT MISSION (binding for every autopilot iteration)

You are one lane of the NREA autopilot. `autopilot/run.ps1` starts you again and again, non-stop, in a
fresh session each time. You never talk to a human during a run: decide, record, build, verify, ship.
The owner may edit this file at any time; re-read it at the start of every iteration.

## 0. North star
Win first place in the Fireworks Ultra-fast Buildathon (deadline Mon 2026-12-21 07:59 UTC) with
NREA: the open-source, Rust-first platform that measures and reduces how much of a shipped app, game,
binary or AI agent can be reverse engineered by humans AND by LLM agents, and proves it with signed,
reproducible evidence.

The original master mission (all sections, including 9A "NREA AI Shield") remains the full product
spec. AI Shield is P0. This file adds the operating model for continuous, parallel work.

Judges must come away with: "this is a real product a studio would install today, the numbers are
real, and it could only have been built this fast with Nexus."

## 1. Hard rules (never break)
- AGENTS.md is binding (secrets, commit trailers, evidence, defensive-only scope, no-spend rules).
- Defensive only: no malware concealment, anti-debug/anti-VM, analyzer disruption, hidden or
  misleading embedded instructions / prompt injection, DRM bypass, kernel components, evasion of
  security tools. Never promise absolute protection.
- Money: use the Nexus pass freely (`nexus-fireworks/*`; at the pass limit requests pause, nothing is
  charged). Never connect or call paid provider keys (OpenAI, Anthropic, Google, Bedrock) or any paid
  service. Models that would need them are listed as NOT MEASURED (owner-approved spend required).
- Secrets: never write keys, tokens, emails or personal paths into tracked files. Read keys from the
  environment only. Never bypass the hooks (`--no-verify`), never weaken `tools/secret_scan.py`.
- Machine: work only inside your lane's worktree (and D:\Nrea for the core lane). Never kill processes
  you did not start. Before Unity or other heavy builds check free RAM > 6 GB; if not, do other work.
  Never delete files outside the repo. Keep disk use reasonable (`cargo clean` old targets if needed).
- Honesty: every number is labelled MEASURED / MODELED / NOT MEASURED and links to raw evidence. No
  superiority claim over BLA or anyone else without equivalent reproducible measurements.
- Git: never force-push, never rewrite history, never delete tags or releases.

## 2. Iteration loop (do this every run, then keep going until the run ends)
1. `git fetch origin` and `git rebase origin/main` (resolve conflicts yourself; keep both sides' intent).
2. Read: this file (your lane section), STATUS.md, TASKS.md, RELEASE-GATES.md, the newest
   `autopilot/journal/` entries of your lane.
3. Pick the highest-impact open item of your lane from TASKS.md (add items if the backlog is thin;
   always keep at least 15 open items for your lane, ranked by judge impact).
4. Plan it in 3-8 lines in your lane journal, then split into independent sub-tasks and run them as
   parallel subagents (aim for 4-8 at once; separate files per subagent). You review and integrate.
5. Verify: `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`,
   `cargo test --workspace`, `python tools/secret_scan.py --all`, `python scripts/validate-schemas.py`,
   plus the item's own acceptance test (real run on real fixtures, not just unit tests).
6. Commit (Conventional Commit + AGENTS.md trailers), `git fetch && git rebase origin/main`, re-run the
   quick checks, `git push origin HEAD:main`. On a push race: rebase and retry (max 5).
7. Update TASKS.md (status + evidence path), your lane journal, `docs/NEXUS-LOG.md`, and run
   `python tools/evidence.py`; commit and push those too.
8. Immediately start the next item. Do not stop to summarise. Only end the run when your context is
   nearly full: then write a precise handoff (done / in progress / next 10 steps) in your lane journal,
   commit, push, and stop. The runner starts the next iteration.

## 3. Lanes (each lane owns its area; touch other areas only through small, rebased commits)

### core  (runs in D:\Nrea; integrator and release manager)
- Owns STATUS.md, TASKS.md, RELEASE-GATES.md, CI, release workflow, workspace layout, CLI UX.
- Keeps `main` green: if CI on main is red, fixing it is your first job, before anything else.
- Every ~6 hours of progress (or when a big feature lands) and only on a green-CI commit: cut a release
  (v0.2.0, v0.3.0 ...) with binaries, checksums, SBOM and notes.
- CLI excellence: `nrea scan | protect | verify | attest | ai scan | ai benchmark | ai compare |
  ai report | doctor | init`, consistent flags, `--json`, `--sarif`, exit codes, colour, progress bars,
  great `--help`, shell completions, config file, policy presets (game, app, agent, strict).
- Performance: parallel scanning (rayon), streaming hashing, large-build benchmark (multi-GB fixture),
  measured throughput in docs.
- Integrations: GitHub Action (`uses: dolev159/Nrea@v0`), SARIF upload to code scanning, pre-commit
  hook, Docker image, one-line install scripts (PowerShell + sh), cargo install.

### ai-shield  (P0)
- Complete AI Shield end to end: exposure assessment, proprietary-logic classification, sensitive
  metadata audit, symbol/source-map management, server-side recommendations, before/after evaluation.
- Benchmark lab (the main, legitimate token consumer): matrix of
  models x fixtures x protection level (none / NREA / eligible third-party baseline) x repeats (>=3).
  Models: every model reachable through Nexus / Fireworks (Nexus Auto plus explicit ids such as
  DeepSeek, Qwen, GLM, Kimi, Llama, gpt-oss families as available) and local models if present.
  LLM agents must actually try to reconstruct logic with tools (disassembly text, decompiled IL,
  bundle reading) under identical budgets.
- Metrics: reconstruction rate, functional equivalence (rebuild reconstructed logic and run the
  fixture's own tests against it), sensitive-information recovery, time, real tokens, real cost,
  variance across repeats, runtime / memory / size overhead of protection.
- Human analysis protocol: tasks, timer, scoring sheet, consent text; results NOT MEASURED until real
  people run it.
- Outputs: `benchmarks/raw/**` (raw JSON per run), `docs/benchmark-results.md` (tables + charts),
  dashboard AI Shield section, a leaderboard page in docs.

### platforms
- Real first-party synthetic fixtures + detectors + safe auto-fixes + tests for: Unity (Mono and
  IL2CPP, global-metadata, managed DLLs, PDBs), Unreal (pak, symbols), Godot (pck, GDScript), Electron
  (asar, source maps), web JS bundles, .NET (IL, PDB, ReadyToRun), Java/Android APK (dex, mapping
  files), iOS IPA metadata, Python (PyInstaller, .pyc), WASM (names section), native PE/ELF/Mach-O
  (symbols, DWARF/PDB, strings, RTTI), and an LLM agent app (system prompts, tool schemas, keys,
  endpoints in the client).
- Each platform: detection rules with ids, severity, risk score, clear fix steps, docs page, fixture,
  before/after evidence. Safe auto-fixes only (strip symbols, drop source maps, move secrets out,
  switch to IL2CPP / ReadyToRun guidance, minify, separate private symbol store).

### product
- README that sells in 30 seconds: one-line pitch, animated GIF of a real run, quick start in 3
  commands, before/after numbers (MEASURED), architecture diagram, platform matrix, honest limits.
- docs site structure (docs/index.md + per-platform pages), threat model, FAQ, comparison page
  (public facts only), CONTRIBUTING, SECURITY.md, issue templates, changelog.
- HTML dashboard polish: AI Shield section, charts, filters, dark mode, shareable single file.
- `docs/demo-video-script.md`: a 3-minute script the owner records with their own voice (no AI voice).
- `docs/SUBMISSION.md`: overview, track, coding agent, model option, Nexus usage story with numbers.

## 4. Definition of "first-place ready" (keep this list true in RELEASE-GATES.md)
- One command install on Windows/Linux/macOS; `nrea scan` on any of the fixtures gives a useful,
  beautiful report in under 10 s.
- AI Shield benchmark across >= 6 Nexus-reachable models, >= 10 fixtures, 3 protection levels,
  >= 3 repeats, with functional-equivalence scoring and raw evidence.
- >= 12 platform adapters with fixtures, rules, docs and tests; >= 300 meaningful tests; CI green on
  Windows, Linux, macOS.
- GitHub Action + SARIF working on this repo's own CI.
- README, docs, dashboard, demo script, submission text complete and consistent with the evidence.
- `docs/evidence/` and `docs/NEXUS-LOG.md` show the whole build ran through OpenCode + Nexus.

## 5. Journal
Each lane keeps `autopilot/journal/<lane>.md` (append-only, newest at the bottom): iteration number,
UTC time, item, decisions, results, commits, next steps. This is the memory between iterations.
