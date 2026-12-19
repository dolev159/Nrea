# Demo video script (human-narrated, target 4–5 minutes)

Rules reminder: the demo video must include a human speaker explaining the project. Native language is
allowed. AI-generated voiceover is strictly prohibited. Record real terminal output only; do not edit
metrics or use simulated screenshots.

Before recording, show `git rev-parse HEAD` and run `--version` on the exact executable used.
The [demo script](../scripts/demo.ps1) builds from source. Label that output as a checkout
build, not a download test. Only claim the [released version](SUBMISSION.md) if the build
and revision match. Use a clean copy with no private files on screen.

## 0:00–0:30 — Hook (speaker on camera or voice over screen recording)
"This is NREA — Protect. Verify. Prove. It's an open-source, local-first toolkit for developers who
ship software and games, built for the AI era. I'll show a real .NET release, find what it accidentally
leaks, protect it without breaking it, verify it, catch tampering, and measure what remains."

## 0:30–1:15 — Baseline works, NREA finds exposure
Run:
```powershell
powershell -ExecutionPolicy Bypass -File scripts/demo.ps1
```
Show the `.NET` self-test PASS. Show `nrea scan` findings: shipped developer notes, development config,
PDB symbols, rule file; explain severities and remediation. Point at the HTML dashboard.

## 1:15–2:00 — Dry-run and staged protection
Show `nrea protect ... --dry-run` printing the plan and confirming no output directory was created.
Show real protect with an Ed25519 key: files copied, removed, archived to a private folder outside
the public output; deterministic manifest + signature; original untouched. Protect exits 1 here on purpose: two high findings
remain that need a source change, and NREA reports them instead of hiding them.

## 2:00–2:45 — Protected app still works, integrity verified, tampering caught
Run the protected `Nrea.Demo.exe --self-test` → PASS. Run `nrea verify --public-key ...` → OK.
Append one byte to a runtime config in a copy and run `nrea verify` again → FAILED with `[modified]`.

## 2:45–3:30 — AI Shield: measure, don't guess
Run `nrea ai benchmark baseline --protected protected --tasks benchmarks/tasks/dotnet-demo.json`.
Show deterministic oracle: baseline 7/7 exposed → protected 2/7 exposed; explain the 2 remaining are
expected runtime material (dependency metadata, compiled assembly) that NREA doesn't rewrite.
State clearly: the deterministic oracle is MEASURED; Nexus Auto LLM exposure and functional
reconstruction runs are MEASURED with raw evidence and honest limitations (obfuscation did not stop
reconstruction of small synthetic logic; larger-budget results are mixed and documented in
`docs/llm-budget-research.md`); human task success is NOT MEASURED (harness ready, no participants).
Mention no prompt injection or analyzer disruption is used.

## 3:30–4:15 — Evidence, limitations, call to action

If including the development experiments, show the [client controls](../EVIDENCE-INDEX.md) and explain: “We checked which declarations shipped, not whether a model could infer the rules.” Credit AgentRun / OpenAI Codex separately from the specific Nexus work shown.
Show `benchmarks/raw/`, `benchmarks/results/*.html`, `docs/benchmark-results.md`, `RELEASE-GATES.md`,
`docs/security-review-round11.md` (or round 10) and the GitHub release (`v1.0.0`). Optionally show
`nrea harden` on the JS fixture or the Godot/Unreal/Android/Python audit fixtures.
Say honestly: client-side protection is tamper evidence and defense-in-depth, not an unbreakable
wall; keep secrets and authoritative logic server-side (server-isolation demo); some platform
adapters are experimental and not tested on real editor/toolchain output; macOS arm64 CI tests/smoke
and x86_64 cross-build architecture are measured, but the published macOS x86_64 binary has not been
executed on an Intel Mac. Invite contributions (MIT) and thank the Fireworks Ultra-fast Buildathon /
Nexus Auto.

## Required submission structure (official guide, fetched 2026-12-16)
The video must cover, with a human speaker: (1) the problem and intended user, (2) walkthrough of
what was built and how Fireworks Nexus was used with the coding agent/model option, (3) a working
demo with a real input and result, (4) the phrase "My favorite feature about Fireworks Nexus is…"
in the chosen language with a concrete example from this build. AI-generated voiceover is
strictly prohibited.

## Show a verifiable Nexus contribution

Use the [provenance walkthrough](nexus-dashboard-note.md) only if it matches your own work.
Point to the relevant OpenCode commit, run the tests, and explain why the wrong key must fail.
If showing the newer Bash release checks or offline inventory, credit **AgentRun / OpenAI Codex
(GPT-6.3 Astra)** separately. Do not put private dashboard evidence on screen.

## Recording checklist
- [ ] Terminal font large enough; no personal paths, keys, emails, or tokens on screen.
- [ ] Use temp directories and generated throwaway keys; never show real API keys.
- [ ] Show real output from the actual binary; re-run scripts before recording.
- [ ] Human speaker audible throughout; no AI voiceover.
