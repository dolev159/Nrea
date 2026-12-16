# Demo video script (human-narrated, target 4–5 minutes)

Rules reminder: the demo video must include a human speaker explaining the project. Native language is
allowed. AI-generated voiceover is strictly prohibited. Record real terminal output only; do not edit
metrics or use simulated screenshots.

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
the public output; deterministic manifest + signature; original untouched.

## 2:00–2:45 — Protected app still works, integrity verified, tampering caught
Run the protected `Nrea.Demo.exe --self-test` → PASS. Run `nrea verify --public-key ...` → OK.
Append one byte to a runtime config in a copy and run `nrea verify` again → FAILED with `[modified]`.

## 2:45–3:30 — AI Shield: measure, don't guess
Run `nrea ai benchmark baseline --protected protected --tasks benchmarks/tasks/dotnet-demo.json`.
Show deterministic oracle: baseline 7/7 exposed → protected 2/7 exposed; explain the 2 remaining are
expected runtime material (dependency metadata, compiled assembly) that NREA doesn't rewrite.
State clearly: deterministic oracle is MEASURED; LLM and human task success are NOT MEASURED — the
harness and task pack exist, no paid model calls were made. Mention no prompt injection or analyzer
disruption is used.

## 3:30–4:15 — Evidence, limitations, call to action
Show `benchmarks/raw/`, `benchmarks/results/*.html`, `docs/benchmark-results.md`, `RELEASE-GATES.md`.
Say honestly: client-side protection is tamper evidence, not an unbreakable wall; keep secrets and
authoritative logic server-side; Unity package is experimental; clean OS/VM install test is pending.
Invite contributions (MIT, good first issues) and thank the Fireworks Ultra-fast Buildathon / Nexus Auto.

## Recording checklist
- [ ] Terminal font large enough; no personal paths, keys, emails, or tokens on screen.
- [ ] Use temp directories and generated throwaway keys; never show real API keys.
- [ ] Show real output from the actual binary; re-run scripts before recording.
- [ ] Human speaker audible throughout; no AI voiceover.
