# Nexus dashboard proof — submission note (screenshot NOT CAPTURED yet)

Status: **NOT DONE** — the redacted screenshot still has to be captured by the owner and attached
privately to the HackerSquad submission. Do not commit the screenshot or account details to the
public repository.

## What Nexus was used for

- All product code, tests, fixtures and documentation in this repository were written through
  OpenCode with the Fireworks Nexus provider (`nexus-fireworks/auto`, model option Nexus Auto),
  routed by Nexus CLI. See `docs/AI-DISCLOSURE.md`, `docs/evidence/SESSIONS.md`,
  `docs/evidence/COMMITS.md`, `docs/NEXUS-LOG.md` and `docs/nexus-build-log.md`.
- Nexus Auto also powered the paid reconstruction-resistance benchmarks on first-party synthetic
  fixtures only: the exposure benchmark (3 runs per variant, $0.14214 reported), small/large JS
  and .NET functional reconstruction runs, the WASM/WAT run, and the 32768-token reasoning-budget
  research (7 runs, $0.82763174 reported). Raw answers, usage and costs are in `benchmarks/raw/`;
  summaries are in `docs/benchmark-results.md` and `docs/llm-budget-research.md`.
- Session evidence (generated 2026-12-16 16:03 UTC): 49 OpenCode sessions, all on
  `nexus-fireworks/*`; 8,367,967 input tokens and 2,720,003 output tokens. Full session records
  stay private and can be shared with judges on request.

## Screenshot capture and redaction checklist

- [ ] Capture the Nexus dashboard showing models used, usage/token totals and estimated savings.
- [ ] Hide or crop: email address, API keys/tokens, billing/payment details, personal paths, other
      account identifiers.
- [ ] Check the image at full resolution for any remaining personal or secret text.
- [ ] Attach privately with the HackerSquad submission; do not commit it to the public repo.

## Supporting public evidence (no secrets)

- `docs/evidence/SESSIONS.md` — per-session model, replies and token counts.
- `docs/evidence/COMMITS.md` — commits with the `Coding-Agent:` trailer.
- `docs/NEXUS-LOG.md` — task-level log with commit hashes.
- `docs/AI-DISCLOSURE.md` — tools, models and the non-Nexus setup note.
