# Instructions for coding agents working on Nrea

Nrea is built for the Fireworks Ultra-fast Buildathon (Dec 14-20, 2026). Every coding step must run
through OpenCode with the Fireworks Nexus provider (`nexus-fireworks/auto`), and the work must be
traceable. Follow these rules on every task.

## Commits
- Commit after each finished step, with a Conventional Commit subject (`feat:`, `fix:`, `docs:` ...).
- End every commit message with these two trailer lines, after one blank line:

  ```
  Coding-Agent: OpenCode (Fireworks Nexus, nexus-fireworks/auto)
  Assisted-by: AI
  ```
- Never commit keys, tokens, `.env` files or anything under `evidence-private/`.

## Evidence
- After a session that changed code, run `python tools/evidence.py` and commit the updated
  `docs/evidence/` files in the same or the next commit.
- Add one row to `docs/NEXUS-LOG.md` per meaningful task: date (UTC), harness `OpenCode`,
  model `Nexus Auto`, the task in a few words, and the commit hash.
- Do not edit `docs/evidence/*` by hand; the script writes them.

## Scope
- Work only inside this repository.
