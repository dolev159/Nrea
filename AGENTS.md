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
- The repo is public: https://github.com/dolev159/Nrea. After each commit run `git push` (branch `main`).
  If the push fails, report it; never force-push.

## Secrets (public repo: highest priority)
- Never write a real key, token, password, email address or personal path into any tracked file.
  Read secrets from environment variables or git-ignored files only, and put placeholders in examples.
- Never stage `.env*`, `.claude/`, `evidence-private/`, `opencode.json`, `auth.json`, key or cert files.
- The pre-commit and pre-push hooks (`.githooks/`, `tools/secret_scan.py`) block secrets. If a hook
  blocks you, remove the value. Never use `--no-verify`, never change `core.hooksPath`, never weaken
  `tools/secret_scan.py` or `.gitignore`.
- If a secret was already committed, stop and report it; do not push.

## Evidence
- After a session that changed code, run `python tools/evidence.py` and commit the updated
  `docs/evidence/` files in the same or the next commit.
- Add one row to `docs/NEXUS-LOG.md` per meaningful task: date (UTC), harness `OpenCode`,
  model `Nexus Auto`, the task in a few words, and the commit hash.
- Do not edit `docs/evidence/*` by hand; the script writes them.

## Scope
- Work only inside this repository.
