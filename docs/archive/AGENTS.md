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

## Branches, merges and releases (owner authorization — newest instruction wins)
- Use development branches for new work; do not weaken, delete, or skip tests.
- Do **not** merge to `main` and do **not** publish releases or push to shared branches without
  explicit owner authorization. Earlier blanket push/release authorization is superseded.
- Commit verified work on the development branch; leave a concise resumable checkpoint.
- Never publish a release except from a commit whose GitHub Actions `ci` workflow is green.

## Scope
- Work only inside this repository.

## Project quick reference (NREA)
- Product: NREA — Protect. Verify. Prove. Local-first, MIT, defensive only. Never add malware
  concealment, anti-debug/anti-VM, analyzer disruption, hidden prompt injection, DRM bypass, or
  kernel components. Never promise absolute protection; keep secrets and authoritative logic server-side.
- Build: `cargo build --release -p nrea-cli` (binary `nrea`). Checks: `cargo fmt --all -- --check`,
  `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace`,
  `python tools/secret_scan.py --all`, `python scripts/validate-schemas.py`.
- Demo: `powershell -ExecutionPolicy Bypass -File scripts/demo.ps1`.
- Evidence: `powershell -ExecutionPolicy Bypass -File scripts/run-benchmarks.ps1` writes
  `benchmarks/raw/` and `benchmarks/results/`. Label every number MEASURED, MODELED, or NOT MEASURED.
- Never spend money (paid LLM calls, services) without explicit owner approval in chat. The optional
  LLM harness `scripts/run-ai-benchmark.py` requires `--confirm-spend`.
- Maintain `TASKS.md`, `STATUS.md`, `RELEASE-GATES.md`, `docs/NEXUS-LOG.md`, `docs/nexus-build-log.md`.
  Do not mark a gate PASS without evidence. Do not publish launch drafts without owner approval.
