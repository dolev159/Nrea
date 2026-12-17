# AI assistance disclosure

Nrea was built during the Fireworks Ultra-fast Buildathon (Dec 14-20, 2026) with material AI assistance.

| Role | Tool | Model |
|---|---|---|
| Product development | OpenCode 1.19.6 | Fireworks Nexus Auto (`nexus-fireworks/auto`), routed by Nexus CLI 0.12.8 |
| Parallel agent workstreams (Unity build, adapters, provenance, verifiers, dashboard, extra tests) | OpenCode subagents | Fireworks Nexus Auto (`nexus-fireworks/auto`) |
| LLM reconstruction-resistance benchmark (first-party synthetic fixtures only) | `scripts/run-ai-benchmark.py` | Fireworks Nexus Auto (`nexus-fireworks/auto`); observed `deepseek-v4p1-flash-1214-ultrafast`, one task `glm-5p3-flash`; separate runs and costs in [benchmark results](benchmark-results.md) |
| Setup and project scaffolding (repo, docs, `tools/evidence.py`) | Claude Code | Anthropic Claude, not routed through Nexus |

**Additional non-Nexus work:** OpenAI Codex via AgentRun prepared the `agentrun/release-evidence` fixture permission fix, benchmark data and comparisons, validation and documentation. These contributions are identified by their own commit trailers. They are not OpenCode sessions, Nexus usage, model benchmark responses or human participant results.

Track: Indie. Model option: Nexus Auto (open and closed weights).

## How to check it
- `docs/evidence/SESSIONS.md`: every OpenCode session in this repo, with the model and token counts,
  generated from OpenCode's own session store by `python tools/evidence.py`.
- `docs/evidence/COMMITS.md`: commits made by the coding agent (`Coding-Agent:` trailer).
- `docs/NEXUS-LOG.md`: a short human log of each task.
- Nexus dashboard screenshot (models, usage, savings): must be provided privately by each builder; see the [submission checklist](SUBMISSION-CHECKLIST.md).
