# BLA-vs-baseline LLM comparison protocol (prepared, NOT MEASURED)

Date: 2026-12-17 (UTC). Status: **plan prepared; no paid LLM calls executed.**
This document describes how to run an equivalent-condition LLM reconstruction comparison between
the baseline first-party JS fixtures and BLA-hardened variants, using NREA's existing AI Shield
harness. The plan is reproducible and spends no money until the owner explicitly approves and
confirms spend.

- Plan JSON: [`benchmarks/raw/bla-llm-comparison/llm-plan.json`](../benchmarks/raw/bla-llm-comparison/llm-plan.json)
- Orchestrator: [`scripts/bla_llm_comparison.py`](../scripts/bla_llm_comparison.py)
- Preliminary non-LLM artifact comparison: [bla-local-comparison.md](bla-local-comparison.md)
- General competitive context: [competitive-validation.md](competitive-validation.md)

## Why this is not measured yet

The harness `scripts/run-ai-benchmark.py` calls a paid model provider. NREA's project rule is that
nothing may spend money without an explicit yes in chat; no such approval or provider key has been
provided for this comparison. BLA's own modeled token/cost numbers are self-reported and are not a
substitute for measured reconstruction outcomes.

## Protocol

1. **Fixtures (first-party synthetic only):** `js-protect-demo` (3 tasks / 12 cases) and
   `js-protect-demo-large` (4 tasks / 16 cases), using the existing task suites in
   `benchmarks/tasks/`.
2. **Variants per fixture:** baseline release, BLA `balanced`, BLA `bankrupt` (external
   `bla-agents` CLI, seed `20261217`). Each BLA output must pass the fixture's functional self-test
   before any model call.
3. **Identical conditions:** same provider/model, temperature 0 (harness default), same
   `--max-tokens` (default 16,384; a follow-up at 32,768 can be pre-registered separately), same
   task suite, same number of runs (default 3), same artifact character bound, same prompt.
4. **Scoring:** existing `function_io` exact-output scoring and failure classes
   (`budget_exhausted`, `timeout`, `wrong_answer`, `parse_error`, `provider_error`), with task and
   case denominators and Clopper-Pearson confidence intervals via
   `scripts/summarize-ai-runs.py`.
5. **Cost control:** execution requires both `--execute` and `--confirm-spend`; the owner approves
   a spend cap first. The orchestrator writes raw JSON per fixture/variant/run and skips existing
   outputs so runs are resumable. No API key is written to any file or printed.
6. **Boundaries:** no analyzer disruption, no prompt injection, no hidden instructions; BLA is run
   only as an external artifact transform on first-party fixtures; BLA outputs are temporary and
   not committed.

## Commands

Plan only (safe, zero cost):

```bash
python scripts/bla_llm_comparison.py --bla-cli <path-to-bla-dist-cli.js> --plan-only
```

After explicit owner approval of provider spend (and with the provider API key in the environment
only):

```bash
python scripts/bla_llm_comparison.py --bla-cli <path-to-bla-dist-cli.js> \
  --execute --confirm-spend --provider fireworks --model auto \
  --max-tokens 16384 --runs 3
```

Then aggregate raw results with `scripts/summarize-ai-runs.py` and record the MEASURED results
(including all failures and budget-exhausted runs) in `docs/benchmark-results.md` /
`docs/competitive-validation.md`. Until that run exists, the comparison remains **NOT MEASURED**.
