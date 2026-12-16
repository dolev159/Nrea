# Benchmark methodology

NREA benchmarks answer two questions with reproducible, first-party evidence:

1. **What information remains recoverable from a release artifact before and after NREA protection?**
2. **Does the protected software still work, and what is the measured overhead?**

All fixtures are synthetic and owned by this repository. No customer software is ever sent to an
external model. No prompt injection, misleading instructions, or analyzer disruption is used.

## Measurement labels

Every result is labelled:

- **MEASURED** — produced by an actual run recorded in `benchmarks/raw/`.
- **MODELED** — estimated, not observed (not used for headline results).
- **NOT MEASURED** — not run or not measurable with current tooling (e.g. peak memory, LLM task
  success without authorized model spend, human sessions).

Token consumption alone is **not** a success metric. NREA optimizes for reduced recoverable
information and verified compatibility, not artificial token amplification.

## AI Shield deterministic exposure oracle

Command:

```sh
nrea ai benchmark <baseline> --protected <protected> --tasks benchmarks/tasks/<suite>.json --json out.json
```

For each task in a suite (`benchmarks/tasks/*.json`), NREA checks the artifact directory for:

- `source_extension`: any shipped file with a given source extension;
- `file_glob`: any file matching a policy-style glob;
- `marker` / `constant`: a known synthetic string present in a bounded text read of release files.

The same task definitions, policy, traversal limits, and zero-token deterministic procedure are used
for baseline and protected artifacts. Task definitions are hashed (SHA-256), and each artifact is
hashed as an aggregate SHA-256 over sorted `path\0size\0sha256\n` entries (NREA metadata excluded).

Residual exposed tasks in protected artifacts are expected runtime material that NREA deliberately
does **not** rewrite (minified JS constant, package/dependency metadata, launcher text, compiled
assembly). Reporting them is part of honest measurement.

This oracle measures **information availability**, not LLM or human success. The JSON summary
therefore sets `model_runs: "NOT MEASURED"` until real model runs are recorded.

## LLM benchmark harness (opt-in, not run automatically)

`scripts/run-ai-benchmark.py` sends the artifact text (bounded, first-party fixtures only) plus the
task prompt to an authorized provider. It requires `--confirm-spend` and an API key environment
variable. Supported providers: OpenAI-compatible endpoints (Fireworks, OpenAI, DeepSeek, local
vLLM/Ollama), Anthropic Messages API, Google Generative Language API.

- Budget: temperature 0, `--max-tokens` (default 1024).
- Scoring: deterministic — all `expected_contains` strings from the task file must appear in the
  answer (case-insensitive).
- Recorded: provider, model id, task SHA-256, tasks-file SHA-256, artifact text SHA-256, token usage,
  wall-clock duration, per-task answer and success, measurement label.
- No calls were made during this buildathon (no spending without explicit owner approval), so LLM
  results are **NOT MEASURED**.

## Human benchmark

`benchmarks/tasks/human-tasks.md` mirrors the task suites for human participants: artifact only,
15 minutes per task, hidden variant label, success requires concrete evidence. No human sessions
have been recorded yet (**NOT MEASURED**).

## Functional compatibility and performance

`nrea benchmark <artifact> --command "<cmd>" --runs N --json out.json`:

- Runs the functional smoke test command N times (timeout 30 s, no shell), records exit codes and
  per-run wall-clock milliseconds (`functional.raw_run_ms`), min/median/max.
- Records artifact file count, total bytes, aggregate SHA-256.
- Startup is reported as the minimum wall-clock of the test command (`MEASURED`).
- Peak memory is **NOT MEASURED** (no portable sampler).
- Timings are wall-clock on the build machine and vary with load; small samples (5 runs) are
  indicative, not statistically rigorous.

## Reproducing

```powershell
powershell -ExecutionPolicy Bypass -File scripts/run-benchmarks.ps1
python scripts/validate-schemas.py
```

Raw evidence is written to `benchmarks/raw/<fixture>/`; dashboards to `benchmarks/results/`.
