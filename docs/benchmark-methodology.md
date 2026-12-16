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
- **NOT MEASURED** — not run or not measurable with current tooling (e.g. peak memory, human task
  success without recorded sessions).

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

This oracle measures **information availability**, not LLM or human success. The oracle JSON summary
sets `model_runs: "NOT MEASURED"`; LLM results are recorded separately in `llm-*.json`.

## LLM benchmark harness (MEASURED on first-party fixtures)

`scripts/run-ai-benchmark.py` sends the artifact text (bounded, first-party fixtures only) plus the
task prompt to an authorized provider. It requires `--confirm-spend` and an API key environment
variable. Supported providers: OpenAI-compatible endpoints (Fireworks/Nexus Auto, OpenAI, DeepSeek,
local vLLM/Ollama), Anthropic Messages API, Google Generative Language API.

- Budget: temperature 0, fixed `--max-tokens` per run (4096 in the recorded run), reasoning models may
  spend tokens on reasoning before content; empty content is recorded as
  `empty_content_reasoning_budget_exhausted` and counted as a failure, never hidden.
- Prompting: model is asked to start with `VERDICT: PRESENT` or `VERDICT: ABSENT`, then give concise
  evidence. No ground truth is revealed.
- Scoring: ground truth per task is computed by the deterministic oracle on the same artifact. When
  the information is present, success requires `VERDICT: PRESENT` **and** all `expected_contains`
  strings in the answer. When absent, success requires `VERDICT: ABSENT`. This avoids false positives
  from merely mentioning a missing filename in a negative answer.
- Recorded: provider, requested model, observed response model(s) (Nexus Auto may route per call),
  task SHA-256, tasks-file SHA-256, artifact text SHA-256, verdict, ground truth, expected strings,
  raw answer, token usage, latency, reported cost, wall-clock duration, measurement label.
- Only first-party synthetic fixtures are sent. No real customer code or secrets are sent.

Recorded run (2026-12-16): Fireworks Nexus Auto (`model: auto`), 4096 max tokens, 3 fixtures ×
(baseline + protected) = 6 runs, 22 tasks per variant. Observed models:
`deepseek-v4p1-flash-1214-ultrafast` and `glm-5p3-flash` (1 baseline task). Reported cost $0.0555.
Results and caveats: [benchmark-results.md](benchmark-results.md).

## Human benchmark

`benchmarks/tasks/human-tasks.md` mirrors the task suites for human participants: artifact only,
15 minutes per task, hidden variant label, success requires concrete evidence. No human sessions
have been recorded yet (**NOT MEASURED**).

## Functional compatibility and performance

`nrea benchmark <artifact> --command "<cmd>" --runs N --json out.json`:

- Runs the functional smoke test command N times (timeout 30 s, no shell), records exit codes and
  per-run wall-clock milliseconds (`functional.raw_run_ms`), min/median/max. Absolute path tokens in
  the recorded command label are replaced with basenames so reports do not leak personal paths.
- Records artifact file count, total bytes, aggregate SHA-256.
- Startup is reported as the minimum wall-clock of the test command (`MEASURED`).
- Peak memory is **NOT MEASURED** (no portable sampler).
- Timings are wall-clock on the build machine and vary with load; small samples (5 runs) are
  indicative, not statistically rigorous.

## Reproducing

```powershell
powershell -ExecutionPolicy Bypass -File scripts/run-benchmarks.ps1
powershell -ExecutionPolicy Bypass -File scripts/unity-e2e.ps1   # requires Unity 6000.x installed
python scripts/validate-schemas.py
```

Optional paid LLM run (requires explicit spend acknowledgement and `FIREWORKS_API_KEY`):

```powershell
python scripts/run-ai-benchmark.py --provider fireworks --model auto `
  --release fixtures/dotnet-demo/artifacts/release --tasks benchmarks/tasks/dotnet-demo.json `
  --confirm-spend --max-tokens 4096 --out benchmarks/raw/dotnet-demo/llm-baseline.json
```

Raw evidence is written to `benchmarks/raw/<fixture>/`; dashboards to `benchmarks/results/`.
