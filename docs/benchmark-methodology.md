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

For byte-comparable runs, follow the [checkout replay check](checkout-replay.md). Historical
CRLF inputs and current LF inputs can score identically but have different hashes.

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
  New runs also record per-task `finish_reason` (provider stop reason such as `stop`, `length`,
  `max_tokens`, Anthropic `stop_reason`, or Google `finishReason`; `null` when unavailable),
  `failure_class`, `error_type`, and `usage.reasoning_tokens` / `usage.completion_tokens` when
  present. All of these are additive optional fields; existing fields and CLI behavior are
  unchanged.
- Only first-party synthetic fixtures are sent. No real customer code or secrets are sent.

### Failure classes and `failure_summary`

Pass/fail alone conflates **infrastructure/budget exhaustion** with **semantic resistance**. A model
that spends its entire `--max-tokens` on reasoning and returns empty content has not demonstrated
that the code's behavior could not be reconstructed; a model that outputs a wrong value, or ignores
the required answer format, is a different failure. The harness therefore records a deterministic
`failure_class` per task:

| `failure_class` | Meaning |
| --- | --- |
| `none` | Task passed (`success: true`, no error). |
| `budget_exhausted` | Reasoning/completion token budget exhausted (`empty_content_reasoning_budget_exhausted`) or provider `finish_reason` is `length`/`max_tokens` on a failed task. |
| `timeout` | Client/provider timeout (`TimeoutError`/`URLError` timeout or timeout message). |
| `wrong_answer` | Answer parsed in the required format but at least one case/value, verdict, or evidence item is wrong (including `UNKNOWN`). |
| `parse_error` | Required `ANSWER`/JSON/`VERDICT` format was not parsed, or required cases are missing from the answer. |
| `provider_error` | HTTP/network/API/response-parsing failure, or non-budget empty content. |
| `other` | Defensive fallback for unclassifiable failures. |

Classification priority: pass (`none`) → `timeout` → `budget_exhausted` (error string or
`finish_reason`) → `provider_error` (any other non-empty error) → scoring-based `parse_error` /
`wrong_answer`. Each result JSON also contains a top-level `failure_summary`:
`{total_tasks, passed, failed, counts: {class: count}, by_task: {task_id: {class: count}}}`.
`schema_version` stays `"1.0"`; `schemas/ai-benchmark.schema.json` describes the deterministic
oracle `ai-benchmark.json` output (not these LLM raw files), so no schema change is required.

### Summarizing existing runs

`scripts/summarize-ai-runs.py` is a read-only, stdlib-only aggregator for raw harness JSON files
(directory, single file, or glob). It emits deterministic JSON and/or Markdown with pass rates,
explicit task-level and case-level denominators, `failure_class` counts, reported costs,
provider/model/observed-model/max-tokens, per-run/per-variant/per-group/per-task aggregates, and
exact Clopper-Pearson confidence intervals:

```sh
python scripts/summarize-ai-runs.py --input benchmarks/raw/js-protect-demo \
  --json summary-js-protect-demo.json --markdown summary-js-protect-demo.md
python scripts/summarize-ai-runs.py --input benchmarks/raw/llm-budget-research \
  --confidence 0.95 --json summary-llm-budget-research.json \
  --markdown summary-llm-budget-research.md
python scripts/summarize-ai-runs.py --input "benchmarks/raw/js-protect-demo/llm-*.json"
```

### Statistical reporting

The JSON output includes an additive top-level `statistics` section (method
`clopper-pearson-exact`, configured `confidence`, alpha, interval definition, task-level and
case-level intervals overall / by variant / by group, the required-trials table for zero-success
one-sided upper bounds of 10% / 5% / 1%, and caveats). Each run, variant, group, and task entry
also has its own `confidence_intervals` for task and case level. Markdown renders the same
denominators, two-sided CIs, one-sided bounds, failure classes, costs, and required-trials table.
Task-level denominator is task attempts across runs; case-level denominator is recorded
`function_io_cases` entries only (tasks without recorded cases contribute 0 cases). Exact
Clopper-Pearson intervals use stdlib `math` only; `--confidence` defaults to 0.95. Required
independent trials for a zero-success one-sided upper bound `target` at confidence `c` is
`ceil(ln(1 - c) / ln(1 - target))`: 29 / 59 / 299 trials for 10% / 5% / 1% at 95% confidence.
Full definitions, accuracy checks, worked examples, and caveats (independence, multiple
comparisons, cost/budget confounding, no aggregate protection percentage or 99% claim without
sufficient trials and a threat model) are in
[statistical-methods.md](statistical-methods.md).

Older raw files without `failure_class` are supported: the class is derived deterministically from
`error`, `success`, `parse_mode`, `function_io_cases`, and `verdict` (the existing recorded run's
three failures derive as `budget_exhausted`). Older files also lack provider `finish_reason`, so
that field is `null`/unknown and budget detection relies on the recorded error string. Malformed
JSON files are skipped with a clear warning on stderr; valid non-benchmark JSON files (for example
scan reports) are ignored. Output uses relative/basename labels only and never includes absolute or
personal paths. Variant labels are derived from an explicit `variant` field if present, otherwise
from filename tokens (`baseline`, `terser`, `obfuscated`, `strong2`, `wasm`, ...), with the
`release` field as fallback.

Honest limits: timeouts and provider errors are infrastructure failures, not evidence of semantic
resistance; a high `parse_error` count may reflect formatting rather than inability to compute; the
recorded runs use a single model (`auto`), a small synthetic fixture, and few repeats. Failure
classes refine interpretation but do not by themselves prove protection or an absolute boundary.

Recorded run (2026-12-16): Fireworks Nexus Auto (`model: auto`), 4096 max tokens, 3 fixtures ×
(baseline + protected) = 6 runs, 22 tasks per variant. Observed models:
`deepseek-v4p1-flash-1214-ultrafast` and `glm-5p3-flash` (1 baseline task). Reported cost $0.0555.
Results and caveats: [benchmark-results.md](benchmark-results.md).

## Human benchmark

`benchmarks/tasks/human-tasks.md` mirrors the task suites for human participants: artifact only,
15 minutes per task, hidden variant label, success requires concrete evidence. No human sessions
have been recorded yet (**NOT MEASURED**).

## Functional compatibility and performance

`nrea benchmark <artifact> --command "<cmd>" --runs N --timeout-secs 30 --json out.json`
(`--timeout-secs` is optional, default 30, range 1..3600; use a larger value for large-release smoke commands):

- Runs the functional smoke test command N times (configured timeout; default 30 s, CLI accepts 1-3600; no shell), records exit codes and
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
python scripts/test_run_ai_benchmark.py
python scripts/test_summarize_ai_runs.py
```

Optional paid LLM run (requires explicit spend acknowledgement and `FIREWORKS_API_KEY`):

```powershell
python scripts/run-ai-benchmark.py --provider fireworks --model auto `
  --release fixtures/dotnet-demo/artifacts/release --tasks benchmarks/tasks/dotnet-demo.json `
  --confirm-spend --max-tokens 4096 --out benchmarks/raw/dotnet-demo/llm-baseline.json
```

Raw evidence is written to `benchmarks/raw/<fixture>/`; dashboards to `benchmarks/results/`.

## Detection precision/recall corpora (synthetic + repository-derived real-code)

`scripts/detection_metrics.py` materializes a fixed labeled corpus in a temporary directory, runs
the built CLI (`nrea scan --no-config --profile standard`), compares emitted built-in
`(rule_id, path)` findings with labels, and reports per-rule plus micro/macro precision/recall/F1
with configurable thresholds. It fails closed on incomplete scans, missing corpus files or
unexpected built-in rules; duplicate identical built-in findings are deduplicated for scoring and
listed in `duplicate_builtin_findings`.

- `--corpus synthetic` (default): 135 tiny synthetic files, 54 expected findings, 13 scored rules;
  measured TP 53 / FP 0 / FN 0 (micro/macro 1.0). Env templates such as `.env.example` are hard negatives.
- `--corpus real-world-derived`: 37 real tracked first-party repository source/config/doc/manifest/
  source-map files materialized into realistic release paths, 33 expected findings across 8
  exercised rules, 5 hard negatives + 4 negatives; measured TP 33 / FP 0 / FN 0 (micro/macro 1.0).
  Rules not represented in this corpus are reported with zero support and skipped by per-rule
  thresholds.

Both results are **MEASURED on first-party corpora only** (one synthetic, one derived from this
repository's own files); neither is an independent third-party real-world precision/recall estimate
or evidence of protection.

### External labeled corpus ingestion workflow (`--corpus external`)

An independently sourced corpus can be supplied without vendoring third-party files. Create a
strict JSON manifest `nrea-detection-external-manifest-v1` and pass it with its root directory:

```json
{
  "schema": "nrea-detection-external-manifest-v1",
  "name": "external-corpus-name",
  "source": "https://example.invalid/pinned-source-commit-or-archive",
  "license": "MIT",
  "notes": "caller-attested labeling protocol",
  "files": [
    {"path": "config/dev.json", "expected": ["NREA-CFG-001"], "kind": "positive", "note": "label reason", "sha256": "<optional 64 lowercase hex>"},
    {"path": "docs/guide.md", "expected": [], "kind": "hard-negative"}
  ]
}
```

```bash
python scripts/detection_metrics.py --nrea target/release/nrea.exe \
  --corpus external --external-manifest /path/to/manifest.json --external-root /path/to/corpus-root \
  --json-out /path/to/external-result.json
```

The loader requires regular files under a real root directory (no symlink/reparse components, no
absolute/`..` paths), rejects duplicate JSON keys/unknown fields/duplicate paths/invalid kinds or
rule IDs, caps manifest/files/size, optionally verifies per-file `sha256` hashes, copies exact bytes
into a temporary corpus and reports the manifest SHA-256, source, license and
`external-labeled-corpus` scope. Labels and provenance are **caller-attested**; NREA validates
structure and computes metrics but does not independently verify label correctness.

Committed third-party provenance samples (under `benchmarks/raw/detection-metrics/`) cover 45
files from four MIT packages without vendoring those files: `openclaw@2026.4.2` (29 files / 19
expected findings / 9 rules -> TP 19), `firebase-tools@15.9.1` (14 files / 13 expected findings / 6
rules -> TP 13), `litellm@1.91.0` (1 file / 1 expected `NREA-META-001` -> TP 1) and
`anthropics/claude-code-action@1fc5034` (1 file / 2 expected `NREA-SEC-003` + `NREA-SRC-001` ->
TP 2); combined FP 0 / FN 0, micro/macro 1.0. Labels remain caller-attested and all 13 scored rules
are exercised; independent human-labeled real-world precision/recall remains **NOT MEASURED**.

See [`fixtures/detection-corpus/README.md`](../fixtures/detection-corpus/README.md),
`benchmarks/raw/detection-metrics/`, and `scripts/test_detection_metrics.py` (14 tests).
