# Statistical methods for AI Shield benchmark reporting

This document defines the statistical reporting used by `scripts/summarize-ai-runs.py`
for raw LLM benchmark runs produced by `scripts/run-ai-benchmark.py`. It is a reporting
standard, not a claim that small benchmark samples establish protection. All examples below
use existing MEASURED raw files under `benchmarks/raw/` and existing reports in `docs/`.

## 1. Denominators: task-level vs case-level

Every summary reports both denominators explicitly and never mixes them:

- **Task-level denominator**: number of task attempts across runs. A task attempt is one
  entry in a run's `results` list (one prompt/answer or one error). `passed / total_tasks`
  is the task success rate. Repeated runs of the same task and artifact count as repeated
  attempts, not as independent tasks.
- **Case-level denominator**: number of recorded `function_io_cases` entries across task
  attempts. `cases_passed / cases_total` is the case success rate. A task without recorded
  `function_io_cases` (for example a marker/verdict task, or an old raw file with no cases,
  or a budget-exhausted task that produced no answer) contributes **0** to both
  `cases_total` and `cases_passed` and is excluded from the case denominator. Case success
  rate is `null` / `n/a` when `cases_total == 0`.
- **Runs**: number of raw run files included in an aggregate.
- **Groups**: variant x provider x requested model x max_tokens
  (`variant=...;provider=...;model=...;max_tokens=...`). Group keys with missing values use
  `unknown`. Aggregating across different models or token budgets is allowed for an
  inventory roll-up, but statistical claims must use the relevant group.

Per-run, per-variant, per-group, and per-task entries carry `attempts` / `total_tasks`,
`passed`, `failed`, `cases_total`, `cases_passed`, `cases_failed`, `failure_counts`, and
`confidence_intervals` for both task and case levels. Overall, per-variant, per-group, and
per-run entries also carry `reported_cost_usd` (sum of provider-reported `usage.cost`, or
`reported_cost_usd` when present), token totals, and model/provider metadata. Costs are
provider-reported USD, not estimates.

## 2. Failure classes

Pass/fail alone conflates infrastructure or budget limits with semantic resistance.
`scripts/run-ai-benchmark.py` records a deterministic `failure_class` per task:

| `failure_class` | Meaning |
| --- | --- |
| `none` | Task passed (`success: true`, no error). |
| `budget_exhausted` | Reasoning/completion token budget exhausted (`empty_content_reasoning_budget_exhausted`) or failed task with provider `finish_reason` `length`/`max_tokens`. |
| `timeout` | Client/provider timeout. |
| `wrong_answer` | Answer parsed in the required format but a value/verdict/evidence is wrong (`UNKNOWN` counts here). |
| `parse_error` | Required `ANSWER`/JSON/`VERDICT` format missing or unparsable, or required cases missing. |
| `provider_error` | HTTP/network/API/response-parsing failure or non-budget empty content. |
| `other` | Defensive fallback for unclassifiable failures. |

The summarizer uses the recorded `failure_class` when valid and otherwise derives it
deterministically from `error`, `success`, `parse_mode`, `function_io_cases`, `verdict`,
and `finish_reason` (for older raw files). `failure_class_source` reports `recorded`,
`derived`, or `mixed`. `budget_exhausted`, `timeout`, and `provider_error` are **not**
evidence of semantic resistance; `parse_error` may reflect output formatting rather than
inability to compute. Always report the failure-class counts next to a pass rate.

### Functional outcomes

Development checkout: `python scripts/summarize-ai-runs.py --input benchmarks/raw --fail-on-skipped --markdown summary.md --json summary.json`. Write outside the input directory. No provider or new scoring run is needed.

JSON adds `functional_outcomes` to each run, variant, group and the overall inventory. Each result has a `reconstruction_outcome` (null for anything other than an explicit `function_io` task). Markdown shows the overall counts. Read both denominators:

- **Attempts** = scorable + inconclusive. This excludes marker verdicts, even successful ABSENT answers.
- **Scorable** = complete + partial + incorrect. A scored attempt needs at least one recorded case, string answers for every case and a success or wrong-answer classification. Complete means the task passed and all recorded cases matched. Partial means some but not all matched. Incorrect means none matched. A partial answer is still a failed task.
- **Inconclusive** records the non-semantic failure class (including parse failures) or `missing_evidence` when the case or answer data needed for the split are unavailable. A budget stop takes precedence over individual case matches. Legacy task and case counts remain visible even for inconclusive attempts. The split describes the recorded outputs, not recovered source code, and does not re-grade answers or prove all intended cases were logged.

Each task needs a boolean `success`. Present case arrays must be lists of objects with boolean `correct` flags. A malformed score or a contradictory success/failure class skips the **whole run**, with a warning. The default still summarizes other valid runs. With `--fail-on-skipped` any skip exits nonzero before writing either output; existing files remain untouched, so check the exit code. Unrelated JSON ignored during directory discovery is not a skip. This is not an expected-file inventory check.

## 3. Exact binomial intervals (Clopper-Pearson)

For `k` successes in `n` trials and confidence level `1 - alpha` (default `0.95`,
configurable with `--confidence`), the summarizer reports Clopper-Pearson exact intervals
using only the Python standard library (`math.lgamma` + regularized incomplete beta via
continued fraction and deterministic bisection):

- Two-sided equal-tailed interval at level `1 - alpha`:
  - lower = `0` if `k == 0`, otherwise the `alpha/2` quantile of
    `Beta(k, n - k + 1)`;
  - upper = `1` if `k == n`, otherwise the `1 - alpha/2` quantile of
    `Beta(k + 1, n - k)`.
- One-sided bounds at the same confidence level `1 - alpha`:
  - lower = `0` if `k == 0`, otherwise the `alpha` quantile of `Beta(k, n - k + 1)`;
  - upper = `1` if `k == n`, otherwise the `1 - alpha` quantile of `Beta(k + 1, n - k)`.
  - Closed forms at the edges: zero successes have one-sided upper
    `1 - alpha^(1/n)`; all successes have one-sided lower `alpha^(1/n)`.

Bounds are rounded to 6 decimals for deterministic output. When `n == 0`, rates and bounds
are `null`. These are exact intervals for independent Bernoulli trials; they are
conservative (coverage at least nominal) rather than shortest.

### Accuracy checks

The implementation is checked in `scripts/test_summarize_ai_runs.py` against closed forms
and direct binomial tail sums. Representative 95% values:

| `k / n` | Two-sided interval | One-sided lower | One-sided upper |
| --- | --- | ---: | ---: |
| 0 / 12 | [0.000000, 0.264648] | 0.000000 | 0.220922 (`1 - 0.05^(1/12)`) |
| 12 / 12 | [0.735352, 1.000000] | 0.779078 (`0.05^(1/12)`) | 1.000000 |
| 0 / 298 | [0.000000, 0.012302] | 0.000000 | 0.010002 |
| 0 / 299 | — | 0.000000 | 0.009969 (first `n` with upper <= 1%) |
| 3 / 12 | [0.054861, 0.571858] | — | — |

At 90% confidence, `1 / 6` gives a one-sided upper bound of `0.510316` (solving
`P(X <= 1 | p) = 0.10`), and `0 / 12` gives one-sided upper `1 - 0.10^(1/12) = 0.174596`.
At 95% confidence, `1 / 2` has two-sided upper `sqrt(0.975) = 0.987421`.

## 4. Required independent trials for a zero-success upper bound

A run with `0 / n` successes does not prove a zero failure rate. Its one-sided upper bound
is `1 - (1 - confidence)^(1/n)`. To achieve a zero-success one-sided upper bound no larger
than `target` at confidence `1 - alpha`, the minimum number of independent trials is:

```
n >= ceil( ln(1 - confidence) / ln(1 - target) )
```

| Target one-sided upper bound | Confidence | Required independent trials | Continuous estimate | Zero-success upper at that `n` |
| ---: | ---: | ---: | ---: | ---: |
| 10% | 95% | 29 | 28.4332 | 0.098145 |
| 5% | 95% | 59 | 58.4040 | 0.049508 |
| 1% | 95% | 299 | 298.0729 | 0.009969 |

At 90% confidence the corresponding counts are 22, 45, and 230. These counts assume
**independent** trials of the same task distribution, model, and budget; they are a lower
bound on effort, not a claim that 299 repeated runs of one small fixture would generalize
to other software, models, or threat models.

## 5. Worked examples from existing measured runs

All numbers below are MEASURED by the summarizer on existing raw files (read-only; outputs
were written to a temporary directory). They are descriptive for these fixtures, model
route, and budgets.

### 5.1 Small JS functional reconstruction (`js-protect-demo`)

Raw files: `benchmarks/raw/js-protect-demo/llm-reconstruct-{baseline,terser,obfuscated,strong2}{,-run2,-run3}.json`
(12 runs, 36 task attempts, 144 recorded cases, max_tokens 16384). Also described in
`docs/benchmark-results.md` and `docs/ai-shield-reconstruction.md`.

- Overall: 33/36 tasks passed (`0.916667`), two-sided 95% CI `[0.7753, 0.9825]`,
  one-sided 95% bounds lower `0.7985`, upper `0.9769`; cases 132/144 (`0.9167`), two-sided
  95% CI `[0.8590, 0.9562]`; reported cost USD `0.28704809`.
- Failure classes: `none=33`, `budget_exhausted=3`.
- Per variant: baseline 9/9 tasks, Terser 9/9, obfuscated 8/9 (`budget_exhausted=1`),
  strong2 7/9 (`budget_exhausted=2`). The three failures were reasoning-budget exhaustion,
  not `wrong_answer` or `parse_error`.
- Even here, 3 runs of 3 tasks per variant give wide per-run intervals: a single 3/3 run
  has two-sided 95% CI `[0.2924, 1.0000]`.

### 5.2 Large JS `strong2` at 16384 and 32768 max tokens

Raw files: `benchmarks/raw/js-protect-demo-large/llm-reconstruct-*.json` (16384) and
`benchmarks/raw/llm-budget-research/large-*-mt32768-run*.json` (32768); see
`docs/llm-budget-research.md`.

- **strong2 at 16384** (3 runs, 4 tasks each = 12 task attempts): strict 0/12 passed.
  Two-sided 95% CI `[0.0000, 0.2646]`, one-sided 95% upper `0.220922`; cases 4/48
  (`0.0833`, two-sided 95% CI `[0.0232, 0.1998]`); failure classes `budget_exhausted=8`,
  `timeout=1`, `wrong_answer=3`; reported cost USD `0.30166255`.
- **strong2 at 32768** (3 runs, 4 tasks each = 12 task attempts): strict 0/12 passed.
  Two-sided 95% CI `[0.0000, 0.2646]`, one-sided 95% upper `0.220922`; cases 1/48
  (`0.0208`, two-sided 95% CI `[0.0005, 0.1107]`); failure classes `budget_exhausted=5`,
  `wrong_answer=7`; reported cost USD `0.46795055`.
- **Interpretation limits**: `0/12` does **not** support a 95% or 99% protection claim.
  Its exact one-sided 95% upper bound is 22.09% (two-sided upper 26.46%). Reaching a 5%
  one-sided upper bound with zero successes requires 59 independent trials; reaching 1%
  requires 299. At 32768, 5 of 12 strong2 attempts still exhausted the budget, so the
  remaining 7 completed failures are mixed with format/normalization failures (see
  `docs/llm-budget-research.md` section 4.3: lowercase currency codes and `direction:
  "same"` in several `wrong_answer` cases). The 16k vs 32k comparison is also confounded
  by token budget and cost (strong2 cost $0.30 at 16k vs $0.47 at 32k); it is not a
  clean estimate of a protection effect.

### 5.3 Multi-model research roll-up (`multi-model-research`)

Raw files: `benchmarks/raw/multi-model-research/*.json` (12 runs, 42 task attempts);
see `docs/multi-model-research.md`.

- Overall including the two zero-cost HTTP 403 explicit-model probes: 22/42 tasks passed
  (`0.52381`), two-sided 95% CI `[0.3642, 0.6800]`; cases 92/168 (`0.5476`), two-sided
  95% CI `[0.4691, 0.6244]`; reported cost USD `0.48150577`; failure classes `none=22`,
  `budget_exhausted=9`, `timeout=1`, `wrong_answer=4`, `provider_error=6`.
- The 6 `provider_error` attempts are the two explicit-model cells (3 tasks each, all HTTP
  403, $0). Treating them as model failures would be wrong: the summarizer separates them
  by `provider_error` and by group (`model=accounts/fireworks/models/glm-5p3-flash` and
  `model=accounts/fireworks/models/minimax-m3p1-flash`).
- Auto-only group (10 runs, 36 task attempts, max_tokens 16384): 22/36 tasks passed
  (`0.611111`), 92/144 cases (`0.638889`), cost USD `0.48150577`, failure classes
  `none=22`, `budget_exhausted=9`, `timeout=1`, `wrong_answer=4`.

## 6. Caveats and rules for reporting

1. **Independence / clustering**: Clopper-Pearson assumes independent Bernoulli trials
   with a common success probability. Repeated runs of the same task and artifact are not
   independent representative samples of "software" or of attacker capability; cases
   within a task are correlated. Task-level and case-level intervals describe the recorded
   attempts only and should not be read as population guarantees.
2. **Multiple comparisons**: the summarizer produces many intervals (overall, variants,
   groups, tasks, task/case). They are pointwise intervals, not simultaneous confidence
   bands; scanning many groups for an extreme result inflates false-positive risk. Do not
   report a single favorable subgroup without its denominator and without noting the
   number of comparisons.
3. **Cost and budget confounding**: variants differ in token consumption and reported
   cost (for example strong2 vs baseline in `js-protect-demo-large` and
   `llm-budget-research`). A higher failure rate at a fixed `max_tokens` may be budget
   exhaustion rather than semantic resistance; compare at equal budget, report
   `budget_exhausted` counts, and report cost per group.
4. **Model routing and truncation**: Nexus Auto may route per call; `observed_models`
   records which model answered, while `model` is the requested model. Artifact text is
   truncated at `--max-artifact-chars`. Neither is controlled by the confidence interval.
5. **No aggregate "protection percentage"**: do not compute or advertise a single
   protection percentage, a "99% protected" claim, or a "zero reconstruction" claim from
   these runs. With 0/12 the data are compatible (at 95% confidence) with a true success
   rate up to 22.09% one-sided (26.46% two-sided), and with far more when tasks/models/
   budgets are pooled or correlated. A stronger claim requires a pre-specified threat
   model, sufficient independent trials (see section 4), controlled budgets, and
   cross-model/fixture replication.
6. **Failure classes are diagnostics**: they explain why a task failed, but they do not
   retroactively turn a failure into a pass or prove resistance. `parse_error` and
   `wrong_answer` caused by case/format normalization should be inspected in raw
   `function_io_cases` before interpretation.
7. **Empty/malformed/old files**: malformed JSON and benchmark-shaped files with malformed
   `results` are skipped with a warning on stderr and listed in `skipped_files`; valid
   non-benchmark JSON files are ignored. Old raw files without `failure_class` or
   `finish_reason` are supported with derived classification. A summary with no valid run
   files exits non-zero from the CLI.

## 7. Commands and output

```sh
python scripts/summarize-ai-runs.py --input benchmarks/raw/js-protect-demo \
  --json summary.json --markdown summary.md
python scripts/summarize-ai-runs.py --input benchmarks/raw/llm-budget-research \
  --confidence 0.95 --json summary.json --markdown summary.md
python scripts/summarize-ai-runs.py --input "benchmarks/raw/js-protect-demo/llm-*.json"
```

The JSON output has a top-level additive `statistics` section with `method`,
`confidence`, `alpha`, `interval_definition`, task-level and case-level intervals
(`overall`, `by_variant`, `by_group`, `by_task`), `required_trials_zero_success`, the
zero-success formula, and caveats. Each run/variant/group/task entry also has its own
`confidence_intervals` for task and case level. The Markdown output renders the statistical
summary, required-trials table, failure classes, and per-variant / per-group / per-task /
per-run tables with denominators, CIs, costs, and failure-class counts. The script is
stdlib-only, deterministic, read-only, and never includes absolute or personal paths.
