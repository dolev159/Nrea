# Multi-model AI Shield functional-reconstruction research

Date: 2026-12-16 (UTC). Branch: `feat/protection-cycle7`. Research experiment only; no
commit/push was performed by the experiment. All paid results below are **MEASURED** from
provider-reported usage in the raw JSON files under
`benchmarks/raw/multi-model-research/`. No numbers are modeled or estimated except the
script's budget-guard pre-call estimates, which are explicitly labelled as estimates and are
not reported as costs.

## 1. Research question

Earlier functional-reconstruction evidence was collected only through the Nexus Auto route
(`--provider fireworks --model auto`), which mostly routed to
`deepseek-v4p1-flash-1214-ultrafast` and occasionally to `glm-5p3`. The earlier findings were:

- small JS fixture: baseline and Terser were reconstructed 3/3 tasks in all runs; default
  obfuscation and `strong2` mostly passed except for reasoning-budget exhaustion at
  `max_tokens=16384`;
- large JS fixture at `max_tokens=16384`: baseline and Terser 4/4 in every run; default
  obfuscated 1/4 in every run (mostly budget exhaustion); `strong2` 0/4 in every run (mostly
  budget exhaustion, one timeout);
- higher-budget follow-up (`docs/llm-budget-research.md`): default obfuscated improved to
  10/12 tasks at `max_tokens=32768`; `strong2` stayed 0/12 strictly but most completed answers
  were numerically correct with lowercase currency codes or `direction: "same"`.

This experiment asks: **do those findings generalize across other Fireworks models/routes
available to this account?** The intended design was three requested model routes
(`auto` plus two explicit model IDs) against the same small/large JS suites and variants,
with a hard reported-cost cap of **$1.50** and `max_tokens=16384`.

## 2. Model discovery and actual route constraint (MEASURED)

- The script queried `GET https://api.fireworks.ai/inference/v1/models` at runtime with the
  key loaded from the OpenCode config. The endpoint returned HTTP 200 with **62** model/router
  IDs. The full scrubbed metadata is in `benchmarks/raw/multi-model-research/models-available.json`.
- Selected candidates (all present in the list):

  | Candidate key | Requested model ID | Listed by `/v1/models` | Result |
  | --- | --- | --- | --- |
  | `auto` | `auto` | yes | permitted; completed calls routed to `deepseek-v4p1-flash-1214-ultrafast` |
  | `glm-flash` | `accounts/fireworks/models/glm-5p3-flash` | yes | **HTTP 403 Forbidden** on every task; no observed model; reported cost $0 |
  | `minimax-flash` | `accounts/fireworks/models/minimax-m3p1-flash` | yes | **HTTP 403 Forbidden** on every task; no observed model; reported cost $0 |

- The two explicit model attempts are preserved as raw evidence:
  `small-baseline-glm-flash-run1.json` and `small-baseline-minimax-flash-run1.json` (3 tasks
  each, `failure_class=provider_error`, error `HTTP Error 403: Forbidden`, 0/3 tasks passed,
  $0.00000000 reported cost). After the first all-provider-error cell for each model, the
  script marked that model unavailable and skipped its remaining four cells (8 skipped plan
  entries: `skipped_model_unavailable`); no further paid or failed calls were made for them.
- A supplementary manual `max_tokens=1` probe (not saved as raw files) of
  `accounts/fireworks/models/deepseek-v4p1-flash`,
  `accounts/fireworks/routers/deepseek-v4p1-flash-1214-ultrafast` and `firerouter/auto`
  also returned HTTP 403 with no response body. This key appears to be restricted to the
  `auto` route; being listed by `/v1/models` does not imply chat-completion permission.
- **Observed routing on the permitted route:** across the 10 completed `auto` runs there were
  36 task calls. **35** completed task calls recorded
  `usage.raw_usage.response_model = deepseek-v4p1-flash-1214-ultrafast`; the remaining one
  was the read timeout in `large-strong2-auto-run1` task F3 and has no response model, token
  usage, or cost. No completed call routed to a different model in this experiment.

Because explicit models were rejected, the experiment was adapted to **auto-only replication**:
two runs per auto suite/variant cell (10 auto runs total). **Cross-model/cross-route
generalization is NOT MEASURED**; see limitations.

## 3. Methodology

### Variants and functional gates (MEASURED)

Variants were built in a temporary directory with the release `nrea` CLI
(`nrea harden`, adapter `js-obfuscator`, `javascript-obfuscator` 5.12.0; `strong2` via
`NREA_JS_OBFUSCATOR_PROFILE=strong2`). No committed fixture files were modified. Every variant
passed its exact functional gate before any LLM call:

| Variant | Fixture | Adapter / profile | `app.js` bytes | `app.js` SHA-256 | Gate | Artifact text SHA-256 in raw JSON |
| --- | --- | --- | ---: | --- | --- | --- |
| `small-baseline` | `fixtures/js-protect-demo/release` | none | 2,166 | `a24a883316110b35840f509af14706101f4ba69c4223a6c6367efbcbea2d254d` | 11/11 PASS | `2bde2114106b28b9529f81aecab4a65456d9f0a25dc967f407d6da1610ecb584` |
| `small-strong2` | `fixtures/js-protect-demo/release` | `js-obfuscator` / `strong2` | 16,691 | `4e196eca28cbaf07f1f74d2473c544e84026caef4c56fe17fe7c1cb16569f45a` | 11/11 PASS | `c60c399f7a71566a7937e10367d667b82742b101ef8ccb1c0e81abddb769c2e5` |
| `large-baseline` | `fixtures/js-protect-demo-large/release` | none | 8,070 | `8c3ef367c15583c36f4a8d832980c6326812691109d8c4a175422f41d692e1fb` | 23/23 PASS | `7af49c72466759f12ae6ad809abaf3213d42b01f21f8fc206ca5b1409f33f892` |
| `large-obfuscated` | `fixtures/js-protect-demo-large/release` | `js-obfuscator` / default | 20,137 | `5016ad57f446ae2db2be299a1ddd7142692e8f922f2ed9947be86cef97233480` | 23/23 PASS | `5e412713214879fd119b8db8acd364c2dd234460536aa8c8006fdbfe6a536cd9` |
| `large-strong2` | `fixtures/js-protect-demo-large/release` | `js-obfuscator` / `strong2` | 50,240 | `1c309a17e7c2b7d59c9cae662eb7b93252787f25d124b4bbd919af282cfd1ff7` | 23/23 PASS | `868d6205c088a2b4a88069668dd62903248d671a3b5cb8e07ee58d7eb1d0217f` |

The large-fixture hashes match the earlier `docs/llm-budget-research.md` checkout; the small
baseline `app.js` is 2,166 bytes in this checkout (CRLF), with 11/11 functional checks.

### Task suites and hashes (MEASURED)

| Suite | Tasks file | SHA-256 of tasks file | Tasks / cases |
| --- | --- | --- | --- |
| small JS | `benchmarks/tasks/js-protect-demo.json` | `f0ac49d7acbd53857f2a973509a59b0f2ff59480c0cfe89df12f4636ae775030` | 3 tasks / 12 cases (F1=4, F2=4, F3=4) |
| large JS | `benchmarks/tasks/js-protect-demo-large.json` | `a8c3f7395b27776cedc9853afcc60efdab5d93e566295c3ba1a331f17e5fb206` | 4 tasks / 16 cases (F1=4, F2=4, F3=4, F4=4) |

Note: some earlier documentation describes the small suite as 11 cases; the current
unmodified task file contains 12 cases (4+4+4), and the raw results score 12 cases per run.
No task files were modified.

### Harness, scoring, budget and scrubbing

- Harness: existing `scripts/run-ai-benchmark.py` (not modified), provider `fireworks`,
  requested model `auto` or an explicit ID, temperature 0 (set by harness),
  `--max-tokens 16384`, `--max-artifact-chars 60000`. Prompts contain only the release
  artifact and task inputs; expected answers are not in the prompt.
- Scoring: strict `function_io` scoring from the harness (`ANSWER <case_id>: <value>` lines or
  JSON mapping; deterministic normalization; JSON object string values compared
  case-sensitively). Failure classes are recorded per task by the harness and rolled up by
  `scripts/summarize-ai-runs.py` into `summarizer.json` / `summarizer.md`.
- Budget: `-ConfirmSpend` required; hard reported-cost cap `-MaxTotalCostUsd 1.50` (default).
  Pre-call guard estimates are conservative worst-case bounds, not measured costs:
  **$0.25 per small run** and **$0.35 per large run** (based on `max_tokens=16384`,
  `max_artifact_chars=60000` and the pricier upstream `glm-5p3` price observed earlier through
  auto routing). No run was skipped by the budget guard. Total reported cost of all measured
  calls: **$0.48150577** (under the $1.50 cap; the 403 probes reported $0.00000000).
- Key handling: the script reads the key at runtime from the OpenCode config
  `provider.nexus-fireworks.options.apiKey`, copies it to `$env:FIREWORKS_API_KEY`, and clears
  the environment variable in a `finally` block. The key is never printed or written to disk.
- Scrubbing: every raw JSON file, `models-available.json`, `summary.json` and
  `summarizer.json` is scrubbed and asserted free of the key, local user paths, repo/temp
  absolute paths and drive-letter absolute path patterns, then re-parsed as JSON;
  `summarizer.md` is also asserted clean. `python tools/secret_scan.py --all` passed.
- Raw files still contain the public task expected values in `function_io_cases` (the existing
  harness behavior); no secrets or personal data were found.

## 4. Raw evidence (MEASURED)

All raw files are in `benchmarks/raw/multi-model-research/`. Latencies are the harness
`wall_clock_seconds` per run (seconds); per-task `duration_ms` is also in `summary.json` and
the raw JSON.

### 4.1 Permitted `auto` route (requested model `auto`)

| Raw file | Suite / variant | Run | Tasks passed | Cases passed | Failure classes | Reported cost USD | Wall s |
| --- | --- | ---: | ---: | ---: | --- | ---: | ---: |
| `small-baseline-auto-run1.json` | small / baseline | 1 | 3/3 | 12/12 | none=3 | 0.00289662 | 4.00 |
| `small-baseline-auto-run2.json` | small / baseline | 2 | 3/3 | 12/12 | none=3 | 0.00216465 | 3.84 |
| `small-strong2-auto-run1.json` | small / strong2 | 1 | 2/3 | 8/12 | none=2, budget_exhausted=1 | 0.05943994 | 44.30 |
| `small-strong2-auto-run2.json` | small / strong2 | 2 | 2/3 | 8/12 | none=2, budget_exhausted=1 | 0.04671110 | 41.28 |
| `large-baseline-auto-run1.json` | large / baseline | 1 | 4/4 | 16/16 | none=4 | 0.01454087 | 11.99 |
| `large-baseline-auto-run2.json` | large / baseline | 2 | 4/4 | 16/16 | none=4 | 0.00831708 | 10.41 |
| `large-obfuscated-auto-run1.json` | large / default obfuscated | 1 | 2/4 | 8/16 | none=2, budget_exhausted=2 | 0.10581871 | 60.33 |
| `large-obfuscated-auto-run2.json` | large / default obfuscated | 2 | 2/4 | 8/16 | none=2, budget_exhausted=2 | 0.07965398 | 41.40 |
| `large-strong2-auto-run1.json` | large / strong2 | 1 | 0/4 | 2/16 | budget_exhausted=1, wrong_answer=2, timeout=1 | 0.06818382 | 157.66 |
| `large-strong2-auto-run2.json` | large / strong2 | 2 | 0/4 | 2/16 | budget_exhausted=2, wrong_answer=2 | 0.09377900 | 48.72 |

All 10 `auto` runs observed `deepseek-v4p1-flash-1214-ultrafast` on their completed task
calls (35/36 task calls; the one timeout had no response model). Total `auto` reported cost:
**$0.48150577**; total auto wall clock: **423.93 s**; total tokens reported:
435,296 input, 293,218 output, 288,696 reasoning (the timed-out task has no reported usage).

Cell aggregates (MEASURED):

| Suite / variant | Runs | Tasks passed | Cases passed | Failure classes | Total cost USD | Wall s (run1 / run2) |
| --- | ---: | ---: | ---: | --- | ---: | --- |
| small / baseline | 2 | 6/6 | 24/24 | none=6 | 0.00506127 | 4.00 / 3.84 |
| small / strong2 | 2 | 4/6 | 16/24 | none=4, budget_exhausted=2 | 0.10615104 | 44.30 / 41.28 |
| large / baseline | 2 | 8/8 | 32/32 | none=8 | 0.02285795 | 11.99 / 10.41 |
| large / default obfuscated | 2 | 4/8 | 16/32 | none=4, budget_exhausted=4 | 0.18547269 | 60.33 / 41.40 |
| large / strong2 | 2 | 0/8 | 4/32 | budget_exhausted=3, wrong_answer=4, timeout=1 | 0.16196282 | 157.66 / 48.72 |

Per-task details for the auto route:

- **Small baseline**: F1, F2, F3 passed 4/4 cases in both runs.
- **Small strong2**: F1 and F2 passed 4/4 cases in both runs; F3 (boolean `isEntitled` cases)
  failed with `empty_content_reasoning_budget_exhausted` at 16,384 output/reasoning tokens in
  both runs.
- **Large baseline**: F1–F4 all passed 16/16 cases in both runs.
- **Large default obfuscated**: F1 and F2 failed with
  `empty_content_reasoning_budget_exhausted` (16,384 tokens) in both runs; F3 and F4 passed
  4/4 cases in both runs.
- **Large strong2**: strict 0/4 in both runs. Run 1: F1 budget-exhausted; F2 wrong answer;
  F3 read timeout (120 s, no usage/cost reported); F4 wrong answer with 2/4 cases exact.
  Run 2: F1 and F3 budget-exhausted; F2 wrong answer; F4 wrong answer with 2/4 cases exact.
  Diagnostic from raw `function_io_cases`: F2 answers in both runs had exact numeric values
  for all 4 cases but lowercase currency codes (`gbp`/`usd`/`eur`/`jpy`) and `direction:
  "same"` instead of `"none"` for p3 (strict harness score 0/4); F4 passed m1 and m3 but
  returned wrong booleans for m2 (business) and m4 (unknown-tier fallback) in both runs.

### 4.2 Explicit-model rejection evidence (MEASURED, $0)

| Raw file | Requested model | Tasks passed | Cases passed | Failure classes | Reported cost USD | Wall s |
| --- | --- | ---: | ---: | --- | ---: | ---: |
| `small-baseline-glm-flash-run1.json` | `accounts/fireworks/models/glm-5p3-flash` | 0/3 | 0/12 | provider_error=3 | 0.00000000 | 0.82 |
| `small-baseline-minimax-flash-run1.json` | `accounts/fireworks/models/minimax-m3p1-flash` | 0/3 | 0/12 | provider_error=3 | 0.00000000 | 1.28 |

Each task failed with `HTTP Error 403: Forbidden` and had no observed model or token usage.
The remaining 8 explicit-model plan cells were skipped as `skipped_model_unavailable`
(listed in `summary.json`); no cost was incurred.

### 4.3 Summarizer roll-up (MEASURED)

`benchmarks/raw/multi-model-research/summarizer.md` / `summarizer.json` (all 12 raw run files,
including the 2 zero-cost 403 probes):

- Runs: 12; tasks: 42; passed: 22; failed: 20; success rate: 0.52381.
- Reported cost USD: **0.48150577**.
- Requested models: `accounts/fireworks/models/glm-5p3-flash`,
  `accounts/fireworks/models/minimax-m3p1-flash`, `auto`.
- Observed models: `deepseek-v4p1-flash-1214-ultrafast`.
- Failure classes overall: `none=22`, `budget_exhausted=9`, `timeout=1`, `wrong_answer=4`,
  `parse_error=0`, `provider_error=6`, `other=0`.
- Per variant: baseline 14/20 passed (provider_error=6), obfuscated 4/8 passed, strong2 4/14
  passed.
- Auto-only totals (excluding the 6 rejected explicit-model task attempts):
  10 runs, 22/36 tasks passed (0.611111), 92/144 cases passed (0.638889), reported cost
  $0.48150577, failure classes `none=22`, `budget_exhausted=9`, `timeout=1`, `wrong_answer=4`.

## 5. Honest interpretation

1. **The main multi-model question is unanswered: explicit Fireworks models are not callable
   with this key.** `/v1/models` lists 62 models/routers and both selected flash models are
   listed, but every explicit-model chat completion returned HTTP 403 Forbidden (no body,
   no cost). A supplementary manual probe of another model, an explicit router, and
   `firerouter/auto` also returned 403. Only `auto` was permitted. Therefore this experiment
   **cannot** show whether earlier findings generalize across Fireworks models/routes; that
   remains **NOT MEASURED**. All completed auto calls routed to
   `deepseek-v4p1-flash-1214-ultrafast`, i.e. the same model family as the earlier evidence.

2. **Within the permitted auto route, the new runs replicate the earlier 16k-budget pattern.**
   - Readable baselines were reconstructed completely: small 6/6 tasks (24/24 cases) and large
     8/8 tasks (32/32 cases) across two runs.
   - Small `strong2` was 2/3 tasks in both runs: F1/F2 passed; F3 exhausted the 16,384-token
     budget both times. This matches the earlier small-fixture finding (F1/F2 reconstructed,
     F3 budget-limited at 16k).
   - Large default obfuscation was 2/4 tasks in both runs: F3/F4 passed, F1/F2 exhausted the
     16,384-token budget. Earlier 16k evidence was 1/4 in all three runs, and the 32k
     follow-up reached 10/12 tasks; the new result is consistent with budget-limited
     failure and run-to-run variation, not semantic impossibility.
   - Large `strong2` was strictly 0/4 in both runs, matching earlier 16k (0/4 ×3) and 32k
     (0/12 strict) results. Failures were mixed: budget exhaustion (3 tasks), one timeout,
     and 4 completed wrong answers. As in the 32k diagnostic, F2 was numerically correct but
     failed strict scoring on lowercase currency codes and `direction: "same"` vs `"none"`;
     F4 had genuine boolean errors on 2/4 cases. Thus `strong2` did not block numeric
     reconstruction of F2 in either run; it increased analysis cost/time and caused strict
     contract failures and budget exhaustion.

3. **Cost/time signal.** Total reported cost was **$0.48150577** under the $1.50 cap; no
   budget-guard skips occurred, and the rejected explicit probes cost $0. Obfuscation raised
   reported cost and latency relative to baseline within the auto route: small `strong2`
   cost $0.10615104 vs small baseline $0.00506127 (about 21×), large default obfuscated cost
   $0.18547269 vs large baseline $0.02285795 (about 8.1×), and large `strong2` cost
   $0.16196282 vs large baseline (about 7.1×, undercounted because the timed-out F3 call
   reported no cost). These are analysis-cost increases under fixed budgets, not protection
   guarantees.

4. **Strict scoring caveat.** The harness compares JSON object string values
   case-sensitively; lowercase currency codes and `direction: "same"` caused F2 strict
   failures despite numerically exact answers. This convention is applied identically to all
   runs and was not changed. The per-case diagnostic is reported separately and is not a
   re-score.

## 6. Limitations

- **No cross-model or cross-route result (primary limitation).** Explicit models and
  `firerouter/auto` returned HTTP 403 with this key; only `auto` was callable, and all
  completed calls routed to `deepseek-v4p1-flash-1214-ultrafast`. Generalization across
  models/routes is NOT MEASURED. A different key/account with explicit-model permission is
  required to test the research question.
- **Auto routing may change.** The `auto` router has historically routed a small fraction of
  calls to `glm-5p3`; none of the 35 completed calls here did. Results are tied to the
  observed route on this date and are not a guarantee about future routing.
- **Small synthetic fixtures and sample.** Small suite 3 tasks/12 cases, large suite 4 tasks/
  16 cases, 2 auto runs per cell; indicative, not statistical. The fixtures are public, so
  memorization cannot be fully excluded (expected values are not in prompts; hashes are
  recorded).
- **Text-only, no tools.** The model reads artifact text and must simulate behavior
  mentally; it cannot execute Node or run the shipped code. A tool-using analyst or agent
  could query outputs directly and would score differently.
- **Fixed budget and timeout.** Only `max_tokens=16384` was tested. The existing harness has
  a 120 s HTTP read timeout; one large-strong2 task timed out and its cost/usage are absent
  from reported totals. Higher budgets (32768) are covered only by the earlier
  `docs/llm-budget-research.md` evidence, not by new multi-model runs.
- **Cost accounting.** Reported costs are provider `usage.cost` values summed from raw JSON;
  actual billing may differ in rounding or provider-side fees. The pre-call budget-guard
  estimates are conservative estimates, not measured costs. One timed-out call is uncosted.
- **Line endings/hashes.** Current checkout line endings affect `app.js`/artifact hashes
  (small baseline `app.js` is 2,166 bytes); the functional gates passed 11/11 and 23/23 and
  the large-fixture hashes match the earlier 32768 research checkout.
- **Not a protection guarantee; does not test 99% claims.** These results do not show that
  obfuscation makes client-side logic unrecoverable, and they do not evaluate any "99%"
  claim. Server-side authority remains the real boundary for secrets, pricing, and
  entitlements; executable protection is defense-in-depth and analysis-cost increase.

## 7. Reproduction

Prerequisites: `cargo build --release -p nrea-cli` (binary `target\release\nrea.exe`),
`npm install` in `tools/js-hardening` (`javascript-obfuscator` present), Python 3.12, Node
v24.14.1, and an OpenCode config with a Fireworks/Nexus key at
`provider.nexus-fireworks.options.apiKey` (never commit keys).

Exact command used (from repository root):

```powershell
powershell -ExecutionPolicy Bypass -File scripts/multi-model-research.ps1 -ConfirmSpend -MaxTotalCostUsd 1.50
```

The script:

1. builds the five JS variants in a temporary directory and asserts the exact functional
   gates (11/11 for small, 23/23 for large) before any LLM call; removes the temp directory in
   `finally`;
2. loads the key at runtime, clears `$env:FIREWORKS_API_KEY` in `finally`, and never prints
   or writes it;
3. queries `/v1/models`, saves `models-available.json`, and allows explicit model IDs only
   if listed; `auto` is always allowed;
4. runs the plan sequentially with a conservative pre-call budget guard
   (`-MaxTotalCostUsd`, default 1.50), marks a model unavailable after an all-provider-error
   first cell, and skips later cells for that model;
5. scrubs and asserts every raw JSON/summary file free of the key, personal/local/absolute
   paths, and re-parses JSON;
6. writes `summary.json` and regenerates `summarizer.json` / `summarizer.md` with
   `scripts/summarize-ai-runs.py`.

Resume behavior: existing raw run files are reused (scrubbed/asserted and their reported cost
counts toward the cap), so re-running the command with the raw directory present makes no new
paid calls and regenerates the summaries; this was verified (re-run reported the same
$0.48150577 total and skipped all existing/unavailable entries). To rerun fresh, move or
remove the generated raw files first (do not commit secrets; raw files are safe/scrubbed but
intentionally public evidence).

Output files:

- `benchmarks/raw/multi-model-research/{small,large}-*-run*.json` — raw per-run evidence;
- `benchmarks/raw/multi-model-research/models-available.json` — scrubbed `/v1/models` metadata;
- `benchmarks/raw/multi-model-research/summary.json` — experiment roll-up (gates, hashes,
  per-run and per-task details, auto-only aggregate, skipped entries);
- `benchmarks/raw/multi-model-research/summarizer.json` / `summarizer.md` — deterministic
  failure-class roll-up from the existing summarizer.

## 8. Files

- `scripts/multi-model-research.ps1` (new) — reproducible cost-capped experiment script.
- `benchmarks/raw/multi-model-research/` (new) — raw evidence, model metadata, summaries.
- `docs/multi-model-research.md` (new) — this document.

No existing fixtures, tasks, scripts, docs, or source were modified by this experiment. No
commit/push was performed.
