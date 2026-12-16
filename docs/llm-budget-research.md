# LLM reasoning-budget research: budget exhaustion vs semantic resistance

Date: 2026-12-16 (UTC). Branch: `feat/protection-cycle5`. Research experiment only; no
commit/push was performed by the experiment. All paid results below are **MEASURED** from
provider-reported usage; no numbers are modeled or estimated except the script's conservative
budget-guard estimate (clearly labelled).

## 1. Research question

Earlier runs of `benchmarks/tasks/js-protect-demo-large.json` (4 tasks / 16 cases, 3 runs per
variant) at `--max-tokens 16384` showed:

- baseline and Terser: 4/4 tasks passed in all 3 runs;
- default `js-obfuscator`: 1/4 in all 3 runs, with 9/12 task failures recorded as
  `empty_content_reasoning_budget_exhausted`;
- `strong2` profile: 0/4 in all 3 runs, with 8/12 budget-exhausted, 1 timeout, and 3 completed
  wrong answers.

Those results were confounded: a failure at a fixed token budget can mean either (a) the model
ran out of reasoning/output budget before emitting an answer, or (b) the model completed and
could not reconstruct the behavior (semantic resistance), or (c) it produced an answer that
violated the exact output contract. This experiment re-runs the same task suite and artifacts at
`--max-tokens 32768` to separate those failure modes. The prior 16384 evidence is in
`benchmarks/raw/js-protect-demo-large/llm-reconstruct-*.json`.

## 2. Methodology

- **Fixture**: `fixtures/js-protect-demo-large/release` (synthetic first-party CommonJS pricing /
  entitlement module). Variants are built in a temporary directory with the release `nrea`
  0.2.0 CLI (`nrea harden`, adapter `js-obfuscator`, `javascript-obfuscator` 5.12.0):
  - baseline: release directory used directly;
  - `obfuscated`: default `js-obfuscator` profile;
  - `strong2`: `js-obfuscator` with `NREA_JS_OBFUSCATOR_PROFILE=strong2`.
  Every variant must pass the 23-check functional gate
  `node fixtures/js-protect-demo-large/test.js <variant>/app.js` before any LLM call; all three
  passed 23/23 in this run.
- **Task suite**: `benchmarks/tasks/js-protect-demo-large.json` (4 `function_io` tasks, 16 cases:
  `computeInvoice`, `computeProration`, `checkEntitlement`, `featureMatrix`). Tasks and expected
  answers were not modified. `tasks_file_sha256` is
  `a8c3f7395b27776cedc9853afcc60efdab5d93e566295c3ba1a331f17e5fb206` in both the old 16384 and
  new 32768 raw files.
- **Harness**: `scripts/run-ai-benchmark.py` (not modified), provider `fireworks`, model `auto`.
  The provider routed every one of the 28 measured task calls to the same observed model:
  `deepseek-v4p1-flash-1214-ultrafast`.
- **Budget**: `--max-tokens 32768`, `--max-artifact-chars 60000`, temperature 0 (set by the
  harness). The harness sends the same prompt template and artifact text to every variant.
  `finish_reason` is not recorded by the existing harness; budget-exhaustion detection is the
  harness's `empty_content_reasoning_budget_exhausted` error (reasoning tokens equal completion
  tokens) plus raw `usage` fields inspected in the JSON.
- **Runs at 32768**: 1 baseline control run, 3 independent `strong2` runs, and 3 independent
  default-obfuscated runs (7 runs, 28 task calls). Runs are sequential; the script is
  resume-friendly and skips raw output files that already exist.
- **Cost control**: total reported cost target was under ~$1.00. The script requires
  `-ConfirmSpend`, has a default `-MaxTotalCostUsd 1.00` guard (stops before a run that would
  exceed the cap using observed per-variant cost, or a conservative ~$0.247/run worst-case
  estimate for a variant with no prior run), and records provider `usage.cost` per task. Actual
  reported total for all 7 runs was **$0.82763174** (under the cap; all planned runs executed).
- **Not run**: 65536 max tokens (not tested; provider max was not probed and the 32768 sweep
  already used $0.83 of the ~$1 budget); small JS / WASM / .NET re-runs at 32768 (prior 16384
  evidence already showed mostly successful reconstruction there, and the budget was reserved
  for the unresolved large-JS question; .NET was also avoided because decompiled PDB/SourceLink
  paths can appear in model answers).

### Key handling and reproducibility

`scripts/llm-budget-research.ps1` reads the Fireworks key at runtime from the OpenCode config
(`provider.nexus-fireworks.options.apiKey`), copies it into `$env:FIREWORKS_API_KEY`, and clears
the environment variable in a `finally` block. The key is never printed and never written to any
file. Raw result JSON files are scrubbed of local/absolute paths and asserted free of the key
and personal-path patterns; scrubbed JSON is re-parsed to verify validity.

Exact command used (from the repository root):

```powershell
powershell -ExecutionPolicy Bypass -File scripts/llm-budget-research.ps1 -ConfirmSpend
```

Prerequisites: `cargo build --release -p nrea-cli` (binary `target\release\nrea.exe`), `npm
install` in `tools/js-hardening`, Python 3.12, Node v24.14.1. The script hardens variants in a
temporary directory and removes it in `finally`; it writes raw JSON and `summary.json` under
`benchmarks/raw/llm-budget-research/`. Re-running with existing raw files skips those runs (no
new spend) and regenerates the summary.

For reference, each paid call is the existing harness invocation (paths shown relative; the
script supplies the temporary variant directory and the key via the environment):

```powershell
python scripts/run-ai-benchmark.py --provider fireworks --model auto `
  --release <variant-dir> --tasks benchmarks/tasks/js-protect-demo-large.json `
  --confirm-spend --max-tokens 32768 --max-artifact-chars 60000 `
  --out benchmarks/raw/llm-budget-research/<run-name>.json
```

## 3. Raw evidence

All new raw files are in `benchmarks/raw/llm-budget-research/`:

| File | Variant | max_tokens | Passed (strict) | Reported cost USD | Wall clock s |
|---|---|---:|---:|---:|---:|
| `large-baseline-mt32768-run1.json` | baseline | 32768 | 4/4 | 0.01299048 | 10.93 |
| `large-strong2-mt32768-run1.json` | strong2 | 32768 | 0/4 | 0.14631412 | 64.54 |
| `large-strong2-mt32768-run2.json` | strong2 | 32768 | 0/4 | 0.16487244 | 92.25 |
| `large-strong2-mt32768-run3.json` | strong2 | 32768 | 0/4 | 0.15676399 | 100.06 |
| `large-obfuscated-mt32768-run1.json` | default obfuscated | 32768 | 2/4 | 0.13994377 | 75.13 |
| `large-obfuscated-mt32768-run2.json` | default obfuscated | 32768 | 4/4 | 0.10573297 | 67.48 |
| `large-obfuscated-mt32768-run3.json` | default obfuscated | 32768 | 4/4 | 0.10101397 | 55.88 |

`summary.json` contains the machine-readable roll-up (per-run and per-task status, error
counts, token usage, latency, artifact/tasks hashes). Total new reported cost:
**$0.82763174** (baseline $0.01299048 + default obfuscated $0.34669071 + strong2 $0.46795055).

Variant hashes in this checkout (from the script's functional-gate output; temporary directories
are deleted after the run):

| Variant | `app.js` bytes | `app.js` SHA-256 | Artifact text SHA-256 in raw JSON |
|---|---:|---|---|
| baseline | 8,070 | `8c3ef367c15583c36f4a8d832980c6326812691109d8c4a175422f41d692e1fb` | `7af49c72466759f12ae6ad809abaf3213d42b01f21f8fc206ca5b1409f33f892` |
| default obfuscated | 20,137 | `5016ad57f446ae2db2be299a1ddd7142692e8f922f2ed9947be86cef97233480` | `5e412713214879fd119b8db8acd364c2dd234460536aa8c8006fdbfe6a536cd9` |
| strong2 | 50,240 | `1c309a17e7c2b7d59c9cae662eb7b93252787f25d124b4bbd919af282cfd1ff7` | `868d6205c088a2b4a88069668dd62903248d671a3b5cb8e07ee58d7eb1d0217f` |

Line-ending note: the prior 16384 evidence recorded baseline `app.js` as 7,834 bytes with
`artifact_text_sha256` `669e90f6…`; this checkout has the same 236-line content with CRLF line
endings (8,070 bytes), which changes file/artifact hashes and slightly changes obfuscator output
sizes/hashes. The task suite hash is unchanged and all variants passed the 23/23 functional gate.
Compare pass rates, not artifact hashes, between the 16384 and 32768 evidence.

## 4. Results

### 4.1 Task pass rates (strict harness scoring)

| Variant | Budget | Run 1 | Run 2 | Run 3 | Total tasks passed |
|---|---:|---:|---:|---:|---:|
| baseline (prior) | 16384 | 4/4 | 4/4 | 4/4 | 12/12 |
| Terser (prior) | 16384 | 4/4 | 4/4 | 4/4 | 12/12 |
| default obfuscated (prior) | 16384 | 1/4 | 1/4 | 1/4 | 3/12 |
| strong2 (prior) | 16384 | 0/4 | 0/4 | 0/4 | 0/12 |
| baseline (new control) | 32768 | 4/4 | — | — | 4/4 (1 run) |
| default obfuscated (new) | 32768 | 2/4 | 4/4 | 4/4 | **10/12** |
| strong2 (new) | 32768 | 0/4 | 0/4 | 0/4 | **0/12** |

Prior raw files: `benchmarks/raw/js-protect-demo-large/llm-reconstruct-*.json`. New raw files:
`benchmarks/raw/llm-budget-research/large-*-mt32768-run*.json`. Prior costs (for context, from
the prior raw files): baseline $0.031428, Terser $0.041688, default obfuscated $0.304861,
strong2 $0.301663.

### 4.2 Failure classification (task level)

Strict harness classification: `pass` = all cases exact after the harness's normalization;
`budget_exhausted` = `empty_content_reasoning_budget_exhausted` (reasoning tokens consumed the
whole completion budget and content was empty); `wrong_answer` = non-empty parseable answer
with at least one case not exact; `timeout` = HTTP read timeout (120 s in the existing harness).

| Variant | Budget | Pass | Budget exhausted | Timeout | Wrong answer |
|---|---:|---|---:|---:|---:|---:|
| baseline | 16384 | 12/12 | 0 | 0 | 0 |
| Terser | 16384 | 12/12 | 0 | 0 | 0 |
| default obfuscated | 16384 | 3/12 | 9 | 0 | 0 |
| strong2 | 16384 | 0/12 | 8 | 1 | 3 |
| baseline | 32768 | 4/4 | 0 | 0 | 0 |
| default obfuscated | 32768 | 10/12 | 1 | 0 | 1 |
| strong2 | 32768 | 0/12 | 5 | 0 | 7 |

Per-task details at 32768 (from `summary.json` and raw `function_io_cases`):

- **Baseline run 1**: F1–F4 all pass, all 16 cases exact; output tokens 5,355 total.
- **Default obfuscated**:
  - run 1: F1 budget-exhausted (32,768 completion tokens, no content); F2 wrong answer 3/4
    cases exact — p4 (`starter→enterprise`, invalid cycle) gave `prorationCents: 267000`,
    `prorationMinor: 400500` instead of `210000` / `315000`; F3 and F4 pass.
  - run 2: F1–F4 all pass, all 16 cases exact (output tokens 70,099 total).
  - run 3: F1–F4 all pass, all 16 cases exact (output tokens 66,953 total).
- **strong2**:
  - run 1: F1 wrong answer (0/4 strict), F2 wrong answer (0/4 strict), F3 budget-exhausted
    (32,768 tokens), F4 wrong answer 1/4 cases exact (m1 correct; m2/m3/m4 feature-map booleans
    wrong).
  - run 2: F1 wrong answer (0/4 strict), F2 wrong answer (0/4 strict), F3 budget-exhausted
    (32,768 tokens), F4 budget-exhausted (32,768 tokens).
  - run 3: F1 wrong answer (0/4 strict), F2 wrong answer (0/4 strict), F3 budget-exhausted
    (32,768 tokens), F4 budget-exhausted (32,768 tokens).

### 4.3 Diagnostic: what the "wrong answers" actually contained

The harness compares JSON object string values case-sensitively (scalar top-level strings are
lowercased, but string values inside JSON objects are not). A read-only diagnostic over raw
`function_io_cases` found:

- **strong2 F1 (all 3 runs)**: every numeric/boolean field and key matched expected exactly for
  all 4 cases; the only difference was lowercase `currency` (`eur`, `usd`, `jpy`, `kwd`) versus
  expected uppercase (`EUR`, `USD`, `JPY`, `KWD`). Strict harness score: 0/4 cases; diagnostic
  case-only mismatch: 4/4.
- **strong2 F2**:
  - run 1: 3/4 cases case-only mismatch (lowercase currency); p3 also returned `direction:
    "same"` instead of `"none"` (plus lowercase `eur`). Numeric values exact.
  - run 2: 4/4 cases case-only mismatch (lowercase currency); numeric values and `direction`
    exact.
  - run 3: 3/4 cases case-only mismatch (lowercase currency); p3 again `direction: "same"`
    instead of `"none"`. Numeric values exact.
- **strong2 F4 run 1**: genuine value errors in 3/4 feature-map cases (m2, m3, m4 booleans),
  plus m1 correct.
- **strong2 F3 (all runs) and F4 runs 2–3**: no content (budget exhausted at 32,768).
- **default obfuscated run 1 F2**: genuine numeric error in p4 (`prorationCents`/`prorationMinor`
  differ; 3/4 cases exact).

Thus the strict 0/12 for strong2 at 32768 is not 12 semantic failures: 7 task attempts produced
content, and 6 of those 7 (F1 ×3, F2 ×3) had numerically correct answers but failed on
case/format (with one enum label difference in two F2 runs); one F4 attempt had real value
errors. The remaining 5 strong2 task attempts still exhausted the 32768 budget.

## 5. Honest interpretation

1. **Default obfuscation at 16384 was substantially budget-limited, not semantically resistant.**
   At 16384 it passed 3/12 tasks with 9/12 budget exhaustions; at 32768 it passed 10/12 tasks
   (two full 4/4 runs and one 2/4 run with one exhaustion and one arithmetic error). Doubling the
   output budget let the same model reconstruct the default-obfuscated module in most runs.
   Obfuscation increased token/time cost (e.g. ~67k–80k output tokens per run vs ~5.4k for
   baseline), but did not prevent reconstruction at this budget.

2. **strong2 at 32768: higher budget shifted failures from exhaustion to completed errors, but
   did not produce a strict pass.** At 16384 strong2 was 0/12 (8 exhausted, 1 timeout, 3 wrong);
   at 32768 it remained 0/12 strict, but 7/12 tasks completed with answers (5 budget-exhausted,
   0 timeout). So the earlier 0/4 was not purely budget exhaustion: even when the model finished,
   it made value/case/format errors. However, the claim "strong2 prevented functional
   reconstruction" is **not** supported for F1/F2: the model reconstructed the numeric outputs
   correctly in all three runs and only emitted lowercase currency (and once `direction:
   "same"` vs `"none"`). It is supported only in the narrower strict-contract sense, and for F3
   (consistently exhausted at 32768) and F4 (1 partial wrong, 2 exhausted) the cause remains
   mixed between budget and accuracy.

3. **What remains unresolved**: F3 exhausted 32768 tokens in all 3 strong2 runs, and F4 did so
   in 2 of 3. Without testing 65536 (or a different model/prompt), we cannot say whether F3/F4
   are semantically resistant or simply need more reasoning budget. The experiment therefore
   answers the question asymmetrically: default-obfuscation failures were mostly budget
   exhaustion; strong2 failures are a mix of semantic/accuracy/format errors and residual budget
   exhaustion, and strong2 did not block numeric reconstruction of F1/F2 at 32768.

4. **Cost/effort signal**: at 32768, strong2 used 65k–104k output tokens per 4-task run
   ($0.146–$0.165/run) versus 5.4k for baseline ($0.013), i.e. roughly 12–19× more output
   tokens and 11–13× cost, and took 65–100 s versus 11 s wall clock. This is an analysis-cost
   increase, not an absolute boundary.

## 6. Limitations

- **Single model / route**: all calls were routed by Nexus Auto (`--model auto`) to
  `deepseek-v4p1-flash-1214-ultrafast`. Results do not generalize to other models, routing, or
  tool-using agents.
- **Text-only, no execution**: the model reads artifact text and must simulate behavior
  mentally. A real analyst with Node can execute the shipped code and query outputs directly;
  this benchmark is a text-understanding proxy, not a model of all reverse-engineering effort.
- **Small synthetic fixture and sample**: 4 tasks / 16 cases, 1–3 runs per variant; indicative,
  not statistical. The fixture is public, so memorization cannot be fully excluded (expected
  values are not in the prompt; task and artifact hashes are recorded).
- **Strict scoring and casing**: expected JSON strings include uppercase currency codes and
  `direction: "none"`; the harness compares JSON string values case-sensitively. This
  convention is applied identically to all variants and preserved (no task/expected edits), but
  it conflates formatting/case errors with functional resistance. The diagnostic in §4.3 is
  reported separately and is not a re-score of the harness.
- **Only 32768 max tokens tested**: 65536 was not tested due to the ~$1 budget; provider maximum
  was not probed. F3/F4 budget-exhaustion at 32768 remains unresolved. The existing harness has
  a fixed 120 s HTTP timeout; no call timed out at 32768 (max task duration 34.2 s, max run wall
  clock 100.06 s), but a slower provider could time out and lose an answer.
- **Line endings / hashes**: this checkout has CRLF in `fixtures/js-protect-demo-large/release/app.js`
  (8,070 bytes) while prior raw evidence recorded LF (7,834 bytes); artifact hashes and
  obfuscated byte sizes differ slightly. The functional gate passed 23/23 on all variants and
  the task file hash is identical.
- **Cost accounting**: reported costs are provider `usage.cost` values summed from raw JSON;
  actual billing may differ in rounding or provider-side fees. No call timed out at 32768, so
  no unreported timed-out cost is expected, but that cannot be independently verified.
- **Scrubbing**: raw outputs were scrubbed and asserted free of the API key, local user paths,
  and absolute repo paths; they still contain the public task expected values in
  `function_io_cases` (as the existing harness always does). No secrets or personal data were
  found.

## 7. Recommendations

For NREA AI Shield and the benchmark methodology:

- **Report failure classes, not just pass rates.** A pass/fail table at one `max_tokens` hides
  the difference between budget exhaustion, timeout, strict-format mismatch, and value error.
  Publish per-task classification and `max_tokens` alongside every AI Shield functional
  reconstruction claim.
- **Do not claim obfuscation resists LLM reconstruction from budget-exhaustion failures.** The
  default-obfuscated result moved from 3/12 at 16384 to 10/12 at 32768; any protection claim
  must state the model, budget, prompt, and run count, and should be tested at more than one
  budget before claiming semantic resistance.
- **Normalize or document casing in future task contracts.** Case-only mismatches on currency
  codes caused 6 of the 7 strong2 "wrong answer" task results to fail strictly despite correct
  numbers. Future fixtures should either specify canonical casing in the answer format or
  normalize string values consistently, while keeping strict scoring reproducible.
- **Keep server-side authority for secrets, pricing, and entitlements.** Executable protection
  (Terser, `javascript-obfuscator` default/strong2, WASM, .NET obfuscation) raises analysis cost
  and should be treated as defense-in-depth/tamper-cost, not as a secrecy or enforcement
  boundary. Use the server-isolation pattern for authoritative logic; client code can be read,
  run, and increasingly reconstructed by LLM-assisted analysis, especially with larger token
  budgets or code-execution tools.
- **Next experiment if more budget is approved**: test 65536 (and/or a tool-using setting) on
  strong2 F3/F4 only, and re-run the small JS/WASM/.NET suites at 32768 for a complete
  budget-sweep comparison; also record `finish_reason` by extending the harness if that is
  desired in a future change.

For users:

- Do not embed authoritative license checks, entitlement decisions, pricing tables, or secrets
  in shipped client code; keep them server-side and treat obfuscation/minification as an extra
  hurdle only. Expect that a capable LLM with a sufficient budget can reconstruct behavior even
  from obfuscated releases, and that a human or tool-using analyst with execution access can do
  more.
