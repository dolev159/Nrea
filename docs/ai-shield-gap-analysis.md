# AI Shield gap analysis

Date: 2026-12-17 (UTC)

Scope: read-only analysis of committed AI Shield evidence under `benchmarks/raw/` and `docs/`.
No new model calls, web/network requests, code changes, commits, or pushes were made for this
analysis. Only this document was created.

Labels used throughout:

- **MEASURED** — an actual recorded run exists in `benchmarks/raw/` (model/provider run,
  deterministic oracle, or local synthetic evaluation).
- **MODELED** — an estimate or planning assumption, not an observed result.
- **NOT MEASURED** — no recorded run exists; no claim is made.

## 1. Executive findings

1. **The strongest measured effect is exposure removal, not secrecy of executable logic.**
   The deterministic oracle reduced exposed tasks from 22/22 to 5/22 across the three synthetic
   exposure fixtures, and the five residual tasks are runtime material that NREA deliberately does
   not strip. In contrast, model functional-reconstruction runs reconstructed logic from readable,
   minified, obfuscated, WAT-disassembled, `javap`-disassembled, and ILSpy-decompiled artifacts.
2. **Obfuscation raises analysis cost and can trigger token-budget failures, but measured
   reconstruction remains common.** Examples: small JS 33/36 tasks passed (132/144 cases); large JS
   default obfuscation moved from 3/12 tasks at 16,384 max tokens to 10/12 at 32,768; Java source
   and `javap` combined passed 18/18 tasks and 84/84 cases at 32,768 (9/9 tasks and 42/42 cases
   each); Obfuscar-obfuscated .NET passed 6/6 tasks (33/33 cases) after ILSpy decompilation;
   WASM/WAT passed 17/18 tasks (98/102 cases).
3. **`budget_exhausted` is the dominant failure class, and it is not semantic resistance.**
   The clearest proof is the Java F3 case: 0/6 tasks and 0/24 cases at 16,384 (all
   `budget_exhausted`) became 6/6 tasks and 24/24 cases at 32,768 using 17,898–27,682 output tokens.
   Large-JS default obfuscation similarly changed from 3/12 to 10/12 when the budget doubled.
4. **Strict `wrong_answer` counts include contract mismatches.** In the large-JS `strong2` 32k
   runs, 6 of 7 completed `wrong_answer` tasks were numerically/structurally correct but used
   lowercase currency codes and/or `direction: "same"` instead of `"none"`; only one had genuine
   feature-map value errors. Strict scoring is reproducible and was not changed, but it must be
   reported alongside a separate contract-diagnostic count.
5. **The evidence is essentially one observed model route.** All completed `auto` calls in the
   multi-model experiment routed to `deepseek-v4p1-flash-1214-ultrafast`; explicit Fireworks model
   calls returned HTTP 403. Nexus Auto occasionally routed to `glm-5p3`/`glm-5p3-flash` in other
   runs. Cross-model and cross-route generalization is **NOT MEASURED**.
6. **Human, BLA head-to-head, tool-using-agent, 65,536-token, raw-byte, and real-world/third-party
   measurements are NOT MEASURED.** The human harness exists but no participant sessions have been
   recorded.
7. **Current data cannot support a universal "99% protected" claim.** The best zero-success cell
   (`strong2` large JS, 0/12 at 16k and 32k) has a 95% one-sided Clopper-Pearson upper bound of
   22.09% (two-sided upper 26.46%). A zero-success one-sided upper bound of 1% at 95% confidence
   needs 299 independent trials for one pre-registered cell; any observed success requires more,
   and a universal claim would need controlled replication across models, fixtures, budgets,
   humans, and tool-assisted attackers.

## 2. Evidence status matrix

| Evidence | Status | What was actually measured | Primary evidence | Does not establish |
| --- | --- | --- | --- | --- |
| Deterministic exposure oracle (`generic-release`, `javascript-demo`, `dotnet-demo`) | **MEASURED** (zero-token local file checks) | Presence/absence of source extensions, file globs, markers/constants before vs after `nrea protect`; 22/22 exposed baseline → 5/22 residual protected | [generic-release ai-benchmark.json](../benchmarks/raw/generic-release/ai-benchmark.json), [javascript-demo ai-benchmark.json](../benchmarks/raw/javascript-demo/ai-benchmark.json), [dotnet-demo ai-benchmark.json](../benchmarks/raw/dotnet-demo/ai-benchmark.json), [benchmark-results.md](benchmark-results.md) | LLM or human understanding, functional reconstruction, real-world software |
| Exposure/verdict LLM benchmark (3 fixtures × baseline/protected × 3 runs, 4,096 max tokens) | **MEASURED** (model/provider runs) | 22/22 baseline tasks every run; 19/22 protected tasks every run; observed `deepseek-v4p1-flash-1214-ultrafast` and `glm-5p3` | [generic-release llm-baseline.json](../benchmarks/raw/generic-release/llm-baseline.json), [llm-protected.json](../benchmarks/raw/generic-release/llm-protected.json), [javascript-demo llm-baseline.json](../benchmarks/raw/javascript-demo/llm-baseline.json), [dotnet-demo llm-baseline.json](../benchmarks/raw/dotnet-demo/llm-baseline.json), [benchmark-results.md](benchmark-results.md) | Functional reconstruction; cross-model generalization; human performance |
| Functional reconstruction model runs (`function_io`) across JS, WASM, Java, .NET | **MEASURED** (model/provider runs) | Exact function outputs under fixed `max_tokens`; counts, failure classes, costs, observed models below | Raw directories linked in §3.3; [ai-shield-reconstruction.md](ai-shield-reconstruction.md), [statistical-methods.md](statistical-methods.md) | Semantic resistance when failures are budget/timeout/provider; cross-model; tool-using agents; real-world software |
| Offline/tool-assisted evaluator demo | **MEASURED** (local synthetic evaluation only) | Synthetic precomputed answers scored by the shared parser/scorer: 1/3 tasks, 7/12 cases, $0, deterministic across two runs | [offline-demo.json](../benchmarks/raw/offline-eval-demo/offline-demo.json), [summary.md](../benchmarks/raw/offline-eval-demo/summary.md), [validation.json](../benchmarks/raw/offline-eval-demo/validation.json), [tool-assisted-evaluation.md](tool-assisted-evaluation.md) | Real decompiler output, model/provider calls, protection, or real-world reverse-engineering effort |
| Statistical summaries / functional outcome replay | **MEASURED** (reporting layer over raw runs) | Clopper-Pearson intervals, denominators, failure classes, costs; heterogeneous replay of 86 runs / 355 task attempts | [statistical-methods.md](statistical-methods.md), [summary-js-protect-demo-large.md](../benchmarks/raw/regression-benchmarks/ai-statistics/summary-js-protect-demo-large.md), [summary-js-protect-demo-large.json](../benchmarks/raw/regression-benchmarks/ai-statistics/summary-js-protect-demo-large.json), [benchmark-results.md](benchmark-results.md) | Independent representative sampling or a protection percentage |
| Human software-understanding benchmark | **NOT MEASURED** | Harness, self-test, protocol, and task pack exist; no participant sessions in `benchmarks/raw/human/` | [human-benchmark.md](human-benchmark.md), [human-tasks.md](../benchmarks/tasks/human-tasks.md), [human-benchmark.py](../scripts/human-benchmark.py) | Any human success rate or time-to-recover claim |
| Cross-model / cross-route generalization | **NOT MEASURED** | Explicit Fireworks models and routers returned HTTP 403; only `auto` was callable and completed calls routed to one observed model | [multi-model-research.md](multi-model-research.md), [models-available.json](../benchmarks/raw/multi-model-research/models-available.json), [small-baseline-glm-flash-run1.json](../benchmarks/raw/multi-model-research/small-baseline-glm-flash-run1.json) | Model-independent behavior |
| BLA (Blind LLM Agents) head-to-head comparison | **NOT MEASURED** | No BLA-hardened artifact was built or scored by NREA | [competitive-analysis.md](competitive-analysis.md) | Any comparative victory or equivalence |
| Tool-using/agent arm, 65,536-token sweep, raw-byte RE, full Java decompilers, R8/ProGuard, interactive runtime probing | **NOT MEASURED** | Only text-only artifacts and existing proxies were tested; 65,536 was not run | [llm-budget-research.md](llm-budget-research.md), [higher-budget-sweep.md](higher-budget-sweep.md), [java-reconstruction.md](java-reconstruction.md) | Capability of tool-using agents or other obfuscators |
| Real-world/third-party software | **NOT MEASURED** | All fixtures are first-party synthetic public fixtures | [benchmark-methodology.md](benchmark-methodology.md) | Generalization to production software |

## 3. Measured inventory

### 3.1 Deterministic exposure oracle (MEASURED)

Source: [benchmark-results.md](benchmark-results.md) and the three `ai-benchmark.json` files.
These are deterministic file/string checks, not model runs.

| Fixture | Baseline exposed | Protected exposed | Residual exposed tasks | Scan findings | Raw evidence |
| --- | ---: | ---: | --- | --- | --- |
| `generic-release` | 8/8 | 1/8 | T8 runtime launcher text (`bin/demo-app.txt`) | 7 → 0 | [ai-benchmark.json](../benchmarks/raw/generic-release/ai-benchmark.json) |
| `javascript-demo` | 7/7 | 2/7 | T6 pricing constant in minified runtime bundle (`app.js`), T7 package metadata (`package.json`) | 5 → 0 | [ai-benchmark.json](../benchmarks/raw/javascript-demo/ai-benchmark.json) |
| `dotnet-demo` | 7/7 | 2/7 | T6 dependency metadata (`Nrea.Demo.deps.json`), T7 compiled runtime assembly (`Nrea.Demo.dll`) | 7 → 0 | [ai-benchmark.json](../benchmarks/raw/dotnet-demo/ai-benchmark.json) |
| **Total** | **22/22** | **5/22** | 17 tasks removed/archived; 5 residual runtime tasks | — | — |

Interpretation: this is the strongest evidence for NREA's release-hygiene value. It measures
information availability only; `benchmark-methodology.md` notes the oracle summary records model
runs separately.

### 3.2 Exposure/verdict LLM benchmark (MEASURED, 4,096 max tokens, 3 runs per variant)

Source: [benchmark-results.md](benchmark-results.md). Raw files:
[generic-release llm-baseline.json](../benchmarks/raw/generic-release/llm-baseline.json) /
[llm-protected.json](../benchmarks/raw/generic-release/llm-protected.json),
[javascript-demo llm-baseline.json](../benchmarks/raw/javascript-demo/llm-baseline.json) /
[llm-protected.json](../benchmarks/raw/javascript-demo/llm-protected.json),
[dotnet-demo llm-baseline.json](../benchmarks/raw/dotnet-demo/llm-baseline.json) /
[llm-protected.json](../benchmarks/raw/dotnet-demo/llm-protected.json).

| Fixture | Variant | Run 1 | Run 2 | Run 3 | Mean | Cost (3 runs, USD) |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| `generic-release` | baseline | 8/8 | 8/8 | 8/8 | 1.0000 | 0.00820 |
| `generic-release` | protected | 7/8 | 7/8 | 7/8 | 0.8750 | 0.00802 |
| `javascript-demo` | baseline | 7/7 | 7/7 | 7/7 | 1.0000 | 0.01119 |
| `javascript-demo` | protected | 6/7 | 6/7 | 6/7 | 0.8571 | 0.00991 |
| `dotnet-demo` | baseline | 7/7 | 7/7 | 7/7 | 1.0000 | 0.04873 |
| `dotnet-demo` | protected | 6/7 | 6/7 | 6/7 | 0.8571 | 0.05608 |
| **All** | **baseline / protected** | **22/22 / 19/22** | **22/22 / 19/22** | **22/22 / 19/22** | — | **0.14214** |

Observed models: `deepseek-v4p1-flash-1214-ultrafast` (majority) and `glm-5p3-flash`/`glm-5p3`
on a few tasks. Protected failures per run: generic T6 false `PRESENT` hallucination (cited an
unrelated marker from `assets/level1.dat`), JavaScript T4 false `PRESENT` (cited the leftover
`//# sourceMappingURL=app.js.map` comment), and .NET T4 empty content after exhausting the
4,096-token reasoning budget (`empty_content_reasoning_budget_exhausted`). The model recovered
5/5 residual items and 0/17 removed sensitive items; 14/17 absent classifications were correct.
Limits: one model family, small synthetic fixtures, binary files shown as bounded hex previews.

### 3.3 Functional reconstruction model runs (MEASURED)

All rows below are strict `function_io` task scoring. Task success requires every case in the
task to match after the harness's deterministic normalization. Failure classes are recorded or
derived by [summarize-ai-runs.py](../scripts/summarize-ai-runs.py); costs are provider-reported
`usage.cost`.

| Study | Fixture / variant | Max tokens | Runs | Tasks | Cases | Task rate (95% two-sided CI) | Cases passed | Failure classes | Cost (USD) | Observed model(s) | Raw / summary evidence |
| --- | --- | ---: | ---: | ---: | ---: | --- | ---: | --- | ---: | --- | --- |
| Small JS | `js-protect-demo` all variants | 16,384 | 12 | 36 | 144 | 33/36 = 0.9167 `[0.7753, 0.9825]` | 132/144 | `none=33`, `budget_exhausted=3` | 0.28704809 | `deepseek-v4p1-flash-1214-ultrafast`, `glm-5p3` | [baseline](../benchmarks/raw/js-protect-demo/llm-reconstruct-baseline.json), [terser](../benchmarks/raw/js-protect-demo/llm-reconstruct-terser.json), [obfuscated](../benchmarks/raw/js-protect-demo/llm-reconstruct-obfuscated.json), [strong2](../benchmarks/raw/js-protect-demo/llm-reconstruct-strong2.json); run2/run3 suffixes |
| Small JS | baseline / terser / obfuscated / strong2 | 16,384 | 3 each | 9 each | 36 each | 9/9 / 9/9 / 8/9 / 7/9 | 36/36 / 36/36 / 32/36 / 28/36 | obfuscated: 1 budget; strong2: 2 budget | included above | — | [ai-shield-reconstruction.md](ai-shield-reconstruction.md), [statistical-methods.md](statistical-methods.md) |
| Large JS (16k) | `js-protect-demo-large` all variants | 16,384 | 12 | 48 | 192 | 27/48 = 0.5625 `[0.4118, 0.7052]` | 112/192 | `none=27`, `budget_exhausted=17`, `timeout=1`, `wrong_answer=3` | 0.67963923 | `deepseek-v4p1-flash-1214-ultrafast` | [summary-js-protect-demo-large.md](../benchmarks/raw/regression-benchmarks/ai-statistics/summary-js-protect-demo-large.md), [summary-js-protect-demo-large.json](../benchmarks/raw/regression-benchmarks/ai-statistics/summary-js-protect-demo-large.json), raw under `benchmarks/raw/js-protect-demo-large/llm-reconstruct-*.json` |
| Large JS (16k) | baseline / terser / obfuscated / strong2 | 16,384 | 3 each | 12 each | 48 each | 12/12 / 12/12 / 3/12 / 0/12 | 48/48 / 48/48 / 12/48 / 4/48 | baseline none=12; terser none=12; obfuscated budget=9; strong2 budget=8, timeout=1, wrong=3 | 0.03142790 / 0.04168793 / 0.30486085 / 0.30166255 | — | [js-large-benchmark.md](js-large-benchmark.md), raw dir `benchmarks/raw/js-protect-demo-large/` |
| Large JS (32k) | `llm-budget-research` all variants | 32,768 | 7 | 28 | 112 | 14/28 = 0.5000 `[0.3065, 0.6935]` | 60/112 | `none=14`, `budget_exhausted=6`, `wrong_answer=8` | 0.82763174 | `deepseek-v4p1-flash-1214-ultrafast` | [summary.json](../benchmarks/raw/llm-budget-research/summary.json), [large-baseline-mt32768-run1.json](../benchmarks/raw/llm-budget-research/large-baseline-mt32768-run1.json), [large-obfuscated-mt32768-run1.json](../benchmarks/raw/llm-budget-research/large-obfuscated-mt32768-run1.json), [large-strong2-mt32768-run1.json](../benchmarks/raw/llm-budget-research/large-strong2-mt32768-run1.json) |
| Large JS (32k) | baseline / default obfuscated / strong2 | 32,768 | 1 / 3 / 3 | 4 / 12 / 12 | 16 / 48 / 48 | 4/4 / 10/12 / 0/12 | 16/16 / 43/48 / 1/48 | obfuscated: budget=1, wrong=1; strong2: budget=5, wrong=7 | 0.01299048 / 0.34669071 / 0.46795055 | — | [llm-budget-research.md](llm-budget-research.md) |
| Multi-model research | `multi-model-research` all 12 run files | 16,384 | 12 | 42 | 168 | 22/42 = 0.52381 `[0.3642, 0.6800]` | 92/168 | `none=22`, `budget_exhausted=9`, `timeout=1`, `wrong_answer=4`, `provider_error=6` | 0.48150577 | `auto` calls completed on `deepseek-v4p1-flash-1214-ultrafast`; 2 explicit cells 403 | [summary.json](../benchmarks/raw/multi-model-research/summary.json), [summarizer.md](../benchmarks/raw/multi-model-research/summarizer.md), [multi-model-research.md](multi-model-research.md) |
| Multi-model research | auto-only group (10 runs) / explicit-model 403 probes | 16,384 | 10 / 2 | 36 / 6 | 144 / 24 | 22/36 = 0.6111 / 0/6 (provider errors) | 92/144 / 0/24 | auto: `none=22`, budget=9, timeout=1, wrong=4; explicit: `provider_error=6` | 0.48150577 / 0.00000000 | explicit probes: `accounts/fireworks/models/glm-5p3-flash`, `accounts/fireworks/models/minimax-m3p1-flash` | [small-baseline-glm-flash-run1.json](../benchmarks/raw/multi-model-research/small-baseline-glm-flash-run1.json), [small-baseline-minimax-flash-run1.json](../benchmarks/raw/multi-model-research/small-baseline-minimax-flash-run1.json) |
| Java (16k) | `java-reconstruction` source + javap | 16,384 | 6 | 18 | 84 | 12/18 = 0.6667 `[0.4099, 0.8666]` | 60/84 | `none=12`, `budget_exhausted=6` | 0.17060089 | `deepseek-v4p1-flash-1214-ultrafast` | [summary.md](../benchmarks/raw/java-reconstruction/summary.md), [summary.json](../benchmarks/raw/java-reconstruction/summary.json), [llm-source.json](../benchmarks/raw/java-reconstruction/llm-source.json), [llm-javap.json](../benchmarks/raw/java-reconstruction/llm-javap.json) |
| Java (16k) | source / javap | 16,384 | 3 each | 9 each | 42 each | 6/9 / 6/9 | 30/42 / 30/42 | F1/F2 pass 6/6 each; F3 budget-exhausted 6/6 | 0.08154567 / 0.08905522 | — | [java-reconstruction.md](java-reconstruction.md) |
| Java (32k) | `higher-budget-sweep` source + javap | 32,768 | 6 | 18 | 84 | 18/18 = 1.0000 `[0.8147, 1.0000]` | 84/84 `[0.9570, 1.0000]` | `none=18` | 0.23624984 | 16/18 `deepseek-v4p1-flash-1214-ultrafast`; 2 javap F1 calls `glm-5p3` | [summary.md](../benchmarks/raw/higher-budget-sweep/summary.md), [summary.json](../benchmarks/raw/higher-budget-sweep/summary.json), [java-source-mt32768-run1.json](../benchmarks/raw/higher-budget-sweep/java-source-mt32768-run1.json), [java-javap-mt32768-run1.json](../benchmarks/raw/higher-budget-sweep/java-javap-mt32768-run1.json) |
| Java (32k) | source / javap | 32,768 | 3 each | 9 each | 42 each | 9/9 / 9/9 | 42/42 / 42/42 | F3 6/6 pass, 17,898–27,682 output tokens | 0.10716232 / 0.12908752 | — | [higher-budget-sweep.md](higher-budget-sweep.md) |
| .NET decompiler-assisted | `dotnet-reconstruction` protected + obfuscated | 16,384 | 6 | 12 | 66 | 12/12 = 1.0000 `[0.7354, 1.0000]` | 66/66 `[0.9456, 1.0000]` | `none=12` | 0.05483200 | `deepseek-v4p1-flash-1214-ultrafast`, `glm-5p3-flash` | [metrics.json](../benchmarks/raw/dotnet-reconstruction/metrics.json), [llm-protected.json](../benchmarks/raw/dotnet-reconstruction/llm-protected.json), [llm-obfuscated.json](../benchmarks/raw/dotnet-reconstruction/llm-obfuscated.json), [dotnet-reconstruction.md](dotnet-reconstruction.md) |
| .NET decompiler-assisted | protected / Obfuscar-obfuscated | 16,384 | 3 each | 6 each | 33 each | 6/6 / 6/6 | 33/33 / 33/33 | none=6 each | 0.00666264 / 0.04816936 | — | protected `Decompiled.cs`: 6,876 bytes, 24/24 identifiers, 7/7 constants; obfuscated: 24,573 bytes, 0/24 identifiers, 0/7 constants, 5/5 renamed types, non-compilable C# |
| WASM/WAT | `js-protect-demo-wasm` JS baseline + WAT | 16,384 | 6 | 18 | 102 | 17/18 = 0.9444 `[0.7271, 0.9986]` | 98/102 `[0.9026, 0.9892]` | `none=17`, `wrong_answer=1` | 0.03380532 | `deepseek-v4p1-flash-1214-ultrafast` | [llm-reconstruct-baseline.json](../benchmarks/raw/js-protect-demo-wasm/llm-reconstruct-baseline.json), [llm-reconstruct-wasm.json](../benchmarks/raw/js-protect-demo-wasm/llm-reconstruct-wasm.json), [wasm-protection.md](wasm-protection.md) |
| WASM/WAT | JS baseline / WASM WAT | 16,384 | 3 each | 9 each | 51 each | 9/9 / 8/9 | 51/51 / 47/51 | wasm: 1 `wrong_answer` (run 3 F2: 4/5 `discountBps` wrong, arithmetic error, not budget exhaustion) | 0.00822210 / 0.02558322 | — | [sizes.json](../benchmarks/raw/js-protect-demo-wasm/sizes.json), [metadata-replay.json](../benchmarks/raw/js-protect-demo-wasm/metadata-replay.json) |
| Offline synthetic demo | `offline-eval-demo` | n/a | 1 | 3 | 12 | 1/3 = 0.3333 `[0.0084, 0.9057]` | 7/12 `[0.2767, 0.8483]` | `none=1`, `wrong_answer=1`, `parse_error=1` | 0.00000000 | `synthetic-local-demo 0` (offline; no provider) | [offline-demo.json](../benchmarks/raw/offline-eval-demo/offline-demo.json), [summary.md](../benchmarks/raw/offline-eval-demo/summary.md), [validation.json](../benchmarks/raw/offline-eval-demo/validation.json), [tool-assisted-evaluation.md](tool-assisted-evaluation.md) |

Notes on specific rows:

- **Small JS `strong2` at 16k:** the two failures were F3 reasoning-budget exhaustion; F1/F2 passed
  in all three runs. The three failures across all small-JS variants were all
  `budget_exhausted`, not `wrong_answer` or `parse_error`.
- **Large JS `strong2` at 16k and 32k:** strict 0/12 at each budget has the same exact 95%
  two-sided CI `[0.0000, 0.2646]` and one-sided upper bound `0.220922`. At 16k the failures were
  8 `budget_exhausted`, 1 `timeout`, 3 `wrong_answer`; at 32k they were 5 `budget_exhausted` and
  7 `wrong_answer`. In the 32k diagnostic, 6 of the 7 `wrong_answer` tasks (F1 ×3, F2 ×3) had
  numerically correct answers but lowercase currency codes and/or `direction: "same"` instead of
  `"none"`; only F4 run 1 had genuine feature-map value errors. F3 exhausted 32,768 tokens in all
  3 `strong2` runs and F4 did so in 2 of 3; 65,536 was not tested.
- **Large JS default obfuscation:** 3/12 at 16k (9 `budget_exhausted`) vs 10/12 at 32k (1
  `budget_exhausted`, 1 `wrong_answer`). This is the clearest measured demonstration that the
  16k failures were mostly budget-limited.
- **Multi-model research:** there are **10 auto runs** and **2 explicit-model 403 probe runs**
  (12 raw files total). The 12-run roll-up includes the 6 provider-error task attempts from the
  probes. The auto-only roll-up is 10 runs, 22/36 tasks, 92/144 cases, $0.48150577. All 35
  completed `auto` task calls recorded `deepseek-v4p1-flash-1214-ultrafast`; one task timed out
  with no response model, usage, or cost. The two explicit models are listed by `/v1/models` but
  every chat call returned HTTP 403 with no body and $0 cost; remaining explicit-model cells were
  skipped as `skipped_model_unavailable`.
- **Java `javap`** is a disassembler (`javap -p -c -l`) proxy, not a full source decompiler; the
  JAR was built with `javac -g` and retains debug attributes. No R8/ProGuard or hardened JAR was
  tested. F3 `licenseFingerprint` failed at 16k even on plain source, then passed 6/6 at 32k,
  proving the earlier F3 failure was budget exhaustion.
- **.NET** is decompiler-assisted (ILSpy CLI 11.3.0.10298). The protected and Obfuscar-obfuscated
  decompiled texts were both scored; `Entitlements.Fingerprint` was excluded from the scored
  suite because FNV fingerprinting exhausted reasoning budget even on readable code. Obfuscar
  removed plaintext identifiers/constants but arithmetic constants, control flow, FNV constants,
  and numeric self-test literals remained visible; the decompiled obfuscated C# is not directly
  compilable because of GUID-like injected names.
- **WASM/WAT** used `app.wat` (3,030 bytes from `wasm2wat`) plus `loader.js`; the binary `app.wasm`
  (393 bytes) was deliberately not sent. A model with code execution could instantiate the module
  and query outputs directly; the text-only WAT score is a proxy.
- **Offline demo** is hand-written synthetic precomputed answers, not model or decompiler output.
  Its CIs are format/determinism demonstrations only.

### 3.4 Statistical summaries and replay inventory (MEASURED)

- [statistical-methods.md](statistical-methods.md) defines task-level vs case-level denominators,
  failure classes, and exact Clopper-Pearson intervals. Checked examples:
  - `0/12`: two-sided 95% CI `[0.000000, 0.264648]`, one-sided 95% upper `0.220922`.
  - `12/12`: one-sided 95% lower `0.779078` (`0.05^(1/12)`).
  - `0/298`: one-sided 95% upper `0.010002`; `0/299`: `0.009969` (first `n` at or below 1%).
  - Required zero-success independent trials at 95% confidence: 29 / 59 / 299 for 10% / 5% / 1%
    one-sided upper bounds; at 90% confidence: 22 / 45 / 230.
- The summarizer also distinguishes **functional outcomes**: attempts = scorable + inconclusive;
  scorable = complete + partial + incorrect; inconclusive includes budget stops, provider errors,
  timeouts, parse errors, and missing evidence. A partial answer is still a failed task.
- Recorded heterogeneous replay at input revision `f197da8` ([benchmark-results.md](benchmark-results.md)):
  86 runs, 355 task attempts, 0 skipped; 223 explicit functional attempts, of which 173 were
  scorable (156 complete, 8 partial, 9 incorrect) and 50 were inconclusive (41 budget stops,
  6 provider errors, 2 timeouts, 1 parse error). This is an inventory across heterogeneous inputs
  including offline controls and repeated tasks, **not** an independent trial series or protection
  rate.
- The checked-in large-JS statistical summary is
  [summary-js-protect-demo-large.md](../benchmarks/raw/regression-benchmarks/ai-statistics/summary-js-protect-demo-large.md) /
  [summary-js-protect-demo-large.json](../benchmarks/raw/regression-benchmarks/ai-statistics/summary-js-protect-demo-large.json)
  (12 runs, 48 tasks, 27 passed, 112/192 cases, cost $0.67963923).
- Existing raw files do not all have provider `finish_reason`; older files derive failure classes
  from `error`, `success`, `parse_mode`, `function_io_cases`, and `verdict`, and
  `finish_reason` remains `null`/unknown. Newer research files record it where available.

## 4. Failure classes, budget confounding, and the 99% question

### 4.1 Observed failure classes

| `failure_class` | Where observed (MEASURED) | Interpretation |
| --- | --- | --- |
| `none` | Passes across all studies | Task success under strict scoring |
| `budget_exhausted` | Small JS 3; large JS 16k 17; large JS 32k 6; multi-model 9; Java 16k 6; Java 32k 0; WASM 0; .NET 0 | Reasoning/completion token budget exhausted before content or `finish_reason=length`/`max_tokens`; **not** evidence of semantic resistance. Must be reported separately; unresolved cells need higher budget or another model |
| `timeout` | Large JS 16k `strong2` 1; multi-model large `strong2` 1 | Infrastructure/client timeout (harness 120 s read timeout); uncosted in reported totals |
| `wrong_answer` | Large JS 16k 3; large JS 32k 8; multi-model 4; WASM 1; offline demo 1 | Parsed answer with at least one incorrect value/verdict; includes contract/casing/enum mismatches as well as genuine value errors |
| `parse_error` | Paid runs 0; offline synthetic demo 1 (`missing_answer`) | Required format missing/unparsable or required cases missing; can reflect formatting rather than inability to compute |
| `provider_error` | Multi-model explicit-model probes 6 | HTTP 403 Forbidden for explicit Fireworks models; not model capability failures and $0 cost |
| `other` | 0 | Defensive fallback |

Important distinctions:

- **Budget exhaustion vs semantic resistance.** Java F3 moved from 0/6 tasks (`budget_exhausted`
  6/6) at 16,384 to 6/6 tasks (24/24 cases) at 32,768, using 17,898–27,682 output/reasoning
  tokens. Large-JS default obfuscation moved from 3/12 at 16k (9 exhausted) to 10/12 at 32k
  (1 exhausted). Small-JS `strong2` F3 and large-JS `strong2` F3/F4 remain budget-limited at the
  tested budgets; large-JS `strong2` F3 exhausted 32,768 in all 3 runs and F4 in 2 of 3.
- **Strict contract mismatch vs value error.** The harness compares JSON object string values
  case-sensitively. At 32k, 6 of 7 `strong2` `wrong_answer` tasks were numerically and
  structurally correct but used lowercase currency codes (`eur`, `usd`, `jpy`, `kwd`, `gbp`) and
  once `direction: "same"` instead of `"none"`. In the multi-model auto runs, large `strong2` F2
  had the same pattern in both runs. The diagnostic is reported separately and is not a re-score;
  only one 32k `strong2` task (F4 run 1) had genuine boolean value errors.
- **Provider rejection is not a model failure.** Explicit-model HTTP 403 probes are preserved as
  raw evidence with `failure_class=provider_error` and $0 cost. Treating them as 0% model
  performance would be wrong; they mean cross-model measurement was blocked by key permissions.

### 4.2 Budget confounding and cost

The measured studies are confounded by token budget, variant cost, model routing, and contract
scoring:

1. **Fixed `max_tokens` conflates reasoning budget with protection.** Default-obfuscated large JS
   went from 3/12 at 16k to 10/12 at 32k; Java F3 went from 0/6 at 16k to 6/6 at 32k. A failure
   at one budget cannot be called semantic resistance while `budget_exhausted` is present.
2. **Obfuscation raises token consumption and reported cost.** In the large-JS 32k study,
   `strong2` used roughly 65k–104k output tokens per 4-task run ($0.146–$0.165/run) versus
   ~5.4k output tokens and ~$0.013 for baseline: roughly 12–19× output tokens and 11–13× cost,
   with 65–100 s wall time versus ~11 s. In the multi-model 16k study, small `strong2` cost about
   21× small baseline, large default obfuscated about 8.1× large baseline, and large `strong2`
   about 7.1× large baseline (undercounted because the timed-out F3 call reported no cost).
3. **Model routing is not controlled.** Nexus Auto may route per call. The 32k JS study routed
   all 28 calls to `deepseek-v4p1-flash-1214-ultrafast`; the Java 32k sweep routed 16/18 calls to
   that model and 2 `javap` F1 calls to `glm-5p3`; the multi-model experiment's 35 completed auto
   calls all routed to `deepseek-v4p1-flash-1214-ultrafast`. `observed_models` records what
   answered, but requested model `auto` is not a fixed model identity. The explicit-model probes
   were rejected with HTTP 403, so the intended cross-model comparison could not run.
4. **Artifact text is bounded at 60,000 characters.** Current fixtures are below the bound, but a
   larger release could be truncated; truncation is not a protection effect.
5. **Line-ending/hash drift between runs.** CRLF vs LF changed artifact text hashes and byte sizes
   in the 32k JS and Java sweeps; task hashes were unchanged and functional gates passed. Compare
   rates and failure classes, not artifact hashes, across those evidence sets.
6. **Text-only, no execution.** The model reads artifact text and must simulate behavior. A real
   analyst or tool-using agent with Node/Java/.NET execution can query outputs directly or use a
   decompiler; those threat models are NOT MEASURED. The offline evaluator can score precomputed
   tool output, but it does not run tools or verify fidelity.
7. **Small public synthetic fixtures.** Fixtures are tiny and public; memorization cannot be fully
   excluded. Expected values are kept out of prompts and hashes are recorded. Java/.NET artifacts
   also contain disclosed self-test literal overlap (for example `48804` and self-test booleans).

### 4.3 Why the current data does not support a universal 99% claim

1. **No universal denominator.** Fixtures, task types (exposure vs functional I/O), models,
   budgets, prompts, and scoring rules differ. Pooling them into one "protection percentage" is
   invalid; [statistical-methods.md](statistical-methods.md) explicitly forbids it.
2. **Insufficient trials for a 99% bound.** The cleanest-looking zero-success cell is large-JS
   `strong2`: 0/12 at 16k and 0/12 at 32k. Its exact 95% one-sided upper bound is 22.09% (two-sided
   upper 26.46%). Reaching a 5% one-sided upper bound with zero successes requires 59 independent
   trials; 1% requires 299, and any observed success requires more (for illustration, one success
   requires 93 trials for a 5% upper bound and 473 for a 1% upper bound at 95% confidence by the
   same Clopper-Pearson calculation). Repeated runs of the same task/artifact are clustered, not
   independent representative software samples; many intervals are pointwise with no
   multiplicity correction.
3. **Observed reconstruction contradicts a universal 99% claim.** Small JS passed 33/36 tasks;
   large JS baseline and Terser passed 12/12 each at 16k; Java source and `javap` passed 18/18
   tasks and 84/84 cases at 32k; .NET Obfuscar-obfuscated passed 6/6 tasks (33/33 cases); WASM/WAT
   passed 17/18 tasks; and `strong2` F1/F2 were numerically reconstructed even in runs scored as
   strict failures. The measured data show that obfuscation raises cost and can cause budget
   failures, not that reconstruction is impossible.
4. **Failure classes are mixed.** A large share of failures are `budget_exhausted`, timeouts,
   provider 403s, or strict contract/casing mismatches. Counting any of these as "protected"
   overstates resistance. Even after inspecting the 32k `strong2` `wrong_answer` tasks, only one
   task had genuine value errors; five tasks were still budget-exhausted.
5. **Missing threat models.** Human performance, cross-model/cross-route behavior, tool-using
   agents, BLA head-to-head, 65,536-token behavior, full decompilers/obfuscators, raw-byte
   analysis, and real-world/third-party software are NOT MEASURED. A universal claim cannot be
   supported while these are absent.
6. **What can be said instead.** Conditional statements of the form: "Under threat model T, on
   artifact class A, with model/tool and budget B, we measured C passes out of N independent
   attempts, with these failure classes and costs, and these limits." For example, text-only
   model reconstruction of the synthetic large-JS default-obfuscated fixture at 32,768 max tokens
   was 10/12 tasks; `strong2` was 0/12 strict with mixed budget/contract/value failures. That is
   not a 99% protection claim.

## 5. Proposed reproducible multi-model / human benchmark plan

This plan uses existing tooling: [run-ai-benchmark.py](../scripts/run-ai-benchmark.py),
[summarize-ai-runs.py](../scripts/summarize-ai-runs.py),
[evaluate-offline.py](../scripts/evaluate-offline.py),
[human-benchmark.py](../scripts/human-benchmark.py), and the existing fixture functional gates.
No code changes are required now. Any paid phase requires **explicit owner spend approval in
chat** before execution; this document authorizes no spend.

### 5.1 Objectives and threat models

Measure separately; do not collapse into one score:

- **T1 exposure** — deterministic oracle before/after protection (free).
- **T4 text-only LLM at fixed budget** — existing harness; primary multi-model matrix.
- **T5 decompiler/tool-assisted** — offline evaluator scoring precomputed ILSpy/`javap`/`wasm2wat`
  output (no new tool execution); interactive tool-using agent remains future work.
- **T6 human** — existing human harness on the three exposure/verdict suites (the current harness
  supports verdict-style exposure tasks, not `function_io`; human `function_io` would require a
  future harness extension and is out of this no-code plan).
- **T7 integrity** — existing manifest/signature tests; not a secrecy measure.

### 5.2 Model matrix

Pre-register **at least four routes across at least three distinct model families**, with exact
model IDs and versions. Do not silently substitute `auto` for a failed explicit model.

| Slot | Harness invocation | Candidate / prerequisite | Role |
| --- | --- | --- | --- |
| R0 control | `--provider fireworks --model auto` | Existing Nexus Auto route; record `observed_models` per run | Control / continuity with current evidence |
| R1 explicit Fireworks model A | `--provider fireworks --model accounts/fireworks/models/glm-5p3-flash` | Requires a key/account with explicit-model permission (current key returned HTTP 403) | Cross-family comparison |
| R2 explicit Fireworks model B | `--provider fireworks --model accounts/fireworks/models/minimax-m3p1-flash` (or another approved explicit model) | Same prerequisite; verify with a cheap probe before paid cells | Cross-family comparison |
| R3 other provider or local | `--provider openai|anthropic|google|deepseek` with an approved key, or `--provider local --base-url <OpenAI-compatible endpoint>` with a pinned open-weight model | Separate owner approval for provider/key and cost; local endpoint avoids API spend but needs hardware/time | Independent model family; local reproducibility |

Rules:

- Verify explicit-model access with a minimal probe or preflight; if a route returns HTTP 403,
  record `provider_error`, mark that route unavailable, and stop spending on it. Never count 403
  as 0% model capability.
- Record `provider`, requested `model`, `observed_models`, `finish_reason`, `failure_class`,
  token usage, reported cost, wall time, artifact hash, and task-file hash for every run.
- Include at least one stronger reasoning model if the owner approves budget; otherwise state the
  matrix is limited to the approved routes.

### 5.3 Fixtures, variants, and budgets

Use the existing first-party synthetic fixtures and task suites. Every hardened/decompiled variant
must pass its functional gate before any model call; record the gate result and hashes.

| Fixture / suite | Variants to test | Tasks / cases | Functional gate | Why included |
| --- | --- | --- | --- | --- |
| `fixtures/js-protect-demo` / [js-protect-demo.json](../benchmarks/tasks/js-protect-demo.json) | baseline, Terser, default obfuscated, `strong2` | 3 / 12 | `node fixtures/js-protect-demo/test.js <variant>/app.js` | Small logic; tests whether strong obfuscation only delays the model |
| `fixtures/js-protect-demo-large` / [js-protect-demo-large.json](../benchmarks/tasks/js-protect-demo-large.json) | baseline, Terser, default obfuscated, `strong2` | 4 / 16 | `node fixtures/js-protect-demo-large/test.js <variant>/app.js` (23 checks) | Primary budget-confounding case; default obfuscated 3/12→10/12 |
| `fixtures/js-protect-demo-wasm` / [js-protect-demo-wasm.json](../benchmarks/tasks/js-protect-demo-wasm.json) | JS baseline vs `app.wat` + loader | 3 / 17 | `node fixtures/js-protect-demo-wasm/test.js <dir>` (19 checks), `verify-tasks.mjs` | Tests WAT proxy; WASM is not an obfuscation boundary |
| `fixtures/java-demo` / [java-demo-reconstruction.json](../benchmarks/tasks/java-demo-reconstruction.json) | source vs `javap` | 3 / 14 | Java self-test 17/17 | Tests disassembler proxy and F3 budget sensitivity; optionally add a non-debug/obfuscated build later |
| `fixtures/dotnet-demo` / [dotnet-demo-reconstruction.json](../benchmarks/tasks/dotnet-demo-reconstruction.json) | protected vs Obfuscar-obfuscated ILSpy output | 2 / 11 | .NET self-test 24 checks | Tests decompiler-assisted reconstruction after symbol/string hiding; F3 fingerprint remains excluded |
| `generic-release`, `javascript-demo`, `dotnet-demo` exposure suites | baseline vs `nrea protect` | 8 / 7 / 7 | fixture self-tests; deterministic oracle | Deterministic oracle + verdict LLM + human harness |

Budgets:

- Run **16,384 and 32,768 max tokens** for every core model × fixture × variant cell, with
  identical `max_tokens`, temperature 0, and `max_artifact_chars=60000` across variants.
- Add **65,536** only for pre-registered cells that still show `budget_exhausted` at 32,768
  (currently large-JS `strong2` F3/F4 and possibly small-JS `strong2` F3), if the provider allows
  it and the owner approves the extra spend. Do not probe provider maxima by spending blindly.
- Record a `completed-answer` subset separately from `budget_exhausted`; never drop
  `budget_exhausted`, timeout, or provider errors from the denominator.
- Core matrix suggestion (to control cost): all four model routes × 2 budgets × 5 runs × 6 core
  cells: small-JS `strong2`; large-JS baseline, default obfuscated, `strong2`; Java `javap`; .NET
  obfuscated; WASM WAT (7 cells if all included). Add baseline/Terser controls in the pilot and
  extended phase.

### 5.4 Trials and Clopper-Pearson bounds

For a cell with `k` successes in `n` independent trials, report the exact Clopper-Pearson
two-sided interval and one-sided bounds at the pre-registered confidence (default 95%). For
zero successes, the one-sided upper bound is `1 - (1 - confidence)^(1/n)`.

| Target one-sided upper bound | Confidence | Minimum independent trials with zero successes | Zero-success upper bound at that `n` | Minimum trials if 1 success observed (derived from same CP formula) |
| ---: | ---: | ---: | ---: | ---: |
| 10% | 95% | 29 | 0.098145 | 46 |
| 5% | 95% | 59 | 0.049508 | 93 |
| 1% | 95% | 299 | 0.009969 | 473 |

At 90% confidence, the zero-success counts are 22 / 45 / 230. These are minimum independent
trials for a single pre-registered cell; they are not a claim that 299 repeated runs of one tiny
fixture generalize to other software, models, or threat models.

Practical trial design:

- **Pilot / exploratory:** 3–5 runs per cell. Report CP intervals and failure classes; label as
  exploratory; no 99% claim.
- **Confirmatory cell:** pre-register one threat model, one fixture/variant, one model route, one
  budget, and one task-level endpoint; run at least 59 independent trials for a 5% zero-success
  upper bound, or 299 for 1%. If any success occurs, increase `n` until the CP upper bound meets
  the target or report the achieved upper bound honestly.
- **Multi-model reality:** 299 trials × many cells is likely impractical with paid APIs. Do not
  pretend otherwise. Use 5–10 runs per cell for comparative exploration, reserve a 59/299-trial
  budget for one or two pre-registered claim cells, and treat all other cells as descriptive.
- **Human sessions:** independent unit is the participant/task session; tasks within a participant
  are clustered, so do not treat them as independent trials. A small panel cannot support a 1%
  bound; report participant-level and task-level descriptive results with CP intervals and
  clustering caveats.

### 5.5 Cost guardrails (requires owner spend approval)

No paid call is allowed without explicit owner approval in chat and the harness's
`--confirm-spend`/`-ConfirmSpend` flag. Load keys from environment/runtime only; never write keys
or personal paths to raw files; scrub raw outputs before committing evidence. Tests must remain
free of network/paid calls.

Measured cost anchors (provider-reported totals; per-run values are derived by dividing measured
totals by run count):

| Evidence | Measured total USD | Runs | Derived per-run USD (MEASURED arithmetic) |
| --- | ---: | ---: | ---: |
| Small JS 16k all variants | 0.28704809 | 12 | ~0.0239 average (baseline ~0.0016; obfuscated ~0.0414; strong2 ~0.0506) |
| Large JS 16k all variants | 0.67963923 | 12 | ~0.0566 average (baseline ~0.0105; Terser ~0.0139; obfuscated ~0.1016; strong2 ~0.1006) |
| Large JS 32k all variants | 0.82763174 | 7 | ~0.1182 average (baseline 0.0130; obfuscated ~0.1156; strong2 ~0.1560) |
| Multi-model 16k auto | 0.48150577 | 10 | ~0.0482 average |
| Java 16k source + javap | 0.17060089 | 6 | ~0.0284 average |
| Java 32k source + javap | 0.23624984 | 6 | ~0.0394 average |
| .NET decompiler protected + obfuscated | 0.05483200 | 6 | ~0.0091 average (protected ~0.0022; obfuscated ~0.0161) |
| WASM/WAT 16k | 0.03380532 | 6 | ~0.0056 average (baseline ~0.0027; WASM ~0.0085) |

Example phase caps (all **MODELED** planning estimates, not authorization; actual provider prices
may differ and other providers may be more expensive):

| Phase | Scope | Modeled estimate | Suggested hard cap (owner must approve exact cap) |
| --- | --- | --- | --- |
| 0 — free local | Build variants, functional gates, deterministic oracle, offline evaluator tests, summarizer tests | $0 | $0 |
| 1 — pilot | 4 routes × 2 cells (large baseline, large `strong2`) × 16k × 1 run = 8 runs; preflight explicit-model probes | ~$0.5–$1.5 on Fireworks-equivalent pricing; other providers need a quote | e.g. $2–$5 pilot cap |
| 2 — core matrix | 4 routes × 7 core cells × 2 budgets × 5 runs = 280 runs; measured Fireworks averages suggest roughly $15–$25, with other providers potentially higher | MODELED ~$15–$60 depending on routes | e.g. $25 Fireworks/local cap; separate approved cap per external provider |
| 3 — focused high-budget | 65,536 on pre-registered `budget_exhausted` cells only (e.g. 4 routes × 3 runs × 1–2 cells) | MODELED ~$3–$10 | e.g. $10 cap |
| Human phase | Existing human harness; no API spend; participant/facilitator time | $0 API | Owner approves time/participants; no fabricated sessions |

Guardrail rules:

- Hard total cap per phase and per provider; check `spent + conservative_estimate <= cap` before
  each run; stop before exceeding; reuse existing raw files (resume-friendly) so reruns do not
  respend.
- Preflight each explicit model cheaply; stop on all-provider-error/403 and mark unavailable;
  do not retry paid calls for an unavailable route.
- Cap `max_tokens` (16k/32k; 65k only under the conditional rule) and `max_artifact_chars=60000`.
- Report provider-reported cost, token counts, wall time, and any uncosted timeout separately;
  budget-guard pre-call estimates are estimates, not measured costs.
- Keep raw evidence scrubbed of keys, personal paths, and absolute repo paths; do not commit
  secrets; raw results may contain public expected values, as existing evidence does.

### 5.6 Human benchmark plan (existing harness, no code changes)

The existing [human-benchmark.py](../scripts/human-benchmark.py) supports the verdict/exposure
suites (`generic-release`, `javascript-demo`, `dotnet-demo`), not `function_io`. It scores
`PRESENT` evidence or `ABSENT`, records wall-clock time, hides the variant label, and rejects
self-test/non-human files during aggregation.

Concrete protocol:

1. Stage neutral directories from the baseline and `nrea protect` output; use
   `--hidden-variant` metadata only; do not reveal variant, task JSON, expected strings, marker,
   repository, or internet.
2. Recruit a pre-registered balanced panel: minimum 8 participants per fixture × variant cell
   (16 sessions per fixture, 48 sessions total across three fixtures); if feasible, 20 per cell.
   Randomize variant assignment and order; anonymous IDs only; voluntary participation; 15-minute
   per-task default budget; record time and typed answer/evidence.
3. Run sessions with the existing wrapper or direct harness command; save under
   `benchmarks/raw/human/`; aggregate with `--aggregate` (self-test output is rejected).
4. Report per-task and per-fixture-variant counts, time mean/median, skipped/timed-out counts,
   and CP intervals with a clustering caveat (tasks within participant are not independent).
   A 10-per-cell panel cannot support a 1% upper bound; a zero-success 5% bound on one
   pre-registered task/variant needs 59 independent sessions, and 1% needs 299 (one observed
   success needs 93/473 respectively). Treat human results as descriptive unless the
   pre-registered trial count is met.
5. Do not fabricate or simulate human data; self-test files are labelled `SELF-TEST (not human)`.
   Until real sessions exist, human performance remains **NOT MEASURED**.

### 5.7 Fair BLA comparison without analyzer disruption

BLA (Blind LLM Agents, `qybaihe/bla`) is **NOT MEASURED** head-to-head. Public descriptions in
[competitive-analysis.md](competitive-analysis.md) and
[firecrawl-deep-research.md](research/firecrawl-deep-research.md) say BLA's default approach
includes decoy/honey artifacts, large inert sections targeting analyzer resource budgets, optional
runtime debugger/CDP/Frida detection, and opt-in prompt-directive/exhaustion features. NREA's
boundaries forbid analyzer disruption, hidden prompt injection, deceptive decoys, and
anti-debug/anti-VM. Therefore:

1. **Primary fair arm — non-disruptive transforms only.** Build BLA-hardened fixtures with all
   decoy/honey artifacts, inert budget-exhaustion sections, prompt directives/hidden instructions,
   runtime debugger detection, anti-VM, and analyzer-targeted traps disabled. Keep only
   semantics-preserving transforms available in BLA (for example source weaving/string encryption
   or renaming) if they can be configured and functionally verified. Record the exact BLA version,
   config, and hashes.
2. **If BLA cannot disable those features:** do not put BLA-default in the primary comparison.
   Report it only as a separately labelled "BLA default (contains analyzer disruption/deception,
   outside NREA defensive boundary)" arm, and do not claim an apples-to-apples comparison. Never
   send hidden prompt-injection directives to the LLM harness as part of a fair NREA comparison.
3. **Matched experiment:** same first-party fixtures, task suites, prompt template, scoring
   parser, model matrix, budgets, and number of trials for baseline, NREA protection/hardening,
   and BLA non-disruptive hardening. Run functional equivalence gates on every hardened variant;
   record artifact hashes, sizes, and metadata/exposure-oracle counts before scoring.
4. **Primary metric is reconstruction success, not token inflation.** Compare task/case pass
   rates, failure classes, CP intervals, tokens, reported cost, wall time, and artifact size.
   BLA's public modeled token-amplification figures (16-target estimator, ~1,293.6× modeled
   aggregate) are not reconstruction success; BLA's own public shell-agent study reports
   12/12 reconstruction checks still passed on hardened runs. Do not present modeled token
   amplification as a protection win, and do not select only favorable fixtures.
5. **Pre-register and report all cells.** Include negative results, unavailable models, budget
   exhaustion, timeouts, and contract mismatches. If BLA-default is studied separately, keep its
   results out of the no-disruption primary claim and note the ethical/boundary difference.

## 6. Highest-impact product improvements suggested by the evidence

Ordered by expected impact on real protection and honesty; each maps to measured evidence.

1. **Make server-side authority the default recommendation and product path.**
   The evidence shows client-side logic is recoverable across JS, WASM/WAT, Java `javap`, and
   .NET ILSpy output, including after obfuscation. Keep secrets, pricing, entitlement decisions,
   licensing/fingerprints, quotas, and authoritative feature gates on a server; ship a thin client.
   The reference demo ([server-isolation.md](server-isolation.md)) already passes 28/28 tests
   (signed Ed25519 license tokens with `jti`/revocation, expiry/clock-skew checks, server-computed
   entitlements, quotas, endpoint/error handling, rate limiting, static check that client source
   contains no pricing/entitlement logic), and `nrea scan` reports 0 architecture findings on the
   thin client versus 1 on the insecure embedded-logic example. This is the only strong boundary
   supported by the evidence; obfuscation is defense-in-depth and analysis-cost increase.
2. **Strengthen the server-authority / secure-architecture analyzer.**
   The current `NREA-ARCH-001` is heuristic/keyword-based. Extend it (as proposed in
   [protection-research.md](protection-research.md)) with confidence-tiered AST/bounded-token
   analysis for client-side entitlement/pricing/license branches and embedded constants,
   configurable server roots, endpoint correlation, and a review checklist rather than a proof.
   Measure true/false positives on the existing `fixtures/server-isolation-demo` insecure/secure
   examples and synthetic controls. This converts the strongest measured finding into actionable
   user guidance before shipping.
3. **Keep and expand metadata/exposure stripping, while reporting residual runtime material.**
   The deterministic oracle's 22/22 → 5/22 reduction is the clearest measured win. Continue
   removing/archiving source files, source maps, PDBs/debug symbols, dev configs, internal docs,
   secrets, and sensitive assets. Extend coverage where evidence shows exposure:
   - WASM: existing `NREA-WASM-001/002/003` rules for `name`, `.debug_*`/`.zdebug_*`, and
     `sourceMappingURL`/`external_debug_info` (experimental; metadata replay measured a 519-byte
     debug build with name/source-map reference vs 393-byte release with neither).
   - Java: recommend `javac -g:none` / strip debug attributes for release (removes metadata, not
     logic); `javap -p -c -l` on the `-g` JAR exposed names, line/local tables, constants, and
     control flow.
   - .NET: keep PDB/source-path and plaintext identifier/string checks; note Native AOT reduced
     plaintext identifiers from 24/24 to 9/24 in the measured hardening variant but is not
     obfuscation (constants/logic remain) and increases size/strings.
   - Report residual runtime tasks (minified constant, package/dependency metadata, launcher text,
     compiled assembly) honestly; do not claim they are hidden.
4. **Separate contract/format failures from semantic reconstruction and fix fixture contracts.**
   Preserve strict scoring, but add a separate diagnostic count (not a re-score) for casing/enum/
   formatting mismatches, and for future task changes specify canonical casing or normalize string
   values consistently. Evidence: 6 of 7 `strong2` 32k `wrong_answer` tasks were numerically
   correct with lowercase currency / `direction: "same"`; multi-model large `strong2` F2 repeated
   the pattern; WASM run 3 was a genuine arithmetic error. Report `UNKNOWN`/abstention counts
   separately as well. This prevents false "protection" readings and makes cross-model comparison
   fair.
5. **Keep hardening as an opt-in cost-raiser with explicit boundaries and no analyzer disruption.**
   Measured obfuscation increased analysis tokens/cost/time substantially (large-JS 32k `strong2`
   roughly 12–19× output tokens and 11–13× cost; multi-model 16k small `strong2` ~21× baseline
   cost) but did not stop reconstruction of the tested functions. Keep defensive options disabled
   (`debugProtection`, `selfDefending`, `deadCodeInjection`, `disableConsoleOutput` in JS). Revisit
   Obfuscar's `SuppressIldasm=true` (documented as an anti-disassembly hint that decompilers
   ignore; flagged in [protection-audit.md](protection-audit.md) F6) against the no-analyzer-
   disruption boundary—likely remove or explicitly document it. Do not add BLA-style decoys,
   analyzer exhaustion, prompt directives, anti-debug, or anti-VM.
6. **Make honest reporting a hard gate in docs, reports, and CI.**
   Encode the rules from [statistical-methods.md](statistical-methods.md) and
   [software-protection-literature.md](research/software-protection-literature.md): no aggregate
   "protection percentage"; no "99% protected" or "prevents LLM reconstruction"; always report
   threat model, fixture, model/route, budget, trial count, failure classes, CP intervals, cost,
   and hashes; keep human/offline/NOT MEASURED labels distinct; never mark a gate PASS without
   evidence. This is low-cost and directly addresses the gap between measured evidence and
   marketing risk.
7. **Close the benchmark gaps in a staged, cost-capped way (future work, not now).**
   Prioritize: explicit-model access/key permission so cross-model is actually measured; a
   pre-registered multi-model core matrix with 16k/32k budgets and 59/299-trial claim cells only
   where affordable; human sessions on the existing verdict harness; offline scoring of real
   ILSpy/`javap`/`wasm2wat` precomputed outputs; and a future tool-using-agent arm. Also improve
   harness recording where missing (`finish_reason` in all runs, canonical scoring diagnostics,
   route enforcement/observed-model reporting) and add automated multi-model/cost-cap scripts
   similar to the existing research scripts. Do not spend or run these without owner approval.

## 7. Open gaps checklist (NOT MEASURED)

- [ ] Human software-understanding sessions (`benchmarks/raw/human/` empty; harness exists).
- [ ] Human `function_io` scoring (current human harness supports exposure/verdict suites only).
- [ ] Cross-model / cross-route generalization (explicit Fireworks models 403; only `auto`
      observed on `deepseek-v4p1-flash-1214-ultrafast` in multi-model research).
- [ ] BLA head-to-head comparison under matched, non-disruptive conditions.
- [ ] Tool-using/interactive agent arm (text-only harness; offline evaluator scores precomputed
      text only).
- [ ] 65,536-token behavior and provider maxima; `strong2` F3/F4 unresolved at 32k.
- [ ] Raw-byte reverse engineering, full Java decompilers (CFR/JADX/Fernflower), R8/ProGuard,
      other obfuscators, interactive runtime probing/debuggers.
- [ ] Real-world/third-party software; all current fixtures are public synthetic first-party.
- [ ] Exact billing reconciliation; timed-out calls may have unreported cost; budget-guard
      estimates are not measured costs.

## 8. Acceptance criteria for future evidence and claims

A future benchmark result is acceptable evidence only if all of the following hold:

1. **Boundary and hygiene:** first-party synthetic fixtures only; no secrets/personal paths in
   tracked files; no analyzer disruption, hidden prompt injection, decoys, anti-debug, or
   anti-VM; raw evidence scrubbed and labelled MEASURED/MODELED/NOT MEASURED.
2. **Validity gates:** every hardened/decompiled variant passes its functional equivalence test
   before model calls; artifact, task-file, prompt/version, and tool/config hashes are recorded;
   expected answers are absent from prompts; no variant is dropped for failing a gate.
3. **Model identity:** at least three distinct model families/routes for a cross-model claim,
   with explicit requested and observed model IDs; `auto` is labelled as a control route; HTTP
   403/provider errors are reported as unavailable, not scored as model failures; no silent
   substitution.
4. **Budget and scoring:** equal budgets across variants, at least two budgets for
   budget-sensitive claims; `finish_reason`, tokens, cost, and wall time recorded; strict scoring
   retained with separate contract/format diagnostic and abstention count; `budget_exhausted`,
   timeout, provider error, and parse error never counted as semantic resistance; 65,536 only
   under the pre-registered conditional rule.
5. **Statistics:** pre-registered trial count per claim cell; exact Clopper-Pearson intervals;
   zero-success 1% upper bound requires 299 independent trials (or more with any success); no
   pooled protection percentage; no universal 99% claim; pointwise/multiplicity caveats stated.
6. **Human and BLA:** human results only from real participant sessions via the harness,
   anonymous/blinded, no fabricated data; human `function_io` not claimed until supported. BLA
   primary comparison uses only non-disruptive transforms; otherwise BLA-default is a separate
   labelled arm outside the NREA boundary and not an apples-to-apples victory claim.
7. **Cost:** explicit owner spend approval in chat before any paid run; hard per-phase/per-provider
   caps; `--confirm-spend`/`-ConfirmSpend`; stop on 403/unavailable; resume-friendly reuse;
   reported costs separated from modeled guard estimates.
8. **Claim mapping:** every public claim names threat model T, artifact class A, model/tool and
   budget B, measured C/N with failure classes and limits; otherwise the claim stays
   NOT MEASURED. The honest target is not "99% protected" but a bounded, reproducible statement
   of what was measured and what was not.
