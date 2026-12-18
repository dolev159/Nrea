# NREA benchmark leaderboard

Evidence-linked summary of measured results in this repository. Every row is labelled **MEASURED** or
**NOT MEASURED**; no number is estimated or invented. Primary sources are
[benchmark results](benchmark-results.md), [regression benchmarks](regression-benchmarks.md), the raw
files under [`benchmarks/raw/`](../benchmarks/raw/), and the generated evidence under
[`docs/evidence/`](evidence/).

**Read this first**

- **Synthetic fixtures only.** All benchmark fixtures are first-party and synthetic; no customer or
  third-party software is used. See [benchmark methodology](benchmark-methodology.md).
- **Single-machine timings.** Timings are wall-clock measurements on the build machine and vary with
  load; small samples (5 or 10 runs) are indicative, not statistically rigorous. Peak memory is
  sampled every 5 ms and shorter spikes may be missed. See [benchmark results](benchmark-results.md)
  and [benchmark methodology](benchmark-methodology.md).
- **Ranks are local to each table.** Fixtures, units, task counts, and token budgets differ; do not
  compare ranks across tables. Lower functional-reconstruction pass rates are **not** proof of
  protection. See [benchmark results](benchmark-results.md) and
  [statistical methods](statistical-methods.md).
- **LLM evidence is one route.** Recorded LLM runs used Fireworks Nexus Auto (`model: auto`) on small
  synthetic fixtures; cross-model generalization and 65,536-token runs are **NOT MEASURED**. See
  [benchmark results](benchmark-results.md), [multi-model research](multi-model-research.md), and
  [LLM reasoning-budget research](llm-budget-research.md).

## 1. Release exposure reduction — MEASURED

Ranked by deterministic oracle tasks removed (higher is better). The oracle measures information
availability, not LLM or human success. Raw evidence: [`generic-release`](../benchmarks/raw/generic-release/),
[`javascript-demo`](../benchmarks/raw/javascript-demo/), [`dotnet-demo`](../benchmarks/raw/dotnet-demo/),
[`unity-demo`](../benchmarks/raw/unity-demo/), [`unity-demo-6000.6`](../benchmarks/raw/unity-demo-6000.6/).

| Rank | Fixture | Findings | Oracle tasks exposed | Reduction | Runtime compatibility | Status |
| ---: | --- | ---: | ---: | ---: | --- | --- |
| 1 | `generic-release` | 7 → 0 | 8/8 → 1/8 | 7 tasks | Not executable; timing/memory **NOT MEASURED** | **MEASURED** |
| 2= | `javascript-demo` | 5 → 0 | 7/7 → 2/7 | 5 tasks | Self-test 5/5 before and after | **MEASURED** |
| 2= | `dotnet-demo` | 7 → 0 | 7/7 → 2/7 | 5 tasks | Self-test 5/5 before and after | **MEASURED** |
| — | `unity-demo` (Unity 6000.7.0f1) | 1 → 0 | Not run | — | Self-test 5/5 before and after | **MEASURED**; oracle **NOT MEASURED** |
| — | `unity-demo-6000.6` (Unity 6000.6.11f1) | 1 → 0 | Not run | — | Self-test 5/5 before and after | **MEASURED**; oracle **NOT MEASURED** |

Residual exposed tasks after protection (expected runtime material): `generic-release` T8 launcher
text; `javascript-demo` T6 pricing constant in the minified bundle and T7 package metadata;
`dotnet-demo` T6 dependency metadata and T7 compiled runtime assembly. Unity runs removed no runtime
files because the baseline only lacked a manifest. See
[benchmark results](benchmark-results.md#exposure-and-deterministic-ai-shield-oracle-measured).

Integrity, provenance, and tamper detection were also **MEASURED**: all five protected outputs
verified OK; `nrea attest` + `nrea verify --provenance --public-key` passed for all three benchmark
fixtures; controlled modification of one runtime file in a copy was detected in all five (exit code
1, issue kind `modified`). See [`verify-tampered.json`](../benchmarks/raw/generic-release/verify-tampered.json)
as one raw example and [benchmark results](benchmark-results.md#integrity-provenance-and-tamper-detection-measured).

## 2. LLM exposure classification — MEASURED

Fireworks Nexus Auto (`model: auto`), temperature 0, `max_tokens=4096`, explicit `--confirm-spend`,
3 independent runs per variant, first-party synthetic fixtures only. This is PRESENT/ABSENT
classification with evidence, not a reverse-engineering resistance rate. Raw evidence:
[`generic-release`](../benchmarks/raw/generic-release/), [`javascript-demo`](../benchmarks/raw/javascript-demo/),
[`dotnet-demo`](../benchmarks/raw/dotnet-demo/).

| Fixture | Variant | Run 1 | Run 2 | Run 3 | Mean rate | Stdev | Cost (3 runs, USD) | Status |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| `generic-release` | baseline | 8/8 | 8/8 | 8/8 | 1.0000 | 0.0000 | 0.00820 | **MEASURED** |
| `generic-release` | protected | 7/8 | 7/8 | 7/8 | 0.8750 | 0.0000 | 0.00802 | **MEASURED** |
| `javascript-demo` | baseline | 7/7 | 7/7 | 7/7 | 1.0000 | 0.0000 | 0.01119 | **MEASURED** |
| `javascript-demo` | protected | 6/7 | 6/7 | 6/7 | 0.8571 | 0.0000 | 0.00991 | **MEASURED** |
| `dotnet-demo` | baseline | 7/7 | 7/7 | 7/7 | 1.0000 | 0.0000 | 0.04873 | **MEASURED** |
| `dotnet-demo` | protected | 6/7 | 6/7 | 6/7 | 0.8571 | 0.0000 | 0.05608 | **MEASURED** |
| **All** | **baseline** | 22/22 | 22/22 | 22/22 | — | 0.0000 | **0.14214** (all runs) | **MEASURED** |
| **All** | **protected** | 19/22 | 19/22 | 19/22 | — | 0.0000 | (included above) | **MEASURED** |

Honest interpretation from the same record:

- On baseline artifacts the model recovered 22/22 requested items with evidence in every run.
- On protected artifacts the oracle left 5/22 residual runtime items; the model recovered **5/5**
  residual items and **0/17** removed sensitive items. Correct absent classifications: **14/17**.
- Three protected-task failures per run are reported: generic T6 false `PRESENT` hallucination citing
  an unrelated marker from `assets/level1.dat`; JavaScript T4 false `PRESENT` citing the leftover
  `//# sourceMappingURL=app.js.map` comment; .NET T4 empty content after exhausting the 4096-token
  reasoning budget (counted as failure).
- Models observed through Nexus Auto routing: `deepseek-v4p1-flash-1214-ultrafast` (majority) and
  `glm-5p3-flash` / `glm-5p3` on a few tasks.
- Limits: one model family (Nexus Auto), small synthetic fixtures, binary files shown only as bounded
  hex previews; not a guarantee about arbitrary software or other models.

See [benchmark results](benchmark-results.md#llm-reconstruction-resistance-benchmark-measured-3-runs).

## 3. Functional reconstruction scoreboard (`function_io`) — MEASURED

Strict harness scoring with Nexus Auto. Rows are grouped by target and budget; a lower pass rate is
not a protection score because failures include reasoning-budget exhaustion and timeouts. See
[AI Shield reconstruction](ai-shield-reconstruction.md), [statistical methods](statistical-methods.md),
and [benchmark results](benchmark-results.md#functional-reconstruction-benchmark-function_io-measured-nexus-auto).

| Target | Variant | Budget | Run 1 | Run 2 | Run 3 | Notes | Evidence |
| --- | --- | ---: | ---: | ---: | ---: | --- | --- |
| Small JS (12 cases) | baseline | 16k | 3/3 | 3/3 | 3/3 | All cases computed | [`js-protect-demo`](../benchmarks/raw/js-protect-demo/) |
| Small JS (12 cases) | Terser | 16k | 3/3 | 3/3 | 3/3 | All cases computed | [`js-protect-demo`](../benchmarks/raw/js-protect-demo/) |
| Small JS (12 cases) | `js-obfuscator` default | 16k | 3/3 | 3/3 | 2/3 | One failure was reasoning-budget exhaustion; baseline/Terser/default reconstructed all 12 cases in 8/9 runs | [`js-protect-demo`](../benchmarks/raw/js-protect-demo/) |
| Small JS (12 cases) | `strong2` | 16k | 2/3 | 3/3 | 2/3 | Failures were budget exhaustion | [`js-protect-demo`](../benchmarks/raw/js-protect-demo/) |
| Large JS (16 cases) | baseline | 16k | 4/4 | 4/4 | 4/4 | All tasks computed | [`js-protect-demo-large`](../benchmarks/raw/js-protect-demo-large/) |
| Large JS (16 cases) | Terser | 16k | 4/4 | 4/4 | 4/4 | All tasks computed | [`js-protect-demo-large`](../benchmarks/raw/js-protect-demo-large/) |
| Large JS (16 cases) | `js-obfuscator` default | 16k | 1/4 | 1/4 | 1/4 | Mostly reasoning-budget exhaustion; some wrong/UNKNOWN answers | [`js-protect-demo-large`](../benchmarks/raw/js-protect-demo-large/) |
| Large JS (16 cases) | `strong2` | 16k | 0/4 | 0/4 | 0/4 | Mostly reasoning-budget exhaustion and one read timeout | [`js-protect-demo-large`](../benchmarks/raw/js-protect-demo-large/) |
| Large JS (16 cases) | baseline control | 32k | 4/4 | — | — | 1 run only | [`llm-budget-research`](../benchmarks/raw/llm-budget-research/) |
| Large JS (16 cases) | `js-obfuscator` default | 32k | 2/4 | 4/4 | 4/4 | 10/12 task passes; earlier 16k failures were mostly budget-limited | [`llm-budget-research`](../benchmarks/raw/llm-budget-research/) |
| Large JS (16 cases) | `strong2` | 32k | 0/4 | 0/4 | 0/4 | 0/12 strict; 5/12 budget-exhausted; 6 of 7 completed wrong answers numerically/structurally correct with lowercase currency codes or `same` vs `none`; F3/F4 unresolved between difficulty and budget | [`llm-budget-research`](../benchmarks/raw/llm-budget-research/) |
| .NET decompiled (11 cases) | protected | 16k | 2/2 | 2/2 | 2/2 | Decompiled C# 6,876 bytes; 24/24 identifiers, 7/7 constants | [`dotnet-reconstruction`](../benchmarks/raw/dotnet-reconstruction/) |
| .NET decompiled (11 cases) | Obfuscar-obfuscated | 16k | 2/2 | 2/2 | 2/2 | Decompiled C# 24,573 bytes; 0/24 identifiers, 0/7 constants, 5/5 mapping names present | [`dotnet-reconstruction`](../benchmarks/raw/dotnet-reconstruction/) |
| Java (3 tasks / 14 cases) | source | 16k | 2/3 | 2/3 | 2/3 | 10/14 cases every run; F3 `licenseFingerprint` budget-exhausted in all 6 source+javap attempts | [`java-reconstruction`](../benchmarks/raw/java-reconstruction/) |
| Java (3 tasks / 14 cases) | `javap` bytecode | 16k | 2/3 | 2/3 | 2/3 | 10/14 cases every run; `javap` is not a full decompiler | [`java-reconstruction`](../benchmarks/raw/java-reconstruction/) |
| Java (3 tasks / 14 cases) | source | 32k | 3/3 | 3/3 | 3/3 | 9/9 tasks, 42/42 cases; F3 passed 6/6 combined runs using 17,898–27,682 output/reasoning tokens | [`higher-budget-sweep`](../benchmarks/raw/higher-budget-sweep/) |
| Java (3 tasks / 14 cases) | `javap` bytecode | 32k | 3/3 | 3/3 | 3/3 | 9/9 tasks, 42/42 cases; 18/18 tasks and 84/84 cases combined; total cost $0.23624984 | [`higher-budget-sweep`](../benchmarks/raw/higher-budget-sweep/) |
| WASM (3 tasks / 17 cases) | JS baseline source | 16k | 3/3 | 3/3 | 3/3 | All cases exact | [`js-protect-demo-wasm`](../benchmarks/raw/js-protect-demo-wasm/) |
| WASM (3 tasks / 17 cases) | `app.wat` + loader | 16k | 3/3 | 3/3 | 2/3 | Run 3 had 4/5 wrong `discountBps` values (arithmetic error from WAT), not budget exhaustion | [`js-protect-demo-wasm`](../benchmarks/raw/js-protect-demo-wasm/) |

Costs reported for these runs: large JS 16k total reported cost **$0.67963923**; large JS 32k
follow-up **$0.82763174** across 7 runs; Java 16k **$0.17060089**; Java 32k **$0.23624984**. The
65,536-token budget was **NOT MEASURED**. See [benchmark results](benchmark-results.md),
[LLM reasoning-budget research](llm-budget-research.md), and
[higher-budget Java sweep](higher-budget-sweep.md).

## 4. Hardening and build transformations — MEASURED

Ranked by explicit size reduction where the source reports a percentage; these are different
fixtures and formats, so rank only compares reported reduction within this table. Size reduction is
not protection strength. Raw evidence: [`js-protect-demo`](../benchmarks/raw/js-protect-demo/),
[`native-demo`](../benchmarks/raw/native-demo/), [`unity-demo-il2cpp`](../benchmarks/raw/unity-demo-il2cpp/),
[`unity-demo-hardened`](../benchmarks/raw/unity-demo-hardened/), [`java-hardening`](../benchmarks/raw/java-hardening/).

| Rank | Transformation | Size result | Compatibility / other measured result | Status |
| ---: | --- | --- | --- | --- |
| 1 | JavaScript Terser 5.51.4 (small fixture) | `app.js` 2,093 → 976 bytes (−53.4%) | 11/11 functional, 10/10 benchmark runs, median 98 → 94 ms, peak 53,224 → 52,968 KB; verify OK | **MEASURED** |
| 2 | Native GCC 13.3.0 (Ubuntu 24.04) | 30,288 → 14,552 bytes (−52.0%) | Symbols 37 → 0, debug sections 8 → 0, `strings -a` 285 → 86, tracked sensitive identifiers 7/7 → 1/7; functional vectors identical; max RSS ~1,444–1,508 KB both | **MEASURED** |
| 3 | Unity IL2CPP Release (Unity 6000.6.11f1) | Shipping files 96,289,672 → 67,841,903 bytes (−29.54%) | Self-test 5/5, benchmark 5/5, median 2862 → 2332 ms, peak 104,212 → 78,860 KiB; `Assembly-CSharp.dll` absent | **MEASURED** |
| 4 | Unity build hardening (Unity 6000.7.0f1, Mono2x) | Player 95,943,354 bytes / 165 files → 71,942,402 bytes / 101 files (−25.0%) | Managed DLLs 118 → 54, self-test PASS `checks=5`, benchmark 5/5, median 2572 → 2403 ms, peak 110,268 → 89,668 KiB | **MEASURED** |
| 5 | Java `javac -g:none` (OpenJDK 21) | JAR 8,192 → 7,207 bytes (−12.0%) | `NREA-JAR-002` debug-attribute finding 3/3 classes → 0; self-test 17/17 and benchmark 10/10 both; median 186 → 157 ms; protected findings 4 → 3 | **MEASURED** |
| 6 | JavaScript `javascript-obfuscator` 5.12.0 default (small fixture) | `app.js` 2,093 → 8,189 bytes (+291%) | 11/11 functional, 10/10 benchmark runs, median 98 → 101 ms, peak 53,224 → 53,164 KB; verify OK | **MEASURED** |

Additional hardening measurements from the same record:

| Target | Variant | Measured result | Status |
| --- | --- | --- | --- |
| .NET Obfuscar 3.0.2 | Obfuscated `Nrea.Demo.dll` | DLL 12,288 → 14,336 bytes; plaintext known identifiers 24 → 1 (`Has`); plaintext known constants 1 → 1 (`pro`); self-test 10/10 both; median 74 → 81 ms; peak 16,996 → 16,912 KB; verify OK; `Mapping.txt` archived privately, not shipped | **MEASURED** |
| .NET deployment variants | Baseline publish / single-file / trimmed self-contained / Native AOT | Baseline: 8 files, 190,204 B, 65 ms, 16,400 KB, identifiers 24/24, strings 164. Single-file: 4 files, 178,201 B, 60 ms, 15,692 KB, identifiers 24/24, strings 2,369. Trimmed: 4 files, 12,786,903 B, 88 ms, 14,704 KB, identifiers 24/24, strings 154,509. Native AOT: 4 files, 1,035,698 B, 35 ms, 5,464 KB, identifiers 9/24, strings 12,799. All self-test 24 checks (10 runs each). | **MEASURED** |
| JS stronger profiles | Baseline / default / strong1 / strong2 / strong3 / strong4 | `app.js` bytes: 2,093 / 8,189 / 12,785 / 16,155 / 16,041 / 10,682. Functional 11/11 and verify OK for all; deterministic across two runs (identical SHA-256); median 10 runs: 98 / 90 / 82 / 108 / 67 / 75 ms (timings noisy on tiny script). | **MEASURED** |

Notes from the record: metadata counts are a coarse plaintext-string metric, not proof of semantic
resistance; managed stripping is not obfuscation; Obfuscar is incompatible with single-file; Native
AOT/trimming are not obfuscation; strong JS obfuscation still did not semantically block F1/F2
numeric reconstruction at 32k tokens. See [benchmark results](benchmark-results.md#executable-code-hardening-measured-nrea-harden),
[Java hardening](java-hardening.md), [.NET hardening](dotnet-hardening.md),
[Unity hardening](unity-hardening.md), and [native hardening](native-hardening.md).

## 5. Runtime compatibility, timing, and peak memory — MEASURED

5 runs per fixture; peak memory sampled every 5 ms via `sysinfo` 0.40.5 during each functional run
(max across runs). Protected artifacts contain byte-identical runtime files for the tested
executables, so no runtime overhead is expected; observed differences are within noise on a 5-run
sample. Raw evidence: [`dotnet-demo`](../benchmarks/raw/dotnet-demo/),
[`javascript-demo`](../benchmarks/raw/javascript-demo/), [`unity-demo`](../benchmarks/raw/unity-demo/),
[`unity-demo-6000.6`](../benchmarks/raw/unity-demo-6000.6/).

| Fixture | Command | Baseline | Protected | Raw per-run ms (baseline → protected) | Peak memory KB (baseline → protected) | Status |
| --- | --- | --- | --- | --- | --- | --- |
| `dotnet-demo` | `Nrea.Demo.exe --self-test` | 5/5, median 64 ms | 5/5, median 67 ms | 61,62,68,73,64 → 66,61,67,73,76 | 16,472 → 16,548 | **MEASURED** |
| `javascript-demo` | `node app.js` | 5/5, median 65 ms | 5/5, median 56 ms | 65,57,67,55,66 → 69,64,56,52,53 | 51,768 → 52,020 | **MEASURED** |
| `unity-demo` (6000.7.0f1) | `NreaUnityDemo.exe -batchmode -nographics --self-test` | 5/5, median 2460 ms | 5/5, median 2458 ms | 2717,2626,2439,2438,2460 → 2486,2440,2420,2495,2458 | 110,664 → 110,472 | **MEASURED** |
| `unity-demo-6000.6` | same command | 5/5, median 2403 ms | 5/5, median 2391 ms | 2453,2403,2418,2393,2393 → 2363,2391,2364,2464,2451 | 104,588 → 104,532 | **MEASURED** |
| `generic-release` | none (not executable) | **NOT MEASURED** | **NOT MEASURED** | — | — | **NOT MEASURED** |

See [benchmark results](benchmark-results.md#functional-compatibility-timing-and-peak-memory-measured).

## 6. Regression suite snapshot — MEASURED

Recorded 2026-12-16T21:09:13Z with `nrea 0.8.0` built from this repository into the existing
`target/` (`cargo build --release -p nrea-cli`) on Windows 10.0.19045, Node v24.14.1,
Python 3.12.10, .NET 10.0.300, Terser 5.51.4, and javascript-obfuscator 5.12.0. No paid LLM or
network calls were made. Raw evidence:
[`benchmarks/raw/regression-benchmarks/summary.json`](../benchmarks/raw/regression-benchmarks/summary.json)
and [dashboard](../benchmarks/results/regression-benchmarks-dashboard.html).

| Metric | Result | Status |
| --- | --- | --- |
| Scenarios executed / skipped / failed | 16 / 0 / 0 | **MEASURED** |
| Variants executed / failed / skipped | 44 / 0 / 0 | **MEASURED** |
| Functional variants measured / not measured | 43 / 1 (`python/protected`) | **MEASURED**; one variant **NOT MEASURED** |
| Measured functional runs passed | 405 / 405 | **MEASURED** |
| Unity AssetBundle fixture scan (directory / single pricing / single LZ4 placeholder) | 6/6 checks each; 7 findings (0 high, 3 medium, 4 info) / 1 medium / 1 info; gate exit 0; fixture self-test 7/7 | **MEASURED** synthetic fixtures; LZ4/LZMA placeholders are not real streams; memory 53,684–55,492 KiB sampled |
| Asset-vault 5-run medians (encrypt / decrypt-keyfile / decrypt-keyring / rotate / decrypt-rotated) | 33 / 31 / 32 / 35 / 35 ms | **MEASURED** wall-clock; memory **NOT MEASURED** |
| AI statistics checks | 9/9 expected-count/CI/determinism checks; 10/10 runs | **MEASURED**; memory **NOT MEASURED** |

### Large synthetic tree performance — MEASURED

Deterministic synthetic release-tree benchmarks (single Windows machine, 3 sequential runs each,
`nrea 0.9.0` release binary): **64 MiB / 873 files** scan median 3,386.562 ms, protect 6,616.767 ms,
verify 132.915 ms, sampled peak memory 12,116 / 13,576 / 7,912 KiB; **128 MiB / 1,737 files** (clean `f59661a`) scan
2,757.748 ms, protect 5,322.896 ms, verify 132.470 ms, peak 12,596 / 15,820 / 7,700 KiB; **256 MiB /
3,465 files** (clean `8428137`) scan 12,860.086 ms (326 findings), protect 26,199.649 ms (326 -> 0,
3,140 files), verify 786.259 ms, peak 14,964 / 18,852 / 10,868 KiB; **512 MiB / 6,921 files** (clean
`1eaf7c8`) scan 10,862.296 ms (646 findings), protect 21,353.343 ms (646 -> 0, 6,276 files), verify
609.802 ms, peak 19,960 / 25,908 / 14,628 KiB; **1 GiB / 13,833 files** (clean `f581059`) scan
22,345.987 ms (1,286 findings), protect 42,673.346 ms (1,286 -> 0, 12,548 files), verify 1,334.353 ms,
peak 28,036 / 38,592 / 27,452 KiB; **2 GiB / 27,657 files** (clean `ec0677b`, explicit large-tree
policy raising max_files) scan 43,232.108 ms (2,566 findings), protect 93,136.272 ms (2,566 -> 0,
25,092 files), verify 2,607.222 ms, peak 49,172 / 67,932 / 48,872 KiB; **4 GiB / 55,305 files**
(clean `f5627bc`, explicit large-tree policy) scan 73,684.859 ms (5,126 findings), protect
168,297.727 ms (5,126 -> 0, 50,180 files), verify 6,139.413 ms, peak 80,068 / 123,588 / 87,044 KiB;
**8 GiB / 55,305 files** (clean `2046404`, explicit large-tree policy, single run, file count capped
at 4 GiB layout) scan 106,178.677 ms (5,126 findings), protect 375,113.439 ms (5,126 -> 0, 50,180
files / 7,151,120,182 B), verify 9,110.332 ms, peak 79,260 / 113,928 / 90,348 KiB; **10 GiB /
55,305 files** (clean `e511317`, explicit large-tree policy, single run, file count capped at 4 GiB
layout) scan 71,235.682 ms (5,126 findings), protect 266,115.906 ms (5,126 -> 0, 50,180 files /
8,938,900,319 B), verify 9,622.424 ms, peak 81,988 / 115,080 / 86,544 KiB. Synthetic placeholders
only, noisy single-machine wall-clock, memory sampled every 5 ms; real applications/file mixes
**NOT MEASURED**. Evidence:
[`benchmarks/raw/large-build-benchmark/`](../benchmarks/raw/large-build-benchmark/),
[`benchmarks/raw/large-build-128mb/`](../benchmarks/raw/large-build-128mb/),
[`benchmarks/raw/large-build-256mb/`](../benchmarks/raw/large-build-256mb/),
[`benchmarks/raw/large-build-512mb/`](../benchmarks/raw/large-build-512mb/),
[`benchmarks/raw/large-build-1024mb/`](../benchmarks/raw/large-build-1024mb/),
[`benchmarks/raw/large-build-2048mb/`](../benchmarks/raw/large-build-2048mb/),
[`benchmarks/raw/large-build-4096mb/`](../benchmarks/raw/large-build-4096mb/),
[`benchmarks/raw/large-build-8192mb/`](../benchmarks/raw/large-build-8192mb/),
[`benchmarks/raw/large-build-10240mb/`](../benchmarks/raw/large-build-10240mb/), [large-build benchmark](large-build-benchmark.md),
[256 MiB](large-build-256mb.md), [512 MiB](large-build-512mb.md), [1 GiB](large-build-1024mb.md), [2 GiB](large-build-2048mb.md), [4 GiB](large-build-4096mb.md), [8 GiB](large-build-8192mb.md) and [10 GiB](large-build-10240mb.md).
`python/protected` is functionally **NOT MEASURED** because `nrea protect` removed 7 files including
`app.py`, leaving no runnable entry point; scan findings dropped 9 → 0 and verify was OK. See
[regression benchmarks](regression-benchmarks.md#measured-results--2026-12-16-utc).

## 7. Statistical guardrails — MEASURED

Exact Clopper-Pearson intervals from `scripts/summarize-ai-runs.py` (read-only, stdlib-only) are
reported alongside task and case denominators and failure classes. Representative 95% values from
[statistical methods](statistical-methods.md):

| Observation | Two-sided 95% CI | One-sided 95% bound | Status |
| --- | --- | --- | --- |
| `0/12` successes | `[0.000000, 0.264648]` | upper `0.220922` | **MEASURED** |
| `12/12` successes | `[0.735352, 1.000000]` | lower `0.779078` | **MEASURED** |
| `0/298` successes | `[0.000000, 0.012302]` | upper `0.010002` | **MEASURED** |
| `0/299` successes | — | upper `0.009969` | **MEASURED** |
| Required independent trials at 95% for zero-success upper bound of 10% / 5% / 1% | — | 29 / 59 / 299 trials | **MEASURED** (method) |

Read-only aggregate inventory of existing raw dirs (MEASURED by the summarizer):
`js-protect-demo` 33/36 tasks (132/144 cases, cost $0.28704809); `js-protect-demo-large` 27/48 tasks
(112/192 cases, cost $0.67963923; `strong2` 0/12 one-sided upper 0.220922); `llm-budget-research`
14/28 tasks (60/112 cases, cost $0.82763174); `multi-model-research` 22/42 tasks (92/168 cases, cost
$0.48150577). See [benchmark results](benchmark-results.md#statistical-ai-shield-reporting-measured)
and [statistical methods](statistical-methods.md).

## 8. Explicitly NOT MEASURED

| Gap | Status | Evidence / note |
| --- | --- | --- |
| Human software-understanding success | **NOT MEASURED** | Harness, protocol, and task pack exist; no participant sessions recorded. See [human benchmark](human-benchmark.md) and [benchmark results](benchmark-results.md#not-measured-honest-gaps). |
| Cross-model / route generalization | **NOT MEASURED** | `/v1/models` listed 62 IDs, but explicit model calls returned HTTP 403; the key was restricted to `auto`. All 35 completed `auto` task calls routed to one observed model; 12 `auto` runs cost $0.48150577. See [multi-model research](multi-model-research.md) and [benchmark results](benchmark-results.md#multi-model--route-generalization-research-measured-single-available-route). |
| 65,536-token budget | **NOT MEASURED** | Not run in the LLM budget research or Java sweep; 32,768-token results exist. See [LLM reasoning-budget research](llm-budget-research.md) and [higher-budget Java sweep](higher-budget-sweep.md). |
| macOS runtime | **PARTIAL / MEASURED (arm64 CI)** | macOS arm64 source builds pass full `cargo test --workspace` + CLI smoke in CI; release workflow cross-builds x86_64 with `lipo -archs` assertion. Published v0.9.0 macOS x86_64 binary runtime and historical Mach-O architecture are **NOT MEASURED** offline. See [macOS verification](macos-verification.md), [release verification](release-verification.md), and [benchmark results](benchmark-results.md#not-measured-honest-gaps). |
| Unity GUI interaction and other Unity versions | **NOT MEASURED** | GUI window compiled but not clicked interactively; versions beyond Unity 6000.7.0f1 / 6000.6.11f1 (including declared minimum 2022.3) not independently verified. See [benchmark results](benchmark-results.md#not-measured-honest-gaps). |
| External tools other than gitleaks | **NOT MEASURED** | Syft, osv-scanner, trivy, and cosign were not installed on the build machine and are reported `UNKNOWN`/`SKIPPED`; gitleaks adapter was live-tested (8.30.1). See [external tools](external-tools.md) and [benchmark results](benchmark-results.md#not-measured-honest-gaps). |
| `generic-release` timing and peak memory | **NOT MEASURED** | Fixture is not executable; no functional command was run. See [benchmark results](benchmark-results.md#functional-compatibility-timing-and-peak-memory-measured). |
| Real-engine/toolchain validation for experimental adapters | **PARTIAL / NOT MEASURED for most** | Electron/ASAR, Tauri v2, Android APK/DEX, iOS IPA, Python, Web and Unreal evidence comes from synthetic fixtures only. Unity IL2CPP metadata and Unity AssetBundle adapters were also run on real Unity 6000.6.11f1 build output (IL2CPP metadata version 108 partial observation; AssetBundle bounded LZ4HC blocks-info parsed completely), the Addressables adapter on a real Unity 6000.7.0f1 Addressables 4.2.0 offline build (4/4 artifacts, 4 info, 0 high, `complete=true`), and the Godot adapter on a real Godot 4.7.2 format-4 export (12 entries, 7 PCK findings, `complete=true`). Unreal real-engine validation is **NOT MEASURED** (no local editor). See [support matrix](support-matrix.md) and the adapter documents in the [documentation index](index.md). |
| Unity IL2CPP metadata adapter on a real IL2CPP build | **MEASURED (partial v108 observation)** | Real Unity 6000.6.11f1 IL2CPP Release build: real 2,168,570-byte `global-metadata.dat` reports metadata version 108 -> bounded partial observation (`partial_version=true`, `complete=false`, 500-byte header/41 sections, 21,515 strings/14 invalid UTF-8 skipped, 3,538 literals/92,201 bytes, 49 image definitions with type ranges totaling 2,929, 2,929 type definitions/61-byte records, 13,454 methods/28-byte records, 11,444 fields/10-byte records, 16,318 parameters/10-byte records, 26 events/16-byte, 2,130 properties/16-byte, 487 generic containers/9-byte, 648 generic parameters/14-byte, 161 generic constraints, 823 nested types, 725 interfaces, 2,313 interface offsets, 19,431 vtable methods, 49 assemblies/68-byte records, 245 referenced assemblies, 4,159 field defaults, 165 parameter defaults, 184 field refs, 648 field marshaled sizes/8-byte, 0 type inline arrays, 3,318 attribute data ranges/8-byte, 1,755 unresolved virtual-call types, 575 unresolved virtual-call ranges, 1,666 exported types, 13,778 method specs on generic type, 3,808 generic method specs on type, 45 method specs, 10,959 generic method functions, 1,670 generic method functions with adjustor, 376 rgctx ranges, 1,960 rgctx values, 21 static-constructor indices, 13,454 invoker indices, sanitized samples; all parsed counts matched declared counts); single-metadata scan 3 info findings exit 0 at high; build-dir scan 1 high `NREA-IL2CPP-005` layout finding + 3 info, exit 1; raw attribute/default-value bytes read+SHA-256 hashed, windows-runtime empty/fail-closed, native not decoded; corrupt/truncated v108, malformed records and v112 fail closed. Full-table parsing remains synthetic-fixture-only. See [Unity IL2CPP metadata auditing](unity-il2cpp-auditing.md). |
| Unity AssetBundle adapter on a real Unity build | **MEASURED (complete metadata via bounded LZ4HC blocks-info decompression)** | Real Unity 6000.6.11f1 `BuildPipeline.BuildAssetBundles` build: 3 bundles (643,024 / 67,477 / 156,524 B) declare format 8, flags `0x243`, LZ4HC blocks-info even with `UncompressedAssetBundle`; adapter decompressed blocks-info in memory and parsed all 3 completely (block counts 1/1/5, 2 nodes each: `BuildPlayer-Demo.sharedAssets`, `BuildPlayer-Demo`), 3 `NREA-UNITYFS-001` medium findings, exit 0; data blocks never read/decompressed/decrypted. See [Unity AssetBundle metadata auditing](unity-assetbundle-auditing.md). |
| Unity Addressables adapter on a real Addressables build | **MEASURED** | Real Unity 6000.7.0f1 offline Addressables 4.2.0 build: 7 files / 4 artifacts, runtime `settings.json` schema `4.2.0`, 4 info findings (`NREA-ADDR-001`), 0 high, exit 0, `complete=true`; binary catalog and `.bundle` contents not parsed. See [real Addressables validation](unity-addressables-real-validation.md). |
| Godot PCK adapter on a real Godot export | **MEASURED** | Real Godot 4.7.2 `--export-pack` PCK format 4 (3,152 B, 12 entries): 7 PCK findings (4 high, 3 medium), `complete=true`; metadata-only, no extraction/decryption/rewriting. See [real Godot validation](godot-real-validation.md). |
| `python/protected` functional/memory in regression suite | **NOT MEASURED** | `protect` removed `app.py`, leaving no runnable entry point; scan findings 9 → 0, verify OK. See [regression benchmarks](regression-benchmarks.md#measured-results--2026-12-16-utc). |
| Asset-vault and AI-statistics memory in regression suite | **NOT MEASURED** | Only wall-clock timing was measured for these scenarios. See [regression benchmarks](regression-benchmarks.md#measured-results--2026-12-16-utc). |

## 9. Evidence provenance — MEASURED

Generated buildathon evidence under [`docs/evidence/`](evidence/):

| Evidence | Measured record | Link |
| --- | --- | --- |
| OpenCode sessions | Generated 2026-12-18 03:12 UTC by `python tools/evidence.py`; **186** sessions, all **186** ran only on `nexus-fireworks/*`; **60,543,639** input tokens and **12,849,965** output tokens; full session records kept private and available to judges on request. | [SESSIONS.md](evidence/SESSIONS.md), [sessions.json](evidence/sessions.json) |
| Coding-agent commits | Commits carrying a `Coding-Agent:` trailer are listed in [COMMITS.md](evidence/COMMITS.md) (counts snapshot at evidence generation time). | [COMMITS.md](evidence/COMMITS.md) |
| AI disclosure | OpenCode 1.19.6 + Fireworks Nexus Auto (`nexus-fireworks/auto`), track Indie; setup/scaffolding used Claude Code and was not routed through Nexus. | [AI-DISCLOSURE.md](AI-DISCLOSURE.md) |
| Raw benchmark and dashboard files | Committed per-fixture raw JSON/reports and 30 rendered HTML dashboards. | [`benchmarks/raw/`](../benchmarks/raw/), [`benchmarks/results/`](../benchmarks/results/) |

## Interpretation limits

These results cover synthetic fixtures and the `standard` policy. They show that NREA removes
accidental non-runtime exposure, detects tampering, verifies provenance, and does not break the tested
apps, but they do not prove arbitrary software is protected against a determined analyst. See
[benchmark results](benchmark-results.md#interpretation-limits).
