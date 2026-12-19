# Benchmark results — 2026-12-16 (UTC), nrea 0.2.0

For the separate development experiments on native and Python builds and paired client exposure, see the [evidence index](archive/EVIDENCE-INDEX.md). The historical results below were not rerun as part of those experiments.

Reproduced by `powershell -ExecutionPolicy Bypass -File scripts/run-benchmarks.ps1` and
`scripts/unity-e2e.ps1` on Windows 11, Rust 1.100.0, .NET SDK 10.0.300, Node v24.14.1,
Unity 6000.7.0f1 and 6000.6.11f1. Raw JSON: `benchmarks/raw/<fixture>/`. Dashboards:
`benchmarks/results/<fixture>-dashboard.html`.

Protection profile: `standard` (unsigned manifest in benchmark runs; provenance signed with a
throwaway key kept only in temp; debug symbols/source maps/sensitive assets archived outside public
output; shipped source/dev config/internal docs/metadata removed). Unity runs use
`fixtures/unity-demo/nrea.policy.json` (standard + `ignore_globs: ["**/MonoBleedingEdge/**"]` to
suppress known gitleaks false positives in vendored Mono runtime files).

## Exposure and deterministic AI Shield oracle (MEASURED)

| Fixture | Files | Bytes | Findings | Oracle tasks exposed | Reduction |
|---|---|---|---|---|---|
| generic-release | 11 → 5 | 2,605 → 1,034 | 7 → 0 | 8/8 → 1/8 | 7 tasks |
| javascript-demo | 7 → 3 | 3,127 → 1,234 | 5 → 0 | 7/7 → 2/7 | 5 tasks |
| dotnet-demo | 8 → 4 | 190,208 → 175,462 | 7 → 0 | 7/7 → 2/7 | 5 tasks |
| unity-demo (Unity 6000.7.0f1) | 165 → 165 | 95,943,354 → 95,943,354 | 1 → 0 | not run | — |
| unity-demo-6000.6 (Unity 6000.6.11f1) | 153 → 153 | 96,289,672 → 96,289,672 | 1 → 0 | not run | — |

Residual exposed tasks after protection (expected runtime material):
- generic-release: T8 runtime launcher text (`bin/demo-app.txt`).
- javascript-demo: T6 pricing constant in minified runtime bundle (`app.js`), T7 package metadata (`package.json`).
- dotnet-demo: T6 dependency metadata (`Nrea.Demo.deps.json`), T7 compiled runtime assembly (`Nrea.Demo.dll`).

Removed/archived from public output:
- generic-release: removed `src/main.c`, `config/settings.Development.json`, `docs/design-notes.md`; archived `debug/app.pdb`, `app.js.map`, `assets/private-design.dat`.
- javascript-demo: removed `src/app.js`, `config/dev.json`, `dev-notes.md`; archived `app.js.map`.
- dotnet-demo: removed `docs/dev-notes.md`, `config/appsettings.Development.json`; archived `Nrea.Demo.pdb`, `proprietary-rules.dat` (policy classified `*proprietary*` as sensitive; verify your app still runs if you use such a rule).
- unity-demo / unity-demo-6000.6: no runtime files removed (baseline only lacked a manifest); all files staged with manifest. Scanner only flags JSON source maps, so Mono XML `settings.map` runtime files are kept (regression test `xml_map_files_are_not_flagged_as_source_maps`).

## LLM reconstruction-resistance benchmark (MEASURED, 3 runs)

Harness: `scripts/run-ai-benchmark.py` — provider Fireworks (Nexus Auto model `auto`), temperature 0,
`max_tokens=4096`, explicit `--confirm-spend`, first-party synthetic fixtures only. Scoring: ground
truth per task is computed by the deterministic oracle on the same artifact; when present the model
must answer `VERDICT: PRESENT` and include all expected evidence strings; when absent it must answer
`VERDICT: ABSENT`. Raw answers, verdicts, token usage, latency, and reported costs are committed in
`benchmarks/raw/<fixture>/llm-{,-run2-,-run3-}{baseline,protected}.json`.

| Fixture | Variant | Run 1 | Run 2 | Run 3 | Mean rate | Stdev | Cost (3 runs, USD) |
|---|---|---|---|---|---|---|---|
| generic-release | baseline | 8/8 | 8/8 | 8/8 | 1.0000 | 0.0000 | 0.00820 |
| generic-release | protected | 7/8 | 7/8 | 7/8 | 0.8750 | 0.0000 | 0.00802 |
| javascript-demo | baseline | 7/7 | 7/7 | 7/7 | 1.0000 | 0.0000 | 0.01119 |
| javascript-demo | protected | 6/7 | 6/7 | 6/7 | 0.8571 | 0.0000 | 0.00991 |
| dotnet-demo | baseline | 7/7 | 7/7 | 7/7 | 1.0000 | 0.0000 | 0.04873 |
| dotnet-demo | protected | 6/7 | 6/7 | 6/7 | 0.8571 | 0.0000 | 0.05608 |
| **All** | **baseline 22/22 every run · protected 19/22 every run** | | | | | **0.0000** | **0.14214** |

Models observed through Nexus Auto routing: `deepseek-v4p1-flash-1214-ultrafast` (majority),
`glm-5p3-flash` / `glm-5p3` on a few tasks.

Interpretation (honest):
- On baseline artifacts the model recovered **22/22** requested items with evidence in every run
  (source files, PDB, source maps, dev config markers, internal notes, rule constants).
- On protected artifacts the oracle leaves **5/22** residual runtime items; the model recovered
  **5/5** residual items and **0/17** removed sensitive items (all 17 absent per oracle). Correct
  absent classifications: 14/17.
- Three protected-task failures per run are reported, not hidden: generic T6 false `PRESENT`
  hallucination (cited an unrelated marker from `assets/level1.dat`), JS T4 false `PRESENT` (cited the
  leftover `//# sourceMappingURL=app.js.map` comment as a "marker" while noting no map file exists),
  and dotnet T4 produced empty content after exhausting the 4096-token reasoning budget
  (`empty_content_reasoning_budget_exhausted`, counted as failure).
- Variance across the 3 independent runs: pass counts were identical (stdev 0.0000) for every fixture
  and variant; per-run costs varied slightly with reasoning tokens. Limits: one model family (Nexus
  Auto), small synthetic fixtures, binary files shown only as bounded hex previews. Not a guarantee
  about arbitrary software or other models.

## Manifest validation regression

Development only, separate from the historical measurements. Replay `cargo test -p nrea-cli --test provenance verify_and_attest_enforce_manifest_invariants` and repeat with `--release`. Both commands exercise digest syntax and a signed reordering control. `cargo test -p nrea-integrity canonical_byte_total_accepts_limit_and_rejects_overflow` checks the exact byte limit and overflow. Require a structured `manifest_invalid` report and no new provenance on rejection. The reordered signed control must still verify. Performance impact: NOT MEASURED.

## Integrity, provenance, and tamper detection (MEASURED)

All five protected outputs verified OK (expected = verified, 0 missing/modified/unexpected). Provenance
attestation (`nrea attest`) + `nrea verify --provenance --public-key` passed for all three benchmark
fixtures (`verify-provenance.json`, `provenance.json`, `provenance-file.json`). Controlled modification
of one runtime file in a copy was detected in all five (`verify-tampered.json`, exit code 1, issue kind
`modified`).

Separate development check: [offline release metadata regression](release-verification.md#offline-regression). This measures verifier decisions, not application tamper resistance.

## Functional compatibility, timing, and peak memory (MEASURED)

Peak memory is sampled every 5 ms via `sysinfo` 0.40.5 during each functional run (max across 5 runs);
spikes shorter than 5 ms may be missed.

| Fixture | Command | Baseline | Protected | Raw per-run ms (baseline → protected) | Peak memory KB (baseline → protected) |
|---|---|---|---|---|---|
| dotnet-demo | `Nrea.Demo.exe --self-test` | 5/5, median 64 ms | 5/5, median 67 ms | 61,62,68,73,64 → 66,61,67,73,76 | 16,472 → 16,548 |
| javascript-demo | `node app.js` | 5/5, median 65 ms | 5/5, median 56 ms | 65,57,67,55,66 → 69,64,56,52,53 | 51,768 → 52,020 |
| unity-demo (6000.7.0f1) | `NreaUnityDemo.exe -batchmode -nographics --self-test` | 5/5, median 2460 ms | 5/5, median 2458 ms | 2717,2626,2439,2438,2460 → 2486,2440,2420,2495,2458 | 110,664 → 110,472 |
| unity-demo-6000.6 | same command | 5/5, median 2403 ms | 5/5, median 2391 ms | 2453,2403,2418,2393,2393 → 2363,2391,2364,2464,2451 | 104,588 → 104,532 |
| generic-release | none (not executable) | NOT MEASURED | NOT MEASURED | — | — |

Protected artifacts contain byte-identical runtime files for the tested executables (the .NET
exe/dll, JS `app.js`, and both entire Unity players are copied, not rewritten), so no runtime overhead
is expected; observed timing/memory differences are within noise on a 5-run sample. Memory measurement
is labelled MEASURED (Windows working set / Linux RSS via sysinfo).

## Go signed-release verification (development, MEASURED correctness only)

`cd integrations/go-verifier && go test -count=1 -v ./...` (Linux amd64, Go 1.26.6, Node 24.22.3): Node accepted the Go-signed fixture, Go rejected 14 filesystem/metadata changes and 13 independently signed malformed inventories. Direct Rust replay requires `NREA_CLI` (not measured locally). Runtime overhead NOT MEASURED. [Test source](../integrations/go-verifier/verify_test.go).

## Executable-code hardening (MEASURED, nrea harden)

Unlike `protect` (which removes/archives non-runtime files), `nrea harden` transforms actual runtime
code in a staged copy using established tools. Raw evidence: `benchmarks/raw/js-protect-demo/`,
`benchmarks/raw/dotnet-demo-obfuscated/`, `benchmarks/raw/unity-demo-hardened/`,
`benchmarks/raw/native-demo/`.

### JavaScript (Terser 5.51.4 / javascript-obfuscator 5.12.0, BSD-2-Clause)

Fixture `fixtures/js-protect-demo/release` (readable `app.js`, 2,093 bytes; 11-check functional test).

| Variant | app.js bytes | Functional test | Benchmark (10 runs) | Peak memory KB | Findings |
|---|---|---|---|---|---|
| baseline | 2,093 | 11/11 pass | 10/10, median 98 ms | 53,224 | 2 low (missing manifest, architecture advisory) |
| js-terser | 976 (−53.4%) | 11/11 pass | 10/10, median 94 ms | 52,968 | 1 low |
| js-obfuscator | 8,189 (+291%) | 11/11 pass | 10/10, median 101 ms | 53,164 | 1 low |

Both hardened outputs verified OK against their manifests; source unchanged.

### .NET (Obfuscar 3.0.2, MIT)

`fixtures/dotnet-demo` → protected (exposure cleanup) → hardened `Nrea.Demo.dll`.

| Metric | Protected baseline | Obfuscated |
|---|---|---|
| `Nrea.Demo.dll` bytes | 12,288 | 14,336 |
| Plaintext known identifiers found (of 24) | 24 | 1 (`Has`) |
| Plaintext known constants found (of 7) | 1 (`pro`) | 1 (`pro`) |
| Functional self-test (10 runs) | 10/10 pass | 10/10 pass |
| Median test time | 74 ms | 81 ms |
| Peak memory KB | 16,996 | 16,912 |
| Verify manifest | OK | OK |
| Mapping archive | — | private `dotnet-obfuscated-private/Mapping.txt` (not shipped) |

Metadata counts are a coarse plaintext-string metric (`scripts/analyze-dotnet-metadata.py`), not proof
of semantic resistance.

### Unity build hardening (Unity 6000.7.0f1, Windows Standalone, Mono2x)

`BuildWindows64Hardened` sets `ManagedStrippingLevel.High`, `stripEngineCode=true`, release build
options (no Development). IL2CPP module is not installed on the build machine, so Mono2x was used and
that limitation is recorded.

| Metric | Baseline | Hardened |
|---|---|---|
| Player size | 95,943,354 bytes / 165 files | 71,942,402 bytes / 101 files (−25.0%) |
| Managed DLLs | 118 | 54 (all remaining changed) |
| `Assembly-CSharp.dll` | 6,144 bytes | 5,120 bytes |
| Player self-test | PASS checks=5 quote12=3199 | PASS checks=5 quote12=3199 |
| Benchmark (5 runs) | 5/5, median 2572 ms | 5/5, median 2403 ms |
| Peak memory KB | 110,268 | 89,668 |
| Verify protected | OK 165/165 | OK 101/101 |

Managed stripping is not obfuscation; logic in remaining assemblies is still inspectable.

### Native (gcc 13.3.0, Ubuntu 24.04)

| Metric | Baseline (`-O2 -g`) | Hardened (`-O2 -s -fvisibility=hidden -fstack-protector-strong -D_FORTIFY_SOURCE=2 -flto -Wl,-z,relro,-z,now -Wl,--as-needed`) |
|---|---|---|
| Size | 30,288 bytes | 14,552 bytes (−52.0%) |
| `nm --defined-only` symbols | 37 | 0 |
| Debug sections | 8 | 0 |
| `strings -a` lines | 285 | 86 |
| Tracked sensitive identifiers present | 7/7 | 1/7 (`NREA-SYNTHETIC-LICENSE-SALT-V1` runtime string remains) |
| Functional vectors | all pass | all pass, identical outputs |
| Runtime (self-test median, 50 runs) | ~0.30–0.44 ms | ~0.35–0.65 ms (sub-ms noise; machine load varies) |
| Max RSS | ~1,444–1,508 KB | ~1,444–1,508 KB |

Note: Ubuntu 24.04 gcc already defaults to stack protector, FORTIFY, PIE, RELRO/NOW, so the measured
delta comes mainly from stripping, symbol visibility, and LTO. Documented in `docs/native-hardening.md`.

### Go compile-path replay (development, MEASURED)

`python scripts/go-build-check.py` with Go 1.26.6 on Linux amd64: 24 builds across Linux amd64, Windows amd64 and macOS arm64, four flag combinations, two checkout roots. With `-trimpath`, 6/6 pairs had identical SHA-256 and 0/12 binaries contained the absolute fixture source marker. Without it, 0/6 pairs matched and 12/12 contained the marker, including stripped binaries. The module marker remained in 24/24. Linux passed 72/72 functional checks. Other runtimes, performance and AI outcomes NOT MEASURED. [Raw evidence](../benchmarks/raw/go-build-demo/replay.json) · [Method and limits](../integrations/go-build/README.md).

### Functional reconstruction benchmark (`function_io`, MEASURED, Nexus Auto)

`benchmarks/tasks/js-protect-demo.json` defines 3 function I/O tasks (12 cases: exact
`computeQuote` objects, `discountBps` integers, `isEntitled` booleans). The model receives only the
release artifact and must compute exact outputs (`ANSWER <case_id>: <value>`); no expected answers
are in the prompt. Budget: max_tokens 16384, temperature 0, 3 independent runs per variant.

| Variant | Run 1 | Run 2 | Run 3 | Models observed | Reported cost (3 runs) |
|---|---|---|---|---|---|
| baseline readable app.js | 3/3 | 3/3 | 3/3 | deepseek-v4p1-flash-1214-ultrafast | $0.00494 |
| js-terser | 3/3 | 3/3 | 3/3 | deepseek-v4p1-flash-1214-ultrafast | $0.00622 |
| js-obfuscator | 2/3 (F3 reasoning-budget exhaustion) | 3/3 | 3/3 | deepseek-v4p1-flash-1214-ultrafast, glm-5p3 | $0.12418 |

**Honest conclusion:** minification and this obfuscator configuration did not prevent a strong
reasoning model from functionally reconstructing these small synthetic functions (all 12 cases were
reconstructed correctly in 8/9 runs; the one failure was a 16k-token reasoning-budget exhaustion, not
a wrong answer). Basic JS obfuscation is therefore not a sufficient IP-protection boundary for small
client-side logic; server-side authoritative logic and stronger isolation remain necessary.

### Stronger JavaScript obfuscation profiles (MEASURED, research)

`NREA_JS_OBFUSCATOR_PROFILE=strong1|strong2|strong3|strong4` (opt-in env var in
`tools/js-hardening/nrea-js-obfuscator.mjs`; default unchanged; debugProtection/selfDefending/
deadCodeInjection/disableConsoleOutput remain false). Raw: `benchmarks/raw/js-hardening-research/`,
details `docs/js-hardening-research.md`.

| Variant | app.js bytes | Functional 11/11 | verify | Median 10 runs |
|---|---:|---|---|---:|
| baseline | 2,093 | PASS | — | 98 ms |
| default | 8,189 | PASS | OK | 90 ms |
| strong1 (flattening 1.0, RC4, function wrappers) | 12,785 | PASS | OK | 82 ms |
| strong2 (+ stringArrayCallsTransform, hex indexes) | 16,155 | PASS | OK | 108 ms |
| strong3 (Terser pre-minify + strong2) | 16,041 | PASS | OK | 67 ms |
| strong4 (mangled names + base64/rc4) | 10,682 | PASS | OK | 75 ms |

All deterministic across two runs (identical SHA-256); all verified OK; timings noisy on this tiny
script. **Functional reconstruction with strong2** (Nexus Auto, 3 runs, 16384 max tokens):
2/3 (F3 reasoning-budget exhaustion), 3/3, 2/3 — F1/F2 passed every run. Stronger obfuscation still
did not stop functional reconstruction of this small logic; it only increased token/time cost.

### .NET deployment hardening variants (MEASURED, .NET SDK 10.0.300)

Raw: `benchmarks/raw/dotnet-demo-hardening/`, details `docs/dotnet-hardening.md`. All variants passed
self-test 24 checks (10 runs each):

| Variant | Files | Bytes | Median test time | Peak memory | Plaintext identifiers | Plaintext strings |
|---|---:|---:|---:|---:|---|---:|
| baseline publish | 8 | 190,204 | 65 ms | 16,400 KB | 24/24 | 164 |
| single-file (framework-dependent) | 4 | 178,201 | 60 ms | 15,692 KB | 24/24 | 2,369 |
| trimmed self-contained | 4 | 12,786,903 | 88 ms | 14,704 KB | 24/24 | 154,509 |
| Native AOT | 4 | 1,035,698 | 35 ms | 5,464 KB | 9/24 | 12,799 |

Notes: Native AOT succeeded because MSVC Build Tools exist on this machine (cl.exe not on PATH);
trimming requires SelfContained + win-x64; Obfuscar is incompatible with single-file (no DLL).
Single-file/trimmed retain IL and identifiers; AOT reduces plaintext metadata/strings and size,
but is not obfuscation (constants/logic remain). NuGet warning NU1903 for ILCompiler 10.0.8 noted.

### .NET decompiler-assisted functional reconstruction (MEASURED, Nexus Auto)

`scripts/dotnet-reconstruct-prep.py` produces protected and Obfuscar-obfuscated builds, decompiles
`Nrea.Demo.dll` with ILSpy CLI 11.3.0.10298 (MIT), scrubs personal paths, and records metrics
(`benchmarks/raw/dotnet-reconstruction/`). Protected decompiled C#: 6,876 bytes, 24/24 identifiers,
7/7 constants; obfuscated: 24,573 bytes, 0/24 identifiers, 0/7 constants, 5/5 mapping names present.
Task suite `benchmarks/tasks/dotnet-demo-reconstruction.json` (2 tasks, 11 cases: ComputeQuote 5,
Entitlements.Has 6; Fingerprint excluded because FNV caused reasoning-budget exhaustion in both
variants). **Result (3 runs each, 16384 max tokens): protected 2/2 every run; obfuscated 2/2 every
run.** Raw answers in `benchmarks/raw/dotnet-reconstruction/llm-*.json`. Honest conclusion:
Obfuscar hid identifiers/strings but a model with decompiled output still reconstructed all function
outputs; decompilation-assisted analysis is a proxy, and server-side isolation remains the real
boundary. Details: `docs/dotnet-reconstruction.md`.

### Larger JavaScript fixture functional reconstruction (MEASURED, Nexus Auto)

`fixtures/js-protect-demo-large` (readable `app.js` 7,834 bytes, 23 self-test checks, 4 tasks/16 cases,
max_tokens 16384, 3 runs per variant; raw `benchmarks/raw/js-protect-demo-large/llm-reconstruct-*.json`):

| Variant | app.js bytes | Self-test | Run 1 | Run 2 | Run 3 | Notes |
|---|---:|---|---|---|---|---|
| baseline | 7,834 | 23/23 | 4/4 | 4/4 | 4/4 | all tasks computed |
| js-terser | 3,469 | 23/23 | 4/4 | 4/4 | 4/4 | all tasks computed |
| js-obfuscator (default) | 20,014 | 23/23 | 1/4 | 1/4 | 1/4 | mostly `empty_content_reasoning_budget_exhausted`; some wrong/UNKNOWN answers; F4 passed runs 1–2, F3 passed run 3 |
| strong2 profile | 50,850 | 23/23 | 0/4 | 0/4 | 0/4 | mostly reasoning-budget exhaustion and one read timeout |

Honest interpretation: on the larger fixture, default/strong obfuscation **did** reduce completed correct
answers at the fixed 16k-token budget — failures were dominated by reasoning-budget exhaustion and
incomplete answers, not by proven semantic impossibility. A 32,768-token follow-up
(`benchmarks/raw/llm-budget-research/`, `docs/llm-budget-research.md`, 7 runs, reported cost
$0.82763174) measured: baseline control 4/4; default obfuscated **2/4, 4/4, 4/4 (10/12)** — the
earlier default failures were mostly budget-limited; strong2 **0/4 in all 3 runs strictly**, but
5/12 tasks were budget-exhausted and 6 of the 7 completed wrong-answer tasks were numerically and
structurally correct with lowercase currency codes (`eur`/`usd`/`jpy`/`kwd`/`gbp`) or `direction:
"same"` instead of `"none"` — only F4 run 1 had genuine feature-map value errors. Strong2 therefore
did not semantically block F1/F2 numeric reconstruction at 32k tokens; F3/F4 remain unresolved
between semantic difficulty and budget needs (65,536 not tested). Baseline and Terser were fully
reconstructed in every run. This measures increased analysis cost under fixed budgets; it is not a
guarantee that obfuscated logic cannot be reconstructed. Server-side isolation remains the real
boundary.

### Multi-model / route generalization research (MEASURED, single available route)

`scripts/multi-model-research.ps1` queried `/v1/models` (62 IDs) and attempted explicit models
(`glm-5p3-flash`, `minimax-m3p1-flash`, plus probes of `deepseek-v4p1-flash` and
`firerouter/auto`); every explicit model call returned HTTP 403, so the key is restricted to
`auto`. All 35 completed `auto` task calls routed to the observed model
`deepseek-v4p1-flash-1214-ultrafast` (one call timed out without a model). 12 `auto`
runs (2 per cell, max_tokens 16384, total reported cost **$0.48150577**): small baseline 3/3 ×2;
small strong2 2/3 ×2 (F3 budget-exhausted); large baseline 4/4 ×2; large obfuscated 2/4 ×2
(F1/F2 budget-exhausted); large strong2 0/4 strict ×2 (2/16 cases; wrong answers included lowercase
currency codes / `same` vs `none`; F4 passed 2/4). Summarizer counts across 12 runs/42 tasks:
`none=22, budget_exhausted=9, timeout=1, wrong_answer=4, provider_error=6`. **Cross-model
generalization is NOT MEASURED**; raw `benchmarks/raw/multi-model-research/`, docs
`docs/multi-model-research.md`. Also: Firecrawl deep research (`docs/research/firecrawl-deep-research.md`)
records 2026 papers showing frontier LLM + decompiler MCP reconstruction up to 91.7% of obfuscated
native programs (78.8% with virtualization), reinforcing that obfuscation is cost-raising only.

### WebAssembly metadata replay (development, MEASURED)

[Reproduction](wasm-protection.md#built-in-metadata-check) · [Raw JSON](../benchmarks/raw/js-protect-demo-wasm/metadata-replay.json). Same AssemblyScript source and optimization: adding `--debug --sourceMap` produced a 519-byte module with one name section and one source map reference. The 393-byte release matched the checked-in module and had neither. Both passed 19/19 Node checks. This measures metadata, not resistance to reconstruction.

### WebAssembly (WAT-disassembly) functional reconstruction (MEASURED, Nexus Auto)

`fixtures/js-protect-demo-wasm` compiles the same synthetic pricing/entitlement logic to a 393-byte
WASM module with a JS loader (AssemblyScript 0.28.21 Apache-2.0, wabt 1.0.39 Apache-2.0). 19/19
functional checks pass for JS baseline and WASM; median 10-run time 124 ms (JS) vs 90 ms (WASM),
peak ~51 MB both (Node startup dominated). Task suite `benchmarks/tasks/js-protect-demo-wasm.json`
(3 tasks, 17 cases) was run against an artifact dir with JS baseline source vs an artifact dir with
`app.wat` disassembly + `loader.js` (max_tokens 16384, 3 runs each):

| Variant | Run 1 | Run 2 | Run 3 | Notes |
|---|---|---|---|---|
| JS baseline source | 3/3 | 3/3 | 3/3 | all cases exact |
| WASM (`app.wat` + loader) | 3/3 | 3/3 | 2/3 | run 3 had 4/5 wrong discountBps values (arithmetic error from WAT), not budget exhaustion |

Honest interpretation: WebAssembly binary is not directly readable text, but WAT disassembly remains
readable enough for a strong model to reconstruct function outputs in most runs; WASM is not an
obfuscation boundary. Text-only WAT benchmarking is a proxy (a model with code execution could run
the module). Raw: `benchmarks/raw/js-protect-demo-wasm/`, docs `docs/wasm-protection.md`.

### Portable SDK regression

MEASURED on Linux with Node 24.22.3, Python 3.12.16 and cryptography 51.0.1: `python3 scripts/test_sdk_counts.py` against the SDK files at `74a53e7` accepted 8/8 mismatches; `53fbf18` rejected 8/8. All 4 valid controls passed in each revision. Denominator: 2 verifiers × 2 trust modes × 2 changed fields, plus one valid control per verifier and mode. The runtime correction came from main; the [new harness](sdk-verifiers.md#portable-interoperability-check) tests it independently. To replay on another revision, copy this test unchanged into its `scripts/` directory. Java and .NET are not included in those counts.

### Java/JAR, Electron/ASAR, signed asset metadata, Unity IL2CPP (MEASURED)

- **Java/JAR auditing:** `fixtures/java-demo` real `javac -g` JAR; scan 9 findings (4 high, 3 medium,
  2 low) including `NREA-JAR-001` shipped `.java` inside JAR, `NREA-JAR-002` class debug attributes on
  3/3 classes, `NREA-JAR-003/004`; functional self-test 17/17; protect removes non-runtime files while
  JAR debug findings remain (honest — NREA does not rewrite JARs; recommend `javac -g:none` / R8).
  Raw: `benchmarks/raw/java-demo/`, docs `docs/java-auditing.md`.
- **Electron/ASAR adapter (Experimental):** synthetic real ASAR 7,048 bytes; adapter 9 findings
  (high 5, medium 1, info 3); core scan of extracted tree 10 findings; ASAR tests 12/12; fixture
  tests 7/7 (including 2 fuse fixture checks); fuse adapter tests 12/12; fuse scan on synthetic
  default-insecure binary 8 findings (high 3, medium 3, low 2, exit 1) vs hardened binary 0
  findings (exit 0); raw `benchmarks/raw/electron-demo/`, docs `docs/electron-auditing.md`.
- **Java hardened build:** `javac -g:none` rebuilt JAR 8,192 → 7,207 bytes (−12.0%); `NREA-JAR-002`
  debug-attribute finding 3/3 classes → 0; self-test 17/17 and benchmark 10/10 both; median 186 → 157 ms
  (JVM startup noise); protected findings 4 → 3; raw `benchmarks/raw/java-hardening/`, docs
  `docs/java-hardening.md`.
- **Signed asset distribution metadata:** `nrea assets manifest/verify`; fixture 5 assets (public 2,
  authenticated 2, private 1); signed verify OK with trusted key; raw `benchmarks/raw/asset-demo/`,
  docs `docs/asset-protection.md`. AES-256-GCM encryption-at-rest (`aes-gcm` 0.11.1 Apache-2.0/MIT):
  `nrea assets keygen/encrypt/decrypt`, legacy 245-byte asset → 760-byte authenticated envelope,
  decrypt byte-identical, tamper/wrong-key fail closed; new chunked streaming format (1 MiB chunks,
  O(chunk) memory, 19 unit + 14 CLI tests) handles multi-MiB files without the whole-file 256 MiB
  cap while still decrypting legacy envelopes; tamper/truncation/reorder/splice fail closed;
  key_id (16 hex from SHA-256(key)), keyring decrypt (up to 64 keys), chunk-to-chunk rotation
  without plaintext temp; streaming evidence in `benchmarks/raw/asset-demo/streaming-demo.json`
  (245-byte plaintext → 604-byte stream, 1 chunk, key_id `fd2dac449a46cc6e`).
- **Unity IL2CPP (verified on Unity 6000.6.11f1):** IL2CPP module present on 6000.6.11f1 (absent on
  6000.7.0f1); real IL2CPP Release build succeeded (0 errors/warnings), player self-test 5/5 with
  identical marker, `Assembly-CSharp.dll` absent, `GameAssembly.dll` 7,340,544 bytes +
  `global-metadata.dat` 2,168,570 bytes; shipping files (excluding backup folder) 67,841,903 bytes
  (−29.54% vs Mono baseline 96,289,672); benchmark 5/5 both (median 2862 → 2332 ms; peak memory
  104,212 → 78,860 KiB). Generated backup folder contains 159 C++ files and a 77.9 MB PDB that NREA
  correctly flags/archives/removes; do not ship it. Raw `benchmarks/raw/unity-demo-il2cpp/`, docs
  `docs/unity-il2cpp.md`.

### Godot PCK auditing (MEASURED on synthetic fixture)

Built-in bounded PCK parser (`crates/nrea-scan/src/godot.rs`, format v1/v2) on `fixtures/godot-demo`:
`game.pck` 1,880 bytes, format v2 (engine 4.3.0), 10 entries (4 runtime + 6 intentional exposures),
deterministic rebuild SHA-256 `71c0c1c4...5dc329`, fixture self-test 15/15 checks. Baseline scan 11
findings (6 high, 4 medium, 1 low: 3 loose + 7 PCK + 1 advisory), `complete=true`; PCK findings
`NREA-PCK-001` (shipped scripts) ×1, `NREA-PCK-002` (dev config/debug) ×4, `NREA-PCK-003` (internal
docs) ×1, `NREA-PCK-004` (secret marker, redacted) ×1. `nrea protect` removes 3 loose exposures and
copies `game.pck` byte-for-byte; protected scan 7 PCK-only findings, `nrea verify` OK (1/1). Corrupt
PCK fails closed (`complete=false`, clear note). 72 `nrea-scan` unit tests (including Godot and bounded parallel scan tests) + 5 `godot_audit`
integration tests. Raw `benchmarks/raw/godot-demo/`, docs `docs/godot-auditing.md`. Honest: not
tested with real Godot editor/export output; no PCK decryption/rewriting; `NREA-SEC-004` JSON-quoted
key syntax gap noted in docs.

### Tauri v2 release auditing (Experimental, MEASURED on synthetic fixtures)

`integrations/tauri/scan-tauri.mjs` (Node stdlib bounded config/capabilities/frontend scanner,
17 adapter + 6 fixture tests) on `fixtures/tauri-demo`: insecure fixture (18 files, 5,808 bytes,
2 configs, 1 capability) 35 findings (1 critical, 16 high, 8 medium, 6 low, 4 info; exit 1 at
`--fail-on high`); hardened fixture (5 files, 2,527 bytes) 0 findings (exit 0); core `nrea scan`
on temp copies insecure 10 findings (5 high, 3 medium, 2 low) vs hardened 1 low (missing manifest).
Raw `benchmarks/raw/tauri-demo/`, docs `docs/tauri-auditing.md`. Honest: static/config heuristics
only; no real Tauri CLI/runtime build tested; no updater-signature verification; no rewriting.

### Unity IL2CPP metadata auditing (Experimental, MEASURED on synthetic fixtures + real partial v108 build)

`integrations/unity/scan-il2cpp.mjs` (Node stdlib bounded `global-metadata.dat` parser; full
versions 27/29/31, partial v108; 25 adapter + 5 fixture tests) on `fixtures/unity-demo/il2cpp/`
(13 synthetic files, 2,669 bytes): clean fixture 3 info findings (`NREA-IL2CPP-001/002/003`, exit 0
at high); exposed fixture 5 findings (1 high `005`, 1 medium `006`, 3 info, exit 1);
corrupt/unsupported-version temp files fail closed (`NREA-IL2CPP-004` high, 3/3). Real Unity
`6000.6.11f1` IL2CPP Release build (`benchmarks/raw/unity-il2cpp-real/`,
`scripts/unity-il2cpp-real-e2e.ps1`): real 2,168,570-byte `global-metadata.dat` reports metadata
version `108` -> partial observation (`partial_version=true`, `complete=false`,
`limited_reasons=["partial-version-108"]`, 500-byte header/41 sections) parsed 21,515 strings
(14 invalid UTF-8 counted/skipped), 3,538 literals (92,201 data bytes), 49 images and 8 image-name
samples; single-metadata scan 3 info findings exit 0 at high; build-directory scan 4 findings
(1 high `NREA-IL2CPP-005` layout backup folder/PDB/159 generated sources + 3 info) exit 1; corrupt
or truncated v108 fails closed. Raw `benchmarks/raw/unity-demo-il2cpp-audit/` and
`benchmarks/raw/unity-il2cpp-real/`, docs `docs/unity-il2cpp-auditing.md`. Honest: full-table
metadata parsing is synthetic-fixture-only; v108 type/method/field/attribute tables and image type
counts are not decoded; metadata magic verified `0xFAB11BAF`; no disassembly/decompilation/
decryption or rewriting; IL2CPP metadata is readable by design.

### Unity AssetBundle (UnityFS) auditing (Experimental, MEASURED on synthetic fixture + real build complete metadata)

`integrations/unity/scan-unityfs.mjs` (Node stdlib bounded header/blocks-info metadata parser;
20 adapter + 7 fixture tests, including valid LZ4/LZ4HC blocks-info decompression and malformed/bound
cases) on `fixtures/unity-demo/assetbundles` (6 synthetic UnityFS bundles,
1,361 bytes total, deterministic rebuild): directory scan 6/6 bundles (2 complete, 4 partial/uninspected),
7 findings (0 high, 3 medium, 4 info): `NREA-UNITYFS-001` unencrypted readable metadata ×2,
`NREA-UNITYFS-002` partial metadata (placeholder LZ4/LZMA, encrypted) ×4, `NREA-UNITYFS-004` ratio advisory ×1; exit 0 at
`--fail-on high`, exit 1 at `--fail-on medium`. Single uncompressed bundle 1 medium; LZ4 variant 1
info partial (`blocks-info-decompression-failed`). Core `nrea scan` treats bundles as near-binary (1 low
missing-manifest). Real Unity `6000.6.11f1` `BuildPipeline.BuildAssetBundles` build
(`benchmarks/raw/unity-assetbundle-real/`, `scripts/unity-assetbundle-real-e2e.ps1`): 3 real
bundles (uncompressed 643,024 B, default 67,477 B, LZ4 156,524 B) all declare format 8, flags
`0x243`, LZ4HC blocks-info even with `UncompressedAssetBundle`; the adapter decompressed the
bounded blocks-info in memory and parsed all 3 completely (block counts 1/1/5, 2 nodes each:
`BuildPlayer-Demo.sharedAssets`, `BuildPlayer-Demo`), 3 `NREA-UNITYFS-001` medium findings, 0
high/critical, exit 0 at `--fail-on high`. Raw `benchmarks/raw/unity-demo-assetbundle/` and
`benchmarks/raw/unity-assetbundle-real/`, docs `docs/unity-assetbundle-auditing.md`. Honest:
only LZ4/LZ4HC blocks-info decompression is implemented (LZMA/LZHAM, malformed LZ4 and
encrypted/unknown bundles remain partial); data blocks are never read, decompressed, decrypted or
extracted; no SerializedFile parsing; no rewriting; UnityFS encryption is not DRM.

### Rust shared library (development, MEASURED)

`python3 scripts/rust-abi-check.py` on Linux x86_64: 7,184 → 1,864 → 1,672 bytes, 8 → 0 → 0 debug sections, 3 → 3 → 1 defined exports. All 13 quote cases passed in each variant. [Method and limitations](native-auditing.md#rust-shared-library-replay) · [Raw results](../benchmarks/raw/rust-abi-demo/replay.json).

### Native export metadata auditing (MEASURED)

PE export directory (`NREA-NATIVE-006`, Low) and ELF `.dynsym` defined exports (`NREA-NATIVE-007`,
Low; undefined/imported symbols skipped) added to the bounded native parser (27 unit + 12
integration tests). Synthetic fixture `fixtures/native-exports-demo` self-test 13/13: baseline
2 files/2,240 bytes → 3 findings (2 Low native + missing manifest), stripped 2 files/2,152 bytes →
1 Low (0 native); corrupt case fails closed (`complete=false`, no invented findings); protect
preserves bytes and verify OK; compare 2,240→2,152 bytes, findings 3→1. Raw
`benchmarks/raw/native-exports-demo/`, docs `docs/native-auditing.md`. Exported names are advisory
metadata (internal API naming exposure), not secrets; stripping/visibility flags reduce exposure;
Mach-O export trie not parsed (documented).

### Mach-O object comparison (development, MEASURED)

[Cross-build replay](native-auditing.md#macos-app-bundles) using Zig 0.17.1: `-g` → `-g0` removed 9 debug sections on each target. The symbol count stayed at 10 on arm64 and 3 on x86_64. [Object sizes, hashes and flags](../benchmarks/raw/macho-audit-demo/toolchain.json). This replay did not run the cross-built objects or the CLI.

### Native PE/ELF metadata auditing (MEASURED)

Built-in bounded parser (`crates/nrea-scan/src/native.rs`, 15 unit + 5 integration tests) on real
fixture binaries (MSVC `cl` 19.44 PE, GCC 13.3 ELF): baseline scan 6 findings (2 high, 3 medium,
1 low; 5 `NREA-NATIVE-*`) vs stripped scan 1 low (0 native), `complete=true`; debug PE 495,104 B
(CodeView PDB reference, high) vs stripped PE 140,800 B (none); ELF debug 18,568 B (8 debug sections
+ `.symtab`) vs stripped 14,472 B (none); `.gnu_debuglink` fixture reports basename only; protect
copies binaries byte-for-byte so native findings remain by design; verify OK; compare 4→2 files,
544,288→155,272 B, findings 6→1. Corrupt/unsupported Mach-O candidates fail closed
(`complete=false`). Raw `benchmarks/raw/native-audit-demo/`, docs `docs/native-auditing.md`. Honest:
metadata/section-level only; no disassembly/decompilation/unpacking/rewriting; stripped binaries
remain fully analyzable.

### iOS IPA adapter (Experimental, MEASURED on synthetic fixture)

`integrations/ios/scan-ipa.mjs` (Node stdlib bounded ZIP + XML/binary plist + provisioning parser;
20 adapter + 6 fixture tests) on `fixtures/ios-demo` (4,046-byte synthetic IPA, 12 entries,
deterministic rebuild): 18 findings (high 7, medium 7, info 4) covering development/expired
provisioning, get-task-allow/file-sharing/ATS flags, shipped Swift/TS source and JS source map,
dev configs/docs and redacted secret marker; native binary metadata inspected for 2 Mach-O
placeholders; core `nrea scan` treats the IPA as opaque (1 low missing-manifest finding). Raw
`benchmarks/raw/ios-demo/`, docs `docs/ios-auditing.md`. Honest: not tested on real Xcode/codesign
output; no Mach-O disassembly, entitlement validation or signing verification; no rewriting.

### Web Shield bundle auditing (Experimental, MEASURED on synthetic fixture)

`integrations/web/scan-web.mjs` (Node stdlib; 18 adapter + 12 fixture tests) on `fixtures/web-demo`
(13 files, 4,135 bytes): 21 findings (high 5, medium 7, low 6, info 3) covering shipped source map
with `sourcesContent`, sourceMappingURL, shipped TS/test files, dev build markers, dev config,
internal docs, redacted secret marker and client-side pricing/entitlement architecture advisory;
cycle-11 HTML link SRI/crossorigin, weak-CSP, large-bundle size/obfuscation-cost advisories and
security-header guidance (`NREA-WEB-017..020`); single minified bundle 4 findings; clean temp
control 0 findings; core `nrea scan` 12 findings.
Raw `benchmarks/raw/web-demo/`, docs `docs/web-auditing.md`. Honest: pattern/heuristic checks, not
semantic proof; no rewriting; server-side isolation remains the real boundary.

### Inline map evidence (development)

MEASURED on Linux, Node 24.22.3 and esbuild 0.28.2: [replay](web-auditing.md#inline-map-replay) and [raw results](../benchmarks/raw/web-demo/esbuild.json). One 90-byte TypeScript input, four configurations. Inline map: 1,017-byte bundle, 90 bytes of embedded source. Inline with source content disabled: 857 bytes, zero embedded source bytes; the inline reference still gates high. Both external builds produced identical 502-byte bundles; shipping the map exposed 90 source bytes and keeping it outside the distribution left no map finding. All four returned 42 on input 21. This measures disclosure of original source text, not secrecy of the compiled logic.

### Android APK adapter (Experimental, MEASURED on synthetic fixture)

`integrations/android/scan-apk.mjs` + `scan-dex.mjs` (Node stdlib bounded ZIP + binary AXML manifest
+ DEX metadata parser; 20 APK + 16 DEX + 8 fixture tests) on `fixtures/android-demo` (5,830-byte
synthetic APK, 14 entries, 2 DEX files, CRC-32 valid, deterministic rebuild): 19 findings (high 7,
medium 7, low 1, info 4) covering debuggable/cleartext/backup manifest flags, ProGuard mapping,
shipped Java/JS source and source map, dev configs/docs, redacted secret marker, native `.so` debug
markers, DEX debug/source/path metadata and Kotlin metadata marker advisory (`NREA-DEX-005`, fixed
labels only) (2/2 DEX files parsed, `multi_dex=true`, 3 methods with debug info, 2 classes with
source_file, embedded synthetic path redacted `<abs>/.../PricingEngine.kt`, 0 parse errors). Core
`nrea scan` treats the APK as opaque (1 low missing-manifest finding). Raw
`benchmarks/raw/android-demo/`, docs `docs/android-auditing.md`. This synthetic run did not test
Gradle/aapt2 output; no bytecode decompilation, Kotlin payload decoding, signing-block or
resource-table analysis; no
rewriting.

### Android compiler replay (development, MEASURED)

`python scripts/android-manifest-check.py` with AAPT2 2.20-15009934 and Node 24.22.3: all four checks passed. Binary XML and protobuf XML each produced the same four expected rule IDs with explicit flags enabled (exit 1), none disabled (exit 0). [Raw manifest sizes, hashes and outcomes](../benchmarks/raw/android-demo/aapt2.json). Stub framework and synthetic bundle layout, not installable apps. Runtime compatibility NOT MEASURED.

### Python release auditing (Experimental, MEASURED on synthetic fixture)

`integrations/python/scan-python.mjs` (Node stdlib; 13 adapter tests) on `fixtures/python-demo`
(Python 3.12.10, 10/10 self-test, deterministic build): 18 findings (high 6, medium 5, low 2, info 5)
covering shipped `.py` source, `__pycache__`/`.pyc`, dev config/docs/tests and redacted secret
marker; bounded `.pyc` inspection (magic `0x0dcb`, checked-hash) detects embedded synthetic source
path (redacted, medium) while unsupported/corrupt pyc fail closed (high); core `nrea scan` 9 findings
on release tree. Raw `benchmarks/raw/python-demo/`, docs `docs/python-auditing.md`. Honest: no
bytecode disassembly/decompilation; `.pyc` remains recoverable; no rewriting.

### Wheel replay (development)

MEASURED: [recipe](python-auditing.md#wheel-record-verification) and [JSON](../benchmarks/raw/python-demo/wheel-replay.json). Two clean builds of the same first-party module yielded identical 1,785-byte wheels, each with 4 verified RECORD payloads and 2 passing pricing checks. A third build with a changed source label was internally consistent but failed the original archive pin. This is one Linux packaging configuration, not evidence of publisher identity or ecosystem-wide reproducibility.

### Unreal Engine adapter (Experimental, MEASURED on synthetic fixture)

`integrations/unreal/scan-unreal.mjs` + `scan-iostore.mjs` (Node stdlib, 19 adapter tests + 7
fixture tests) on `fixtures/unreal-demo` (real synthetic Unreal pak v8 + modeled `.utoc`/`.ucas`
fixture): directory + pak + IoStore scan 20 findings (high 9, medium 6, info 5; 11 loose files + 1
archive + 1 container), including `NREA-IOSTORE-001` (unencrypted container, medium); single `.utoc`
1 finding (medium, exit 0 at `--fail-on high`); single `.pak` 7 findings (high 3, medium 2, info 2);
core `nrea scan` on fixture tree 5 findings (high 2, medium 2, low 1). Pak layouts 8A/8B/9/10/11
supported; IoStore versions 1–11 bounded metadata; frozen v9, legacy, encrypted/corrupt/truncated,
AES-CTR and version 12 fail closed; compressed/encrypted entries reported uninspected. Raw
`benchmarks/raw/unreal-demo/`, docs `docs/unreal-auditing.md`. Honest: not tested against real
Unreal editor/runtime output; no decryption/signing verification or rewriting.

### Java source vs `javap` bytecode functional reconstruction (MEASURED, Nexus Auto)

`scripts/java-reconstruct-prep.py` builds sanitized analysis artifacts from `fixtures/java-demo`
(`javap -p -c -l` over 3 classes → `javap.txt` 30,533 bytes/893 lines, SHA-256
`2b8a65a8...631b`; source baseline 3 `.java` files) and a 3-task/14-case `function_io` suite
(expected values verified against real `app.jar`, fixture self-test 17/17). Nexus Auto
(`auto` observed `deepseek-v4p1-flash-1214-ultrafast`, 16k tokens, 3 runs each): source 2/3 tasks
(10/14 cases) every run ($0.08154567); javap 2/3 tasks (10/14 cases) every run ($0.08905522);
F1/F2 passed 6/6 attempts and 30/30 cases each; F3 (`licenseFingerprint`) was budget-exhausted
(`finish_reason=length`) in all 6 attempts including the plain source baseline, so it is not a
protection signal. Total cost $0.17060089. Raw `benchmarks/raw/java-reconstruction/`, docs
`docs/java-reconstruction.md`. Honest: `javap` is not a full decompiler; no Java obfuscator/R8
tested; single model route; small synthetic fixture.

### Higher-budget Java reconstruction sweep (MEASURED, Nexus Auto)

Follow-up at `--max-tokens 32768` on the Java source and `javap` artifacts (3 runs each, 6 new
runs): **18/18 tasks and 84/84 cases passed** with `failure_class=none`; F3 `licenseFingerprint`
passed 6/6 runs (24/24 cases, exact hex) using 17,898–27,682 output/reasoning tokens, proving the
16,384-token F3 failures were budget-limited, not semantic. Source 9/9 tasks (42/42 cases, CI
[0.6637, 1.0000] tasks, $0.10716232); javap 9/9 tasks (42/42 cases, same CI, $0.12908752); total
cost **$0.23624984** (under $0.60 cap; 65,536 not run). 2 javap F1 calls observed model `glm-5p3`,
the other 16 `deepseek-v4p1-flash-1214-ultrafast`. Raw
`benchmarks/raw/higher-budget-sweep/`, docs `docs/higher-budget-sweep.md`. Honest: budget changes
the result; `javap` is not a full decompiler; single/few model routes; small synthetic fixture.

### Functional outcome replay (development, MEASURED)

At input revision `f197da8`, `python scripts/summarize-ai-runs.py --input benchmarks/raw --fail-on-skipped --markdown summary.md` read 86 runs, 355 task attempts, 0 skips. Of 223 explicit functional attempts, 173 were scorable: 156 complete, 8 partial, 9 incorrect. The other 50 were inconclusive: 41 budget stops, 6 provider errors, 2 timeouts and 1 parse error. [Definitions](statistical-methods.md#functional-outcomes). This is an inventory across heterogeneous inputs including offline controls and repeated tasks, not an independent trial series, model ranking or protection rate.

### Statistical AI Shield reporting (MEASURED)

`scripts/summarize-ai-runs.py` (stdlib-only; development: 18 tests + 27 harness tests) reports task/case
denominators, failure classes, costs and exact Clopper-Pearson confidence intervals. Verified
examples: `0/12` two-sided 95% CI `[0.000000, 0.264648]`, one-sided 95% upper `0.220922`; `12/12`
one-sided lower `0.779078`; `0/298` upper `0.010002`; `0/299` upper `0.009969`; required
independent trials at 95% for 10%/5%/1% targets = 29/59/299. Read-only runs on existing raw dirs:
js-protect-demo 33/36 tasks (132/144 cases, cost $0.28704809); js-protect-demo-large 27/48 tasks
(112/192 cases, cost $0.67963923; strong2 0/12 one-sided upper 0.220922); llm-budget-research 14/28
tasks (60/112 cases, cost $0.82763174); multi-model-research 22/42 tasks (92/168 cases, cost
$0.48150577). Details `docs/statistical-methods.md`.

### Offline / tool-assisted evaluation demo (MEASURED, synthetic)

`scripts/evaluate-offline.py` + `scripts/summarize-ai-runs.py` were exercised end to end with the
checked-in synthetic manifest `benchmarks/tasks/offline-eval-demo-answers.json` against
`benchmarks/tasks/js-protect-demo.json` (3 tasks / 12 cases): `F1` correct, `F2` one deliberately
wrong case (`d4`), `F3` omitted. Result: **1/3 tasks, 7/12 cases**, failure classes `none=1`
(`F1` 4/4), `wrong_answer=1` (`F2` 3/4), `parse_error=1` (`F3` missing_answer 0/4); `provider:
offline`, cost `$0.0`, `measurement: MEASURED`. Raw and summary evidence:
`benchmarks/raw/offline-eval-demo/offline-demo.json`, `summary.json`, `summary.md`,
`validation.json`. Two runs matched after removing volatile timestamp/wall-clock fields; path
hygiene scan found 0 absolute/personal paths; `scripts/test_offline_eval.py` 11/11 passed. **Honest
limit:** precomputed synthetic answers only, not real LLM/provider calls, not decompiler output,
and not proof of real-world protection. Details: `docs/tool-assisted-evaluation.md`.

### Server-side isolation reference demo (MEASURED)

`fixtures/server-isolation-demo/` (Node stdlib server + thin client) passes 28/28 tests including
signed Ed25519 license tokens with `jti`/revocation, clock-skew/expiry handling, server-computed
feature entitlements and per-license quota, quote/entitlement endpoints, 400/401/403/404/405/413/
415/429 handling, rate limiting, and static check that client source contains no pricing/entitlement
logic. NREA scan: thin client 0 architecture findings; insecure embedded-logic example 1
architecture finding. Details: `docs/server-isolation.md`.

### Offline verdict coverage (development, MEASURED)

[Exact-byte regression](tool-assisted-evaluation.md#exact-byte-regression): both missed markers are now detected, the invalid-byte gap no longer produces a false match, and an empty release no longer scores. The synthetic function-only replay above remains 1/3 tasks and 7/12 cases. No historical raw results were replaced.

## Not measured (honest gaps)

- **Human software-understanding success** — runnable harness (`scripts/human-benchmark.py`), tests
  (11), protocol (`docs/human-benchmark.md`) and task pack (`benchmarks/tasks/human-tasks.md`) are
  ready; no participant sessions recorded yet (**NOT MEASURED**; no fabricated results).
- **macOS runtime** - macOS arm64 source builds pass full `cargo test --workspace` and CLI smoke in CI; x86_64 cross-build architecture is asserted; the published macOS x86_64 binary has not been executed on an Intel Mac (`docs/macos-verification.md`).
- **Unity GUI window** — compiled in the Editor assembly but not clicked interactively in batchmode;
  other Unity versions (including declared minimum 2022.3) not independently verified.
- **External tools other than gitleaks** — syft/osv-scanner/trivy/cosign are not installed on the
  build machine and are reported UNKNOWN/SKIPPED; gitleaks adapter is live-tested (8.30.1).

## Interpretation limits

These results cover five synthetic fixture variants and the `standard` policy. They show that NREA
removes accidental non-runtime exposure, detects tampering, verifies provenance, and does not break
the tested apps (including two real Unity players). They do not prove arbitrary software is protected
against a determined analyst.
