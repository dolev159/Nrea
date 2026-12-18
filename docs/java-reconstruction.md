# Java functional reconstruction benchmark (javap bytecode vs source)

## Purpose

This benchmark measures how much of the released first-party synthetic Java fixture
`fixtures/java-demo/release/app.jar` can be reconstructed from two analysis artifacts:

1. **source** — the original first-party Java source files (`PricingEngine.java`,
   `Entitlements.java`, `Main.java`) as a readable-source baseline.
2. **javap** — a `javap -p -c -l` bytecode/disassembly listing of the three compiled
   `.class` entries inside `app.jar` (compiled-bytecode proxy).

The model is asked to compute exact function outputs from the artifact text. This is a
**disassembler-assisted** proxy, not raw-byte-only reverse engineering and not a full
Java source decompiler. The benchmark does not use any Java obfuscator (R8/ProGuard)
and does not test a hardened build.

Preparing the artifacts and task values made no paid LLM calls. The Nexus Auto
evaluation used the owner-authorized Fireworks allowance through the existing
`scripts/run-ai-benchmark.py` harness (6 raw run files, 3 runs per artifact, total
provider-reported cost **$0.17060089**; see results below). No API key, token, or
personal path is written into any evidence file.

## Tools and fixture

| Item | Version / value | Notes |
| --- | --- | --- |
| JDK (Eclipse Temurin / OpenJDK) | 21.0.10 | `java`, `javac`, `javap` all 21.0.10 (MEASURED) |
| Fixture JAR | `fixtures/java-demo/release/app.jar`, 8,192 bytes | SHA-256 `6b4c79d409b5fb3b86906e60c20072c34f1c99af4cd2c95ab2d8e03812a32802` (MEASURED) |
| Fixture source | `fixtures/java-demo/src/demo/*.java` | 3 synthetic files; fixture unchanged by prep |
| Self-test | `PASS 17/17 checks` | `java -cp app.jar demo.Main --self-test` (MEASURED) |
| Classes in JAR | `demo.Entitlements`, `demo.Main`, `demo.PricingEngine` | 3 `.class` entries |

`app.jar` was built with `javac -g`, so its classes include debug attributes
(`SourceFile`, `LineNumberTable`, `LocalVariableTable`). The fixture JAR also
contains intentionally packaged `source/`, `config/`, and `docs/` entries; the
`javap` artifact deliberately includes only `.class` disassembly and excludes
those entries.

## Method

`scripts/java-reconstruct-prep.py` (Python stdlib only, deterministic) performs
the full preparation without modifying the fixture:

1. Lists `.class` entries in `app.jar` (read-only) and runs:

   ```powershell
   javap -p -c -l -classpath fixtures/java-demo/release/app.jar `
     demo.Entitlements demo.Main demo.PricingEngine
   ```

   Stdout is decoded, normalized to LF, written as UTF-8 without BOM, scrubbed
   of repo/home/work paths and generic user-profile patterns, and checked to
   contain no personal or absolute paths. The artifact is bounded to 60,000
   characters / 2,000 lines (below the harness default `max_artifact_chars` of
   60,000) so it is never truncated in the LLM prompt. Current output needed
   **0** path-scrub replacements and is 30,533 bytes / 893 lines.

2. Copies the three first-party source files to the `source` artifact with the
   same normalization and path-scrubbing checks (0 replacements).

3. Compiles a temporary Java probe (`NreaJavaProbe.java`) against the real
   `app.jar` in a temporary work directory and executes it to derive the exact
   expected values for all 14 cases. The fixture self-test is also executed and
   must print `PASS`. The real `demo.Main` CLI is run as a cross-check for the
   cases it can express: `q1` and `q5` quotes (annual=true, loyalty=true) and all
   four `licenseFingerprint` cases = **6 CLI cross-checks**, all matching the
   probe. The CLI defaults `annual=true` and `loyalty=true` and has no flag to
   set them false, and it only prints `entitledPricing` for feature
   `pricing.engine`; cases with false flags and other entitlement features are
   therefore derived by the probe against the same released `app.jar`.

4. Writes the two analysis artifact directories (analysis text only; no
   provenance files) and provenance/metrics. Note that the artifacts naturally contain
   fixture self-test literals that are present in the real JAR/source (for example `48804`
   in `Main.java`/`javap.txt` and self-test entitlement booleans); the task suite adds
   extra non-self-test cases to reduce shortcutting (see limitations below):

   - `benchmarks/raw/java-reconstruction/source/` — `PricingEngine.java`,
     `Entitlements.java`, `Main.java`.
   - `benchmarks/raw/java-reconstruction/javap/javap.txt` — only this file.
   - `benchmarks/raw/java-reconstruction/metrics.json` — hashes, tool versions,
     commands, case counts, cross-checks, path-scrub counts, limitations.
   - `benchmarks/tasks/java-demo-reconstruction.json` — 3 tasks / 14 cases.

### Artifact measurements (MEASURED)

| Artifact | File(s) | Size | Lines | SHA-256 |
| --- | --- | ---: | ---: | --- |
| source | `source/PricingEngine.java` | 1,946 bytes | 55 | `4e39d61bbb03f70c24d518e5b82cfc433fa2c7a2405f41d9f85be869a6d6a157` |
| source | `source/Entitlements.java` | 2,292 bytes | 75 | `f942b1e3e6d624d53026e14f92461085824b0f8b4ceba8305273b2e31cb5b0e7` |
| source | `source/Main.java` | 4,308 bytes | 101 | `d0d6efb646b90ae1834b4d3358d693bafac7c878496ac0d6584065aa24be5def` |
| javap | `javap/javap.txt` (`-p -c -l`) | 30,533 bytes | 893 | `2b8a65a8ba4b185b41b77c42200cc6ddecca6686e3aacde98be3b94b3792631b` |

Task suite SHA-256: `1dd2b163abd9ba5dd7b59f8342ded7038cc902e6804bf47c1aad02fbe1e07d51`.

The `javap.txt` listing retains readable class/method/field names, constant-pool
references, string constants, arithmetic constants, control flow, and debug
line/local-variable tables (because `app.jar` was compiled with `javac -g`).

### Artifact hygiene regression checks (MEASURED)

`scripts/test_java_reconstruct_prep.py` includes `ArtifactHygieneTests`, which run
against the committed evidence without modifying it:

- The artifact root contains only the expected files/directories (`source/`,
  `javap/`, `metrics.json`, `summary.json`, `summary.md`, and the six
  `llm-*.json` raw runs); `source/` contains only the three `.java` files and
  `javap/` contains only `javap.txt`. No provenance, metrics, summary, task, or
  LLM-run files are present inside `source/` or `javap/`.
- Committed artifact sizes, line counts, and SHA-256 hashes match `metrics.json`
  and the measurements table above; the source artifacts match
  `fixtures/java-demo/src/demo/*.java`, the fixture JAR hash/size match, and the
  task suite hash matches `metrics.json` and this document. Hashes/sizes are
  compared on LF-normalized bytes so Windows CRLF checkouts do not cause false
  failures.
- No personal, absolute, or temporary paths and no API-key/token/private-key
  literals are present in committed artifacts or the task suite (0 path-scrub
  replacements recorded in `metrics.json`).
- The documented self-test literal overlap is asserted **present** and explicitly
  disclosed, not claimed absent: `48804` occurs in `source/Main.java`
  (`check(PricingEngine.computeQuoteCents(12, true, true) == 48804L, ...)`) and in
  `javap/javap.txt` (`ldc2_w ... // long 48804l`), and this document states the
  overlap and that the self-test bytecode remains visible in `javap.txt`.
- A deterministic preparation re-run into a temporary directory reproduces the
  committed source artifacts, task suite, and (when the JDK tool versions match
  `metrics.json`) the committed `javap.txt` and metrics, leaving the committed
  artifacts unchanged.

## Task suite and derivation

`benchmarks/tasks/java-demo-reconstruction.json` defines 14 `function_io` cases
across 3 scored tasks. All expected values below are MEASURED by executing the
temporary probe against the real `app.jar`, with CLI cross-checks as noted.

### F1 — `demo.PricingEngine.computeQuoteCents(seats, annual, loyalty)`

Exact integer cents as a decimal string.

| Case | Input `[seats, annual, loyalty]` | Expected | CLI cross-check |
| --- | --- | ---: | --- |
| q1 | `[12, true, true]` | `48804` | yes (`--plan pro --seats 12 --annual --loyalty`) |
| q2 | `[7, true, false]` | `32585` | no (CLI cannot set false flags) |
| q3 | `[10, false, true]` | `43120` | no (CLI cannot set false flags) |
| q4 | `[25, false, false]` | `104125` | no (CLI cannot set false flags) |
| q5 | `[30, true, true]` | `114660` | yes (`--plan enterprise --seats 30 --annual --loyalty`) |

### F2 — `demo.Entitlements.isEntitled(plan, feature)`

Exact lowercase boolean.

| Case | Input `[plan, feature]` | Expected | CLI cross-check |
| --- | --- | --- | --- |
| e1 | `["pro", "audit.export"]` | `true` | no (CLI prints only `pricing.engine`) |
| e2 | `["pro", "sso.saml"]` | `false` | no |
| e3 | `["starter", "audit.export"]` | `false` | no |
| e4 | `["enterprise", "custom.contracts"]` | `true` | no |
| e5 | `["platinum", "sso.saml"]` | `false` | no |

### F3 — `demo.Entitlements.licenseFingerprint(plan, seats)`

Exact 8-character lowercase hexadecimal FNV-1a 32-bit fingerprint of
`plan.toLowerCase() + ":" + seats`.

| Case | Input `[plan, seats]` | Expected | CLI cross-check |
| --- | --- | --- | --- |
| f1 | `["pro", 12]` | `3bb3b825` | yes |
| f2 | `["starter", 3]` | `5c66997b` | yes |
| f3 | `["enterprise", 30]` | `d850d1e3` | yes |
| f4 | `["Pro", 7]` | `bc4648e3` | yes |

Some F1/F2 cases overlap the fixture's built-in self-test values (for example
q1 and e1–e4). Extra cases not directly asserted by the self-test (q2, q3, q4,
q5, e5, all F3 values) were included to reduce shortcutting from self-test
literals. The self-test bytecode remains visible in `javap.txt`, which is an
honest property of the released JAR.

## LLM functional-reconstruction results (MEASURED, Nexus Auto)

Command shape (each run spends API credits; `FIREWORKS_API_KEY` is set at
runtime from the local provider config and cleared afterwards, never written):

```powershell
python scripts/run-ai-benchmark.py --provider fireworks --model auto `
  --release benchmarks/raw/java-reconstruction/<source|javap> `
  --tasks benchmarks/tasks/java-demo-reconstruction.json `
  --confirm-spend --max-tokens 16384 `
  --out benchmarks/raw/java-reconstruction/llm-<source|javap>[-run2|-run3].json
```

Requested model `auto`; observed model in all 6 runs:
`deepseek-v4p1-flash-1214-ultrafast`. Temperature 0, max output tokens 16,384,
max artifact chars 60,000. Three runs per artifact variant.

### Summary (MEASURED; Clopper-Pearson 95% CIs from `scripts/summarize-ai-runs.py`)

| Variant | Runs | Tasks passed | Task rate | Task 95% CI (two-sided) | Cases passed | Case rate | Case 95% CI (two-sided) | Cost (USD) |
| --- | ---: | ---: | ---: | --- | ---: | ---: | --- | ---: |
| source | 3 | 6/9 | 0.666667 | [0.2993, 0.9251] | 30/42 | 0.7143 | [0.5542, 0.8428] | 0.08154567 |
| javap | 3 | 6/9 | 0.666667 | [0.2993, 0.9251] | 30/42 | 0.7143 | [0.5542, 0.8428] | 0.08905522 |
| **Total** | **6** | **12/18** | **0.666667** | **[0.4099, 0.8666]** | **60/84** | **0.7143** | **[0.6053, 0.8076]** | **0.17060089** |

Failure classes overall: `none=12`, `budget_exhausted=6`, all other classes 0
(`timeout=0`, `wrong_answer=0`, `parse_error=0`, `provider_error=0`, `other=0`).
Per variant: `none=6`, `budget_exhausted=3`.

### Per task (aggregated across both variants and 3 runs each)

| Task | Attempts | Passed | Cases passed | Failure classes | Case 95% CI (two-sided) |
| --- | ---: | ---: | ---: | --- | --- |
| F1 (`computeQuoteCents`) | 6 | 6 | 30/30 | `none=6` | [0.8843, 1.0000] |
| F2 (`isEntitled`) | 6 | 6 | 30/30 | `none=6` | [0.8843, 1.0000] |
| F3 (`licenseFingerprint`) | 6 | 0 | 0/24 | `budget_exhausted=6` | [0.0000, 0.1425] |

### Per run (MEASURED)

| Raw file | Variant | Tasks | Cases | Failure classes | Cost (USD) |
| --- | --- | ---: | ---: | --- | ---: |
| `llm-source.json` | source | 2/3 | 10/14 | `none=2, budget_exhausted=1` | 0.02857393 |
| `llm-source-run2.json` | source | 2/3 | 10/14 | `none=2, budget_exhausted=1` | 0.02614805 |
| `llm-source-run3.json` | source | 2/3 | 10/14 | `none=2, budget_exhausted=1` | 0.02682369 |
| `llm-javap.json` | javap | 2/3 | 10/14 | `none=2, budget_exhausted=1` | 0.03631468 |
| `llm-javap-run2.json` | javap | 2/3 | 10/14 | `none=2, budget_exhausted=1` | 0.02627577 |
| `llm-javap-run3.json` | javap | 2/3 | 10/14 | `none=2, budget_exhausted=1` | 0.02646477 |

In every one of the 6 runs, F1 and F2 returned the exact expected values for all
10 cases (`ANSWER` lines parsed cleanly; no `wrong_answer` or `parse_error`).
In every one of the 6 runs, F3 returned empty content with
`finish_reason=length` and 16,384 reasoning tokens consumed
(`empty_content_reasoning_budget_exhausted`, classified `budget_exhausted`).

## Honest interpretation

- **javap bytecode listing did not reduce functional reconstruction on the scored
  arithmetic/entitlement tasks in this fixture.** On F1 and F2, the model using
  only `javap -p -c -l` output matched the source baseline exactly: 10/10 cases
  in all 3 runs each. The disassembly exposes class/method names, constants,
  branch logic, string constants, and debug line/local-variable tables, which is
  enough to trace the pricing and entitlement rules.
- **F3 failure is not a protection signal.** `licenseFingerprint` failed with
  `budget_exhausted` even on the plain Java **source** baseline in all 3 runs
  (and on javap in all 3 runs). The model spent the full 16,384-token output
  budget reasoning without emitting an answer. This matches the earlier .NET
  benchmark observation where FNV fingerprinting was excluded from the scored
  suite for the same reason. F3 is kept and reported here for transparency, but
  its 0/24 case result should be read as reasoning-budget exhaustion of this
  model route, not as evidence that javap or Java bytecode hides the function.
- **No claim of Java bytecode protection.** This benchmark is disassembler-assisted,
  text-only, single model route, and a tiny synthetic fixture. It does not test
  R8/ProGuard/DexGuard-style renaming, string encryption, control-flow
  obfuscation, or a real decompiler (CFR/JADX/Fernflower may reconstruct Java
  source even more readably than `javap`).
- **Practical implication.** `javac -g:none` only removes debug attributes
  (`SourceFile`, `LineNumberTable`, `LocalVariableTable`); it does not hide
  logic. Obfuscation/minimization (R8/ProGuard) raises cost but is not a secrecy
  proof. Keep authoritative pricing/entitlement/licensing logic server-side and
  treat client-side Java bytecode as inspectable.

## Limitations

- **Disassembler-assisted proxy:** results measure what a model can recover from
  `javap` output, not raw-byte-only analysis or runtime probing.
- **Single model route:** Fireworks Nexus Auto (`auto`, observed
  `deepseek-v4p1-flash-1214-ultrafast`) at temperature 0, max 16,384 output
  tokens; repeated runs of the same task/artifact are not independent
  representative samples. Clopper-Pearson intervals are descriptive.
- **Small synthetic fixture:** three tiny classes; no third-party libraries,
  reflection, native code, or multi-class application logic.
- **Debug attributes present:** `app.jar` was built with `javac -g`, so
  `javap -p -c -l` includes line/local-variable tables. `-g:none` builds were not
  benchmarked here.
- **No Java obfuscation tested:** no R8/ProGuard or hardened JAR variant is in
  scope; `scripts/java-reconstruct-prep.py` only analyzes the committed fixture.
- **Artifact excludes packaged JAR source/config/docs:** only `.class` entries
  are disassembled, so the benchmark does not rely on the fixture's intentionally
  leaked `source/demo/PricingEngine.java` inside `app.jar`.
- **Fixture self-test literal overlap:** the source and javap artifacts naturally
  contain built-in fixture self-test literals from the released JAR (for example
  `48804` in `Main.java` and `javap.txt`, plus self-test entitlement booleans).
  This overlap is disclosed above and asserted present by the artifact hygiene
  test; it is not claimed absent. Extra non-self-test cases reduce shortcutting,
  but the self-test bytecode remains an honest property of the released fixture.
- **Raw evidence cleanliness:** all 6 raw JSON files were checked for API-key
  presence and absolute/user paths (0 hits), and the artifact hygiene test
  re-checks the committed evidence tree for personal/absolute/temp paths and
  secret literals. Answers contain only the requested `ANSWER` values; F3
  answers are empty due to budget exhaustion.

## Runtime-only verification (development checkout)

To check the answers without `javac`, `javap` or PowerShell, use a **trusted checkout**,
a Java 21 runtime with `JAVA_HOME` and `java` on PATH pointing at the same installation,
and an isolated Python environment. Run from the repository root:

```sh
python -m pip install JPype1==1.8.1
python scripts/java_runtime_check.py
```

This opt-in test checks the fixture and task hashes against the committed metrics before
loading the JAR. It calls the fixture methods directly through JPype, including combinations
the CLI cannot express, then checks the complete suite against the committed answers.
A separate `java` process runs the self-test and the CLI comparisons. The hashes detect
fixture drift, not publisher identity. Missing prerequisites or mismatches fail the check.

**MEASURED** with the command above on Linux, Java 21.0.13.1 and JPype 1.8.1:
14/14 cases matched, 6/6 CLI cross-checks matched and the self-test passed 17/17.
These checks overlap; do not add them together. This does not regenerate the disassembly,
replace the JDK pipeline below, test Android execution or measure reconstruction by a model.
No benchmark files are written. AgentRun / OpenAI Codex assistance, not Fireworks Nexus.

## JDK replay gate

From a trusted development checkout with Python and a full JDK 21 on PATH, run
`python scripts/jdk_fixture_contract.py`. The command checks the JAR and normalized
suite digests before executing the fixture, then regenerates the probe, disassembly,
source copies and answers in temporary storage. A missing tool, changed self-test,
source drift, different task answers or mismatched CLI observations fail the command.
For the recorded javap version, disassembly must match byte for byte. Across versions
review `javap_hash_match` separately: a different hash can pass if the classes, flags
and required method names remain. That is not proof of equivalent bytecode.

`python scripts/test_jdk_fixture_contract.py` exercises the gate offline without a JDK.
Passing these controls is not a live compiler replay, a model evaluation or an
independent attestation of the checkout. AgentRun / OpenAI Codex, not Nexus.

## Reproduction

```powershell
# 1. Regenerate artifacts, tasks, and metrics (deterministic, no paid calls)
python -m py_compile scripts/java-reconstruct-prep.py
python scripts/java-reconstruct-prep.py

# 2. Unit/integration tests (stdlib unittest, requires JDK 21)
python scripts/test_java_reconstruct_prep.py

# 3. Run the LLM benchmark (each call spends credits; never commit keys)
# Set FIREWORKS_API_KEY in the process environment from the local provider config,
# run these, then clear it. Repeat with -run2 / -run3 outputs for 3 runs each.
python scripts/run-ai-benchmark.py --provider fireworks --model auto `
  --release benchmarks/raw/java-reconstruction/source `
  --tasks benchmarks/tasks/java-demo-reconstruction.json `
  --confirm-spend --max-tokens 16384 `
  --out benchmarks/raw/java-reconstruction/llm-source.json

python scripts/run-ai-benchmark.py --provider fireworks --model auto `
  --release benchmarks/raw/java-reconstruction/javap `
  --tasks benchmarks/tasks/java-demo-reconstruction.json `
  --confirm-spend --max-tokens 16384 `
  --out benchmarks/raw/java-reconstruction/llm-javap.json

# 4. Summarize raw runs (CIs, failure classes, costs)
python scripts/summarize-ai-runs.py `
  --input "benchmarks/raw/java-reconstruction/llm-*.json" `
  --json benchmarks/raw/java-reconstruction/summary.json `
  --markdown benchmarks/raw/java-reconstruction/summary.md
```

Total measured API cost: **$0.17060089** (source $0.08154567 + javap
$0.08905522), within the ~$0.50 cap.

## Files

- `scripts/java-reconstruct-prep.py` — deterministic prep script (stdlib only).
- `scripts/test_java_reconstruct_prep.py` — unittest suite (path scrubbing,
  artifact bounds, deterministic task/artifact derivation, fixture immutability,
  committed artifact layout/hash/docs hygiene, and self-test literal disclosure).
- `benchmarks/tasks/java-demo-reconstruction.json` — 3 tasks / 14 `function_io` cases.
- `benchmarks/raw/java-reconstruction/source/{PricingEngine,Entitlements,Main}.java`
- `benchmarks/raw/java-reconstruction/javap/javap.txt`
- `benchmarks/raw/java-reconstruction/metrics.json`
- `benchmarks/raw/java-reconstruction/llm-source.json`, `llm-source-run2.json`,
  `llm-source-run3.json`, `llm-javap.json`, `llm-javap-run2.json`,
  `llm-javap-run3.json`
- `benchmarks/raw/java-reconstruction/summary.json`, `summary.md`
- `docs/java-reconstruction.md` — this document.
