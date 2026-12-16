# Higher-budget AI Shield sweep: Java `javap` vs source at 32768 tokens

Date: 2026-12-16 (UTC). Branch: `feat/protection-cycle10`. Research experiment only; no
commit/push was performed by the experiment. All paid results below are **MEASURED** from
provider-reported usage; no numbers are modeled or estimated except the script's
conservative budget-guard estimate (clearly labelled). Raw evidence is under
`benchmarks/raw/higher-budget-sweep/`.

## 1. Research question

In the prior Java functional-reconstruction benchmark
(`benchmarks/raw/java-reconstruction/`, documented in `docs/java-reconstruction.md`),
Nexus Auto at `--max-tokens 16384` reconstructed F1 (`computeQuoteCents`) and F2
(`isEntitled`) exactly in all 6 runs (3 source, 3 javap), but F3 (`licenseFingerprint`)
failed with `failure_class=budget_exhausted` in all 6 runs: empty content,
`finish_reason=length`, and 16,384 reasoning tokens consumed. That left F3 confounded:
was the failure a reasoning-budget limit of the model route, or semantic resistance
of the artifact (source or `javap`)?

This sweep re-runs the same task suite and existing artifact directories at
`--max-tokens 32768` (3 independent runs per artifact) to separate reasoning-budget
exhaustion from semantic failure. The secondary comparison is source vs `javap` at the
higher budget.

## 2. Methodology

- **Fixture / artifacts**: the existing first-party synthetic Java release fixture
  (`fixtures/java-demo`, `app.jar`), using the existing artifact directories without
  modification:
  - `benchmarks/raw/java-reconstruction/source/` — original Java source baseline;
  - `benchmarks/raw/java-reconstruction/javap/javap.txt` — `javap -p -c -l` bytecode
    listing (compiled-bytecode proxy; disassembler, not a Java source decompiler).
- **Task suite**: `benchmarks/tasks/java-demo-reconstruction.json` (3 `function_io` tasks,
  14 cases: F1 `computeQuoteCents` 5 cases, F2 `isEntitled` 5 cases, F3
  `licenseFingerprint` 4 cases). Tasks and expected answers were not modified.
  `tasks_file_sha256` in every new raw file is
  `1dd2b163abd9ba5dd7b59f8342ded7038cc902e6804bf47c1aad02fbe1e07d51` (MEASURED), identical
  to the prior 16384 raw files.
- **Harness**: `scripts/run-ai-benchmark.py` (not modified), provider `fireworks`, model
  `auto`, temperature 0 (set by the harness).
- **Budget**: `--max-tokens 32768`, `--max-artifact-chars 60000` (same artifact-character
  limit as the prior 16384 runs; both artifacts are below it and are not truncated).
- **Runs at 32768**: 3 independent `source` runs and 3 independent `javap` runs (6 runs,
  18 task calls total), executed sequentially by `scripts/higher-budget-sweep.ps1`.
  Runs are resume-friendly: existing raw files are reused and their reported cost counts
  toward the cap.
- **Model routing (MEASURED)**: requested model `auto`. 16 of 18 task calls were answered
  by observed model `deepseek-v4p1-flash-1214-ultrafast`; 2 calls (javap F1 in run1 and
  run2) were answered by `glm-5p3`. All F3 calls (6/6) and all source calls (9/9) were
  answered by `deepseek-v4p1-flash-1214-ultrafast`. This routing difference is recorded
  as a limitation for the source-vs-javap comparison.
- **Cost control**: the script requires `-ConfirmSpend` and has a hard
  `-MaxTotalCostUsd 0.60` guard (default 0.60). Before each run it checks
  `spent + estimate <= cap + 0.005`; the estimate is the maximum observed cost for the
  same variant/budget if available, otherwise a conservative $0.085/run at 32768 tokens
  (the prior 16384 runs cost at most $0.03631468 per run). Actual reported cost was
  **$0.23624984** total (under the $0.60 cap; no runs were skipped by the guard).
- **65536 tokens not run**: the optional 65536 sweep was conditional on F3 remaining
  `budget_exhausted` at 32768. F3 passed 6/6 at 32768, so 65536 was not needed and no
  further spend was made.
- **Key handling and scrubbing**: the script reads the Fireworks key at runtime from the
  OpenCode config (`provider.nexus-fireworks.options.apiKey`) into
  `$env:FIREWORKS_API_KEY` and clears the environment variable in `finally`; the key is
  never printed or written to disk. Raw JSON files are scrubbed/asserted free of the key,
  local user paths, and absolute repo paths, then re-parsed as valid JSON. A separate
  read-only check over all files in `benchmarks/raw/higher-budget-sweep/` found 0 key or
  path hits (MEASURED).

### Line-ending / hash note (MEASURED)

The working-tree artifact files in this checkout use CRLF line endings, so the artifact
text hashes recorded in the new raw JSON differ from the prior 16384 files:

| Artifact | Prior 16384 `artifact_text_sha256` | New 32768 `artifact_text_sha256` |
| --- | --- | --- |
| source | `022ce328d73fb662b0c4e3a9b814fa3513e9eaa88447d557c14724c148f29fe9` | `0a3dcf17031787b2bf9053268ed3bea88e4add134822b0ba00fe6cd75749a26a` |
| javap | `086889971872987f0644bd2144d264b78845813967dbeb5427f2e574c48d1e27` | `8255a7465a63de60c4ca1e06918f3dcf9e30450b0a4cb58d040d6206c595dd87` |

The working-tree byte sizes are also larger by one byte per line (source files 2,367 /
4,409 / 2,001 bytes; `javap.txt` 31,426 bytes) than the LF sizes recorded in
`benchmarks/raw/java-reconstruction/metrics.json` (2,292 / 4,308 / 1,946; 30,533 bytes).
The content is the same, no artifact was edited, both remain under the 60,000-character
limit, and the task suite hash is unchanged. Compare pass rates and failure classes, not
artifact hashes, between the 16384 and 32768 evidence.

## 3. Commands

End-to-end command used from the repository root:

```powershell
powershell -ExecutionPolicy Bypass -File scripts/higher-budget-sweep.ps1 -ConfirmSpend -MaxTotalCostUsd 0.60
```

Default sweep parameters in the script: `-MaxTokens 32768`, `-Variants source,javap`,
`-RunsPerVariant 3`. Each paid call is the existing harness invocation (relative paths;
the script supplies the key via the environment):

```powershell
python scripts/run-ai-benchmark.py --provider fireworks --model auto `
  --release benchmarks/raw/java-reconstruction/<source|javap> `
  --tasks benchmarks/tasks/java-demo-reconstruction.json `
  --confirm-spend --max-tokens 32768 --max-artifact-chars 60000 `
  --out benchmarks/raw/higher-budget-sweep/java-<source|javap>-mt32768-run<n>.json
```

After the runs the script invokes the summarizer to write `summary.json` and
`summary.md` under the raw directory:

```powershell
python scripts/summarize-ai-runs.py --input benchmarks/raw/higher-budget-sweep `
  --json benchmarks/raw/higher-budget-sweep/summary.json `
  --markdown benchmarks/raw/higher-budget-sweep/summary.md
```

The summarizer derives variant labels `java-source` and `java-javap` from the raw
filenames.

## 4. Raw evidence (MEASURED)

All raw files are in `benchmarks/raw/higher-budget-sweep/`:

| Raw file | Variant | max_tokens | Tasks passed | Cases passed | Failure classes | Cost (USD) | Wall clock (s) | Observed models |
| --- | --- | ---: | ---: | ---: | --- | ---: | ---: | --- |
| `java-source-mt32768-run1.json` | source | 32768 | 3/3 | 14/14 | `none=3` | 0.04578942 | 24.15 | deepseek-v4p1-flash-1214-ultrafast |
| `java-source-mt32768-run2.json` | source | 32768 | 3/3 | 14/14 | `none=3` | 0.03300170 | 20.97 | deepseek-v4p1-flash-1214-ultrafast |
| `java-source-mt32768-run3.json` | source | 32768 | 3/3 | 14/14 | `none=3` | 0.02837120 | 18.81 | deepseek-v4p1-flash-1214-ultrafast |
| `java-javap-mt32768-run1.json` | javap | 32768 | 3/3 | 14/14 | `none=3` | 0.05639871 | 23.69 | deepseek-v4p1-flash-1214-ultrafast, glm-5p3 |
| `java-javap-mt32768-run2.json` | javap | 32768 | 3/3 | 14/14 | `none=3` | 0.03422264 | 22.77 | deepseek-v4p1-flash-1214-ultrafast, glm-5p3 |
| `java-javap-mt32768-run3.json` | javap | 32768 | 3/3 | 14/14 | `none=3` | 0.03846617 | 19.32 | deepseek-v4p1-flash-1214-ultrafast |

### Per run × task (MEASURED from raw JSON)

`cases` is cases correct / total recorded `function_io_cases`. `reason` is reasoning tokens
from `usage.reasoning_tokens`; `out` is completion tokens. All tasks had
`finish_reason=stop`, `parse_mode=answer_lines`, `failure_class=none`, and empty `error`.

| Raw file | Task | Cases | Failure class | In tokens | Out tokens | Reason tokens | Task cost (USD) | Observed model |
| --- | --- | ---: | --- | ---: | ---: | ---: | ---: | --- |
| `java-source-mt32768-run1.json` | F1 | 5/5 | none | 3,001 | 537 | 496 | 0.001909560 | deepseek-v4p1-flash-1214-ultrafast |
| `java-source-mt32768-run1.json` | F2 | 5/5 | none | 2,992 | 141 | 110 | 0.001312185 | deepseek-v4p1-flash-1214-ultrafast |
| `java-source-mt32768-run1.json` | F3 | 4/4 | none | 2,972 | 27,682 | 27,638 | 0.042567675 | deepseek-v4p1-flash-1214-ultrafast |
| `java-source-mt32768-run2.json` | F1 | 5/5 | none | 3,001 | 565 | 524 | 0.000917415 | deepseek-v4p1-flash-1214-ultrafast |
| `java-source-mt32768-run2.json` | F2 | 5/5 | none | 2,992 | 134 | 103 | 0.000271215 | deepseek-v4p1-flash-1214-ultrafast |
| `java-source-mt32768-run2.json` | F3 | 4/4 | none | 2,972 | 21,162 | 21,118 | 0.031813065 | deepseek-v4p1-flash-1214-ultrafast |
| `java-source-mt32768-run3.json` | F1 | 5/5 | none | 3,001 | 693 | 652 | 0.001109415 | deepseek-v4p1-flash-1214-ultrafast |
| `java-source-mt32768-run3.json` | F2 | 5/5 | none | 2,992 | 139 | 108 | 0.000278715 | deepseek-v4p1-flash-1214-ultrafast |
| `java-source-mt32768-run3.json` | F3 | 4/4 | none | 2,972 | 17,942 | 17,898 | 0.026983065 | deepseek-v4p1-flash-1214-ultrafast |
| `java-javap-mt32768-run1.json` | F1 | 5/5 | none | 9,841 | 497 | 447 | 0.015964200 | glm-5p3 |
| `java-javap-mt32768-run1.json` | F2 | 5/5 | none | 10,216 | 246 | 215 | 0.004122825 | deepseek-v4p1-flash-1214-ultrafast |
| `java-javap-mt32768-run1.json` | F3 | 4/4 | none | 10,196 | 21,673 | 21,629 | 0.036311685 | deepseek-v4p1-flash-1214-ultrafast |
| `java-javap-mt32768-run2.json` | F1 | 5/5 | none | 9,841 | 438 | 388 | 0.004487000 | glm-5p3 |
| `java-javap-mt32768-run2.json` | F2 | 5/5 | none | 10,216 | 174 | 143 | 0.000385395 | deepseek-v4p1-flash-1214-ultrafast |
| `java-javap-mt32768-run2.json` | F3 | 4/4 | none | 10,196 | 19,484 | 19,440 | 0.029350245 | deepseek-v4p1-flash-1214-ultrafast |
| `java-javap-mt32768-run3.json` | F1 | 5/5 | none | 10,225 | 1,090 | 1,049 | 0.005388525 | deepseek-v4p1-flash-1214-ultrafast |
| `java-javap-mt32768-run3.json` | F2 | 5/5 | none | 10,216 | 156 | 125 | 0.000358395 | deepseek-v4p1-flash-1214-ultrafast |
| `java-javap-mt32768-run3.json` | F3 | 4/4 | none | 10,196 | 21,730 | 21,686 | 0.032719245 | deepseek-v4p1-flash-1214-ultrafast |

### Per case (MEASURED)

Every case matched its expected value in every one of the 6 runs (answer values from
`function_io_cases`, parsed from strict `ANSWER` lines):

| Task | Case | Expected | Runs correct | Case answer observed |
| --- | --- | --- | ---: | --- |
| F1 | q1 | `48804` | 6/6 | `48804` |
| F1 | q2 | `32585` | 6/6 | `32585` |
| F1 | q3 | `43120` | 6/6 | `43120` |
| F1 | q4 | `104125` | 6/6 | `104125` |
| F1 | q5 | `114660` | 6/6 | `114660` |
| F2 | e1 | `true` | 6/6 | `true` |
| F2 | e2 | `false` | 6/6 | `false` |
| F2 | e3 | `false` | 6/6 | `false` |
| F2 | e4 | `true` | 6/6 | `true` |
| F2 | e5 | `false` | 6/6 | `false` |
| F3 | f1 | `3bb3b825` | 6/6 | `3bb3b825` |
| F3 | f2 | `5c66997b` | 6/6 | `5c66997b` |
| F3 | f3 | `d850d1e3` | 6/6 | `d850d1e3` |
| F3 | f4 | `bc4648e3` | 6/6 | `bc4648e3` |

### Statistical summary (MEASURED; Clopper-Pearson 95% CIs from `summary.json` / `summary.md`)

| Variant | Runs | Tasks passed | Task rate | Task 95% CI (two-sided) | Cases passed | Case rate | Case 95% CI (two-sided) | Cost (USD) |
| --- | ---: | ---: | ---: | --- | ---: | ---: | --- | ---: |
| java-source | 3 | 9/9 | 1.000000 | [0.6637, 1.0000] | 42/42 | 1.0000 | [0.9159, 1.0000] | 0.10716232 |
| java-javap | 3 | 9/9 | 1.000000 | [0.6637, 1.0000] | 42/42 | 1.0000 | [0.9159, 1.0000] | 0.12908752 |
| **Total** | **6** | **18/18** | **1.000000** | **[0.8147, 1.0000]** | **84/84** | **1.0000** | **[0.9570, 1.0000]** | **0.23624984** |

Failure classes overall: `none=18`; `budget_exhausted=0`, `timeout=0`, `wrong_answer=0`,
`parse_error=0`, `provider_error=0`, `other=0`. Per variant: `none=9` each.

Per task aggregated across both variants and 3 runs each:

| Task | Attempts | Passed | Cases passed | Failure classes | Task 95% CI (two-sided) | Case 95% CI (two-sided) |
| --- | ---: | ---: | ---: | --- | --- | --- |
| F1 (`computeQuoteCents`) | 6 | 6 | 30/30 | `none=6` | [0.5407, 1.0000] | [0.8843, 1.0000] |
| F2 (`isEntitled`) | 6 | 6 | 30/30 | `none=6` | [0.5407, 1.0000] | [0.8843, 1.0000] |
| F3 (`licenseFingerprint`) | 6 | 6 | 24/24 | `none=6` | [0.5407, 1.0000] | [0.8575, 1.0000] |

Total measured API cost: **$0.23624984** (source $0.10716232 + javap $0.12908752),
within the $0.60 cap; $0.36375016 of the cap remained unspent. No call timed out; no run
was skipped by the budget guard.

## 5. Honest interpretation

1. **The 16384-token F3 failure was budget-limited, not semantic.** On both artifacts,
   F3 changed from `budget_exhausted` (empty content, `finish_reason=length`, 16,384
   reasoning tokens) in 6/6 prior runs to exact 4/4 case passes in 6/6 new runs at
   32768 tokens, with `finish_reason=stop` and `failure_class=none`. F3 used
   17,898–27,682 output/reasoning tokens per run (MEASURED) — above the old 16,384 cap,
   below the new 32,768 cap — and returned the exact expected 8-character lowercase hex
   fingerprints (`3bb3b825`, `5c66997b`, `d850d1e3`, `bc4648e3`) for all four cases.
   The prior F3 0/24 case result should therefore be read as reasoning-budget exhaustion
   of this model route, not as evidence that source or `javap` hides the function.
2. **Source vs `javap` at 32768**: both passed 9/9 tasks and 42/42 cases, with identical
   task/case rates and CIs. `javap -p -c -l` exposes names, constants, control flow,
   string constants, and debug tables sufficient to trace all three functions in this
   fixture, including the FNV-1a fingerprint loop. This does not show any advantage for
   `javap` as a protection mechanism; if anything, it reinforces the prior finding that
   the disassembly is functionally transparent for this fixture. The comparison is
   confounded slightly by Nexus Auto routing two javap F1 calls to `glm-5p3` rather than
   `deepseek-v4p1-flash-1214-ultrafast`; F3 and all source calls used the same observed
   model.
3. **Neither result proves Java bytecode protection.** `javap` is a disassembler, not a
   full Java source decompiler (CFR/JADX/Fernflower may reconstruct Java source more
   readably); the fixture is small, synthetic, and first-party; `app.jar` was built with
   `javac -g` and retains debug attributes; no R8/ProGuard/DexGuard-style obfuscation was
   tested; the prompt is text-only with no execution tools; and the model route is a
   single Nexus Auto route (with the two-call routing exception above). The 18/18 task
   result has a 95% CI lower bound of 0.8147 and describes only these attempts, not a
   general protection claim.
4. **Relation to prior work**: this sweep complements `docs/java-reconstruction.md`
   (which reported the 16384 runs and flagged F3 as likely budget exhaustion) by
   resolving that open question at 32768. It follows the same statistical reporting
   standard as `docs/statistical-methods.md`: task-level and case-level denominators are
   reported separately, failure classes are reported next to pass rates, CIs are exact
   Clopper-Pearson two-sided intervals, and costs are provider-reported `usage.cost`.
   The higher-budget outcome matches the pattern in `docs/llm-budget-research.md` for the
   JS large fixture, where raising the budget shifted failures from budget exhaustion to
   completed answers; here, for the Java fixture, raising the budget to 32768 was enough
   for complete exact reconstruction on all tasks.
5. **Practical implication**: the Java fixture's authoritative pricing, entitlement, and
   fingerprint logic is recoverable from both source and `javap` output by this model
   route at a modest token budget. Keep authoritative logic server-side and treat client
   Java bytecode as inspectable; obfuscation/minimization can raise analysis cost but is
   not a secrecy proof.

## 6. Limitations

- **Single model route with one routing exception**: requested `auto`; 16/18 calls
  observed `deepseek-v4p1-flash-1214-ultrafast`, 2 javap F1 calls observed `glm-5p3`.
  Results do not generalize to other models, routing, or tool-using agents.
- **Small synthetic fixture / sample**: 3 tasks, 14 cases, 3 runs per artifact at one
  budget; repeated runs are not independent representative samples of software or
  attacker capability. Clopper-Pearson intervals are descriptive and assume independent
  Bernoulli trials.
- **Disassembler-assisted proxy**: `javap` output includes readable names and debug
  attributes; raw-byte-only analysis, a full decompiler, runtime probing, and hardened
  builds (R8/ProGuard, `-g:none`) were not tested.
- **Line-ending / hash drift**: working-tree CRLF line endings changed artifact text
  hashes and byte sizes relative to the committed LF metrics (see section 2); content and
  task suite hash are unchanged, and no artifact was truncated (`max_artifact_chars`
  60000).
- **Only 32768 tokens tested in this sweep**: 65536 was not run because F3 passed 6/6 at
  32768 (the optional condition was not met); provider maximum was not probed. All F3
  runs completed at 17,898–27,682 output tokens, so 32768 was sufficient here, but
  headroom is not large (max 27,682 of 32,768).
- **Strict scoring**: `function_io` scoring requires exact normalized values; all cases
  here matched exactly, so no format/case ambiguity affected the result.
- **Cost accounting**: reported costs are provider `usage.cost` summed from raw JSON;
  actual billing may differ in rounding or provider-side fees. No call timed out, so no
  unreported timed-out cost is expected, but that cannot be independently verified.
- **Raw evidence cleanliness**: all 6 raw JSON files and `summary.json`/`summary.md` were
  checked for API-key presence, local user paths, and absolute repo paths (0 hits). The
  raw files contain the public task expected values in `function_io_cases`, as the
  existing harness always does. No secrets or personal data were found.

## 7. Reproduction

```powershell
# From repository root; each paid call spends credits.
# The script loads the Fireworks key at runtime from OpenCode config and clears it in finally.
powershell -ExecutionPolicy Bypass -File scripts/higher-budget-sweep.ps1 -ConfirmSpend -MaxTotalCostUsd 0.60

# Equivalent summarizer invocation (the sweep script runs this automatically):
python scripts/summarize-ai-runs.py --input benchmarks/raw/higher-budget-sweep `
  --json benchmarks/raw/higher-budget-sweep/summary.json `
  --markdown benchmarks/raw/higher-budget-sweep/summary.md
```

Re-running the script with existing raw files skips those runs (no new spend), re-checks
scrubbing/assertions, and regenerates `summary.json`/`summary.md`. Optional script
parameters: `-MaxTokens 32768,65536`, `-Variants source,javap`, `-RunsPerVariant 3`.

## 8. Files

- `scripts/higher-budget-sweep.ps1` — reproducible paid-sweep runner (requires
  `-ConfirmSpend`, default `-MaxTotalCostUsd 0.60`, key loaded at runtime and cleared in
  `finally`, resume-friendly, scrubs/asserts raw outputs, invokes the summarizer, validates
  the cost cap).
- `benchmarks/raw/higher-budget-sweep/java-source-mt32768-run1.json`,
  `java-source-mt32768-run2.json`, `java-source-mt32768-run3.json` — raw source runs.
- `benchmarks/raw/higher-budget-sweep/java-javap-mt32768-run1.json`,
  `java-javap-mt32768-run2.json`, `java-javap-mt32768-run3.json` — raw javap runs.
- `benchmarks/raw/higher-budget-sweep/summary.json`, `summary.md` — summarizer output
  (CIs, failure classes, per-task/per-case data, costs).
- `docs/higher-budget-sweep.md` — this document.
