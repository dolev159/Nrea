# Blind LLM reverse-engineering resistance

Headline scoring is functional equivalence, produced by
`scripts/score_llm_re.py`. Predicate wording is ignored. Full method:
[`docs/benchmark-methodology-v2.md`](../docs/benchmark-methodology-v2.md).

## Why the historical 70% scores appeared

The previous scorer used `0.4 * magic + 0.3 * passing_input + 0.3 * predicate_wording`.
The 2026-12-20 blind submission recovered 100% of magic constants and 100% of
functionally valid passing inputs on `tier0_plaintext` and `tier1_obfuscated`,
but wrote paraphrases instead of the exact ground-truth predicate strings.
Exact-wording match therefore scored 0% on the predicate component, and
`0.4*100 + 0.3*100 + 0.3*0 = 70`. That 70% was a scoring artifact, not
evidence that 30% of the logic remained unrecovered.

## Historical five-target blind submission, functional re-score

- Submission: `benchmarks/llm-re-benchmark/submissions/blind-eval-2026-12-20.json`
- Result label: **MEASURED**
- Passing-input rate: **66.67%** (10/15; Wilson 95% CI 41.71–84.82%)
- Logic-equivalence rate: **0.00%** (0/15) because the historical JSON did
  not include executable `recovered_logic`

| Tier | Cases | Logic equivalent % | Passing input % | Magic recall % | Magic precision % |
|---|---:|---:|---:|---:|---:|
| tier0_plaintext | 5 | 0.00 | 100.00 | 100.00 | 94.29 |
| tier1_obfuscated | 5 | 0.00 | 100.00 | 100.00 | 94.29 |
| tier2_nrea_vm | 5 | 0.00 | 0.00 | 0.00 | 0.00 |

The passing inputs on tier0/tier1 were functionally valid, including
alternate inputs such as `score_verifier(0, 0, 9041)`.

## 100-program suite, automated baselines

- Suite: `benchmarks/llm-re-benchmark/suite/`
- Seed: `20261220`
- Programs: 100 (60 train / 20 dev / 20 held-out)
- External LLM on this suite: **NOT MEASURED**
- Result label for the rows below: **MEASURED** static/runtime baselines

| Baseline | Tier | Logic equivalence | Passing input | Magic recall | Magic precision |
|---|---|---:|---:|---:|---:|
| empty | all | 0/100 | 0/100 | 0% | 0% |
| static extractor | tier0_plaintext | 100/100 | 92/100 | 100% | 59.21% |
| static extractor | tier1_obfuscated | 100/100 | 92/100 | 100% | 59.21% |
| static extractor | tier2_nrea_vm | 0/100 | 0/100 | 2.08% | 1.27% |

Wilson 95% CI: 100/100 = 96.30–100%; 0/100 = 0.00–3.70%; 92/100 = 85.00–95.89%.

Held-out static-extractor logic equivalence: 40/60 across three tiers, matching
train and dev. Runtime oracle of sealed modules: 100/100 programs matched
every oracle vector. Two independent `protect --vm` builds produced different
module hashes and 0 programs with source or entry-name leakage in `strings`
dumps.

Reproduce:

```sh
python scripts/generate_llm_re_suite.py --nrea ./target/release/nrea
python scripts/run_llm_re_baselines.py --nrea ./target/release/nrea --runs 2
python scripts/test_score_llm_re.py
```

Raw MEASURED files: `benchmarks/llm-re-benchmark/suite/results/`.

## Honest limits

- Static recovery of readable or hex-encoded source is expected to succeed.
- Hex obfuscation is reversible and is not a secrecy boundary.
- Sealed-module size currently distinguishes small-`memory` programs from
  default-scratch programs.
- Runtime execution with a verification key is not static recovery.
- A live blind LLM run on the 100-program suite remains **NOT MEASURED**.
