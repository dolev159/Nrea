# AI benchmark run summary

- Runs: 12
- Tasks: 48
- Passed: 27
- Failed: 21
- Success rate: 0.5625
- Task success rate 95% CI (two-sided): [0.4118, 0.7052]
- Task success rate 95% one-sided bounds: lower 0.4340, upper 0.6850
- Cases passed/total (recorded function_io_cases): 112/192
- Case success rate: 0.5833
- Case success rate 95% CI (two-sided): [0.5102, 0.6539]
- Reported cost USD: 0.67963923
- Providers: fireworks
- Requested models: auto
- Observed models: deepseek-v4p1-flash-1214-ultrafast
- Max tokens: 16384
- Skipped malformed files: 0

## Statistical summary

- Method: clopper-pearson-exact (exact binomial)
- Confidence level: 95% (alpha=0.05)
- Task-level denominator: task attempts across runs (passed / total tasks).
- Case-level denominator: recorded `function_io_cases` entries only; tasks without recorded cases contribute 0 cases and are excluded from the case denominator.
- Task-level 95% two-sided CI: [0.4118, 0.7052]; one-sided lower 0.4340, one-sided upper 0.6850.
- Case-level 95% two-sided CI: [0.5102, 0.6539]; one-sided lower 0.5215, one-sided upper 0.6432.
- Caveats: Clopper-Pearson assumes independent Bernoulli trials; repeated runs of the same task/artifact are not independent representative samples. Budget exhaustion, timeouts and provider errors are not evidence of semantic resistance.

### Required independent trials for a zero-success upper bound

Formula: n >= ln(1 - confidence) / ln(1 - target), rounded up; zero-success one-sided upper bound = 1 - (1 - confidence)^(1/n).

| target_upper_bound | confidence | required_trials | continuous_estimate | zero_success_upper_at_n |
| ---: | ---: | ---: | ---: | ---: |
| 10% | 95% | 29 | 28.4332 | 0.098145 |
| 5% | 95% | 59 | 58.4040 | 0.049508 |
| 1% | 95% | 299 | 298.0729 | 0.009969 |

## Failure classes

| failure_class | count |
| --- | ---: |
| none | 27 |
| budget_exhausted | 17 |
| timeout | 1 |
| wrong_answer | 3 |
| parse_error | 0 |
| provider_error | 0 |
| other | 0 |

## Per variant

| variant | runs | tasks | passed | failed | success_rate | task_CI_two_sided | cases_passed/total | case_success_rate | case_CI_two_sided | cost_usd | none | budget_exhausted | timeout | wrong_answer | parse_error | provider_error | other |
| --- | ---: | ---: | ---: | ---: | ---: | --- | ---: | ---: | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| baseline | 3 | 12 | 12 | 0 | 1.0 | [0.7354, 1.0000] | 48/48 | 1.0000 | [0.9260, 1.0000] | 0.03142790 | 12 | 0 | 0 | 0 | 0 | 0 | 0 |
| obfuscated | 3 | 12 | 3 | 9 | 0.25 | [0.0549, 0.5719] | 12/48 | 0.2500 | [0.1364, 0.3960] | 0.30486085 | 3 | 9 | 0 | 0 | 0 | 0 | 0 |
| strong2 | 3 | 12 | 0 | 12 | 0.0 | [0.0000, 0.2646] | 4/48 | 0.0833 | [0.0232, 0.1998] | 0.30166255 | 0 | 8 | 1 | 3 | 0 | 0 | 0 |
| terser | 3 | 12 | 12 | 0 | 1.0 | [0.7354, 1.0000] | 48/48 | 1.0000 | [0.9260, 1.0000] | 0.04168793 | 12 | 0 | 0 | 0 | 0 | 0 | 0 |

## Per group (variant x provider x model x max_tokens)

| group | runs | tasks | passed | task_success_rate | task_CI_two_sided | cases_passed/total | case_success_rate | case_CI_two_sided | cost_usd | failure classes |
| --- | ---: | ---: | ---: | ---: | --- | ---: | ---: | --- | ---: | --- |
| variant=baseline;provider=fireworks;model=auto;max_tokens=16384 | 3 | 12 | 12 | 1.0 | [0.7354, 1.0000] | 48/48 | 1.0000 | [0.9260, 1.0000] | 0.03142790 | none=12 |
| variant=obfuscated;provider=fireworks;model=auto;max_tokens=16384 | 3 | 12 | 3 | 0.25 | [0.0549, 0.5719] | 12/48 | 0.2500 | [0.1364, 0.3960] | 0.30486085 | none=3, budget_exhausted=9 |
| variant=strong2;provider=fireworks;model=auto;max_tokens=16384 | 3 | 12 | 0 | 0.0 | [0.0000, 0.2646] | 4/48 | 0.0833 | [0.0232, 0.1998] | 0.30166255 | budget_exhausted=8, timeout=1, wrong_answer=3 |
| variant=terser;provider=fireworks;model=auto;max_tokens=16384 | 3 | 12 | 12 | 1.0 | [0.7354, 1.0000] | 48/48 | 1.0000 | [0.9260, 1.0000] | 0.04168793 | none=12 |

## Per task (aggregated across runs)

| task | attempts | passed | failed | task_success_rate | task_CI_two_sided | cases_passed/total | case_success_rate | case_CI_two_sided | failure classes |
| --- | ---: | ---: | ---: | ---: | --- | ---: | ---: | --- | --- |
| F1 | 12 | 6 | 6 | 0.5 | [0.2109, 0.7891] | 24/48 | 0.5000 | [0.3523, 0.6477] | none=6, budget_exhausted=6 |
| F2 | 12 | 6 | 6 | 0.5 | [0.2109, 0.7891] | 24/48 | 0.5000 | [0.3523, 0.6477] | none=6, budget_exhausted=5, wrong_answer=1 |
| F3 | 12 | 7 | 5 | 0.583333 | [0.2767, 0.8483] | 28/48 | 0.5833 | [0.4321, 0.7239] | none=7, budget_exhausted=5 |
| F4 | 12 | 8 | 4 | 0.666667 | [0.3489, 0.9008] | 36/48 | 0.7500 | [0.6040, 0.8636] | none=8, budget_exhausted=1, timeout=1, wrong_answer=2 |

## Runs

| file | variant | provider | model | max_tokens | tasks | passed | success_rate | task_CI_two_sided | cases_passed/total | case_success_rate | case_CI_two_sided | cost_usd | failure_class_source | failure classes |
| --- | --- | --- | --- | ---: | ---: | ---: | ---: | --- | ---: | ---: | --- | ---: | --- | --- |
| llm-reconstruct-baseline-run2.json | baseline | fireworks | auto | 16384 | 4 | 4 | 1.0 | [0.3976, 1.0000] | 16/16 | 1.0000 | [0.7941, 1.0000] | 0.00909953 | derived | none=4 |
| llm-reconstruct-baseline-run3.json | baseline | fireworks | auto | 16384 | 4 | 4 | 1.0 | [0.3976, 1.0000] | 16/16 | 1.0000 | [0.7941, 1.0000] | 0.00940584 | derived | none=4 |
| llm-reconstruct-baseline.json | baseline | fireworks | auto | 16384 | 4 | 4 | 1.0 | [0.3976, 1.0000] | 16/16 | 1.0000 | [0.7941, 1.0000] | 0.01292253 | derived | none=4 |
| llm-reconstruct-obfuscated-run2.json | obfuscated | fireworks | auto | 16384 | 4 | 1 | 0.25 | [0.0063, 0.8059] | 4/16 | 0.2500 | [0.0727, 0.5238] | 0.09583206 | derived | none=1, budget_exhausted=3 |
| llm-reconstruct-obfuscated-run3.json | obfuscated | fireworks | auto | 16384 | 4 | 1 | 0.25 | [0.0063, 0.8059] | 4/16 | 0.2500 | [0.0727, 0.5238] | 0.09573859 | derived | none=1, budget_exhausted=3 |
| llm-reconstruct-obfuscated.json | obfuscated | fireworks | auto | 16384 | 4 | 1 | 0.25 | [0.0063, 0.8059] | 4/16 | 0.2500 | [0.0727, 0.5238] | 0.11329020 | derived | none=1, budget_exhausted=3 |
| llm-reconstruct-strong2-run2.json | strong2 | fireworks | auto | 16384 | 4 | 0 | 0.0 | [0.0000, 0.6024] | 2/16 | 0.1250 | [0.0155, 0.3835] | 0.09935334 | derived | budget_exhausted=3, wrong_answer=1 |
| llm-reconstruct-strong2-run3.json | strong2 | fireworks | auto | 16384 | 4 | 0 | 0.0 | [0.0000, 0.6024] | 2/16 | 0.1250 | [0.0155, 0.3835] | 0.09180871 | derived | budget_exhausted=2, wrong_answer=2 |
| llm-reconstruct-strong2.json | strong2 | fireworks | auto | 16384 | 4 | 0 | 0.0 | [0.0000, 0.6024] | 0/16 | 0.0000 | [0.0000, 0.2059] | 0.11050050 | derived | budget_exhausted=3, timeout=1 |
| llm-reconstruct-terser-run2.json | terser | fireworks | auto | 16384 | 4 | 4 | 1.0 | [0.3976, 1.0000] | 16/16 | 1.0000 | [0.7941, 1.0000] | 0.01395750 | derived | none=4 |
| llm-reconstruct-terser-run3.json | terser | fireworks | auto | 16384 | 4 | 4 | 1.0 | [0.3976, 1.0000] | 16/16 | 1.0000 | [0.7941, 1.0000] | 0.01244962 | derived | none=4 |
| llm-reconstruct-terser.json | terser | fireworks | auto | 16384 | 4 | 4 | 1.0 | [0.3976, 1.0000] | 16/16 | 1.0000 | [0.7941, 1.0000] | 0.01528081 | derived | none=4 |
