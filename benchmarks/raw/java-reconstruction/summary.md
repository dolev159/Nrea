# AI benchmark run summary

- Runs: 6
- Tasks: 18
- Passed: 12
- Failed: 6
- Success rate: 0.666667
- Task success rate 95% CI (two-sided): [0.4099, 0.8666]
- Task success rate 95% one-sided bounds: lower 0.4460, upper 0.8437
- Cases passed/total (recorded function_io_cases): 60/84
- Case success rate: 0.7143
- Case success rate 95% CI (two-sided): [0.6053, 0.8076]
- Reported cost USD: 0.17060089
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
- Task-level 95% two-sided CI: [0.4099, 0.8666]; one-sided lower 0.4460, one-sided upper 0.8437.
- Case-level 95% two-sided CI: [0.6053, 0.8076]; one-sided lower 0.6223, one-sided upper 0.7945.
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
| none | 12 |
| budget_exhausted | 6 |
| timeout | 0 |
| wrong_answer | 0 |
| parse_error | 0 |
| provider_error | 0 |
| other | 0 |

## Per variant

| variant | runs | tasks | passed | failed | success_rate | task_CI_two_sided | cases_passed/total | case_success_rate | case_CI_two_sided | cost_usd | none | budget_exhausted | timeout | wrong_answer | parse_error | provider_error | other |
| --- | ---: | ---: | ---: | ---: | ---: | --- | ---: | ---: | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| javap | 3 | 9 | 6 | 3 | 0.666667 | [0.2993, 0.9251] | 30/42 | 0.7143 | [0.5542, 0.8428] | 0.08905522 | 6 | 3 | 0 | 0 | 0 | 0 | 0 |
| source | 3 | 9 | 6 | 3 | 0.666667 | [0.2993, 0.9251] | 30/42 | 0.7143 | [0.5542, 0.8428] | 0.08154567 | 6 | 3 | 0 | 0 | 0 | 0 | 0 |

## Per group (variant x provider x model x max_tokens)

| group | runs | tasks | passed | task_success_rate | task_CI_two_sided | cases_passed/total | case_success_rate | case_CI_two_sided | cost_usd | failure classes |
| --- | ---: | ---: | ---: | ---: | --- | ---: | ---: | --- | ---: | --- |
| variant=javap;provider=fireworks;model=auto;max_tokens=16384 | 3 | 9 | 6 | 0.666667 | [0.2993, 0.9251] | 30/42 | 0.7143 | [0.5542, 0.8428] | 0.08905522 | none=6, budget_exhausted=3 |
| variant=source;provider=fireworks;model=auto;max_tokens=16384 | 3 | 9 | 6 | 0.666667 | [0.2993, 0.9251] | 30/42 | 0.7143 | [0.5542, 0.8428] | 0.08154567 | none=6, budget_exhausted=3 |

## Per task (aggregated across runs)

| task | attempts | passed | failed | task_success_rate | task_CI_two_sided | cases_passed/total | case_success_rate | case_CI_two_sided | failure classes |
| --- | ---: | ---: | ---: | ---: | --- | ---: | ---: | --- | --- |
| F1 | 6 | 6 | 0 | 1.0 | [0.5407, 1.0000] | 30/30 | 1.0000 | [0.8843, 1.0000] | none=6 |
| F2 | 6 | 6 | 0 | 1.0 | [0.5407, 1.0000] | 30/30 | 1.0000 | [0.8843, 1.0000] | none=6 |
| F3 | 6 | 0 | 6 | 0.0 | [0.0000, 0.4593] | 0/24 | 0.0000 | [0.0000, 0.1425] | budget_exhausted=6 |

## Runs

| file | variant | provider | model | max_tokens | tasks | passed | success_rate | task_CI_two_sided | cases_passed/total | case_success_rate | case_CI_two_sided | cost_usd | failure_class_source | failure classes |
| --- | --- | --- | --- | ---: | ---: | ---: | ---: | --- | ---: | ---: | --- | ---: | --- | --- |
| llm-javap-run2.json | javap | fireworks | auto | 16384 | 3 | 2 | 0.666667 | [0.0943, 0.9916] | 10/14 | 0.7143 | [0.4190, 0.9161] | 0.02627577 | recorded | none=2, budget_exhausted=1 |
| llm-javap-run3.json | javap | fireworks | auto | 16384 | 3 | 2 | 0.666667 | [0.0943, 0.9916] | 10/14 | 0.7143 | [0.4190, 0.9161] | 0.02646477 | recorded | none=2, budget_exhausted=1 |
| llm-javap.json | javap | fireworks | auto | 16384 | 3 | 2 | 0.666667 | [0.0943, 0.9916] | 10/14 | 0.7143 | [0.4190, 0.9161] | 0.03631468 | recorded | none=2, budget_exhausted=1 |
| llm-source-run2.json | source | fireworks | auto | 16384 | 3 | 2 | 0.666667 | [0.0943, 0.9916] | 10/14 | 0.7143 | [0.4190, 0.9161] | 0.02614805 | recorded | none=2, budget_exhausted=1 |
| llm-source-run3.json | source | fireworks | auto | 16384 | 3 | 2 | 0.666667 | [0.0943, 0.9916] | 10/14 | 0.7143 | [0.4190, 0.9161] | 0.02682369 | recorded | none=2, budget_exhausted=1 |
| llm-source.json | source | fireworks | auto | 16384 | 3 | 2 | 0.666667 | [0.0943, 0.9916] | 10/14 | 0.7143 | [0.4190, 0.9161] | 0.02857393 | recorded | none=2, budget_exhausted=1 |
