# AI benchmark run summary

- Runs: 1
- Tasks: 3
- Passed: 1
- Failed: 2
- Success rate: 0.333333
- Task success rate 95% CI (two-sided): [0.0084, 0.9057]
- Task success rate 95% one-sided bounds: lower 0.0170, upper 0.8647
- Cases passed/total (recorded function_io_cases): 7/12
- Case success rate: 0.5833
- Case success rate 95% CI (two-sided): [0.2767, 0.8483]
- Reported cost USD: 0.00000000
- Providers: offline
- Requested models: synthetic-local-demo 0
- Observed models: (none)
- Max tokens: (none)
- Skipped malformed files: 0

## Statistical summary

- Method: clopper-pearson-exact (exact binomial)
- Confidence level: 95% (alpha=0.05)
- Task-level denominator: task attempts across runs (passed / total tasks).
- Case-level denominator: recorded `function_io_cases` entries only; tasks without recorded cases contribute 0 cases and are excluded from the case denominator.
- Task-level 95% two-sided CI: [0.0084, 0.9057]; one-sided lower 0.0170, one-sided upper 0.8647.
- Case-level 95% two-sided CI: [0.2767, 0.8483]; one-sided lower 0.3152, one-sided upper 0.8190.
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
| none | 1 |
| budget_exhausted | 0 |
| timeout | 0 |
| wrong_answer | 1 |
| parse_error | 1 |
| provider_error | 0 |
| other | 0 |

## Per variant

| variant | runs | tasks | passed | failed | success_rate | task_CI_two_sided | cases_passed/total | case_success_rate | case_CI_two_sided | cost_usd | none | budget_exhausted | timeout | wrong_answer | parse_error | provider_error | other |
| --- | ---: | ---: | ---: | ---: | ---: | --- | ---: | ---: | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| synthetic-demo | 1 | 3 | 1 | 2 | 0.333333 | [0.0084, 0.9057] | 7/12 | 0.5833 | [0.2767, 0.8483] | 0.00000000 | 1 | 0 | 0 | 1 | 1 | 0 | 0 |

## Per group (variant x provider x model x max_tokens)

| group | runs | tasks | passed | task_success_rate | task_CI_two_sided | cases_passed/total | case_success_rate | case_CI_two_sided | cost_usd | failure classes |
| --- | ---: | ---: | ---: | ---: | --- | ---: | ---: | --- | ---: | --- |
| variant=synthetic-demo;provider=offline;model=synthetic-local-demo 0;max_tokens=unknown | 1 | 3 | 1 | 0.333333 | [0.0084, 0.9057] | 7/12 | 0.5833 | [0.2767, 0.8483] | 0.00000000 | none=1, wrong_answer=1, parse_error=1 |

## Per task (aggregated across runs)

| task | attempts | passed | failed | task_success_rate | task_CI_two_sided | cases_passed/total | case_success_rate | case_CI_two_sided | failure classes |
| --- | ---: | ---: | ---: | ---: | --- | ---: | ---: | --- | --- |
| F1 | 1 | 1 | 0 | 1.0 | [0.0250, 1.0000] | 4/4 | 1.0000 | [0.3976, 1.0000] | none=1 |
| F2 | 1 | 0 | 1 | 0.0 | [0.0000, 0.9750] | 3/4 | 0.7500 | [0.1941, 0.9937] | wrong_answer=1 |
| F3 | 1 | 0 | 1 | 0.0 | [0.0000, 0.9750] | 0/4 | 0.0000 | [0.0000, 0.6024] | parse_error=1 |

## Runs

| file | variant | provider | model | max_tokens | tasks | passed | success_rate | task_CI_two_sided | cases_passed/total | case_success_rate | case_CI_two_sided | cost_usd | failure_class_source | failure classes |
| --- | --- | --- | --- | ---: | ---: | ---: | ---: | --- | ---: | ---: | --- | ---: | --- | --- |
| offline-demo.json | synthetic-demo | offline | synthetic-local-demo 0 |  | 3 | 1 | 0.333333 | [0.0084, 0.9057] | 7/12 | 0.5833 | [0.2767, 0.8483] | 0.00000000 | recorded | none=1, wrong_answer=1, parse_error=1 |
