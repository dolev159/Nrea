# AI benchmark run summary

- Runs: 6
- Tasks: 18
- Passed: 18
- Failed: 0
- Success rate: 1.0
- Task success rate 95% CI (two-sided): [0.8147, 1.0000]
- Task success rate 95% one-sided bounds: lower 0.8467, upper 1.0000
- Cases passed/total (recorded function_io_cases): 84/84
- Case success rate: 1.0000
- Case success rate 95% CI (two-sided): [0.9570, 1.0000]
- Reported cost USD: 0.23624984
- Providers: fireworks
- Requested models: auto
- Observed models: deepseek-v4p1-flash-1214-ultrafast, glm-5p3
- Max tokens: 32768
- Skipped malformed files: 0

## Statistical summary

- Method: clopper-pearson-exact (exact binomial)
- Confidence level: 95% (alpha=0.05)
- Task-level denominator: task attempts across runs (passed / total tasks).
- Case-level denominator: recorded `function_io_cases` entries only; tasks without recorded cases contribute 0 cases and are excluded from the case denominator.
- Task-level 95% two-sided CI: [0.8147, 1.0000]; one-sided lower 0.8467, one-sided upper 1.0000.
- Case-level 95% two-sided CI: [0.9570, 1.0000]; one-sided lower 0.9650, one-sided upper 1.0000.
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
| none | 18 |
| budget_exhausted | 0 |
| timeout | 0 |
| wrong_answer | 0 |
| parse_error | 0 |
| provider_error | 0 |
| other | 0 |

## Per variant

| variant | runs | tasks | passed | failed | success_rate | task_CI_two_sided | cases_passed/total | case_success_rate | case_CI_two_sided | cost_usd | none | budget_exhausted | timeout | wrong_answer | parse_error | provider_error | other |
| --- | ---: | ---: | ---: | ---: | ---: | --- | ---: | ---: | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| java-javap | 3 | 9 | 9 | 0 | 1.0 | [0.6637, 1.0000] | 42/42 | 1.0000 | [0.9159, 1.0000] | 0.12908752 | 9 | 0 | 0 | 0 | 0 | 0 | 0 |
| java-source | 3 | 9 | 9 | 0 | 1.0 | [0.6637, 1.0000] | 42/42 | 1.0000 | [0.9159, 1.0000] | 0.10716232 | 9 | 0 | 0 | 0 | 0 | 0 | 0 |

## Per group (variant x provider x model x max_tokens)

| group | runs | tasks | passed | task_success_rate | task_CI_two_sided | cases_passed/total | case_success_rate | case_CI_two_sided | cost_usd | failure classes |
| --- | ---: | ---: | ---: | ---: | --- | ---: | ---: | --- | ---: | --- |
| variant=java-javap;provider=fireworks;model=auto;max_tokens=32768 | 3 | 9 | 9 | 1.0 | [0.6637, 1.0000] | 42/42 | 1.0000 | [0.9159, 1.0000] | 0.12908752 | none=9 |
| variant=java-source;provider=fireworks;model=auto;max_tokens=32768 | 3 | 9 | 9 | 1.0 | [0.6637, 1.0000] | 42/42 | 1.0000 | [0.9159, 1.0000] | 0.10716232 | none=9 |

## Per task (aggregated across runs)

| task | attempts | passed | failed | task_success_rate | task_CI_two_sided | cases_passed/total | case_success_rate | case_CI_two_sided | failure classes |
| --- | ---: | ---: | ---: | ---: | --- | ---: | ---: | --- | --- |
| F1 | 6 | 6 | 0 | 1.0 | [0.5407, 1.0000] | 30/30 | 1.0000 | [0.8843, 1.0000] | none=6 |
| F2 | 6 | 6 | 0 | 1.0 | [0.5407, 1.0000] | 30/30 | 1.0000 | [0.8843, 1.0000] | none=6 |
| F3 | 6 | 6 | 0 | 1.0 | [0.5407, 1.0000] | 24/24 | 1.0000 | [0.8575, 1.0000] | none=6 |

## Runs

| file | variant | provider | model | max_tokens | tasks | passed | success_rate | task_CI_two_sided | cases_passed/total | case_success_rate | case_CI_two_sided | cost_usd | failure_class_source | failure classes |
| --- | --- | --- | --- | ---: | ---: | ---: | ---: | --- | ---: | ---: | --- | ---: | --- | --- |
| java-javap-mt32768-run1.json | java-javap | fireworks | auto | 32768 | 3 | 3 | 1.0 | [0.2924, 1.0000] | 14/14 | 1.0000 | [0.7684, 1.0000] | 0.05639871 | recorded | none=3 |
| java-javap-mt32768-run2.json | java-javap | fireworks | auto | 32768 | 3 | 3 | 1.0 | [0.2924, 1.0000] | 14/14 | 1.0000 | [0.7684, 1.0000] | 0.03422264 | recorded | none=3 |
| java-javap-mt32768-run3.json | java-javap | fireworks | auto | 32768 | 3 | 3 | 1.0 | [0.2924, 1.0000] | 14/14 | 1.0000 | [0.7684, 1.0000] | 0.03846617 | recorded | none=3 |
| java-source-mt32768-run1.json | java-source | fireworks | auto | 32768 | 3 | 3 | 1.0 | [0.2924, 1.0000] | 14/14 | 1.0000 | [0.7684, 1.0000] | 0.04578942 | recorded | none=3 |
| java-source-mt32768-run2.json | java-source | fireworks | auto | 32768 | 3 | 3 | 1.0 | [0.2924, 1.0000] | 14/14 | 1.0000 | [0.7684, 1.0000] | 0.03300170 | recorded | none=3 |
| java-source-mt32768-run3.json | java-source | fireworks | auto | 32768 | 3 | 3 | 1.0 | [0.2924, 1.0000] | 14/14 | 1.0000 | [0.7684, 1.0000] | 0.02837120 | recorded | none=3 |
