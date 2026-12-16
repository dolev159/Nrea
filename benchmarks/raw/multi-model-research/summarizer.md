# AI benchmark run summary

- Runs: 12
- Tasks: 42
- Passed: 22
- Failed: 20
- Success rate: 0.52381
- Reported cost USD: 0.48150577
- Providers: fireworks
- Requested models: accounts/fireworks/models/glm-5p3-flash, accounts/fireworks/models/minimax-m3p1-flash, auto
- Observed models: deepseek-v4p1-flash-1214-ultrafast
- Max tokens: 16384
- Skipped malformed files: 0

## Failure classes

| failure_class | count |
| --- | ---: |
| none | 22 |
| budget_exhausted | 9 |
| timeout | 1 |
| wrong_answer | 4 |
| parse_error | 0 |
| provider_error | 6 |
| other | 0 |

## Per variant

| variant | runs | tasks | passed | failed | success_rate | cost_usd | none | budget_exhausted | timeout | wrong_answer | parse_error | provider_error | other |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| baseline | 6 | 20 | 14 | 6 | 0.7 | 0.02791922 | 14 | 0 | 0 | 0 | 0 | 6 | 0 |
| obfuscated | 2 | 8 | 4 | 4 | 0.5 | 0.18547269 | 4 | 4 | 0 | 0 | 0 | 0 | 0 |
| strong2 | 4 | 14 | 4 | 10 | 0.285714 | 0.26811386 | 4 | 5 | 1 | 4 | 0 | 0 | 0 |

## Runs

| file | variant | provider | model | max_tokens | tasks | passed | success_rate | cost_usd | failure_class_source | failure classes |
| --- | --- | --- | --- | ---: | ---: | ---: | ---: | ---: | --- | --- |
| large-baseline-auto-run1.json | baseline | fireworks | auto | 16384 | 4 | 4 | 1.0 | 0.01454087 | recorded | none=4 |
| large-baseline-auto-run2.json | baseline | fireworks | auto | 16384 | 4 | 4 | 1.0 | 0.00831708 | recorded | none=4 |
| large-obfuscated-auto-run1.json | obfuscated | fireworks | auto | 16384 | 4 | 2 | 0.5 | 0.10581871 | recorded | none=2, budget_exhausted=2 |
| large-obfuscated-auto-run2.json | obfuscated | fireworks | auto | 16384 | 4 | 2 | 0.5 | 0.07965398 | recorded | none=2, budget_exhausted=2 |
| large-strong2-auto-run1.json | strong2 | fireworks | auto | 16384 | 4 | 0 | 0.0 | 0.06818382 | recorded | budget_exhausted=1, timeout=1, wrong_answer=2 |
| large-strong2-auto-run2.json | strong2 | fireworks | auto | 16384 | 4 | 0 | 0.0 | 0.09377900 | recorded | budget_exhausted=2, wrong_answer=2 |
| small-baseline-auto-run1.json | baseline | fireworks | auto | 16384 | 3 | 3 | 1.0 | 0.00289662 | recorded | none=3 |
| small-baseline-auto-run2.json | baseline | fireworks | auto | 16384 | 3 | 3 | 1.0 | 0.00216465 | recorded | none=3 |
| small-baseline-glm-flash-run1.json | baseline | fireworks | accounts/fireworks/models/glm-5p3-flash | 16384 | 3 | 0 | 0.0 | 0.00000000 | recorded | provider_error=3 |
| small-baseline-minimax-flash-run1.json | baseline | fireworks | accounts/fireworks/models/minimax-m3p1-flash | 16384 | 3 | 0 | 0.0 | 0.00000000 | recorded | provider_error=3 |
| small-strong2-auto-run1.json | strong2 | fireworks | auto | 16384 | 3 | 2 | 0.666667 | 0.05943994 | recorded | none=2, budget_exhausted=1 |
| small-strong2-auto-run2.json | strong2 | fireworks | auto | 16384 | 3 | 2 | 0.666667 | 0.04671110 | recorded | none=2, budget_exhausted=1 |
