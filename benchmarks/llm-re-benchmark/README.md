# Blind LLM reverse-engineering benchmark

Two related packets live here.

## Legacy five-target packet

Five indie game/app protection targets, each with three artifact tiers:

1. `license_validator`
2. `score_verifier`
3. `unlock_gate`
4. `dlc_entitlement`
5. `tamper_guard`

- `sources/`: generator inputs
- `attacker_packet/`: blind packet (no ground truth)
- `ground_truth.json`: scorer answer key

Regenerate the packet with `python scripts/generate_llm_re_benchmark.py`.

## 100-program suite

`suite/` contains 100 independently parameterized programs, train/dev/held-out
splits, contamination checks, and MEASURED automated baselines.

Score guesses with:

```sh
python scripts/score_llm_re.py submission.json --suite legacy --nrea ./target/release/nrea
python scripts/score_llm_re.py submission.json --suite suite --truth benchmarks/llm-re-benchmark/suite/ground_truth.json --nrea ./target/release/nrea
```

Headline scoring is functional equivalence against oracle vectors. Predicate
wording is ignored. Results: [`../llm-re-resistance.md`](../llm-re-resistance.md).
