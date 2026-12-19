# Blind LLM reverse-engineering benchmark

Five indie game/app protection targets, each with three artifact tiers generated
by the real `nrea` CLI:

1. `license_validator`
2. `score_verifier`
3. `unlock_gate`
4. `dlc_entitlement`
5. `tamper_guard`

- `sources/`: generator inputs
- `attacker_packet/`: blind packet (no ground truth)
- `ground_truth.json`: scorer answer key

Regenerate the packet with `python scripts/generate_llm_re_benchmark.py`.
Score guesses with `python scripts/score_llm_re.py submission.json`.
