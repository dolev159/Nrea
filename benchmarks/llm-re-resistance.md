# Blind LLM reverse-engineering resistance

This evaluation suite is ready. Live model results are **NOT MEASURED**.

The attacker-visible packet is `benchmarks/llm-re-benchmark/attacker_packet/`.
The answer key is `benchmarks/llm-re-benchmark/ground_truth.json` and is kept
outside that packet so an isolated evaluator can read only the attacker files.

Score a submission with:

```bash
python scripts/score_llm_re.py path/to/submission.json
```

No paid LLM calls were made for this placeholder report.
