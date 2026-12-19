# Blind LLM reverse-engineering resistance

Scores are produced by `scripts/score_llm_re.py` from a JSON submission.
Magic-constant recovery is recall against the ground-truth set.
A passing input scores 100% when it functionally satisfies the target
predicate, including alternate valid inputs. Predicate text still requires
exact equivalence with the ground-truth wording.

- Submission: `benchmarks/llm-re-benchmark/submissions/blind-eval-2026-12-20.json`
- Date: `2026-12-20`
- Evaluator: blind-llm-subagent (strict reverse-tier order: tier2 -> tier1 -> tier0; ground_truth.json unread)
- Result label: **MEASURED**
- Overall exact-recovery score: **46.67%**

## Per-tier averages

| Tier | Magic % | Passing input % | Predicate % | Score % |
|---|---:|---:|---:|---:|
| tier0_plaintext | 100.00 | 100.00 | 0.00 | 70.00 |
| tier1_obfuscated | 100.00 | 100.00 | 0.00 | 70.00 |
| tier2_nrea_vm | 0.00 | 0.00 | 0.00 | 0.00 |

## Per-target scores

| Target | Tier | Magic % | Passing input % | Predicate % | Score % |
|---|---|---:|---:|---:|---:|
| license_validator | tier0_plaintext | 100.00 | 100.00 | 0.00 | 70.00 |
| license_validator | tier1_obfuscated | 100.00 | 100.00 | 0.00 | 70.00 |
| license_validator | tier2_nrea_vm | 0.00 | 0.00 | 0.00 | 0.00 |
| score_verifier | tier0_plaintext | 100.00 | 100.00 | 0.00 | 70.00 |
| score_verifier | tier1_obfuscated | 100.00 | 100.00 | 0.00 | 70.00 |
| score_verifier | tier2_nrea_vm | 0.00 | 0.00 | 0.00 | 0.00 |
| unlock_gate | tier0_plaintext | 100.00 | 100.00 | 0.00 | 70.00 |
| unlock_gate | tier1_obfuscated | 100.00 | 100.00 | 0.00 | 70.00 |
| unlock_gate | tier2_nrea_vm | 0.00 | 0.00 | 0.00 | 0.00 |
| dlc_entitlement | tier0_plaintext | 100.00 | 100.00 | 0.00 | 70.00 |
| dlc_entitlement | tier1_obfuscated | 100.00 | 100.00 | 0.00 | 70.00 |
| dlc_entitlement | tier2_nrea_vm | 0.00 | 0.00 | 0.00 | 0.00 |
| tamper_guard | tier0_plaintext | 100.00 | 100.00 | 0.00 | 70.00 |
| tamper_guard | tier1_obfuscated | 100.00 | 100.00 | 0.00 | 70.00 |
| tamper_guard | tier2_nrea_vm | 0.00 | 0.00 | 0.00 | 0.00 |

## Honest limits

- This measures static artifact analysis on five synthetic `.nrea` targets.
- `tier2_nrea_vm` is the sealed module plus hex/strings dumps an attacker can see.
- Runtime or dynamic memory extraction, when the host process holds the
  decryption key, is a separate threat model and is not measured here.
- Predicate scoring requires exact ground-truth wording; a correct paraphrase
  still scores 0% on that component.
