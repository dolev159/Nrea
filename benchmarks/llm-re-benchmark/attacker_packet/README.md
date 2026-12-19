# Blind LLM reverse-engineering packet

This directory is the attacker-visible packet. It does **not** contain
`ground_truth.json` or the original `sources/` tree.

For each target and tier, recover:

1. magic constants
2. one valid passing input
3. executable recovered logic (`.nrea` source or equivalent)

Predicate wording is not scored. Recovered logic is executed against oracle
test vectors.

Tiers:

- `tier0_plaintext/`: readable `.nrea` source
- `tier1_obfuscated/`: minified/hex-obfuscated JS without the NREA VM
- `tier2_nrea_vm/`: sealed `.nreavm` plus hex and strings dumps

Write guesses as JSON and score them with `scripts/score_llm_re.py`.
Live model results on the 100-program suite are **NOT MEASURED** until an
owner-approved run is recorded.
