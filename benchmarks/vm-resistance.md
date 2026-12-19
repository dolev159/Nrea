# VM static-analysis and entropy resistance

All numbers below are **MEASURED** by `scripts/benchmark_vm_resistance.py`
against real `.nreavm` modules compiled by `nrea 1.2.0`.

- Source module: `fixtures/sample-game/logic/license.nrea`
- Independent builds: **100**
- Unique opcode wire maps: **100 / 100**
- Fixed-opcode predictability: **0.00%** (share of canonical opcodes whose wire byte was identical in every build)
- Encrypted payload Shannon entropy: min **7.9983**, mean **7.9986**, max **7.9989** bits/byte
- Plaintext constant/string leakage hits: **0** (ASCII needles: NREA-DEMO-LICENSE-OK, check_license, loot_tier, LICENSE_TOKEN; numeric constants: 0, 1, 2, 3, 100, 9000, 424242)
- Leak scan note: Needles are taken from the source module: string literals, function names, const names, and integer constants. ASCII needles are searched in module bytes, decoded ciphertext, and `strings` output. Decimal constants with two or more digits are counted when `strings` recovers them as their own token or they appear outside the hex envelope. Single-digit literals are listed but not treated as leak needles, because isolated digit bytes occur in sealed random modules.
- 1-byte mutation rejection: **100%** (4/4 regions: header, ciphertext, auth tag, Ed25519 signature)

## Tamper regions

| Region | Byte index | Rejected |
|---|---:|---|
| header | 12 | yes |
| ciphertext | 134742 | yes |
| auth_tag | 269356 | yes |
| signature | 269437 | yes |

## Honest limits

- Opcode maps and payloads are randomized per build; this raises static recovery cost.
- A client-side interpreter can still be studied by a determined analyst.
- These measurements do not claim that virtualized logic is impossible to reverse.
- Blind LLM reconstruction of VM builds is a separate evaluation (`benchmarks/llm-re-resistance.md`) and is not included in the numbers above.

Raw summary: `benchmarks/results/vm-resistance.json`
