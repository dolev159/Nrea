# Synthetic AI evaluation summary

MEASURED on 2026-12-20 with `nrea 2.1.0`. Full methodology:
[`docs/evidence/ai-evaluation.md`](../../../docs/evidence/ai-evaluation.md).

| Evaluator | Before | After |
|---|---:|---:|
| Static string oracle | 26/26 (1.0000) | 8/26 (0.3077) |
| Qwen2.5-Coder 1.5B Instruct Q4_K_M | 18/26 (0.6923) | 8/26 (0.3077) |
| SmolLM2 1.7B Instruct Q4_K_M | 18/26 (0.6923) | 3/26 (0.1154) |
| OpenAI / Anthropic / Google / xAI frontier | NOT_MEASURED | NOT_MEASURED |

Frontier status: `NOT_MEASURED (no API key in offline/cloud CI environment)`.

Residual after default `nrea protect`: readable runtime JS outside `src/`,
Lua, unstripped ELF/DWARF strings, and ZIP metadata.
