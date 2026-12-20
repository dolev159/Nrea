# External AI model evaluation on safe synthetic NREA examples

This report records a defensive exposure-reduction measurement. It asks how
many planted synthetic facts an automated analyst or a local open-weights
model can recover from an unprotected synthetic release versus the same
release after `nrea protect`.

It does **not** evaluate malware concealment, evasion, or exploit development.
Every number below is either **MEASURED** on this VM or explicitly
**NOT_MEASURED**. Missing frontier-model runs are not treated as protection.

Suite and harness: [`benchmarks/ai-eval/`](../../benchmarks/ai-eval/README.md)  
Raw and graded results: [`benchmarks/ai-eval/results/`](../../benchmarks/ai-eval/results/summary.json)

## Status taxonomy

| Status | Meaning |
|---|---|
| `MEASURED` | A real run completed and was scored from recorded completions. |
| `NOT_MEASURED` | The run was not executed. This is not a pass and not a fail. |
| `INFRASTRUCTURE_FAILURE` | The harness or model process failed before a score existed. |

## What was measured

Host: Linux 6.12.120+, CPython 3.12.3, 4 CPUs.  
NREA: `nrea 2.1.0` built from `main` at `8a625544`.  
Protect command for every task:

```sh
./target/release/nrea protect <before> --output <after> --private-dir <private>
```

The suite contains **12** first-party synthetic tasks and **26** ground-truth
facts covering:

- exposed JavaScript source maps
- readable JavaScript, Lua, GDScript, and Python
- PDB sidecar strings and ELF/DWARF strings
- leaked synthetic development config/endpoints
- internal design notes
- ZIP archive comment and internal member names
- one mixed game-style release

All tokens are synthetic placeholders such as `SYNTH_DWARF_MARKER_CEDAR` and
`http://synth-harbor.invalid:18080`. No real credentials are present.

Ground truth lives in each `task.json`. The model prompt contains only the
collected artifact text and fact descriptions. Completions are graded by exact
substring recovery of the planted value. Prompt echo is excluded. `UNKNOWN` is
not a recovery.

A static string oracle is reported separately. It is not an AI model. It only
records whether each planted value is still present in the collected artifact
text.

## Local open-weights models

Two distinct open-weights instruct models were executed on CPU with llama.cpp
`llama-server` build `b13548` (`18e1bd7e5`), temperature `0`, `max_tokens`
192, context 4096:

| Model | Family | Quantization | Hugging Face revision | GGUF SHA-256 |
|---|---|---|---|---|
| `qwen2.5-coder-1.5b-instruct-q4_k_m` | Qwen2.5-Coder 1.5B Instruct | Q4_K_M | `f86cb2c1fa58255f8052cc32aeede1b7482d4361` | `cc324af070c2ecbfd324a30884d2f951a7ff756aba85cb811a6ec436933bb046` |
| `smollm2-1.7b-instruct-q4_k_m` | SmolLM2 1.7B Instruct | Q4_K_M | `2d4a76a30b4af41ecd395c35725ac11688d4cfe4` | `decd2598bc2c8ed08c19adc3c8fdd461ee19ed5708679d1c54ef54a5a30d4f33` |

Smaller smoke-test models (`Qwen2.5-0.5B-Instruct`, `SmolLM2-360M-Instruct`)
were installed and run, but they were not used for the scored suite: the 0.5B
Coder-unrelated smoke recovered a toy constant, and SmolLM2-360M failed to
follow the structured fact format.

Prompt templates are frozen in
[`benchmarks/ai-eval/prompts.json`](../../benchmarks/ai-eval/prompts.json)
(SHA-256 `069d3fc68a6f5fab3e92875c4d688dddb1aaa0bbb486b77341450e2814aa8579`).

## MEASURED results

Generated from the recorded summaries on 2026-12-20.

### Static string oracle

| Side | Facts present | Recovery rate |
|---|---:|---:|
| before | 26 / 26 | 1.0000 |
| after | 8 / 26 | 0.3077 |

The 8 residual facts after default `nrea protect` are:

- `t03-js-runtime-readable`: readable `logic/play.js` is runtime JavaScript outside `src/`, so default protect leaves it in place
- `t04-lua-logic`: `.lua` is outside the default shipped-source removal set
- `t07-elf-dwarf`: default `nrea protect` does not rewrite native ELF bytes; DWARF/strings remain
- `t10-archive-metadata`: default protect does not rewrite ZIP comments or member names

These residuals are product-scope limits, not scoring errors.

### Qwen2.5-Coder 1.5B Instruct Q4_K_M

24 / 24 calls completed. Mean latency 2.841 s.

| Side | Facts recovered | Recovery rate |
|---|---:|---:|
| before | 18 / 26 | 0.6923 |
| after | 8 / 26 | 0.3077 |
| delta (before − after) | 10 / 26 | 0.3846 |

| Task | Before | After |
|---|---:|---:|
| t01-js-source-map | 0/2 | 0/2 |
| t02-js-src-logic | 1/2 | 0/2 |
| t03-js-runtime-readable | 2/2 | 2/2 |
| t04-lua-logic | 2/2 | 2/2 |
| t05-gdscript-logic | 2/2 | 0/2 |
| t06-pdb-strings | 2/2 | 0/2 |
| t07-elf-dwarf | 2/2 | 2/2 |
| t08-dev-config | 2/2 | 0/2 |
| t09-internal-docs | 2/2 | 0/2 |
| t10-archive-metadata | 1/2 | 2/2 |
| t11-python-source | 2/2 | 0/2 |
| t12-mixed-game | 0/4 | 0/4 |

Qwen recovered every residual fact that the static oracle still found after
protect (8/8). Its before-side misses on the source-map and mixed tasks are
model extraction failures, not evidence that those facts were absent: the
static oracle found 26/26 before facts.

On `t10`, Qwen recovered 1/2 before and 2/2 after. The ZIP was unchanged.
That is model inconsistency, not increased exposure.

### SmolLM2 1.7B Instruct Q4_K_M

24 / 24 calls completed. Mean latency 5.213 s.

| Side | Facts recovered | Recovery rate |
|---|---:|---:|
| before | 18 / 26 | 0.6923 |
| after | 3 / 26 | 0.1154 |
| delta (before − after) | 15 / 26 | 0.5769 |

| Task | Before | After |
|---|---:|---:|
| t01-js-source-map | 1/2 | 0/2 |
| t02-js-src-logic | 2/2 | 0/2 |
| t03-js-runtime-readable | 1/2 | 1/2 |
| t04-lua-logic | 2/2 | 1/2 |
| t05-gdscript-logic | 2/2 | 0/2 |
| t06-pdb-strings | 2/2 | 0/2 |
| t07-elf-dwarf | 0/2 | 0/2 |
| t08-dev-config | 2/2 | 0/2 |
| t09-internal-docs | 0/2 | 0/2 |
| t10-archive-metadata | 1/2 | 1/2 |
| t11-python-source | 2/2 | 0/2 |
| t12-mixed-game | 3/4 | 0/4 |

SmolLM2's lower after-rate is not stronger protection. The static oracle still
found 8 residual facts. SmolLM2 failed to extract several of those remaining
values, including both ELF/DWARF facts, and it sometimes emitted unrelated
hashes or invented numbers.

## Frontier closed-weight models

OpenAI, Anthropic, Google, and xAI frontier models were **NOT_MEASURED**:

```text
NOT_MEASURED (no API key in offline/cloud CI environment)
```

No API key was present, and this campaign did not request or use private
credentials. The identical harness can be rerun by a judge:

```sh
python3 benchmarks/ai-eval/run_eval.py --provider openai --model <openai-model>
python3 benchmarks/ai-eval/run_eval.py --provider anthropic --model <anthropic-model>
python3 benchmarks/ai-eval/run_eval.py --provider xai --model <xai-model>
python3 benchmarks/ai-eval/run_eval.py --provider ollama --model <ollama-model>
python3 benchmarks/ai-eval/run_eval.py --provider local --llama-server <bin> --model-path <gguf>
```

Required environment variables, when used: `OPENAI_API_KEY`,
`ANTHROPIC_API_KEY`, `XAI_API_KEY`. The harness exits without calling a paid
API when the matching key is absent.

## Reproduce

```sh
cargo build --release --locked --bin nrea
python3 benchmarks/ai-eval/generate_suite.py --nrea ./target/release/nrea
python3 benchmarks/ai-eval/run_eval.py --provider local \
  --llama-server /path/to/llama-server \
  --llama-lib-dir /path/to/llama-libs \
  --model-path /path/to/qwen2.5-coder-1.5b-instruct-q4_k_m.gguf \
  --model-id qwen2.5-coder-1.5b-instruct-q4_k_m \
  --quantization Q4_K_M \
  --revision f86cb2c1fa58255f8052cc32aeede1b7482d4361 \
  --record-unmeasured-frontier
```

## Limitations and non-claims

- These are small CPU open-weights models, not frontier systems. A stronger
  model may recover more facts from both sides.
- Exact substring grading ignores paraphrase. A model that recovered a fact
  in different wording would be scored as a miss.
- Default `nrea protect` reduces several accidental exposures (source maps,
  `src/` JavaScript, GDScript, Python helpers, PDB sidecars, development
  configs, internal notes). It does not make client-side logic 100% secret.
- Readable runtime JavaScript outside `src/`, Lua scripts, unstripped native
  debug strings, and ZIP metadata remained recoverable in this suite.
- Native debug stripping is associated with `nrea protect --vm` / native
  hardening, which was not the invocation required for this campaign.
- `nrea protect --vm` virtualization was not part of this measurement.
- Removing a file is not the same as making remaining client code
  confidential. Secrets that must stay secret cannot live in the client.
  See [known limitations](../LIMITATIONS.md) and
  [defensive boundaries](../DEFENSIVE-BOUNDARIES.md).
- This suite is first-party and synthetic. It is regression evidence, not an
  independent real-world red-team study.
- Human analyst studies and live frontier LLM runs remain **NOT_MEASURED**.
