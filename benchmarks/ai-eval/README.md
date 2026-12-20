# Synthetic AI evaluation suite

This directory holds a first-party, synthetic before-vs-after evaluation of
**defensive exposure reduction**. It measures how many planted synthetic facts
an automated analyst or AI model can recover from an unprotected release versus
the same release after `nrea protect`.

It does **not** evaluate malware concealment, evasion, or exploit development.

## Layout

- `generate_suite.py` — writes `suite/tasks/<id>/before`, runs `nrea protect`, stores `after/`
- `run_eval.py` — structured prompts, provider runners, exact-fact grading
- `prompts.json` — frozen prompt templates
- `suite/` — 12 synthetic tasks with exact `before/` and `after/` artifacts
- `results/` — static oracle, raw model completions, graded summaries

Ground truth lives in each `task.json`. The harness never inserts those values
into the prompt; the model only sees the artifact files.

## Reproduce the suite

```sh
cargo build --release --locked --bin nrea
python3 benchmarks/ai-eval/generate_suite.py --nrea ./target/release/nrea
```

Protect invocation used for every task:

```sh
./target/release/nrea protect <before> --output <after> --private-dir <private>
```

Exit `1` from `protect` is accepted when the staged copy still has residual
high findings. That is a policy gate, not a missing artifact.

## Run local open-weights models

```sh
python3 benchmarks/ai-eval/run_eval.py --provider local \
  --llama-server /path/to/llama-server \
  --llama-lib-dir /path/to/llama-libs \
  --model-path /path/to/model.gguf \
  --model-id <recorded-id> \
  --quantization Q4_K_M \
  --revision <hf-revision> \
  --record-unmeasured-frontier
```

Ollama:

```sh
python3 benchmarks/ai-eval/run_eval.py --provider ollama --model qwen2.5-coder
```

## Frontier closed-weight models

No API keys are used in the offline/cloud CI environment. Those models are
recorded as:

```text
NOT_MEASURED (no API key in offline/cloud CI environment)
```

A judge with a key can run the identical harness:

```sh
python3 benchmarks/ai-eval/run_eval.py --provider openai --model <openai-model>
python3 benchmarks/ai-eval/run_eval.py --provider anthropic --model <anthropic-model>
python3 benchmarks/ai-eval/run_eval.py --provider xai --model <xai-model>
```

Required environment variables: `OPENAI_API_KEY`, `ANTHROPIC_API_KEY`,
`XAI_API_KEY`. The harness never asks for keys and never spends money unless a
key is already present in the environment.

## Grading

A fact is recovered only when the exact synthetic ground-truth value appears in
the model completion. Prompt text is excluded. `UNKNOWN` is not a recovery.

See [`docs/evidence/ai-evaluation.md`](../../docs/evidence/ai-evaluation.md)
for methodology, measured numbers, and limitations.
