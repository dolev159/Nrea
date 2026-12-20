# Hardened scientific evaluation

This directory upgrades the 100-program reverse-engineering suite with:

- three deterministic seeds
- train / dev / held-out partitions per seed
- duplicate-program detection across splits and seeds
- functional correctness checks against `nrea vm eval`
- Wilson 95% confidence intervals
- an explicit status taxonomy
- an external-model harness that records `NOT_MEASURED` unless a submission
  is actually scored

The original single-seed suite remains in `benchmarks/llm-re-benchmark/suite/`.
This harness does not replace that historical artifact.

```sh
cargo build --release --locked --bin nrea
python3 benchmarks/scientific-eval/run.py --nrea ./target/release/nrea
```

Missing submissions are `MISSING_SUBMISSION`, never successful protection.
Unrun frontier models are `NOT_MEASURED`.
