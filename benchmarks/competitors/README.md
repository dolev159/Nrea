# Competitor measurements

Fair head-to-head runner for Wave 1D. Tools are pinned by the versions
printed at runtime. Secret scanners are scored only on secret categories.
SCA tools are recorded as coverage observations. Commercial protectors are
not executed.

```sh
cargo build --release --locked --bin nrea
python3 benchmarks/competitors/run.py --nrea ./target/release/nrea
```

Results: `benchmarks/results/competitor-summary.json`.
Interpretation: `docs/research/COMPETITOR-MATRIX.md`.
