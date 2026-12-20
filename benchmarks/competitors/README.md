# Competitor measurements

Fair head-to-head runner for Wave 1D. Tools are pinned by the versions
printed at runtime. Secret scanners are scored only on secret categories.
SCA tools are recorded as coverage observations. Commercial protectors are
not executed.

```sh
cargo build --release --locked --bin nrea
python3 benchmarks/competitors/run.py --nrea ./target/release/nrea
```

Results: `benchmarks/results/competitors-summary.json` and
`benchmarks/results/competitors-summary.md`.
Interpretation: `docs/research/COMPETITOR-MATRIX.md`.
Commercial protectors (VMProtect, Themida, PreEmptive) stay `NOT_MEASURED`
when no license is available.
