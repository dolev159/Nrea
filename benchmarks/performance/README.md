# Performance and scalability lab

Deterministic generators write synthetic release trees under `/tmp/nrea-perf-lab`.
No large fixture blobs are committed.

Default scanner `max_files` is 20,000. This lab uses
`raised-limits.policy.json` so 50,000- and 100,000-file trees can complete.

```sh
cargo build --release --locked --bin nrea
python3 benchmarks/performance/run_scalability.py --nrea ./target/release/nrea
```

Results: `benchmarks/results/performance-scalability.json` and
`SCALABILITY-RESULTS.md`.
