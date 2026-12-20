# Scanner validation corpus

Deterministic generator and runner for the Wave 1D public evaluation corpus.

- `generate.py` writes 60 synthetic release layouts across 10 technology
  categories and 1,000+ independently labeled cases into
  `benchmarks/raw/scanner-corpus/` (gitignored work tree).
- `labeling-policy.md` is the ground-truth policy. Labels are not copied from
  scanner output.
- `run.py` invokes the real `nrea` release binary and writes
  `benchmarks/results/scanner-corpus-summary.json`.

```sh
cargo build --release --locked --bin nrea
python3 benchmarks/scanner-corpus/generate.py
python3 benchmarks/scanner-corpus/run.py --nrea ./target/release/nrea
```

The corpus is first-party. Scores are not independent real-world accuracy.
Unsupported formats, including WebAssembly version 13, are recorded separately
and are never treated as clean.
