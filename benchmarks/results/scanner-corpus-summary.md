# Scanner corpus results

Generated: `2026-12-20T13:15:37Z`  
Scanner: `nrea 2.0.0`  
Measurement: **MEASURED**

This corpus is first-party and synthetic. Scores are regression evidence, not independent real-world accuracy.

## Corpus

- Projects: 60
- Technology categories: 10
- Labeled cases: 1423
- Positive / negative / unsupported: 817 / 602 / 4

## Headline metrics (labeled cases only)

- TP 817 / FP 0 / FN 0 / TN 602
- Precision 1.0 (Wilson 95% 0.99532–1.0)
- Recall 1.0 (Wilson 95% 0.99532–1.0)
- F1 1.0
- FPR 0.0 / FNR 0.0

## Scan accounting

- Complete scans: 59 / 60
- Incomplete scans: 1
- Raw findings: 957
- Unique findings: 957
- Duplicate findings: 0
- Unlabeled observations: 0
- Unsupported files recorded: 4
- Wall time: 0.283099 s
- Peak RSS: 8748 KiB
- Throughput: 7728.733 files/s, 0.854 MiB/s

## Unsupported formats

- `wasm-bravo` `bin/legacy-v13.wasm`: WebAssembly version 13 is not a core v1 module; same class as the MDN simple.wasm case.
- `wasm-delta` `bin/truncated.wasm`: Truncated WASM header cannot be inspected as a complete module.
- `wasm-echo` `bin/legacy-v13.wasm`: WebAssembly version 13 is not a core v1 module; same class as the MDN simple.wasm case.
- `wasm-foxtrot` `bin/legacy-v13.wasm`: WebAssembly version 13 is not a core v1 module; same class as the MDN simple.wasm case.

## Previously investigated public cases

- MDN WebAssembly v13: NREA accepts only core WebAssembly v1. MDN other-examples/simple.wasm is version 13 (00 61 73 6d 0d 00 00 00). The scanner now classifies a readable non-v1 header as unsupported without marking the rest of the scan incomplete; truncated modules still fail closed.
- Phaser 3.80.1: Default max_file_read_bytes of 1 MiB skipped 28 Phaser files. Raising the limit to 64 MiB completed the scan with 2085 findings, mostly NREA-SRC-001 on shipped source. Finding counts are not precision/recall.

## Reproduce

```sh
cargo build --release --locked --bin nrea
python3 benchmarks/scanner-corpus/generate.py
python3 benchmarks/scanner-corpus/run.py --nrea ./target/release/nrea
```

