# Scanner corpus results

Generated: `2026-12-20T01:27:12Z`  
Scanner: `nrea 1.3.1`  
Measurement: **MEASURED**

This corpus is first-party and synthetic. Scores are regression evidence, not independent real-world accuracy.

## Corpus

- Projects: 60
- Technology categories: 10
- Labeled cases: 1423
- Positive / negative / unsupported: 817 / 602 / 4

## Headline metrics (labeled cases only)

- TP 780 / FP 0 / FN 37 / TN 602
- Precision 1.0 (Wilson 95% 0.995099–1.0)
- Recall 0.954712 (Wilson 95% 0.938201–0.966967)
- F1 0.976832
- FPR 0.0 / FNR 0.045288

## Scan accounting

- Complete scans: 56 / 60
- Incomplete scans: 4
- Raw findings: 915
- Unique findings: 915
- Duplicate findings: 0
- Unlabeled observations: 0
- Unsupported files recorded: 4
- Wall time: 0.27437 s
- Peak RSS: 8260 KiB
- Throughput: 7974.623 files/s, 0.882 MiB/s

## Unsupported formats

- `wasm-bravo` `bin/legacy-v13.wasm`: WebAssembly version 13 is not a core v1 module; same class as the MDN simple.wasm case.
- `wasm-delta` `bin/truncated.wasm`: Truncated WASM header cannot be inspected as a complete module.
- `wasm-echo` `bin/legacy-v13.wasm`: WebAssembly version 13 is not a core v1 module; same class as the MDN simple.wasm case.
- `wasm-foxtrot` `bin/legacy-v13.wasm`: WebAssembly version 13 is not a core v1 module; same class as the MDN simple.wasm case.

## Previously investigated public cases

- MDN WebAssembly v13: NREA accepts only core WebAssembly v1. MDN other-examples/simple.wasm is version 13 (00 61 73 6d 0d 00 00 00) and fail-closes the scan as incomplete rather than classifying the file as unsupported.
- Phaser 3.80.1: Default max_file_read_bytes of 1 MiB skipped 28 Phaser files. Raising the limit to 64 MiB completed the scan with 2085 findings, mostly NREA-SRC-001 on shipped source. Finding counts are not precision/recall.

## Reproduce

```sh
cargo build --release --locked --bin nrea
python3 benchmarks/scanner-corpus/generate.py
python3 benchmarks/scanner-corpus/run.py --nrea ./target/release/nrea
```

