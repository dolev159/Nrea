# Competitor comparison results

Generated: `2026-12-20T13:21:44Z`  
Measurement: **MEASURED**  
NREA: `nrea 2.0.0`

Scores below are from the author-written labeled tree. They are not
independent real-world accuracy. Secret scanners are scored only on
secret categories. Syft and Trivy are coverage observations.

## Tool versions

| Tool | Version | Status |
|---|---|---|
| nrea | `nrea 2.0.0` | EVALUATED |
| bla | `3.10.16` | EVALUATED |
| gitleaks | `8.30.1` | EVALUATED |
| trufflehog | `trufflehog 3.100.2` | EVALUATED |
| syft | `1.58.0` | EVALUATED |
| trivy | `0.77.0` | EVALUATED |

## Labeled-tree scores

- NREA path-level all-labeled: TP 10 / FP 0 / FN 0 / TN 7 / F1 1.0 / 1.915779 s
- NREA category-aware: TP 9 / FP 0 / FN 1 / TN 7 / F1 0.947368 / 1.915779 s
- NREA intersection: TP 7 / FP 0 / FN 1 / TN 7 / F1 0.933333 / 1.915779 s
- NREA secrets: TP 2 / FP 0 / FN 1 / TN 7 / F1 0.8 / 1.915779 s
- BLA all-labeled: TP 6 / FP 0 / FN 4 / TN 7 / F1 0.75
- BLA intersection: TP 6 / FP 0 / FN 2 / TN 7 / F1 0.857143
- gitleaks secrets: TP 2 / FP 0 / FN 1 / TN 7 / F1 0.8 / 0.417733 s
- trufflehog secrets: TP 0 / FP 0 / FN 3 / TN 7 / F1 None / 2.379704 s
- syft: status EVALUATED; exposure F1 NOT_MEASURED
- trivy: status EVALUATED; exposure F1 NOT_MEASURED

## Coverage sample (finding counts, not accuracy)

| Project | NREA findings | NREA complete | NREA s | BLA findings | BLA status | BLA s |
|---|---:|---|---:|---:|---|---:|
| `javascript-alpha` | 16 | True | 1.957136 | 1 | partial | 0.202572 |
| `typescript-charlie` | 19 | True | 1.996427 | 1 | partial | 0.186823 |
| `wasm-bravo` | 21 | False | 1.880056 | 1 | partial | 0.179913 |
| `godot-alpha` | 18 | True | 1.919151 | 1 | partial | 0.186334 |
| `native-alpha` | 18 | True | 2.056183 | 1 | partial | 0.193979 |
| `electron-alpha` | 16 | True | 2.002077 | 1 | partial | 0.215855 |

## Commercial protectors

- vmprotect: **NOT_MEASURED** — NOT_MEASURED (no license): VMProtect is a commercial native protector and was not installed or executed on this VM.
- themida: **NOT_MEASURED** — NOT_MEASURED (no license): Themida is a commercial native protector and was not installed or executed on this VM.
- preemptive: **NOT_MEASURED** — NOT_MEASURED (no license): PreEmptive Dotfuscator is a commercial .NET obfuscator and was not installed or executed on this VM.

## Reproduce

```sh
cargo build --release --locked --bin nrea
python3 benchmarks/competitors/run.py --nrea ./target/release/nrea
```

