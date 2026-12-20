# NREA benchmark charts

These charts are generated from committed MEASURED evidence in
`benchmarks/results/` by `python3 docs/charts/generate_charts.py`.
They keep the dark/orange NREA palette. Do not treat public-corpus finding
counts as precision or recall. Do not treat first-party synthetic scores as
independent real-world accuracy.

Reproduce from a clone of `main` (`079da2c` or later) after installing
matplotlib:

```bash
python3 -m pip install matplotlib
python3 docs/charts/generate_charts.py
```

Every plotted number is loaded from the cited JSON file. Historical charts
that previously plotted the 100-program `baseline-summary.json` suite, the
BLA 3.10.15 14-file tree, or the 256 MiB Windows large-build run plot the
unified committed `benchmarks/results/` files below.

| Chart | Source file | Fields used |
|---|---|---|
| [detection-metrics-synthetic](detection-metrics-synthetic.svg) | `benchmarks/results/scanner-corpus-summary.json` | `metrics.tp` 817, `metrics.fp` 0, `metrics.fn` 0, `metrics.tn` 602 |
| [scanner-corpus-f1](scanner-corpus-f1.svg) | `benchmarks/results/scanner-corpus-summary.json` | `metrics.precision` 1.0, `metrics.recall` 1.0, `metrics.f1` 1.0 |
| [llm-re-resistance-tiers](llm-re-resistance-tiers.svg) | `benchmarks/results/scientific-eval-summary.json` | per-seed `logic_equivalence.static_extractor` and `runtime_oracle`; 3 seeds × 100 programs |
| [scientific-eval-3seed](scientific-eval-3seed.svg) | `benchmarks/results/scientific-eval-summary.json` | `evaluations[].seed` and per-seed successes |
| [nrea-vs-bla-f1](nrea-vs-bla-f1.svg) | `benchmarks/results/competitors-summary.json` | NREA category-aware F1 0.947368, NREA intersection 0.933333, BLA 3.10.16 intersection 0.857143, BLA all-labeled 0.75 |
| [nrea-vs-bla-detection](nrea-vs-bla-detection.svg) | `benchmarks/results/competitors-summary.json` | `labeled_tree.positives` 10; NREA category-aware TP 9; NREA path-level TP 10; BLA all-labeled TP 6 |
| [competitor-matrix-f1](competitor-matrix-f1.svg) | `benchmarks/results/competitors-summary.json` | NREA category-aware F1 0.947368; BLA 3.10.16 all-labeled F1 0.75; Gitleaks secrets F1 0.8; TruffleHog secrets F1 `None`, recall 0.0 |
| [public-corpus-findings](public-corpus-findings.svg) | `benchmarks/results/public-corpus.json` | `results[].nrea_findings` and `results[].bla_findings` |
| [real-world-oss-completeness](real-world-oss-completeness.svg) | `benchmarks/results/real-world-oss-results.json` | `aggregate.scanned` 70, `complete` 52, `incomplete` 18, `failed` 0, `file_count` 349961 |
| [vm-resistance](vm-resistance.svg) | `benchmarks/results/vm-resistance.json` | `unique_opcode_maps` 100, `tamper_rejection_percent` 100.0, `plaintext_leak_count` 0 |
| [scan-performance-labelled-corpus](scan-performance-labelled-corpus.svg) | `benchmarks/results/scalability-summary.json` | `file_count_scaling[].scan.seconds.median` for 100–100,000 files |
| [scalability-100k-files](scalability-100k-files.svg) | `benchmarks/results/scalability-summary.json` | same file-count medians; 100,000-file median 1.382973 s |
| [large-build-256mb](large-build-256mb.svg) | `benchmarks/results/scalability-summary.json` | `byte_size_scaling[].scan.seconds.median` for 10 MiB, 100 MiB, and 500 MiB trees |
| [scalability-500mb](scalability-500mb.svg) | `benchmarks/results/scalability-summary.json` | 500 MiB (`524288000` bytes) median 0.722155 s |

Headline MEASURED claims those files support:

- Scanner corpus: 60 projects, 1423 labeled cases, TP 817 / FP 0 / FN 0 / TN 602, F1 1.0. Complete scans: 59 / 60. The remaining incomplete scan is `wasm-delta` `bin/truncated.wasm`.
- Scientific eval: three seeds, 300 programs; plaintext static 300/300, obfuscated static 300/300, sealed VM static 0/300, runtime oracle 300/300. External frontier LLMs: `NOT_MEASURED` in `benchmarks/results/external-model-eval.json`.
- Competitor matrix: BLA 3.10.16, Gitleaks 8.30.1, TruffleHog 3.100.2. NREA category-aware F1 0.947368. Path-level F1 1.00 is inflated by `NREA-ASSET-001` on `config/secrets.json`. Commercial protectors: `NOT_MEASURED (no license)`.
- Real-world public OSS: 70 licensed GitHub repositories, 349961 files, 0 failures, 52/70 complete scans. Finding counts are not precision or recall.
- Scalability: 100,000-file scan median 1.382973 s (72307.992 files/s, peak RSS median 156604.0 KiB); 500 MiB scan median 0.722155 s (692.372 MiB/s, peak RSS median 28168.0 KiB).

The earlier 100-program suite and BLA 3.10.15 comparison remain historical
MEASURED evidence in other documents. These charts plot the unified committed
`benchmarks/results/` files.
