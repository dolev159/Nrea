# NREA benchmarks

- `tasks/` — first-party synthetic task suites (`generic-release.json`, `javascript-demo.json`,
  `dotnet-demo.json`) and the equivalent human task pack (`human-tasks.md`).
- `raw/<fixture>/` — raw JSON evidence from the last `scripts/run-benchmarks.ps1` run:
  scan baseline/protected, protect dry-run/apply, verify, tampered verify, compare, benchmark,
  AI Shield scan/benchmark, SBOM.
- `results/` — self-contained HTML dashboards for each fixture, plus Wave 1D
  machine-readable summaries.
- `scanner-corpus/` — deterministic 60-project / 1,000+ labeled scanner corpus.
- `scientific-eval/` — multi-seed 100-program scientific evaluation.
- `competitors/` — pinned open-source competitor measurements.
- `performance/` — scalability lab for 100–100,000 files and 10–500 MB trees.

See [../docs/benchmark-methodology.md](../docs/benchmark-methodology.md),
[../docs/benchmark-results.md](../docs/benchmark-results.md), and
[../docs/research/EVALUATION-METHODOLOGY.md](../docs/research/EVALUATION-METHODOLOGY.md).

Reproduce:

```powershell
powershell -ExecutionPolicy Bypass -File scripts/run-benchmarks.ps1
python scripts/validate-schemas.py
```

Optional LLM harness (requires explicit `--confirm-spend` and an API key env var; not run by default):

```sh
python scripts/run-ai-benchmark.py --provider fireworks --model <model-id> \
  --release fixtures/dotnet-demo/artifacts/release \
  --tasks benchmarks/tasks/dotnet-demo.json --confirm-spend \
  --out benchmarks/raw/dotnet-demo/llm-baseline.json
```
