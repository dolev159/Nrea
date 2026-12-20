# Competitor measurements

Fair head-to-head runner for NREA, BLA, Gitleaks, TruffleHog, Syft, and
Trivy. Tools are pinned by the versions printed at runtime. Secret scanners
are scored only on secret categories. Exposure tools are scored on maps,
symbols, source, and related release hygiene. SBOM tools are scored on
CycloneDX validity, component count, and speed.

Syft is **OUT_OF_SCOPE** for secrets and exposure. BLA is **OUT_OF_SCOPE**
for CycloneDX SBOM generation. Commercial protectors are not executed.

The runner uses the author-written labeled tree and relevant unseen public
labeled cases from `benchmarks/unseen-public/`.

```sh
cargo build --release --locked --bin nrea
python3 benchmarks/competitors/run.py --nrea ./target/release/nrea
```

Results:

- `benchmarks/results/competitors-summary.json`
- `benchmarks/results/competitors-summary.md`
- `benchmarks/results/competitor-6tool-summary.json`
- `benchmarks/results/competitor-6tool-summary.md`

Commercial protectors (VMProtect, Themida, PreEmptive) stay `NOT_MEASURED`
when no license is available.
