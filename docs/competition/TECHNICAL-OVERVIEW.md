# Technical overview

NREA is a Rust workspace with one CLI, `nrea`. Current workspace version: `2.0.0`. This pack is written for the v2.0.0 stable tree and is ready for the later v2.1 documentation wave.

## Pipeline

1. `scan` walks a release directory with policy limits and fail-closed completeness.
2. `plan` writes an advisory remediation plan. It does not modify files.
3. `protect` copies runtime files into a new directory, removes or archives prohibited files, optionally virtualizes `.nrea`, `// nrea-vm` JavaScript, and a documented WASM subset, strips native debug metadata where safe, and can write an Ed25519-signed manifest.
4. `verify` checks hashes, unexpected files, signatures, and native seals.
5. Reports: JSON, SARIF 2.1.0, and a self-contained HTML dashboard with verdict, severity charts, local search/filter/sort, and escaped finding cards.

Native handling is stripping plus a signed seal. It is not native lifting.

## Trust boundary

The CLI is local-first. Reports stay on disk. SHA-256 checks integrity. Authenticity requires a trusted public key supplied out of band. A user-controlled client is not a confidentiality boundary.

## MEASURED evidence on the v2.0.0 tree

Committed files under `benchmarks/results/`:

- Scanner corpus F1 **0.976832** (TP 780 / FP 0 / FN 37 / TN 602) on 60 synthetic projects and 1,423 labeled cases. Source: `scanner-corpus-summary.json`.
- Scientific eval, three seeds: plaintext static 100/100 per seed, sealed static 0/100, runtime oracle 100/100. External LLMs **NOT_MEASURED**. Source: `scientific-eval-summary.json`.
- Competitor matrix: NREA category-aware F1 **0.947368**, BLA 3.10.16 all-labeled F1 **0.75**, Gitleaks secrets F1 **0.80**, TruffleHog secrets recall **0.00**. Commercial protectors **NOT_MEASURED (no license)**. Source: `competitor-summary.json`.
- Scalability: 100,000-file scan median **1.449567 s**; 500 MiB scan median **1.07048 s**. Source: `performance-scalability.json`.

Atlas Board demo, MEASURED on 2026-12-20 with `nrea 2.0.0`: findings 7 → 0, smoke `ATLAS_BOARD_PASS checksum=32`, signed verify OK, one-byte tamper FAIL.

Details: [V2-EVIDENCE-INDEX.md](../V2-EVIDENCE-INDEX.md), [ARCHITECTURE.md](../ARCHITECTURE.md), [THREAT-MODEL.md](../../THREAT-MODEL.md), [charts](../charts/README.md).
