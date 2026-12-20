# V2 evidence index

Single index of Wave 2 independent measurements and the committed artifacts they check. Unavailable external LLM or licensed-tool comparisons are **NOT_MEASURED**. Numbers below were executed; they are not fabricated.

Host: Linux 6.12.120+, rustc 1.100.1, Python 3.12.3, Node v22.24.0.  
Baseline commit: `17e9a4c13c0f12c8e7b133ce51703dc826e79b48`.  
Binary: `nrea 1.3.1`.

## Workspace gates

| Command | Result |
|---|---|
| `cargo fmt --all -- --check` | exit 0 |
| `cargo clippy --workspace --all-targets -- -D warnings` | exit 0 |
| `python3 scripts/check-version-consistency.py` | PASSED v1.3.1 |
| `python3 tools/secret_scan.py --worktree` | exit 0 |
| `python3 tools/secret_scan.py --rev HEAD` | exit 0 |
| `cargo audit --deny warnings` | exit 0, 204 crates |

### Five consecutive `cargo test --workspace` runs

| Run | Suites | Passed | Failed | Ignored | Elapsed |
|---|---:|---:|---:|---:|---:|
| 1 | 58 | 473 | 0 | 0 | 64.453 s |
| 2 | 58 | 473 | 0 | 0 | 24.847 s |
| 3 | 58 | 473 | 0 | 0 | 23.038 s |
| 4 | 58 | 473 | 0 | 0 | 23.755 s |
| 5 | 58 | 473 | 0 | 0 | 24.075 s |

Run 1 includes a cold compile.

After the first Wave 2 commit `516874a`, five more consecutive `cargo test --workspace` runs passed: 58 suites, 473 passed, 0 failed, 0 ignored. Times: 20.576 s, 20.658 s, 22.613 s, 21.120 s, 21.716 s. Post-commit `cargo fmt`, Clippy `-D warnings`, version consistency, and secret scans `--worktree`, `--rev HEAD`, and `--range origin/main..HEAD` also exited 0.

## Python and docs gates

- `scripts/test_version_consistency.py`: 19 OK
- `scripts/test_installer_lifecycle.py`: 12 OK, skipped=1 (`pwsh` absent)
- `scripts/test_install_shell.py`: 6 OK
- license compatibility: 204 packages
- docs links on the Wave 1 tree: files=158, broken=0
- workflow hardening: 6 workflows PASSED
- Wave 2 schema tests: `scripts/test_validate_schemas.py` 4 OK

## CLI and schemas

Every top-level command in `nrea --help` was exercised: `init`, `doctor`, `keygen`, `scan`, `plan`, `protect`, `vm`, `harden`, `assets`, `attest`, `verify`, `compare`, `benchmark`, `sbom`, `report`, `ai`, `completions`.

Expected non-zero exits included scan findings (`1`), tamper verify (`1`), unknown completion shell (`2`), and missing-directory usage (`2`).

Live JSON versus schemas: checked=50 failed=0, covering scan, report, plan, protect, verify, compare, benchmark, doctor, SBOM, assets, AI scan, SARIF, provenance, manifest, and policy.

## Real-world apps reproduced by Wave 2

| Sample | Findings before → after | Smoke after | Tamper | Notes |
|---|---|---|---|---|
| 04 Tideclock | 7 → 2 | PASS `TIDECLOCK_PASS score=65` | detected | complete scans |
| 10 Atlas Board | 7 → 0 | PASS `ATLAS_BOARD_PASS checksum=32` | detected | nine-step demo sample |
| 11 Cask Meter | 9 → 3 | PASS `CASK_METER_PASS score=80` | detected | post-protect scan incomplete: empty `.gnu_debuglink` |

Committed full-lab record: [`examples/real-world/results.json`](../examples/real-world/results.json) (12/12 PASS, Wave 1C).

## Benchmarks

### Scanner corpus

Committed: [`benchmarks/results/scanner-corpus-summary.md`](../benchmarks/results/scanner-corpus-summary.md)  
Wave 2 rerun: TP 780 / FP 0 / FN 37 / TN 602; precision 1.0; recall 0.954712; F1 0.976832; complete 56/60.  
Wave 2 wall time 0.422317 s, peak RSS 8140 KiB. Committed wall time 0.27437 s, peak RSS 8260 KiB. Classification metrics matched; timings are host-specific.

### Scalability

Committed: [`benchmarks/performance/SCALABILITY-RESULTS.md`](../benchmarks/performance/SCALABILITY-RESULTS.md)

| Scale | Committed median s | Wave 2 median s |
|---|---:|---:|
| 100 files | 0.004925 | 0.006896 |
| 1,000 files | 0.016739 | 0.022841 |
| 10,000 files | 0.142477 | 0.180278 |
| 50,000 files | 0.723027 | 0.947396 |
| 100,000 files | 1.449567 | 1.813573 |
| 10 MB | 0.029046 | 0.031651 |
| 100 MB | 0.213155 | 0.268289 |
| 500 MB | 1.07048 | 1.318785 |

All Wave 2 scalability scans completed. The committed budgets remain the Wave 1D record; Wave 2 did not overwrite them.

### Scientific evaluation

Wave 2 rerun, seeds 20261220 / 20261221 / 20261222: duplicate detection clean; each seed plaintext 100/100, sealed static 0/100, runtime 100/100. External frontier LLMs: **NOT_MEASURED**.

### Competitors

Committed matrix: [`docs/research/COMPETITOR-MATRIX.md`](research/COMPETITOR-MATRIX.md). Wave 2 did not reinstall BLA, Gitleaks, TruffleHog, Syft, or Trivy. Those Wave 2 reruns are **NOT_MEASURED**. Commercial protectors remain **NOT_MEASURED (no license)**.

## Demos and examples

- `bash scripts/demo_60s.sh ./target/release/nrea` → `DEMO_60S: PASS`
- `bash examples/validate-all.sh` → `ALL EXAMPLES: PASS`
- Nine-step Atlas Board demo: [`docs/competition/DEMO-3MIN.md`](competition/DEMO-3MIN.md)

## Schemas, workflows, docs

- Schemas: [`schemas/`](../schemas/)
- Workflows: [`.github/workflows/ci.yml`](../.github/workflows/ci.yml), [`nrea-reusable-scan.yml`](../.github/workflows/nrea-reusable-scan.yml)
- Branch audit: [`scripts/branch-audit-report.md`](../scripts/branch-audit-report.md)
- Board / gates / readiness: [V2-ENGINEERING-BOARD.md](V2-ENGINEERING-BOARD.md), [V2-QUALITY-GATES.md](V2-QUALITY-GATES.md), [V2-RELEASE-READINESS.md](V2-RELEASE-READINESS.md)
- Competition pack: [competition/SUBMISSION.md](competition/SUBMISSION.md)
