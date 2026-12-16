# NREA task queue (authoritative)

States: TODO / IN_PROGRESS / BLOCKED / IMPLEMENTED / VERIFIED / DONE. **IMPLEMENTED is not DONE**;
DONE requires acceptance evidence linked below.

| ID | Pri | Owner | Depends | Task | Acceptance criteria | Status | Evidence |
|---|---|---|---|---|---|---|---|
| T01 | P0 | core | — | Threat model, defensive boundaries, architecture, competitive review | Docs accurate, boundaries explicit, URLs/licenses verified | DONE | `docs/threat-model.md`, `docs/competitive-analysis.md`, `docs/architecture.md`, `THIRD_PARTY_NOTICES.md` |
| T02 | P0 | core | T01 | Rust workspace + policy schema + bounded fs traversal | fmt/clippy/tests; symlink/junction/root refusals; policy validation | DONE | `cargo test`, `fsutil.rs` tests, `bounded_walk...` integration test |
| T03 | P0 | scan | T02 | Exposure scanner + asset inventory + built-in secret patterns | Positive/negative fixture findings; deterministic ordering | DONE | `scan_detects_exposures...`, `benchmarks/raw/*/scan-baseline.json` |
| T04 | P0 | protect | T03 | Dry-run + staged protection + private archive + action log | Zero writes on dry-run; original unchanged; boundary refusals | DONE | `dry_run_writes_nothing`, `protect_refuses_unsafe_outputs`, `protect_verify_roundtrip...` |
| T05 | P0 | integrity | T02 | Deterministic manifest + Ed25519 signing + verify/tamper | Identical manifest across runs; trusted/untrusted key behavior; tamper kinds | DONE | `protect_verify_roundtrip...`, `signatures_and_trusted_keys`, `tampering_is_detected` |
| T06 | P0 | report | T03 | JSON/SARIF/HTML reports + schemas + escaping | Required keys + JSON Schema validation; XSS escaping test | DONE | `scripts/validate-schemas.py` (checked=9 failed=0), `html_output_escapes...` |
| T07 | P0 | cli | T02-T06 | CLI commands + exit codes + doctor | init/keygen/doctor/scan/protect/verify/compare/benchmark/sbom/report work | DONE | `crates/nrea-cli/tests/integration.rs`, `scripts/demo.ps1` |
| T08 | P0 | fixtures | T02 | First-party .NET demo + real publish + self-test + MSBuild targets | Real `dotnet publish`, `--self-test` passes baseline and protected | DONE | `fixtures/dotnet-demo/`, `benchmarks/raw/dotnet-demo/` |
| T09 | P0 | fixtures | T02 | Generic + JavaScript release fixtures | Real files with intentional exposures | DONE | `fixtures/generic-release/`, `fixtures/javascript-demo/` |
| T10 | P1 | ai | T03,T07 | NREA AI Shield scan + deterministic baseline-vs-protected benchmark | Identical tasks, task/artifact hashes, MEASURED oracle, NOT MEASURED model runs | DONE | `benchmarks/raw/*/ai-benchmark.json`, `docs/benchmark-results.md` |
| T11 | P1 | ai | T10 | Optional LLM harness + human task pack | Harness requires explicit spend flag + env key; human protocol documented | IMPLEMENTED | `scripts/run-ai-benchmark.py`, `benchmarks/tasks/human-tasks.md` |
| T12 | P1 | ai | T11 | Run LLM/human benchmark sessions | Raw results with authorized models/participants | TODO (owner spend approval needed for LLM) | NOT MEASURED |
| T13 | P1 | integrations | T07 | Unity UPM Editor package + build hook | Real Unity Editor build acceptance | IMPLEMENTED (Experimental) | `integrations/unity/`, stub compile only |
| T14 | P1 | integrations | T07 | JS wrapper + GitHub composite action | Works with real CLI | DONE | `integrations/javascript/`, `integrations/github-actions/` |
| T15 | P1 | supply | T07 | Built-in CycloneDX SBOM + doctor external tool detection | SBOM output; missing tools UNKNOWN/SKIPPED | DONE | `compare_benchmark_ai...` test, `benchmarks/raw/*/sbom.json` |
| T16 | P2 | supply | T15 | External tool adapters execution (gitleaks/syft/osv/trivy/cosign) | Parse structured output when tools installed | TODO | Tools not installed on build machine; currently detected only |
| T17 | P0 | qa | T04-T09 | Security-sensitive integration tests | Dry-run, staging, traversal, symlink, tamper, signatures, malformed, timeout | DONE | `cargo test --workspace` |
| T18 | P0 | qa | T17 | CI workflow | fmt, clippy, tests, schema validation, secret scan | IMPLEMENTED (not yet observed on GitHub Actions) | `.github/workflows/ci.yml` |
| T19 | P0 | release | T17 | Full benchmark run + raw evidence + dashboards | 3 fixtures, raw JSON, dashboards, summary | DONE | `benchmarks/raw/`, `benchmarks/results/`, `docs/benchmark-results.md` |
| T20 | P0 | release | T19 | Clean-machine installation test | Fresh OS/VM or clean environment run | IN_PROGRESS (standalone binary tested outside repo; fresh OS/VM pending) | `docs/release-candidate.md` |
| T21 | P1 | docs | T07,T19 | README, support matrix, release gates, launch drafts, video script | Docs match behavior; drafts not published | DONE | `README.md`, `docs/`, `RELEASE-GATES.md` |
| T22 | P1 | release | T18,T20 | Release binaries + tag + submission package | Built artifacts, clean install, submission checklist complete | TODO | Pending G23 + owner submission |
