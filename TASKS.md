# NREA task queue (authoritative)

States: TODO / IN_PROGRESS / BLOCKED / IMPLEMENTED / VERIFIED / DONE. **IMPLEMENTED is not DONE**;
DONE requires acceptance evidence linked below.

| ID | Pri | Owner | Depends | Task | Acceptance criteria | Status | Evidence |
|---|---|---|---|---|---|---|---|
| T01 | P0 | core | — | Threat model, defensive boundaries, architecture, competitive review | Docs accurate, boundaries explicit, URLs/licenses verified | DONE | `docs/threat-model.md`, `docs/competitive-analysis.md`, `docs/architecture.md`, `THIRD_PARTY_NOTICES.md` |
| T02 | P0 | core | T01 | Rust workspace + policy schema + bounded fs traversal | fmt/clippy/tests; symlink/junction/root refusals; policy validation | DONE | `cargo test`, `fsutil.rs` tests, `bounded_walk...`, `security_extra` |
| T03 | P0 | scan | T02 | Exposure scanner + asset inventory + built-in secret patterns | Positive/negative fixture findings; deterministic ordering; XML map negative test | DONE | `scan_detects_exposures...`, `xml_map_files_are_not_flagged_as_source_maps`, raw scans |
| T04 | P0 | protect | T03 | Dry-run + staged protection + private archive + action log | Zero writes on dry-run; original unchanged; boundary refusals; truncated walk no dirs | DONE | `dry_run_writes_nothing`, `protect_refuses_unsafe_outputs`, `protect_verify_roundtrip...`, `security_extra` |
| T05 | P0 | integrity | T02 | Deterministic manifest + Ed25519 signing + verify/tamper | Identical manifest across runs; trusted/untrusted/malformed key behavior; tamper kinds | DONE | `protect_verify_roundtrip...`, `signatures_and_trusted_keys`, `tampering_is_detected` |
| T06 | P0 | report | T03 | JSON/SARIF/HTML reports + schemas + escaping + polished dashboard | Schema validation; XSS/no-external-URL tests; interactive filters without JS dependency | DONE | `scripts/validate-schemas.py` (checked=11), nrea-report 3 tests, dashboard preview |
| T07 | P0 | cli | T02-T06 | CLI commands + exit codes + doctor | init/keygen/doctor/scan/protect/verify/attest/compare/benchmark/sbom/report work | DONE | `integration.rs` (13), `security_extra.rs` (10), `scripts/demo.ps1` |
| T08 | P0 | fixtures | T02 | First-party .NET demo + real publish + self-test + MSBuild targets | Real `dotnet publish`, `--self-test` passes baseline and protected | DONE | `fixtures/dotnet-demo/`, `benchmarks/raw/dotnet-demo/` |
| T09 | P0 | fixtures | T02 | Generic + JavaScript release fixtures | Real files with intentional exposures | DONE | `fixtures/generic-release/`, `fixtures/javascript-demo/` |
| T10 | P1 | ai | T03,T07 | NREA AI Shield scan + deterministic baseline-vs-protected benchmark | Identical tasks, task/artifact hashes, MEASURED oracle | DONE | `benchmarks/raw/*/ai-benchmark.json`, `docs/benchmark-results.md` |
| T11 | P1 | ai | T10 | LLM harness + human task pack | Explicit spend flag + env key; fair ground-truth scoring; protocol documented | DONE | `scripts/run-ai-benchmark.py`, `benchmarks/tasks/human-tasks.md` |
| T12 | P1 | ai | T11 | Run LLM benchmark sessions (Nexus Auto) | Raw results with model ids, answers, usage, cost | DONE | `benchmarks/raw/*/llm-*.json` (baseline 22/22, protected 19/22, $0.0555) |
| T12b | P1 | ai | T11 | Run human benchmark sessions | Raw participant sheets, hidden variant labels | TODO (needs human participants) | NOT MEASURED |
| T13 | P1 | integrations | T07 | Unity UPM Editor package + build hook + real build | Real Unity Editor batchmode build, hook metadata, player self-test before/after | DONE | `fixtures/unity-demo/`, `scripts/unity-e2e.ps1`, `benchmarks/raw/unity-demo/` |
| T14 | P1 | integrations | T07 | JS wrapper + GitHub composite action + app-side verifiers | Real CLI + Node/.NET verifier tests pass | DONE | `integrations/javascript/`, `integrations/github-actions/`, `integrations/dotnet/NreaVerifier.cs` |
| T15 | P1 | supply | T07 | Built-in CycloneDX SBOM + doctor external tool detection | SBOM output; missing tools UNKNOWN/SKIPPED | DONE | integration test, `benchmarks/raw/*/sbom.json` |
| T16 | P2 | supply | T15 | External tool adapters (gitleaks/syft/osv/trivy/cosign) | Bounded run, redacted findings, relative paths, missing => UNKNOWN | DONE (gitleaks live-tested; syft adapter; osv/trivy/cosign detection only) | `docs/external-tools.md`, nrea-scan tests (7) |
| T16b | P1 | integrity | T05 | Provenance attestation (in-toto/SLSA-style, Ed25519) | Sign + verify + tamper/wrong-key tests; schema + docs | DONE | `crates/nrea-cli/tests/provenance.rs` (4), `docs/provenance.md`, raw provenance files |
| T17 | P0 | qa | T04-T09 | Security-sensitive integration tests | Dry-run, staging, traversal, symlink, tamper, signatures, malformed, timeout, bounded read | DONE | `cargo test --workspace` (49 tests) |
| T18 | P0 | qa | T17 | CI workflow + release workflow | fmt, clippy, tests, schema validation, secret scan; tag release builds | DONE | `.github/workflows/ci.yml`, `.github/workflows/release.yml`; GitHub Actions run 49819818697 green; release workflow run 49819283575 green |
| T19 | P0 | release | T17 | Full benchmark run + raw evidence + dashboards + LLM | 4 fixtures, raw JSON, dashboards, summary | DONE | `benchmarks/raw/`, `benchmarks/results/`, `docs/benchmark-results.md` |
| T20 | P0 | release | T19 | Clean-environment installation test | Windows + Linux clean PATH standalone pipeline; full Linux test suite | DONE | `docs/release-candidate.md`, `docs/release-candidate-linux.md`, `scripts/linux-e2e.sh` |
| T21 | P1 | docs | T07,T19 | README, support matrix, release gates, launch drafts, video script | Docs match behavior; drafts not published | DONE | `README.md`, `docs/`, `RELEASE-GATES.md` |
| T22 | P1 | release | T18,T20 | Release binaries + tag + submission package | Built artifacts, tag, GitHub release, submission checklist complete | IN_PROGRESS (tag v0.1.0 + GitHub release assets live; video/submission pending) | https://github.com/dolev159/Nrea/releases/tag/v0.1.0 |
