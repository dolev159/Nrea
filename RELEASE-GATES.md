# NREA v0.1.0 release acceptance gates

Release candidate: **0.1.0-rc.1** (commit containing this file; evidence tied to 2026-12-16 runs).
Never mark a gate PASS without evidence. PARTIAL/NOT PASS is reported honestly.

| Gate | Requirement | Status | Evidence |
|---|---|---|---|
| G01 | Rust formatting passes | PASS | `cargo fmt --all -- --check` (run in CI + local) |
| G02 | Lint checks pass | PASS | `cargo clippy --workspace --all-targets -- -D warnings` |
| G03 | Mandatory unit tests pass | PASS | `cargo test --workspace` (9 unit tests: core 6, report 1, scan 2) |
| G04 | Mandatory integration tests pass | PASS | `crates/nrea-cli/tests/integration.rs` (11 tests) |
| G05 | Real .NET release completes entire pipeline | PASS | `fixtures/dotnet-demo` real `dotnet publish`; `benchmarks/raw/dotnet-demo/`; self-test 5/5 both |
| G06 | Generic release auditing works | PASS | `benchmarks/raw/generic-release/`; integration fixture tests |
| G07 | Dry-run performs zero writes | PASS | `dry_run_writes_nothing` test; `benchmarks/raw/*/protect-dryrun.json` |
| G08 | Protection cannot escape staging boundaries | PASS | `protect_refuses_unsafe_outputs` (output inside source, non-empty output, private dir inside output); `validate_rel`/`ensure_within`; traversal tests |
| G09 | Original artifacts remain unchanged | PASS | `protect_verify_roundtrip_original_unchanged_and_manifest_deterministic` (tree hash before/after) |
| G10 | Manifest verification works | PASS | `verify.json` OK for all 3 fixtures; `missing_manifest_is_reported` |
| G11 | Signature verification works | PASS | `signatures_and_trusted_keys` (trusted key OK, wrong key fails, tampered sig fails); `scripts/demo.ps1` |
| G12 | Controlled tampering is detected | PASS | `tampering_is_detected` (modified/missing/unexpected); `benchmarks/raw/*/verify-tampered.json` |
| G13 | Exposure findings are reproducible | PASS | Deterministic sorted scanner + identical manifest across runs; raw scan JSONs committed |
| G14 | JSON report validates against its schema | PASS | `python scripts/validate-schemas.py` → `checked=9 failed=0`; `schemas/report.schema.json` |
| G15 | HTML report renders safely | PASS | `html_output_escapes_dynamic_content`; `html::tests::escapes_html_metacharacters` |
| G16 | Missing capabilities are reported accurately | PASS | `doctor` JSON lists missing tools with UNKNOWN/SKIPPED; scan capabilities mark binary rewriting unsupported; support matrix |
| G17 | Baseline and prepared-artifact benchmarks have raw evidence | PASS | `benchmarks/raw/*/ai-benchmark.json`, `benchmark-*.json`; `docs/benchmark-results.md` |
| G18 | Functional compatibility is verified | PASS | dotnet self-test 5/5 both; JS 5/5 both; generic not executable => NOT MEASURED (honest) |
| G19 | Performance overhead is measured | PASS (memory NOT MEASURED) | Per-run wall-clock ms in `benchmark-*.json`; memory honestly NOT MEASURED |
| G20 | License audit passes | PASS | `THIRD_PARTY_NOTICES.md`; all workspace deps MIT/Apache-2.0/BSD-3-Clause compatible; NREA MIT |
| G21 | No known critical security defect remains | PASS (self-review, not external audit) | `SECURITY.md`; code review; path/symlink/tamper/HTML tests |
| G22 | Documentation matches implemented behavior | PASS | README/support matrix/benchmark docs reviewed against CLI flags and raw outputs |
| G23 | Installation is tested on a clean environment | **NOT PASS (PARTIAL)** | Standalone `nrea.exe` runs outside repo with empty PATH; fresh OS/VM test still pending (`docs/release-candidate.md`) |
| G24 | Support matrix is accurate | PASS | `docs/support-matrix.md` marks Unity Experimental, native experimental, others Planned/Unsupported |
| G25 | Working Buildathon demo exists | PASS (video pending) | `scripts/demo.ps1`, dashboards in `benchmarks/results/`; human-narrated video script ready but not recorded |
| G26 | Nexus-assisted development evidence exists | PASS | `docs/evidence/SESSIONS.md`, `COMMITS.md`, `docs/NEXUS-LOG.md`, `docs/nexus-build-log.md` |
| G27 | Release contains no excluded functionality | PASS | No anti-debug/anti-VM/prompt injection/analyzer disruption/DRM bypass/kernel components; boundaries documented |

## Release decision

**0.1.0-rc.1 is a release candidate, not a final release.** G01–G22 and G24–G27 pass with evidence.
G23 (clean-machine installation) is PARTIAL/NOT PASS, so v0.1.0 final is not declared yet. Remaining
items: fresh-environment install verification, release binaries, human-narrated demo video, submission.
