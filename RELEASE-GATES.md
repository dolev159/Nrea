# NREA v0.1.0 release acceptance gates

Historical gates only. For the development checkout see [current blockers](ENGINEERING-STATUS.md) and the [owner checklist](docs/SUBMISSION-CHECKLIST.md). Do not transfer PASS labels to another commit.

Release candidate: **0.1.0** (commit containing this file; evidence tied to 2026-12-16 runs).
Never mark a gate PASS without evidence. Partial/NOT PASS is reported honestly.

| Gate | Requirement | Status | Evidence |
|---|---|---|---|
| G01 | Rust formatting passes | PASS | `cargo fmt --all -- --check` (local Windows + WSL Linux) |
| G02 | Lint checks pass | PASS | `cargo clippy --workspace --all-targets -- -D warnings` |
| G03 | Mandatory unit tests pass | PASS | `cargo test --workspace`: core 6, integrity 5, report 3, scan 7, benchmark 1 = 22 unit tests |
| G04 | Mandatory integration tests pass | PASS | `crates/nrea-cli/tests/integration.rs` (13), `provenance.rs` (4), `security_extra.rs` (10) = 27 integration tests; all 49 tests pass on Windows and WSL Linux |
| G05 | Real .NET release completes entire pipeline | PASS | `fixtures/dotnet-demo` real `dotnet publish`; `benchmarks/raw/dotnet-demo/`; self-test 5/5 both; signed verify + provenance + tamper |
| G06 | Generic release auditing works | PASS | `benchmarks/raw/generic-release/`; integration fixture tests; Linux clean-PATH e2e |
| G07 | Dry-run performs zero output/archive writes | PASS | `dry_run_writes_nothing`, `dry_run_audit_profile_plans_no_actions` (optional external adapters may use OS temp files); `benchmarks/raw/*/protect-dryrun.json`; Unity dry-run. Historical pre-cycle-49 dry-run snapshots and current wording tests are documented in `benchmarks/raw/README.md` |
| G08 | Protection cannot escape staging boundaries | PASS | `protect_refuses_unsafe_outputs` (output inside source, non-empty output, private dir inside output, output containing source); `validate_rel`/`ensure_within`; depth/traversal test; truncated walk refuses before creating dirs |
| G09 | Original artifacts remain unchanged | PASS | `protect_verify_roundtrip_original_unchanged_and_manifest_deterministic` tree hash before/after; demo/protect never edits source |
| G10 | Manifest verification works | PASS | `verify.json` OK for all 4 fixtures; `missing_manifest_is_reported`; Unity 165/165 |
| G11 | Signature verification works | PASS | `signatures_and_trusted_keys` (trusted key OK, wrong key fails, tampered sig fails, malformed key fails closed); provenance tests (4); `scripts/demo.ps1` signed manifest + provenance |
| G12 | Controlled tampering is detected | PASS | `tampering_is_detected` (modified/missing/unexpected); `benchmarks/raw/*/verify-tampered.json` including real Unity `Assembly-CSharp.dll` modification |
| G13 | Exposure findings are reproducible | PASS | Deterministic sorted scanner + identical manifest across runs; raw scan JSONs committed; XML `.map` false-positive regression test |
| G14 | JSON report validates against its schema | PASS | `python scripts/validate-schemas.py` -> `checked=174 failed=0`; schemas for report/policy/manifest/AI benchmark/provenance/provenance-verify/assets/config/plan/harden/protect |
| G15 | HTML report renders safely | PASS | `html_output_escapes_dynamic_content`; nrea-report XSS payload test + no external URLs test; `escapes_html_metacharacters` |
| G16 | Missing capabilities are reported accurately | PASS | `doctor` JSON lists missing tools UNKNOWN/SKIPPED; gitleaks adapter tested live; syft/osv/trivy/cosign missing => UNKNOWN; binary rewriting unsupported; support matrix |
| G17 | Baseline and prepared-artifact benchmarks have raw evidence | PASS | `benchmarks/raw/*/ai-benchmark.json`, `benchmark-*.json`, and real LLM runs `llm-*.json` (baseline 22/22, protected 19/22, costs recorded); `docs/benchmark-results.md` |
| G18 | Functional compatibility is verified | PASS | .NET self-test 5/5 both; JS 5/5 both; Unity player self-test 5/5 both; generic not executable => NOT MEASURED (honest) |
| G19 | Performance overhead is measured | PASS (memory NOT MEASURED) | Per-run wall-clock ms in `benchmark-*.json` for .NET/JS/Unity; runtime files byte-identical; memory honestly NOT MEASURED |
| G20 | License audit passes | PASS | `THIRD_PARTY_NOTICES.md` updated to actual Cargo.lock deps; all MIT/Apache-2.0/BSD-3-Clause compatible; NREA MIT |
| G21 | No known critical security defect remains | PASS (self-review + tests, not external audit) | Fixed malformed trusted-key fail-open bug with regression test; `SECURITY.md`; 27 integration tests incl. 10 extra security tests |
| G22 | Documentation matches implemented behavior | PASS | README/support matrix/benchmark docs/provenance/external-tools/Unity README reviewed against CLI flags and raw outputs |
| G23 | Installation is tested on a clean environment | PASS | Windows standalone binary outside repo with empty PATH; WSL2 Ubuntu 24.04 clean environment full test suite + `scripts/linux-e2e.sh` standalone binary in `/tmp` with empty PATH (`docs/release-candidate-linux.md`). Not a fresh physical machine — scope noted |
| G24 | Support matrix is accurate | PASS | `docs/support-matrix.md`: Unity verified on 6000.7.0f1; Linux supported WSL; macOS arm64 full tests + CLI smoke and x86_64 cross-build architecture asserted (published x86_64 runtime on Intel NOT MEASURED, `docs/macos-verification.md`); others planned/unsupported; human benchmark NOT MEASURED |
| G25 | Working Buildathon demo exists | PASS (video pending) | `scripts/demo.ps1` (signed manifest + provenance + tamper + AI Shield), `scripts/unity-e2e.ps1`, dashboards in `benchmarks/results/`, preview image; human-narrated video script ready but not recorded |
| G26 | Nexus-assisted development evidence exists | PASS | `docs/evidence/SESSIONS.md`, `COMMITS.md`, `docs/NEXUS-LOG.md`, `docs/nexus-build-log.md` |
| G27 | Release contains no excluded functionality | PASS | No anti-debug/anti-VM/prompt injection/analyzer disruption/DRM bypass/kernel components; boundaries documented and tested |

## CI / release evidence
- GitHub Actions `ci` + `secret-scan`: green on commit `372e901` (run 49819818697).
- GitHub Actions `release`: green on tag `v0.1.0` (run 49819283575); assets Windows/Linux/macOS with
  SHA-256 checksums at https://github.com/dolev159/Nrea/releases/tag/v0.1.0 .
- GitHub Actions `ci` + `secret-scan` + `dogfood`: green on `main` `0ea158e` (run 49837633535);
  GitHub Actions `release`: green on tag `v0.2.0` (run 49838076975); assets Windows/Linux/macOS with
  SHA-256 checksums at https://github.com/dolev159/Nrea/releases/tag/v0.2.0 .
- GitHub Actions `ci` + `secret-scan` + `dogfood`: green on `main` `00ad85c` (cycle 5 merge);
  release workflow run 49841739667 succeeded on tag `v0.3.0` (green-CI preflight passed); Windows/
  Linux/macOS binaries + SHA-256 checksums verified live with `scripts/verify-release.ps1`/`.sh`
  at https://github.com/dolev159/Nrea/releases/tag/v0.3.0 . Cycle 6 merge `18a1b5b` has green
  `ci` 49843790358, `secret-scan` 49843790359 and `dogfood` 49843790353.

## Executable-protection gates (branch feat/executable-protection, 2026-12-16)

| Gate | Requirement | Status | Evidence |
|---|---|---|---|
| G1 | Measurable protection beyond file cleanup | PASS (honest limits) | `nrea harden` JS Terser/obfuscator + .NET Obfuscar; Unity hardened build −25% size, 118→54 managed DLLs; native gcc −52% size, symbols 37→0, debug sections 8→0; raw evidence `benchmarks/raw/{js-protect-demo,dotnet-demo-obfuscated,unity-demo-hardened,native-demo}/`. **Honest limitation:** JS functional reconstruction by Nexus Auto still succeeded on small synthetic functions (3/3 baseline/Terser; 2–3/3 obfuscated) — no stronger claim is made |
| G2 | Real AI software-understanding and functional reconstruction benchmarks | PASS | `function_io` task type + `benchmarks/tasks/js-protect-demo.json` (11 cases); `scripts/test_run_ai_benchmark.py` 22 tests; 9 measured runs × 3 variants (`llm-reconstruct-*.json`) |
| G3 | Repeated reproducible measurements with raw evidence | PASS | 3 independent runs per variant for LLM exposure + functional reconstruction; raw answers/verdicts/usage/cost committed; variance computed |
| G4 | Functional compatibility, runtime and memory measurements | PASS | JS 10/10 & 11/11; .NET self-test 10/10; Unity player 5/5; native all vectors identical; peak memory measured via sysinfo sampling |
| G5 | Independent security audits; no known critical defects | PASS (rounds 1–9) | `docs/security-review.md` through `docs/security-review-round9.md`; High findings fixed with regression tests; round-5..round-9 findings remediated (R9-1..R9-7) |
| G6 | All mandatory tests pass on exact candidate | PASS | `cargo test --workspace` Windows + WSL Linux; 93 tests (incl. harden 3, security_extra 16, fuzz_like 5, report_llm 5, provenance 4); clippy/fmt clean |
| G7 | Professional CLI, integrations, reports, installation | PASS | `nrea harden` CLI + reports; Unity/.NET/JS/native integrations; installers; dashboards |
| G8 | Honest competitor comparison and support matrix | PASS | `docs/competitor-comparison.md`, `docs/competitive-analysis.md`, `docs/support-matrix.md`, `docs/protection-audit.md`, `docs/protection-research.md` |
| G9 | Working demonstration and Nexus usage evidence | PASS | demo scripts, harden benchmark scripts, dashboards, evidence log |
| G10 | Submission-ready candidate before deadline | PASS | v0.8.0 verified live at tag commit `31ec4b2` (release workflow 49888689753, assets + SHA-256 verified with `scripts/verify-release.ps1`, Windows smoke `nrea 0.8.0`; cycles 11-12: Web/Android/planner hardening, regression expansion, security round 10 fixes, CLI completions, CI packaging, docs/SUBMISSION, offline evaluation, large-build benchmark); v0.7.0 also verified live at `3c465f9` (workflow 49883501720). |

## Historical release decision

All mandatory gates G01–G27 pass with evidence (with the documented scope notes: memory and human
benchmark NOT MEASURED; macOS and other Unity versions untested; clean environment verified via
standalone empty-PATH runs on Windows and WSL Ubuntu 24.04, not a fresh physical machine). Remaining
release tasks: tag/release binaries, human-narrated demo video, HackerSquad submission.
