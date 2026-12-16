# NREA capability and platform support matrix

Status meanings: **Supported** (implemented + acceptance evidence), **Experimental** (implemented but
not verified on the real target or with known gaps), **Planned** (design only), **Unsupported**
(explicitly out of scope / not implemented).

| Capability / platform | Status | Acceptance evidence / notes |
|---|---|---|
| Generic release directory auditing | Supported | `crates/nrea-cli/tests/integration.rs::scan_detects_exposures_and_report_contract`; `benchmarks/raw/generic-release/` |
| Staged protection (dry-run, copy, remove, archive, action log) | Supported | `dry_run_writes_nothing`, `protect_verify_roundtrip_original_unchanged_and_manifest_deterministic`, `protect_refuses_unsafe_outputs` |
| Deterministic SHA-256 manifest | Supported | `protect_verify_roundtrip_original_unchanged_and_manifest_deterministic` (two runs produce identical manifest bytes) |
| Ed25519 signing + trusted public key verification | Supported | `signatures_and_trusted_keys`; `scripts/demo.ps1` |
| Tamper detection (modified/missing/unexpected/signature) | Supported | `tampering_is_detected`, `signatures_and_trusted_keys`; `benchmarks/raw/*/verify-tampered.json` |
| Asset inventory & sensitivity classification | Supported | Scanner unit/integration test checks `NREA-ASSET-001`; `assets` array in scan reports |
| Sensitive asset private archiving | Supported | `protect_verify_roundtrip...` (private-design.dat archived outside output); generic fixture raw |
| Secure architecture advisory | Experimental | Keyword-based policy heuristic (`NREA-ARCH-001`); not semantic analysis |
| JSON/SARIF/HTML reports + escaping | Supported | `scan_detects_exposures_and_report_contract`, `html_output_escapes_dynamic_content`; `scripts/validate-schemas.py` (checked=9 failed=0) |
| Bounded traversal, symlink/junction safety | Supported | `bounded_walk_truncates_and_symlinks_are_not_followed`; `fsutil::walk` refuses roots |
| Process timeout / bounded external run | Supported | `nrea-scan::tools::tests::timeout_kills_long_process`, `short_process_succeeds` |
| Malformed input handling | Supported | `malformed_inputs_fail_cleanly` (bad policy JSON, unknown profile, bad report JSON, missing paths) |
| Windows release artifacts (file-level) | Supported | End-to-end verified on Windows 11 with Rust 1.100; no PE rewriting |
| .NET release auditing | Supported | Real .NET 10 publish (`fixtures/dotnet-demo/artifacts/release`); scan/protect/verify/self-test in `benchmarks/raw/dotnet-demo/` |
| .NET MSBuild integration | Supported | `integrations/dotnet/Nrea.targets`; opt-in targets `NreaScan`/`NreaVerify`; documented; no binary rewriting |
| .NET binary rewriting / IL obfuscation | Unsupported | Not implemented; NREA removes non-runtime exposure and adds integrity only |
| JavaScript/TypeScript release auditing | Supported | `fixtures/javascript-demo/`; raw evidence + `node app.js` functional 5/5 |
| Electron release auditing | Planned | Directory-level scanning applies; no Electron-specific adapter or test |
| Native executable exposure auditing | Experimental | Debug-symbol/metadata presence only; no disassembly or binary rewriting |
| Linux/macOS workflows | Experimental | Rust code is cross-platform and CI runs on Ubuntu; full demo/benchmarks verified on Windows only |
| Unity Editor package + build hook | Experimental | `integrations/unity/` UPM package; C# compiled against API stubs, **not run inside a real Unity Editor**; requires a real Unity build before Supported |
| Unreal Engine | Planned | No adapter |
| Android / iOS / Swift / Kotlin / Java | Planned | Source-extension rules may flag shipped sources, but no platform adapter or acceptance test => no support claim |
| Python distributions / Godot | Planned | No adapter |
| CycloneDX file-inventory SBOM | Supported | `nrea sbom`; `compare_benchmark_ai_sbom_doctor_init_report`; raw `sbom.json` |
| Dependency-level SBOM (Syft) | Optional adapter | Detected via `nrea doctor`; missing => UNKNOWN/SKIPPED |
| Vulnerability scanning (OSV-Scanner/Trivy) | Optional adapter | Detected via `nrea doctor`; not installed here => UNKNOWN/SKIPPED, not run |
| Secret scanning (built-in patterns) | Supported | `NREA-SEC-*` rules; note: pattern-based, may miss novel formats |
| External secret scanner (Gitleaks) | Optional adapter | Detected via `nrea doctor`; missing => UNKNOWN/SKIPPED |
| Artifact provenance (Cosign/in-toto/SLSA) | Planned | `nrea doctor` detects cosign; no attestation verifier implemented yet; report says "not checked" |
| AI Shield deterministic exposure oracle | Supported | `benchmarks/raw/*/ai-benchmark.json`; summary measurement `MEASURED (deterministic information-exposure oracle)` |
| AI Shield LLM reconstruction benchmark | Harness ready, NOT MEASURED | `scripts/run-ai-benchmark.py` requires explicit `--confirm-spend` + key; no paid calls made |
| Human software-understanding benchmark | Harness ready, NOT MEASURED | `benchmarks/tasks/human-tasks.md`; no participant sessions recorded |
| Functional compatibility + wall-clock timing | Supported | `benchmark` command; dotnet/js 5/5 passed; raw per-run ms in JSON |
| Peak memory overhead measurement | NOT MEASURED | No portable sampler; reported honestly as `NOT MEASURED` |

## Explicitly unsupported defensive boundaries

Malware concealment, antivirus/EDR evasion, anti-debug/anti-VM/sandbox detection, analyzer
interference/exhaustion, hidden prompt injection, deceptive embedded instructions, credential theft,
DRM/access-control bypass, exploit/cheat development, kernel components/rootkits.
