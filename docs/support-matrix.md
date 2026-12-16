# NREA capability and platform support matrix

Status meanings: **Supported** (implemented + acceptance evidence), **Experimental** (implemented but
not verified on the real target or with known gaps), **Planned** (design only), **Unsupported**
(explicitly out of scope / not implemented).

| Capability / platform | Status | Acceptance evidence / notes |
|---|---|---|
| Generic release directory auditing | Supported | `crates/nrea-cli/tests/integration.rs::scan_detects_exposures_and_report_contract`; `benchmarks/raw/generic-release/` |
| Staged protection (dry-run, copy, remove, archive, action log) | Supported | `dry_run_writes_nothing`, `protect_verify_roundtrip_original_unchanged_and_manifest_deterministic`, `protect_refuses_unsafe_outputs` |
| Deterministic SHA-256 manifest | Supported | `protect_verify_roundtrip_original_unchanged_and_manifest_deterministic` (two runs produce identical manifest bytes) |
| Ed25519 signing + trusted public key verification | Supported | `signatures_and_trusted_keys`; `scripts/demo.ps1`; malformed trusted key fails closed (`security_extra::manifest_and_signature_edge_cases`) |
| Provenance attestation (in-toto Statement v1 / SLSA-style, Ed25519) | Supported | `crates/nrea-cli/tests/provenance.rs` (4 tests); `benchmarks/raw/*/provenance*.json`, `verify-provenance.json`; `docs/provenance.md` |
| Tamper detection (modified/missing/unexpected/signature) | Supported | `tampering_is_detected`, `signatures_and_trusted_keys`; `benchmarks/raw/*/verify-tampered.json` |
| Asset inventory & sensitivity classification | Supported | Scanner test checks `NREA-ASSET-001`; `assets` array in scan reports |
| Sensitive asset private archiving | Supported | `protect_verify_roundtrip...` (private-design.dat archived outside output); generic fixture raw |
| Secure architecture advisory | Experimental | Keyword-based policy heuristic (`NREA-ARCH-001`); not semantic analysis |
| JSON/SARIF/HTML reports + escaping | Supported | `scan_detects_exposures_and_report_contract`, `html_output_escapes_dynamic_content`, nrea-report tests; `scripts/validate-schemas.py` (checked=50 failed=0) |
| Policy ignore globs with suppression notes | Supported | `policy_ignore_globs_suppresses_findings_with_note`; Unity policy suppresses vendored Mono false positives |
| Bounded traversal, symlink/junction safety | Supported | `bounded_walk_truncates_and_symlinks_are_not_followed`, `security_extra` nested junction test; `fsutil::walk` refuses roots |
| Process timeout / bounded external run | Supported | `nrea-scan::tools::tests::timeout_kills_long_process`, `short_process_succeeds` |
| Malformed input handling | Supported | `malformed_inputs_fail_cleanly`, `security_extra` edge-case tests |
| Windows release artifacts (file-level) | Supported | End-to-end verified on Windows 11 with Rust 1.100; no PE rewriting |
| Linux workflows (WSL2 Ubuntu 24.04) | Supported | Full `cargo test --workspace` on Linux (current suite, see CI); `bash scripts/linux-e2e.sh` standalone clean-PATH pipeline; `docs/release-candidate-linux.md` |
| macOS workflows | Experimental | Cross-platform Rust code; not verified on a macOS machine |
| .NET release auditing | Supported | Real .NET 10 publish (`fixtures/dotnet-demo/artifacts/release`); scan/protect/verify/self-test in `benchmarks/raw/dotnet-demo/` |
| .NET MSBuild integration | Supported | `integrations/dotnet/Nrea.targets`; opt-in targets `NreaScan`/`NreaVerify`; documented; no binary rewriting |
| .NET app-side manifest verifier | Supported (integrity + pluggable Ed25519 callback) | `integrations/dotnet/NreaVerifier.cs` + demo; .NET 10 has no built-in Ed25519 public API, so signature authenticity requires callback or `nrea verify` (documented, no fake verification) |
| .NET binary rewriting / IL obfuscation | Unsupported | Not implemented; NREA removes non-runtime exposure and adds integrity only |
| JavaScript/TypeScript release auditing | Supported | `fixtures/javascript-demo/`; raw evidence + `node app.js` functional 5/5 |
| JavaScript app-side manifest verifier | Supported (full Ed25519) | `integrations/javascript/verify-manifest.mjs`; `node --test` 11/11 passing |
| Native executable exposure auditing | Experimental | Debug-symbol/metadata presence only; no disassembly or binary rewriting |
| Java build hardening (`javac -g:none`) | Supported (verified OpenJDK 21) | `scripts/java-hardening-e2e.ps1`, `benchmarks/raw/java-hardening/`, `docs/java-hardening.md`; JAR −12.0%, `NREA-JAR-002` cleared, self-test 17/17 both; debug-attribute removal only, logic remains inspectable |
| Java/JAR release auditing | Supported (verified javac 21 fixture) | Built-in JAR/WAR inspection (zip 9.5.1): shipped `.java` sources, class debug attributes (`SourceFile`/`LineNumberTable`/`LocalVariableTable`), dev configs, docs; bounded entries/bytes. `benchmarks/raw/java-demo/`, `docs/java-auditing.md`; no JAR rewriting (reports remaining debug exposure, recommends `-g:none`/R8) |
| Electron/ASAR release auditing | Experimental (adapter tested on synthetic real ASAR; Electron runtime not installed) | `integrations/electron/scan-asar.mjs` (@electron/asar 4.3.4 MIT, 12 tests), `fixtures/electron-demo`, `scripts/electron-e2e.ps1`, `benchmarks/raw/electron-demo/`, `docs/electron-auditing.md`; archive size/entry/text bounds; no Electron binary/V8 bytecode inspection |
| Asset encryption at rest (AES-256-GCM) | Supported | `nrea assets keygen/encrypt/decrypt` (`aes-gcm` 0.11.1 Apache-2.0/MIT), authenticated envelope + AAD, 0600 key on Unix, tamper/wrong-key fail closed; 11 unit + 10 CLI tests; docs `docs/asset-protection.md`. Protects at rest only; decrypted client assets remain extractable at runtime |
| WebAssembly protection benchmark | Experimental / MEASURED | `fixtures/js-protect-demo-wasm`, `tools/wasm-hardening` (AssemblyScript 0.28.21 + wabt 1.0.39 Apache-2.0), `scripts/wasm-e2e.ps1`, `benchmarks/raw/js-protect-demo-wasm/`, `docs/wasm-protection.md`; 19/19 functional both; WAT reconstruction 3/3, 3/3, 2/3 — WASM is not an obfuscation boundary |
| Signed asset distribution metadata (`nrea assets`) | Supported | `crates/nrea-assets`, `schemas/assets.schema.json`, 11 unit + 10 CLI tests, `fixtures/asset-demo`, `benchmarks/raw/asset-demo/`, `docs/asset-protection.md`; Ed25519 signature over canonical asset manifest, tamper/missing/unexpected detection |
| Unity IL2CPP build hardening | Supported on Unity 6000.6.11f1 (module absent on 6000.7.0f1; verified real build) | `scripts/unity-il2cpp-e2e.ps1`, `benchmarks/raw/unity-demo-il2cpp/`, `docs/unity-il2cpp.md`; IL2CPP Release + High stripping, self-test 5/5 both, shipping size −29.54%, benchmark 5/5 both; backup folder with generated C++/PDB must not ship |
| Unity Editor package + build hook | Supported (verified Unity 6000.7.0f1 batchmode, Windows Standalone 64, Mono2x) | Real build via `scripts/unity-e2e.ps1`; hook metadata + post-build scan; player self-test 5/5 before/after protection; tamper detected; `benchmarks/raw/unity-demo/`, `benchmarks/results/unity-demo-dashboard.html`. GUI window compiled but not clicked interactively; other Unity versions untested |
| Godot PCK release auditing | Supported for auditing (synthetic PCK v2 fixture; not tested with real Godot editor/export output) | Built-in bounded `crates/nrea-scan/src/godot.rs` parser (format v1/v2, zip-free): shipped `.gd`/`.cs` scripts, debug/dev configs, internal docs, redacted secret markers; fail-closed corrupt/empty/oversized/duplicate/unsupported -> `complete=false`; 42 `nrea-scan` unit tests + 5 `godot_audit` integration tests; `fixtures/godot-demo`, `scripts/godot-e2e.ps1`, `benchmarks/raw/godot-demo/`, `docs/godot-auditing.md`; no PCK decryption or rewriting |
| Unreal Engine release auditing | Experimental (synthetic pak v8 fixture; not tested with real Unreal editor/runtime) | `integrations/unreal/scan-unreal.mjs` (Node stdlib, 15 tests), `fixtures/unreal-demo` (real synthetic pak v8, 5 fixture tests), `scripts/unreal-e2e.ps1`, `benchmarks/raw/unreal-demo/`, `docs/unreal-auditing.md`; directory exposures + bounded pak layouts 8A/8B/9/10/11, fail-closed corrupt/encrypted/frozen/unknown; no pak decryption, IoStore `.utoc`/`.ucas`, or binary/Blueprint rewriting |
| Android / iOS / Swift / Kotlin / Java | Planned | Source-extension rules may flag shipped sources, but no platform adapter or acceptance test => no support claim |
| Python distributions / Godot | Planned | No adapter |
| CycloneDX file-inventory SBOM | Supported | `nrea sbom`; integration test; raw `sbom.json` |
| External secret scanner (Gitleaks) | Supported adapter (live-tested gitleaks 8.30.1) | `docs/external-tools.md`; bounded 60 s run, redacted evidence, relative paths only, temp report deleted; missing tool => UNKNOWN/SKIPPED |
| Dependency-level SBOM (Syft) | Optional adapter (not installed here) | Adapter runs CycloneDX JSON when found; missing => UNKNOWN/SKIPPED |
| Vulnerability scanning (OSV-Scanner/Trivy) | Optional detection only | Version check if installed; not installed here => UNKNOWN/SKIPPED, not run |
| Artifact provenance via Cosign/in-toto/SLSA tooling | Partially supported | NREA emits/verifies its own local signed in-toto/SLSA-style provenance; Cosign binary detected only, no Sigstore transparency-log integration (planned) |
| Executable-code hardening — JavaScript (`nrea harden`) | Supported (verified Terser 5.51.4, javascript-obfuscator 5.12.0) | `crates/nrea-cli/tests/harden.rs` (3 tests), `benchmarks/raw/js-protect-demo/`; functional 10/10 & 11/11 self-test for both variants. Honest finding: functional reconstruction by Nexus Auto still 3/3 on baseline/Terser and 2–3/3 on obfuscated — see `docs/benchmark-results.md` |
| Executable-code hardening — .NET (`nrea harden`) | Supported (verified Obfuscar 3.0.2, MIT) | `benchmarks/raw/dotnet-demo-obfuscated/`; identifiers 24/24 → 1/24, self-test 10/10, private Mapping.txt archive, verify OK |
| .NET deployment hardening (single-file / trimmed / Native AOT) | Supported (verified .NET SDK 10.0.300 + MSVC Build Tools) | `scripts/dotnet-hardening-e2e.ps1`, `benchmarks/raw/dotnet-demo-hardening/`, `docs/dotnet-hardening.md`; all variants self-test 24 checks; AOT 1.04 MB / 35 ms / 5.4 MB RAM vs baseline 190 KB / 65 ms / 16.4 MB. AOT/trimming are not obfuscation; Obfuscar incompatible with single-file |
| .NET decompiler-assisted functional reconstruction | Supported / MEASURED | `scripts/dotnet-reconstruct-prep.py`, `benchmarks/tasks/dotnet-demo-reconstruction.json`, `benchmarks/raw/dotnet-reconstruction/`; ILSpy CLI 11.3.0.10298; Nexus Auto 2/2 tasks all 3 runs on both protected and obfuscated decompiled output — honest limitation |
| JavaScript stronger obfuscation profiles (opt-in) | Supported (experimental research profiles via env) | `tools/js-hardening/nrea-js-obfuscator.mjs` `NREA_JS_OBFUSCATOR_PROFILE=strong1..4`, `benchmarks/raw/js-hardening-research/`, `docs/js-hardening-research.md`; all functional 11/11, verify OK; strong2 functional reconstruction 7/9 task passes (failures budget exhaustion) |
| Server-side isolation reference demo | Supported (demo/guidance) | `fixtures/server-isolation-demo/` (28/28 tests), `docs/server-isolation.md`; signed Ed25519 license tokens with `jti`/revocation, clock-skew handling, server-computed feature entitlements and per-license quota, thin client, rate limit, bounded body |
| Unity build hardening (Managed Stripping High + Strip Engine Code) | Supported on Unity 6000.7.0f1 Mono2x; IL2CPP Experimental/untested | `scripts/unity-hardened-e2e.ps1`, `benchmarks/raw/unity-demo-hardened/`; player −25% size, 118→54 managed DLLs, self-test 5/5 both. IL2CPP module not installed on build machine (not faked) |
| Native build hardening (gcc flags) | Supported (verified gcc 13.3.0 WSL Ubuntu 24.04) | `scripts/native-e2e.sh`, `benchmarks/raw/native-demo/`, `docs/native-hardening.md`; size −52%, symbols 37→0, debug sections 8→0, identical outputs; runtime salt string remains |
| AI Shield functional reconstruction (`function_io`) | Supported / MEASURED | `benchmarks/tasks/js-protect-demo.json`, `scripts/test_run_ai_benchmark.py` (22 tests), `benchmarks/raw/js-protect-demo/llm-reconstruct-*.json`; honest result: small synthetic JS functions reconstructed on baseline, Terser, and obfuscated variants by Nexus Auto |
| AI Shield deterministic exposure oracle | Supported | `benchmarks/raw/*/ai-benchmark.json`; measurement `MEASURED (deterministic information-exposure oracle)` |
| AI Shield LLM exposure benchmark | Supported / MEASURED (Nexus Auto, 3 runs) | `benchmarks/raw/*/llm-*.json`; baseline 22/22, protected 19/22, 0/17 removed sensitive items recovered, 5/5 residual runtime recovered; cost $0.14214 across 3 runs; failures reported honestly |
| Harden security regression tests | Supported | `crates/nrea-cli/tests/harden_security.rs` (8 tests: boundaries, dry-run, signed harden, failure cleanup, multiple targets, verify limits, path leak, real Terser conditional) |
| Human software-understanding benchmark | Harness ready, NOT MEASURED | `scripts/human-benchmark.py`, `benchmarks/human/` (11 tests, self-test), `docs/human-benchmark.md`; no participant sessions recorded |
| Functional compatibility + wall-clock timing | Supported | `benchmark` command; dotnet/js/Unity 5/5 passed; raw per-run ms in JSON |
| Peak memory overhead measurement | Supported (MEASURED where command provided) | `nrea benchmark` samples peak working-set/RSS via `sysinfo` 0.40.5 (5 ms sampling) during functional runs and labels results `MEASURED`; without a command or sampler it is reported honestly as `NOT MEASURED` |

## Explicitly unsupported defensive boundaries

Malware concealment, antivirus/EDR evasion, anti-debug/anti-VM/sandbox detection, analyzer
interference/exhaustion, hidden prompt injection, deceptive embedded instructions, credential theft,
DRM/access-control bypass, exploit/cheat development, kernel components/rootkits.
