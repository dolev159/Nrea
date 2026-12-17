# NREA public roadmap

Status labels match `docs/support-matrix.md`: Supported / Experimental / Planned / Unsupported.
Dates are targets, not promises; every item needs an acceptance test and honest evidence before it
is marked Supported. Last updated 2026-12-17 UTC.

## Completed and verified (evidence in `docs/support-matrix.md`)

- [x] Exposure scanning for release directories (sources, debug symbols, JSON source maps, dev
      configs, internal docs, metadata, built-in secret patterns, asset inventory/classification,
      architecture advisory), including deterministic parallel per-file scanning.
- [x] Incremental scan baselines: `nrea scan --baseline <REPORT.json>` and
      `nrea ai scan --baseline <REPORT.json>` suppress known findings by stable id, recompute
      summaries/recommendations, annotate finding-count capability details, and gate only on new
      findings. `nrea scan --baseline` is wired through the GitHub Action, pre-commit scripts, and
      CI smoke test; `nrea ai scan --baseline` is available via the CLI and covered by the cycle-26
      CI smoke test.
- [x] Staged protection (`nrea protect`): dry-run zero output/archive writes (optional external adapters may use OS temp files), copy, remove, private archive,
      action log, deterministic SHA-256 manifest, Ed25519 signing, trusted-key verification,
      tamper detection; original artifacts unchanged.
- [x] Provenance attestation (`nrea attest`, `verify --provenance`): local signed
      in-toto/SLSA-style JSON.
- [x] Reports: canonical JSON, SARIF 2.1.0, self-contained HTML dashboards with escaping; schemas
      validated by `scripts/validate-schemas.py`; local docs link/anchor checker and tests run in
      both verify-all harnesses and GitHub Actions `ci`.
- [x] Optional project CLI config (`nrea.config.json` / `--config` / `--no-config`), shell
      completions, policy presets, and fail-closed config validation.
- [x] Optional external tool adapters: gitleaks live-tested; syft CycloneDX JSON strictly
      validated with bounded component-count/spec summary in capability detail and optional
      `external_sbom` report field (SBOM not embedded; invalid output => UNKNOWN);
      osv-scanner/trivy/cosign availability-checked and honestly reported UNKNOWN/SKIPPED when
      missing.
- [x] Real integrations/fixtures: .NET 10 publish + MSBuild targets + app-side verifier, JavaScript
      demo + wrapper + Ed25519 verifier, GitHub composite action, Unity Editor package + build hook
      (verified in Unity 6000.7.0f1 batchmode and 6000.6.11f1; GUI not clicked interactively),
      Unity hardened build, IL2CPP build and AssetBundle metadata validation (6000.6.11f1),
      native GCC hardening recipe.
- [x] Executable-code hardening (`nrea harden`): JavaScript (Terser / javascript-obfuscator,
      including opt-in research profiles strong1-4) and .NET (Obfuscar, private Mapping archive);
      functional compatibility measured, with honest finding that small synthetic functions remain
      reconstructible by a strong model.
- [x] .NET deployment hardening variants (single-file, trimmed, Native AOT) and decompiler-assisted
      reconstruction benchmark (ILSpy + Nexus Auto); results documented as limitations.
- [x] Java/JAR release auditing and `javac -g:none` build hardening (verified OpenJDK 21); no JAR
      rewriting.
- [x] Signed asset distribution metadata and AES-256-GCM streaming encryption at rest with keyring
      and rotation (`nrea assets`).
- [x] WebAssembly protection benchmark (AssemblyScript + wabt): honest finding that WASM/WAT is
      not an obfuscation boundary.
- [x] Platform adapters: Android APK/DEX, iOS IPA, Python distributions, Web Shield, Tauri v2,
      Electron/ASAR, Unreal pak, Godot PCK, Unity AssetBundle/IL2CPP, and native PE/ELF/Mach-O
      metadata auditing; experimental adapters are tested on synthetic fixtures unless noted in
      the support matrix.
- [x] Secure Architecture analyzer and planner platform mappings (`nrea plan`).
- [x] Server-side isolation reference demo (signed Ed25519 license tokens with `jti`/revocation,
      clock skew/expiry, server-computed entitlements and quota, rate/body limits; 28/28 tests).
- [x] AI Shield: deterministic exposure oracle on first-party fixtures; Nexus Auto LLM exposure
      benchmark (3 runs, $0.14214 reported) and reasoning-budget research (7 runs at 32768 tokens,
      $0.82763174 reported; 65536 not tested); offline/tool-assisted evaluation demo; human
      benchmark harness ready but NOT MEASURED.
- [x] Peak-memory sampling in `nrea benchmark` (MEASURED via `sysinfo` when a command is provided;
      NOT MEASURED otherwise), plus bounded parallel scan/large-build benchmark evidence.
- [x] Clean-PATH standalone verification on Windows 11 and WSL2 Ubuntu 24.04; Linux CI test suite.
- [x] macOS arm64 full `cargo test --workspace` + CLI smoke and x86_64 cross-build architecture
      assertion verified on GitHub `macos-26-arm64` runner (run `49988798017`); published x86_64
      binary runtime on Intel remains NOT MEASURED (`docs/macos-verification.md`).
- [x] Regression benchmark suite: 16 scenarios / 44 variants / 405 measured functional runs
      (43 measured variants + 1 NOT MEASURED), with raw evidence and dashboard.
- [x] Fifty-two internal security review rounds with regression tests and documented residual
      risks; honest competitor comparison (`docs/competitor-comparison.md`, 42 external sources
      accessed 2026-12-16).

## Current priorities

1. **Submission deliverables (owner actions, NOT DONE):** record the human-narrated demo video (no
   AI voiceover), capture both redacted Nexus screenshots per builder, refresh evidence with
   `python tools/evidence.py`, and submit via the event dashboard before 2026-12-21 04:59 UTC. The latest
   verified published release is v0.8.0; post-release development cycles 13 onward are untagged and no
   new release is published without owner authorization.
2. **Keep documentation aligned with evidence:** fix stale claims/counts when found and keep
   `docs/SUBMISSION.md`, `docs/SUBMISSION-CHECKLIST.md`, `docs/leaderboard.md`, and
   `docs/evidence/` synchronized after each cycle.
3. **Optional non-blocked hardening:** address Low findings from security reviews with regression
   tests and continue local verification; do not spend money or publish releases without explicit
   owner approval.

## Research gaps and planned work

- **Human software-understanding benchmark** (NOT MEASURED): harness, protocol and task pack are
  ready; needs real participant sessions. No fabricated results.
- **Multi-model and larger-budget AI benchmarks**: current LLM evidence uses Nexus Auto only on
  first-party synthetic fixtures; 65536-token runs, other model families, larger/more realistic
  artifacts, and tool-using settings are untested. Any paid runs require explicit owner approval.
- **macOS runtime validation (partial):** arm64 full tests + CLI smoke and x86_64 cross-build
  architecture assertion are verified in CI (`docs/macos-verification.md`); executing the published
  x86_64 binary on an Intel Mac remains NOT MEASURED.
- **Code signing / notarization and transparency-log integration**: no OS code signing
  (Authenticode/Developer ID) and no Sigstore/Cosign transparency-log interoperability yet; local
  Ed25519 provenance remains the zero-dependency default.
- **Real-engine/tool validation for adapters**: Unreal adapter on a real editor/runtime project,
  Godot PCK on a real export, Electron adapter with an Electron runtime, and Unity versions beyond
  6000.7.0f1 / 6000.6.11f1 (including declared minimum 2022.3) remain untested; UnityFS
  LZMA/LZHAM/encrypted bundles remain partial by design.
- **SBOM and vulnerability adapters**: Syft CycloneDX output is strictly validated and summarized
  (component count/spec version) in capability detail and the optional `external_sbom` scan-report
  field, but the SBOM itself is not embedded; OSV-Scanner/Trivy remain availability/version
  detection only.
- **Binary rewriting / virtualization** (Unsupported): not implemented by design; NREA does not
  rewrite native binaries, add packers, or virtualize code.
- **Residual security hardening items** from the security review rounds (e.g. third-party tool
  internals accepted risk, descendant process cleanup edge cases, local TOCTOU windows in asset
  verification, docs-check approximation limits) remain tracked in the review documents.
- **Developer experience:** man pages, richer dashboard history/SARIF ingestion, and app-side
  verification SDKs for additional runtimes (Go and others) using the same manifest/signature
  format; JavaScript, .NET, Java, and Python verifiers already exist.

## Non-goals (architectural boundaries, never planned)

Malware concealment, antivirus/EDR evasion, anti-debug/anti-VM/sandbox detection, analyzer
interference or exhaustion, hidden prompt injection, deceptive embedded instructions, credential
theft, DRM/access-control bypass, exploit or cheat development, kernel components/rootkits, and any
claim of absolute client-side protection.
