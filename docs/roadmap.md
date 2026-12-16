# NREA public roadmap

Status labels match `docs/support-matrix.md`: Supported / Experimental / Planned / Unsupported.
Dates are targets, not promises; every item needs an acceptance test and honest evidence before it
is marked Supported. Last updated 2026-12-16 UTC.

## Completed and verified (evidence in `docs/support-matrix.md`)

- [x] Exposure scanning for release directories (sources, debug symbols, JSON source maps, dev
      configs, internal docs, metadata, built-in secret patterns, asset inventory/classification,
      architecture advisory).
- [x] Staged protection (`nrea protect`): dry-run zero writes, copy, remove, private archive,
      action log, deterministic SHA-256 manifest, Ed25519 signing, trusted-key verification,
      tamper detection; original artifacts unchanged.
- [x] Provenance attestation (`nrea attest`, `verify --provenance`): local signed
      in-toto/SLSA-style JSON.
- [x] Reports: canonical JSON, SARIF 2.1.0, self-contained HTML dashboards with escaping; schemas
      validated by `scripts/validate-schemas.py`.
- [x] Optional external tool adapters: gitleaks live-tested; syft/osv-scanner/trivy/cosign
      detected and honestly reported UNKNOWN/SKIPPED when missing.
- [x] Real integrations/fixtures: .NET 10 publish + MSBuild targets + app-side verifier, JavaScript
      demo + wrapper + Ed25519 verifier, GitHub composite action, Unity Editor package + build hook
      (verified in Unity 6000.7.0f1 batchmode and 6000.6.11f1; GUI not clicked interactively),
      Unity hardened build and IL2CPP build (6000.6.11f1), native GCC hardening recipe.
- [x] Executable-code hardening (`nrea harden`): JavaScript (Terser / javascript-obfuscator,
      including opt-in research profiles strong1–4) and .NET (Obfuscar, private Mapping archive);
      functional compatibility measured, with honest finding that small synthetic functions remain
      reconstructible by a strong model.
- [x] .NET deployment hardening variants (single-file, trimmed, Native AOT) and decompiler-assisted
      reconstruction benchmark (ILSpy + Nexus Auto); results documented as limitations.
- [x] Java/JAR release auditing and `javac -g:none` build hardening (verified OpenJDK 21); no JAR
      rewriting.
- [x] Signed asset distribution metadata and AES-256-GCM encryption at rest (`nrea assets`).
- [x] WebAssembly protection benchmark (AssemblyScript + wabt): honest finding that WASM/WAT is
      not an obfuscation boundary.
- [x] Electron/ASAR release auditing adapter (Experimental; synthetic ASAR, Electron runtime not
      installed).
- [x] Unreal Engine release auditing adapter (Experimental; synthetic pak v8 fixture, pak layouts
      8A/8B/9/10/11; no real Unreal editor/runtime tested, no IoStore `.utoc`/`.ucas`).
- [x] Godot PCK release auditing (Supported for auditing; built-in bounded parser format v1/v2,
      synthetic PCK v2 fixture; no PCK decryption/rewriting, no real Godot export tested).
- [x] Native executable exposure auditing: only debug-symbol/metadata file presence
      (Experimental); no ELF/PE/Mach-O parser, disassembly, rewriting, or virtualization.
- [x] Server-side isolation reference demo (signed Ed25519 license tokens with `jti`/revocation,
      clock skew/expiry, server-computed entitlements and quota, rate/body limits; 28/28 tests).
- [x] AI Shield: deterministic exposure oracle on first-party fixtures; Nexus Auto LLM exposure
      benchmark (3 runs, $0.14214 reported) and reasoning-budget research (7 runs at 32768 tokens,
      $0.82763174 reported; 65536 not tested); human benchmark harness ready but NOT MEASURED.
- [x] Peak-memory sampling in `nrea benchmark` (MEASURED via `sysinfo` when a command is provided;
      NOT MEASURED otherwise).
- [x] Clean-PATH standalone verification on Windows 11 and WSL2 Ubuntu 24.04; Linux CI test suite.
- [x] Six internal security review rounds (rounds 1–6) with regression tests and documented
      residual risks; honest competitor comparison (`docs/competitor-comparison.md`, 42 external
      sources accessed 2026-12-16).

## Current priorities

1. **Release bookkeeping:** verify the v0.3.0 candidate (`b574537`) once CI is green; bump the
   workspace version (currently still `0.2.0`), tag from a green-CI commit, confirm the release
   workflow publishes assets/checksums, and update `docs/release-candidate.md` and
   `docs/SUBMISSION-CHECKLIST.md`. Only v0.1.0 and v0.2.0 are verified live releases as of
   2026-12-16 UTC.
2. **Submission deliverables (owner actions, NOT DONE):** record the human-narrated demo video (no
   AI voiceover), capture the redacted Nexus dashboard screenshot, refresh evidence with
   `python tools/evidence.py`, and submit on HackerSquad before 2026-12-21 07:59 UTC.
3. **Keep documentation aligned with evidence:** fix stale claims/counts when they are found
   (e.g. `docs/support-matrix.md` still lists Godot under the "Python distributions / Godot |
   Planned" row and lists Android/Python as Planned while adapters are in progress;
   `docs/demo-video-script.md` still says LLM/human are NOT MEASURED and clean install is
   pending).

## Research gaps and planned work

- **Android APK auditing** (in progress / not verified): an adapter script, synthetic APK fixture
  and benchmark workstream exist only in the working tree at check time; no committed docs, tests
  or acceptance evidence yet. Do not claim support until verified and added to the support matrix.
- **Python distributions** (in progress / not verified): an adapter script and synthetic fixture
  workstream exist only in the working tree at check time; no committed docs, tests or acceptance
  evidence yet. Do not claim support.
- **iOS / Swift / Kotlin** (Planned): source-extension rules may flag shipped sources, but there
  is no platform adapter or acceptance test.
- **Binary rewriting / virtualization** (Unsupported): not implemented by design; NREA does not
  rewrite native binaries, add packers, or virtualize code.
- **Human software-understanding benchmark** (NOT MEASURED): harness, protocol and task pack are
  ready; needs real participant sessions. No fabricated results.
- **Multi-model and larger-budget AI benchmarks**: current LLM evidence uses Nexus Auto only on
  first-party synthetic fixtures; 65536-token runs, other model families, larger/more realistic
  artifacts, and tool-using settings are untested. Any paid runs require explicit owner approval.
- **macOS runtime validation**: binary is published by CI but not runtime-verified on macOS; add a
  macOS runner check and evidence to `docs/support-matrix.md`.
- **Code signing / notarization and transparency-log integration**: no OS code signing
  (Authenticode/Developer ID) and no Sigstore/Cosign transparency-log interoperability yet; local
  Ed25519 provenance remains the zero-dependency default.
- **Real-engine/tool validation for adapters**: Unreal adapter on a real editor/runtime project,
  Godot PCK on a real export, Electron adapter with an Electron runtime, and Unity versions beyond
  6000.7.0f1 / 6000.6.11f1 (including declared minimum 2022.3) remain untested.
- **SBOM and vulnerability adapters**: parse Syft CycloneDX into the report and run
  OSV-Scanner/Trivy when installed; currently optional detection/SBOM inventory only.
- **Residual security hardening items** from `docs/security-review-round6.md` and earlier rounds
  (e.g. third-party tool internals accepted risk, descendant process cleanup edge cases, local
  TOCTOU windows in asset verification) remain tracked there.
- **Developer experience:** shell completions/man pages, policy presets for common stacks, richer
  dashboard history/SARIF ingestion, and app-side verification SDKs for more runtimes (Go, Python,
  Java) using the same manifest/signature format.

## Non-goals (architectural boundaries, never planned)

Malware concealment, antivirus/EDR evasion, anti-debug/anti-VM/sandbox detection, analyzer
interference or exhaustion, hidden prompt injection, deceptive embedded instructions, credential
theft, DRM/access-control bypass, exploit or cheat development, kernel components/rootkits, and any
claim of absolute client-side protection.
