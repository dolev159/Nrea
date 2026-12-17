# Competitive Analysis

Verification date: **2026-12-16** (UTC). Facts about open-source projects were checked against
their public repositories, README files, and license metadata on that date. Commercial products
are described **only from public documentation and marketing pages**; their private source code
was **not inspected**, and internal details are marked unknown where public sources do not state
them. No performance numbers are invented; where a vendor does not document overhead, this
document says "unknown" or "not documented".

NREA is an open-source, local-first software protection platform with the pipeline
DISCOVER -> ANALYZE -> PROTECT -> VERIFY -> BENCHMARK -> REPORT. It combines IP-exposure scanning
of release directories, staging-based release hardening, deterministic SHA-256 manifests with
Ed25519 signatures, integrity verification, asset inventory, secure-architecture advisory rules,
and an AI Shield benchmark that measures reconstruction resistance against first-party synthetic
fixtures. It does not obfuscate, virtualize, or pack native code, and it deliberately avoids
anti-debug, anti-VM, malware-concealment, and analyzer-disruption techniques.

---

## 1. Open-source code-protection projects

### 1.1 BLA (Blind LLM Agents) — `qybaihe/bla`

- **URL / license:** https://github.com/qybaihe/bla — MIT (verified 2026-12-16 via repository page
  and GitHub license API). CLI package published as `bla-agents` on npm.
- **Architecture:** Node.js/TypeScript CLI + MCP server + SKILL for coding agents. Pipeline:
  audit/lint -> source weaving (AST string encryption, scope binding) -> format-specific artifact
  shields -> structural `verify`. 26 built-in "format shields" (JS/TS, Electron ASAR and fuses,
  WASM, Python, native PE/ELF, SQLite, GGUF/Safetensors, DEX, BEAM, EVM, PCAP, PTX, and others)
  with no external packer dependency.
- **Methodology (public):** "Poison -> Exhaust -> Hallucinate". Plants format-valid canaries,
  honey SourceMaps, decoy/honey tables, and large inert sections that target default resource
  budgets of AI reverse-engineering agents (specifically the `morluto/rea` analyzer family), plus
  optional runtime checks (Electron fuses, debugger/CDP/Frida detection) and optional
  self-sealing hashes across sibling artifacts.
- **Platforms:** Node.js ^22.23.4 or >=24; cross-platform (CI targets Ubuntu, macOS, Windows).
  Hardens many output formats, but runs on Node.
- **Developer experience / build integration:** `bla harden .` with dry-run/apply/restore,
  MCP tools for agent-driven workflows, Vite/Rollup/Webpack/esbuild bundler plugins for JS and
  source maps, `bla verify` structural gates, and a public CrackMe arena.
- **Protection categories:** obfuscation/string encryption (JS/Python source weaving), artifact
  shielding, decoy/deception, resource-budget exhaustion, sibling-artifact integrity checks,
  runtime debugger checks, opt-in unsigned/signed manifests.
- **Compatibility / overhead (public, self-reported by BLA):** the README warns hardened output
  must be tested by the project's own suite; not every fixture check is an executable equivalence
  test. Reported engineering overhead on one 21-module JS fixture: process startup + execution
  1.16x (balanced) to 1.32x (bankrupt); artifact size 81.8x in bankrupt mode. These are BLA's own
  measurements, not independently reproduced here.
- **Evidence quality:** unusually candid for an obfuscation-adjacent tool: separates modeled
  projections (16-target estimator, ~1,293.6x modeled token amplification) from live analyzer
  probes (14 fixtures, default budgets, many caller-raisable), a black-box red-team (2 rounds),
  and a real shell-agent study (5 fixtures, 3 runs each: 1.86x–3.58x input-token increase on four
  gate-passing fixtures, and 12/12 reconstruction checks still passed on hardened runs). BLA
  explicitly states it does not provide white-box cryptographic secrecy and that a shell-capable
  agent can still reconstruct client-side invariants.
- **Maintenance burden:** fast-moving (1,300+ commits, frequent releases); pure Node stack, large
  test surface; some shields are unit-tested only and some REA paths were not empirically run.
- **Missing capabilities / gaps NREA addresses:** BLA optimizes mainly for one analyzer family's
  default budgets; it does not scan release directories for accidental IP/secret exposure before
  hardening, has no architecture-advisory layer, and its headline multiplier is a **modeled token
  estimate**, not a measured reconstruction-success rate. Its own shell-agent study shows large
  modeled multipliers coexisting with full functional reconstruction.

### 1.2 Obfuz — `focus-creative-games/obfuz`

- **URL / license:** https://github.com/focus-creative-games/obfuz — MIT (verified 2026-12-16).
- **Architecture:** Unity editor plugin + runtime libraries (C#/.NET IL post-processing) with
  deep Unity workflow integration; supports Mono and IL2CPP, Unity 2019+, and hotfix frameworks
  (HybridCLR, xLua). Custom randomized DLL file format ("polymorphic DLL"), symbol/constant/
  variable/stack/expression/call/control-flow obfuscation, randomized encryption VM, static +
  dynamic decryption, junk code, watermarking.
- **Platforms:** all platforms Unity supports; Mono and IL2CPP.
- **Developer experience / build integration:** Unity Editor configuration of which assemblies to
  obfuscate; README claims ~3-minute integration and automatic handling of Unity-specific cases
  (e.g., MonoBehaviour names) with defaults requiring little rule configuration.
- **Compatibility:** reflection-heavy code and serialization still require rule tuning; hotfix
  frameworks explicitly supported; README notes anti-memory-dump/anti-debug and code
  virtualization are planned, not shipped (as of verification date).
- **Performance overhead:** not documented in the README (unknown).
- **Testing:** README claims an automated test project with 3,000+ test cases covering common
  C#/Unity patterns; no independent third-party benchmark surfaced in the README.
- **Maintenance burden:** moderate; Unity-version churn requires ongoing compatibility work.
- **Missing capabilities:** no release-directory exposure scan, no manifest/signing/integrity
  verification toolchain, no evidence-based reconstruction benchmark, no secret scanning, no
  architecture advisory; .NET/Unity-only.

### 1.3 BitMono — `sunnamed434/BitMono` (now `bitmono-project/BitMono`)

- **URL / license:** https://github.com/sunnamed434/BitMono redirects to
  https://github.com/bitmono-project/BitMono — MIT (verified 2026-12-16).
- **Architecture:** C# .NET/Mono obfuscator built on AsmResolver (previously dnlib) with a DI-based
  plugin engine so users can add custom protections. Protections include string encryption,
  full renamer, unmanaged strings, anti-decompiler/anti-4dot/anti-ILdasm, anti-debug breakpoints,
  local variable encoding, call-to-calli, and more. README notes some protections are
  framework-specific (.NET Framework, .NET, Mono, Unity).
- **Platforms:** .NET 6–10, .NET Framework 4.6.2+, netstandard 2.0/2.1; Unity 2018+ via UPM or
  legacy `.unitypackage`; Windows-focused (CLI executable/global tool; web playground at
  bitmono.dev).
- **Build integration:** MSBuild NuGet package (`BitMono.Integration`), GitHub Action, .NET global
  tool, CLI, Unity package.
- **Compatibility:** protections vary by runtime; strong-name key option; users must pick
  compatible protections per framework.
- **Performance overhead:** not documented (unknown).
- **Testing / evidence:** project has a test suite and public crackmes, but no published
  quantified reconstruction-resistance benchmark in the README.
- **Maintenance burden:** moderate-high (many protections, runtime matrix, frequent commits).
- **Missing capabilities:** .NET/Mono/Unity only; no release exposure scanner, manifest signing,
  integrity verification pipeline, or measured AI-resistance benchmark.

### 1.4 ProGuard — `Guardsquare/proguard`

- **URL / license:** https://github.com/Guardsquare/proguard — GPL-2.0 with exceptions for
  listed projects (verified 2026-12-16).
- **Architecture:** Java bytecode shrinker, optimizer, obfuscator, and preverifier. Removes unused
  classes/members/attributes, optimizes bytecode, renames to short meaningless names.
- **Platforms:** JVM/Java bytecode, Android (historically; Android Gradle Plugin now uses R8).
- **Developer experience / build integration:** CLI with `.pro` config files, Gradle task, Ant.
  Mature and widely documented; requires keep-rule maintenance for reflection, serialization, JNI.
- **Performance:** README states optimizations typically reduce app size 20%–90% (depends on
  external libraries) and may improve performance by up to 20% (Guardsquare's own claims).
- **Protection categories:** identifier obfuscation, shrinking, optimization, logging removal.
  No control-flow obfuscation, string encryption, or virtualization in the open-source core.
- **Evidence quality:** long production track record; security evaluation is not the project's
  focus and no AI-reconstruction benchmark is published.
- **Maintenance burden:** low-moderate; stable, configuration-centric.
- **Missing capabilities:** obfuscation only; no exposure scanning, integrity manifests, signing,
  asset protection, or reconstruction benchmarking. GPL-2.0 licensing constrains some commercial
  reuse (exceptions apply to listed projects).

### 1.5 R8 — `r8.googlesource.com/r8`

- **URL / license:** https://r8.googlesource.com/r8 — BSD-3-Clause (verified 2026-12-16 by
  fetching the repository `LICENSE`; copyright 2016 the R8 project authors).
- **Architecture:** Google's Java/Android bytecode shrinker, optimizer, obfuscator, and dexer;
  replaces ProGuard in the Android Gradle Plugin. Whole-program analysis, inlining, class merging,
  resource shrinking, identifier renaming, and optional aggressive optimizations.
- **Platforms:** JVM bytecode -> DEX (Android), also used for Java libraries.
- **Developer experience / build integration:** integrated into Android Gradle builds by default
  (release builds); standalone `r8`/`d8` jars. Configuration via ProGuard-compatible keep rules.
- **Compatibility:** R8 full mode is more aggressive; keep rules required for reflection and
  serialization; behavior differs from ProGuard in edge cases.
- **Performance overhead:** optimizes for size and runtime speed; no security-overhead figure
  documented because protection is name obfuscation/shrinking, not runtime shielding.
- **Evidence quality:** very high adoption, extensive Google test suites; not a security-research
  tool and publishes no reconstruction-resistance evidence.
- **Maintenance burden:** low for Android developers (default toolchain).
- **Missing capabilities:** no release exposure scanning, no integrity/signing manifests, no
  asset inventory, no AI Shield benchmark; Android/JVM only.

### 1.6 JavaScript Obfuscator — `javascript-obfuscator/javascript-obfuscator`

- **URL / license:** https://github.com/javascript-obfuscator/javascript-obfuscator —
  BSD-2-Clause (verified 2026-12-16). Commercial VM obfuscation is offered separately through
  the obfuscator.io Pro API (requires token; cloud service).
- **Architecture:** TypeScript AST transformer for JS/Node. Free local features: identifier
  renaming, string array extraction + base64/rc4 encoding, control-flow flattening, dead-code
  injection, self-defending, debug-protection, domain lock, source-map generation. Pro (cloud):
  VM bytecode obfuscation with custom opcodes, bytecode encoding, anti-LLM options.
- **Platforms:** browser JS, Node.js (targets `browser`, `browser-no-eval`, `node`); CLI and Node
  API; plugins for Webpack, Rollup, Vite, esbuild, Gulp, Grunt, Snowpack, etc.
- **Developer experience:** many options/presets; CLI/API; conditional disable comments;
  identifier-names cache for multi-file builds.
- **Compatibility / overhead (README):** README warns obfuscated code is **15%–80% slower**
  depending on options; control-flow flattening "up to 1.5x slower"; dead-code injection up to
  200% size increase; `selfDefending` breaks if code is beautified or modified; `renameGlobals` /
  `renameProperties` can break code; `debugProtection` can freeze browser DevTools.
- **Protection categories:** source-level obfuscation (rename, string hiding, control-flow
  flattening, dead code), anti-debug, tamper/self-defending, domain lock; VM obfuscation only via
  paid cloud API (offline use requires network/token).
- **Evidence quality:** README's own comparison table concedes the free package is "fully
  vulnerable" to automated LLM analysis and reserves anti-LLM claims for the paid VM product;
  no public measured reconstruction benchmark with methodology was found.
- **Maintenance burden:** low-moderate for local use; Pro adds cloud dependency and cost.
- **Missing capabilities:** JS/TS only; no release-directory exposure scanning, no manifest
  signing/integrity verification, no secure-architecture advisory, no open reproducible
  benchmark; strong protections are cloud-gated.

---

## 2. Security and release-integrity projects (brief)

These tools overlap with parts of NREA's pipeline (secret scanning, SBOM, vulnerability scanning,
signing, supply-chain provenance) but are not code-protection competitors. Licenses verified via
GitHub API on 2026-12-16 unless noted.

| Project | Role | License | Relation to NREA |
|---|---|---|---|
| Gitleaks (`gitleaks/gitleaks`) | Regex/entropy secret detection in git repos, dirs, stdin; SARIF/JSON output | MIT | Complementary; NREA has built-in secret-pattern scanning and can optionally invoke Gitleaks if installed (not vendored). Note: README states Gitleaks is feature-complete with security patches only. |
| Trivy (`aquasecurity/trivy`) | Vulnerability/misconfiguration/secret scanning for images, filesystems, repos | Apache-2.0 | Optional external scanner; broader CVE focus, not release IP-exposure or obfuscation focused. |
| Syft (`anchore/syft`) | SBOM generation (CycloneDX, SPDX) | Apache-2.0 | Optional external SBOM source; NREA's asset inventory is protection-oriented, not a full SBOM. |
| OSV-Scanner (`google/osv-scanner`) | Dependency vulnerability scanning against OSV database | Apache-2.0 | Optional external dependency-risk check. |
| Cosign (`sigstore/cosign`) | Container/artifact signing and verification (Sigstore) | Apache-2.0 | Complementary signing ecosystem; NREA uses offline Ed25519 manifests for release directories rather than OIDC keyless signing. |
| OpenSSF Scorecard (`ossf/scorecard`) | Automated checks of open-source repo security practices | Apache-2.0 | Complementary supply-chain hygiene; evaluates repos, not shipped artifacts. |
| in-toto (`in-toto/in-toto`) | Supply-chain layout/attestation framework | Apache-2.0 (per project docs; GitHub API reported NOASSERTION, verify license file) | Complementary provenance model; NREA manifests cover release-tree integrity, not multi-party build attestations. |
| SLSA (`slsa-framework/slsa`) | Supply-chain Levels for Software Artifacts framework/spec | Apache-2.0 (per project docs; GitHub API reported NOASSERTION, verify license file) | Complementary build-provenance framework; NREA does not claim SLSA compliance. |

---

## 3. Commercial products (public documentation only)

**Statement:** Private source code of none of the products below was inspected. Descriptions rely
on public vendor documentation, product pages, and widely published product categories as of
2026-12-16. Pricing, internals, and performance figures not publicly documented are marked
unknown; no vendor claims were independently benchmarked here.

| Product | Vendor | Platforms / targets | Publicly documented protection categories | Build integration / DX | Licensing | Notes & limitations from public info |
|---|---|---|---|---|---|---|
| **VMProtect** | VMProtect Software | Windows, macOS, Linux native binaries (PE, Mach-O, ELF); x86/x64/ARM variants | Code virtualization (custom VM), mutation, packing, import protection, licensing/serial numbers, Web License Manager | GUI + CLI/command line; SDK markers | Commercial, per-edition licenses (Lite/Professional/Ultimate), 1-year updates | Anti-debug/anti-VM techniques are core to the category; overhead of virtualized code is not published as a general figure (unknown). |
| **Themida** | Oreans Technologies | Windows native applications | SecureEngine: anti-debug, anti-API scanning, VM emulation of code blocks, mutation, anti-memory patching/CRC, anti-monitor, packing, XBundler embedding | GUI + command line, SDK macros, plugins | Commercial (Developer / Company licenses; public list prices on product page) | Vendor documentation emphasizes anti-debugger/anti-monitor techniques; compatibility exceptions handled via advanced options. Overhead not publicly quantified (unknown). |
| **Enigma Protector** | Enigma Protector (The Enigma Protector) | Windows executables (.exe/.dll), .NET, some cross-platform via emulation layers | Packing/encryption, registration keys, trial/limitation, VM, anti-debug, licensing | GUI + command-line; SDK | Commercial | Public docs describe licensing + protection suite; internals and overhead not documented in detail (unknown). |
| **Denuvo** | Denuvo Software Solutions (Irdeto) | Windows, consoles, some macOS/Linux titles | Anti-tamper, code encryption/virtualization, integrity checks, anti-debug (as publicly described) | Integrated by game studios/licensees; not a self-serve tool | Commercial, per-title licensing (terms not public) | Server/online components and details are proprietary; performance impact is widely debated publicly and vendor-published figures are limited (unknown). |
| **DexGuard** | Guardsquare | Android (DEX/Java/Kotlin/native libs) | Shrinking, optimization, obfuscation, string/control-flow encryption, API hiding, resource encryption, tamper detection, root/debug/hook detection, RASP | Gradle plugin; config file | Commercial | Extends ProGuard-style config; some protections require care with reflection/JNI. Overhead not publicly standardized (unknown). |
| **iXGuard** | Guardsquare | iOS/macOS (Objective-C, Swift, native binaries) | Symbol obfuscation, string encryption, control-flow obfuscation, class/metadata renaming, integrity/tamper checks | Build-step CLI integrated in Xcode pipelines | Commercial | Requires symbol/keep configuration; App Store compatibility is a documented concern. Overhead not publicly quantified (unknown). |
| **Dotfuscator** | PreEmptive (Microsoft-recommended community edition historically) | .NET (Framework, .NET Core/.NET), Xamarin/MAUI, some UWP | Renaming, string encryption, control-flow obfuscation, tamper detection, watermarking, cheat detection, analytics | MSBuild integration, Visual Studio integration, CLI | Commercial (Professional) + free Community edition with feature limits | MSBuild-friendly; free edition lacks some protections. Overhead not publicly quantified (unknown). |
| **Appdome** | Appdome | Android/iOS mobile apps (re-signs built app binaries) | "No-code" mobile app security: anti-tamper, anti-fraud, code obfuscation, RASP, root/jailbreak/hook detection, secure communication, ONEShield SDK-less fusion | Cloud build platform (upload app or CI integration); no source changes | Commercial (subscription) | Works post-build on binaries; vendor publishes compliance/security claims, not independent reconstruction benchmarks (unknown). |
| **Promon SHIELD** | Promon | Android/iOS apps | RASP, app shielding, code obfuscation, anti-debug/anti-hook/anti-root, runtime integrity, threat detection | SDK/plugin integrated into app build; cloud dashboard | Commercial | Client-side runtime protection; vendor claims are marketing-level; overhead figures not publicly standardized (unknown). |
| **Easy Anti-Cheat** | Epic Games | Windows (also some console/macOS/Linux support per public docs) | Kernel-mode and user-mode anti-cheat, integrity checks, process/module monitoring, obfuscation of client, server-side attestation | SDK integrated into game client and backend; certification process | Commercial/licensed (free for Epic ecosystem; terms vary) | Anti-cheat, not IP protection per se; kernel components raise privacy/privilege concerns; internals proprietary (unknown). |
| **BattlEye** | BattlEye | Windows (and other platforms for supported titles) | Anti-cheat client + server modules, kernel driver, module/process scanning, hardware bans, obfuscation | SDK licensed to game developers | Commercial/licensed | Anti-cheat category; techniques deliberately undisclosed (unknown). |

**Common commercial gaps relative to NREA:** closed source, opaque evaluation claims, vendor lock-in,
cost, and typically heavy runtime techniques (VM/anti-debug/kernel drivers) that conflict with
NREA's defensive boundaries. None of the public documentation reviewed publishes a reproducible,
fixture-based **reconstruction-success** benchmark for LLM coding agents.

---

## 4. Comparison table

Legend: Yes / Partial / No / Unknown (not publicly documented). "NREA" column reflects the
intended architecture; features marked planned are not yet verified as shipped.

| Capability | BLA | Obfuz | BitMono | ProGuard | R8 | JS Obfuscator | Commercial (typical) | NREA |
|---|---|---|---|---|---|---|---|---|
| Open source | Yes (MIT) | Yes (MIT) | Yes (MIT) | Yes (GPL-2.0) | Yes (BSD-3) | Yes (BSD-2; VM Pro is cloud) | No | Yes (MIT) |
| Local-first / offline | Yes | Yes | Yes | Yes | Yes | Yes locally; VM requires cloud | Mostly local; some cloud/licensing servers | Yes |
| Release-directory IP-exposure scan | Partial (lint on packaging/secret patterns; hardening-time) | No | No | No | No | No | No (some enterprise suites scan) | Yes (source, PDB/symbols, source maps, dev configs, metadata, secret patterns, proprietary assets) |
| Staging copy + remove/archive non-runtime files | Partial (`--apply` promotes hardened build output; keeps originals) | No | No | No | No | No | No | Yes |
| Deterministic SHA-256 manifest | Partial (opt-in unsigned manifest; self-seal digests) | No | No | No | No | No | Unknown | Yes |
| Ed25519 signed manifest | Partial (opt-in `--sign-manifest`) | No | No | No | No | No | Unknown | Yes |
| Integrity verification / tamper detection | Yes (structural verify; runtime self-seal) | Partial (runtime self-check, polymorphic DLL) | Partial (anti-tamper-ish protections) | No | No | Partial (`selfDefending` breaks on edit) | Yes (RASP/anti-tamper) | Yes (manifest + signature verification) |
| Asset inventory | No | No | No | No | Partial (resource shrinking) | No | Unknown | Yes |
| Secure-architecture advisory rules | Partial (`bla lint` packaging gates) | No | No | No | No | No | Unknown (consulting) | Yes |
| Code obfuscation / virtualization | Yes (JS/Python weaving; decoys; not native VM) | Yes (IL obfuscation + VM) | Yes (IL protections) | Yes (renaming) | Yes (renaming/opt) | Yes (JS; VM via Pro cloud) | Yes (VM, mutation, packing) | **No** (explicit non-goal) |
| Anti-debug / anti-VM | Partial (runtime debugger/CDP/Frida checks) | Planned | Partial (anti-debug breakpoints) | No | No | Partial (debugProtection) | Yes | **No** (explicit non-goal) |
| AI-agent-specific benchmark | Yes (modeled token amplification + live REA probes + small shell-agent study) | No | No | No | No | No (vendor anti-LLM claim for Pro) | No public reproducible benchmark | Yes (reproducible reconstruction-resistance benchmark on first-party synthetic fixtures) |
| Measured reconstruction success rate (not tokens) | No (tokens/checks; reconstruction passed 12/12 in their study) | No | No | No | No | No | No | Yes (AI Shield benchmark) |
| .NET / MSBuild integration | No | Unity only | Yes | No (JVM) | No (Android/JVM) | No | Yes (Dotfuscator etc.) | Yes |
| Unity UPM package | No | Yes | Yes | No | No | No | Some | Yes (experimental) |
| JS/TS auditing | Yes (hardening/lint) | No | No | No | No | No (transform only) | Some (DexGuard/Appdome mobile) | Yes |
| SARIF report | No (JSON/console) | No | No | No | No | No | Unknown | Yes |
| Documented runtime overhead | Yes (own measurements, 1.16x–1.32x on one fixture) | Unknown | Unknown | Yes (size/perf gains) | Not applicable | Yes (15%–80% slower) | Mostly unknown | N/A (no runtime injection; benchmark reports scan/verify cost) |

---

## 5. NREA differentiation

1. **Measured reconstruction success, not token amplification.** BLA's public headline numbers are
   primarily *modeled token/cost amplification* against a catalog of analyzer budgets (e.g.,
   ~1,293.6x modeled aggregate across 16 fixtures), with a small real shell-agent study showing
   1.86x–3.58x input-token increase while the agent still passed 12/12 reconstruction checks.
   Token inflation measures analyzer friction, not whether an attacker actually recovered the
   logic. NREA's AI Shield runs a **reproducible benchmark on first-party synthetic fixtures**
   and reports whether an LLM coding agent reconstructed protected logic — a direct, auditable
   success metric that does not depend on one analyzer's configurable limits. (BLA also raises
   budgets being caller-adjustable, which undermines budget-based claims.)
2. **Prevention before obfuscation.** Most competitors start at transformation/obfuscation. NREA
   first addresses the cheapest and most common leak: release directories that ship source files,
   PDBs/debug symbols, source maps, dev configs, metadata, secret patterns, and proprietary assets
   by accident. Hardening then stages a copy and removes or archives prohibited non-runtime files
   deterministically, so releases are reproducible and reviewable.
3. **Verifiable release integrity as a first-class primitive.** Deterministic SHA-256 manifests
   plus Ed25519 signatures, integrity verification, and asset inventory make tampering and
   substitution detectable without a kernel driver, packing, or runtime injection. Commercial
   suites bundle integrity into opaque RASP; open-source obfuscators mostly do not provide
   signed manifests at all.
4. **Honest limitations.** NREA explicitly states that client-side protection cannot make a
   determined analyst's reconstruction impossible, that secrets must stay server-side, and that
   it provides no anti-debug/anti-VM or malware concealment. This matches the transparency BLA
   shows about its white-box ceiling, but NREA goes further by refusing dual-use techniques that
   break AV/EDR or analysis tooling.
5. **Open source and local-first.** No cloud token, no per-title commercial license, no telemetry
   requirement. Reports (HTML/JSON/SARIF) and manifests are produced locally and can run in CI.
6. **Defensive boundaries by design.** Explicit non-goals (no malware concealment, no AV/EDR
   evasion, no anti-debug/anti-VM, no analyzer interference, no hidden prompt injection, no
   analyzer exhaustion, no DRM/access-control bypass, no credential theft, no rootkits) keep the
   tool safe to ship in mainstream developer and CI environments — a sharp contrast with
   commercial protectors and with BLA's opt-in LLM-directive decoys and exhaustion plants.
7. **Ecosystem breadth where the build actually happens.** .NET MSBuild integration, an
   experimental Unity UPM editor package, and JS/TS auditing cover common indie/game/web release
   pipelines that single-language obfuscators (ProGuard/R8/Obfuz/BitMono/JS Obfuscator) do not.

**Where NREA is weaker (stated plainly):** NREA does not perform code obfuscation, string
encryption, control-flow flattening, virtualization, or packing, so against an attacker who has
already obtained a clean, minimal release, NREA's direct resistance to manual reverse engineering
is lower than Obfuz, BitMono, VMProtect, Themida, DexGuard, or iXGuard. Its value is exposure
elimination, integrity, and measured evidence — not making disassembly hard.
---

## 6. 2026-12-17 update: BLA current release, public counter-tools, and NREA response

Public sources re-checked on 2026-12-17 (UTC): the BLA GitHub README and the `bla.tools` landing
page. No private source or non-public data was inspected.

### What changed in the public BLA story

- BLA now advertises **31 MCP defense tools**, **26 artifact formats**, npm package
  `bla-agents` v3.10.13, and a five-stage pipeline exposed through `bla harden`/MCP tools.
- Its public page states the three defense layers explicitly: analyzer resource-budget guards
  (admission caps such as `primitive-candidates > 256`, `alias-selections > 512`,
  `primitive-bytes > 1 MiB`), evidence/control-flow decoys and shadow state machines, and
  one-command MCP/CLI/bundler integration.
- BLA's own README acknowledges that most analyzer budgets are caller-raisable, that its
  16-target numbers are modeled token amplification (105.6x-4,817.7x, not recorded sessions),
  and that a shell-capable agent still reconstructed all 12/12 checks in its live study. A
  public counter-tool ("anti-anti-REA") also advertises removing BLA hardening without running
  the build. These are public claims about BLA, not independent reproductions by NREA.
- NREA does **not** copy BLA's decoy/honey-token, resource-exhaustion, prompt-directive,
  debugger/CDP/Frida-detection, or anti-VM techniques: those conflict with NREA's defensive
  boundaries (no analyzer disruption, no anti-debug/anti-VM, no deception or hidden prompt
  injection). NREA's answer is measurable release-hygiene reduction, verifiable integrity,
  real encryption/signing, and agent-safe tooling.

### NREA response shipped or added in this cycle

| Area | NREA capability | Honest status |
| --- | --- | --- |
| Agent integration | Local stdio MCP server with bounded, read-only NREA tools (scan, verify, plan, doctor) and root-confined paths; no shell and no write/protect tools exposed | Experimental, tested; see [MCP server](mcp-server.md) |
| Post-quantum signing | Experimental ML-DSA-65 signature over NREA canonical manifest bytes in a separate `nrea-manifest.pq.sig.json` artifact using Node/OpenSSL stdlib only | Experimental, tested; see [post-quantum signing](post-quantum-signing.md); core Rust Ed25519 remains unchanged |
| Encryption at rest | Chunked AES-256-GCM (1 MiB chunks, per-chunk nonce, AAD-bound header/index, keyring/rotation) for assets; symmetric 256-bit keys retain ~128-bit post-quantum confidentiality under Grover, while Ed25519 signatures are not post-quantum secure | Implemented and tested; not DRM and not runtime secrecy |
| Hybrid PQ file envelope | Experimental ML-KEM-768 + HKDF-SHA256 + AES-256-GCM binary `.nreapq` envelope (bounded 64 MiB) for small files/messages; keygen/seal/open/inspect/capabilities | Experimental, tested (7 Node tests); see [post-quantum envelope](post-quantum-envelope.md); separate from Rust `nrea assets` streaming format |
| Hardening | `nrea harden` for JavaScript (Terser/javascript-obfuscator, opt-in stronger profiles) and .NET (Obfuscar), plus verified Unity/.NET/native/Java build hardening | Implemented with measured limits; obfuscation raises analysis cost, does not prove impossibility |
| Detection quality | Expanded synthetic controlled detection corpus and threshold-gated precision/recall harness | MEASURED on synthetic corpus only; not real-world 99% evidence |
| Scale | 64 MiB, 128 MiB, 256 MiB, 512 MiB and 1 GiB deterministic release-tree benchmarks with bounded memory | MEASURED single-machine synthetic; 2 GiB-10 GiB NOT MEASURED |

The comparison table in section 4 predates the `nrea harden` adapters and the MCP/PQ additions;
read its "No code obfuscation" and "AI-agent-specific benchmark" rows together with this update.
The core conclusion is unchanged: no client-side transform makes reverse engineering impossible,
and NREA will not claim a universal 99% boundary or fabricate a comparison victory.
