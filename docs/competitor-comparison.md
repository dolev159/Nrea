# NREA competitor and research comparison

Date and source access date: **2026-12-16 (UTC)**. Branch context: `feat/protection-cycle5`.
Scope: release gates G8 — an honest comparison of NREA with code protectors, compiler/platform
hardening, integrity/supply-chain tools, AI-assisted reverse-engineering research, and
asset/licensing approaches.

Method: NREA facts come from the repository documentation and raw evidence cited inline
(`docs/support-matrix.md`, `docs/benchmark-results.md`, `docs/protection-research.md`,
`docs/protection-audit.md`, `docs/security-review*.md`, and the topic documents listed below).
External facts come from official vendor, project, standards, and arXiv pages fetched on
2026-12-16 UTC (see [Sources](#sources)). Web search was unavailable in this environment; direct
page fetches were used. No vendor product was installed, cracked, or independently benchmarked
for this document, and no paid LLM calls were made for it.

Evidence labels used below:

- **MEASURED** — recorded in NREA raw evidence or reproducible repository scripts.
- **Vendor claim / not independently verified** — stated by a vendor or project page; not tested here.
- **Not verified** — not established by the sources fetched for this document.

## 1. Honest positioning: what NREA is and is not

NREA is **not** a binary protector, packer, virtualizer, DRM system, license manager, anti-cheat,
or anti-debug/anti-VM runtime. It does not claim that client-side code or assets can be made
impossible to extract, decompile, patch, or reconstruct. Its stated scope is three separate layers
(`docs/protection-audit.md`, `docs/support-matrix.md`):

1. **Release-exposure reduction** — scan release directories and stage a copy that removes or
   privately archives non-runtime files (sources, PDBs/debug symbols, source maps, dev configs,
   internal docs, metadata, policy-classified sensitive assets). `nrea protect` leaves runtime
   executables **byte-identical**; it is not code protection.
2. **At-rest integrity and provenance** — deterministic SHA-256 manifests, Ed25519 signatures,
   tamper detection, and a local signed in-toto/SLSA-style provenance statement. This detects
   modification at rest; it does not prevent runtime patching, hooking, or memory modification.
3. **Staged executable hardening and build-hardening evidence** — `nrea harden` wraps established
   external tools (Terser, javascript-obfuscator, Obfuscar) in a staged copy with manifests and
   private mappings. Separately, NREA documents and measures build-level hardening recipes
   (Unity IL2CPP/managed stripping, .NET Native AOT/trimming/single-file, native GCC flags, Java
   `-g:none`, WebAssembly). These are friction and hygiene, not absolute protection.

NREA explicitly excludes malware concealment, anti-debug/anti-VM/anti-tamper, analyzer disruption,
hidden prompt injection, DRM/access-control bypass, and kernel components. Its strongest
differentiator is not obfuscation strength; it is **release-exposure hygiene plus reproducible,
honest measurement of what remains reconstructible** (`docs/support-matrix.md`,
`docs/benchmark-results.md`).

## 2. Categories and representative tools

### 2.1 Binary/code protectors and obfuscators

| Tool / category | Publicly documented model (official source) | Evidence status and honest note |
|---|---|---|
| **VMProtect** | Code virtualization on embedded VMs, packing, debugger and virtualization-tool detection, memory protection, RSA serial/licensing system; vendor says licensing makes keygen creation "impossible" [S1]. | **Vendor claim / not independently verified.** No independent resistance benchmark was fetched. Anti-debug/anti-VM features conflict with NREA's defensive boundaries; overhead/compat are not quantified here. |
| **Themida / WinLicense** | Windows native protection via SecureEngine: VM emulation of code blocks, mutation, anti-debug, anti-API-scanner, anti-monitor, anti-memory-patching/CRC; WinLicense adds license control [S2][S3]. | **Vendor claim / not independently verified.** Themida's own page acknowledges protectors can be attacked and dumped from memory [S2]. Proprietary; no reproducible benchmark fetched. |
| **Enigma Protector** | Windows EXE/DLL/.NET: compression/encryption, mutation, PCODE virtualization, licensing/trial limits, debugger/VM checks, process monitoring; vendor says comprehension is "almost impossible" [S4]. | **Vendor claim / not independently verified.** Anti-debug/anti-VM/process checks conflict with NREA boundaries; no independent benchmark fetched. |
| **Denuvo** | Game anti-piracy, anti-leak, and anti-cheat services; anti-piracy reinforces platform DRM and secures DLC/executables; vendor says "no performance impact" [S5]. | **Vendor claim / not independently verified.** Proprietary per-title integration; no reproducible public resistance benchmark fetched; services/intelligence components are opaque. |
| **.NET Reactor** | .NET obfuscation, NecroBit encrypted IL, code virtualization, native x86 stub, anti-tamper/anti-debug, string/control-flow obfuscation, licensing; vendor says it "completely stops anyone from decompiling" [S6]. | **Vendor claim / not independently verified.** No independent benchmark fetched; reflection/serialization compatibility risk and closed source. |
| **PreEmptive DashO** | Java/Android/Kotlin build-time protection: overload-induction renaming, control-flow obfuscation, string/resource encryption, tamper/debug/root/emulator checks, watermarking [S7]. | **Vendor claim / not independently verified.** Vendor says little/no direct runtime impact but runtime checks may add overhead [S7]; no independent benchmark fetched. |
| **ProGuard / R8** | ProGuard shrinks, optimizes, and renames Java bytecode; R8 shrinks/optimizes/obfuscates Android DEX and resources [S8][S9]. | Open-source, mature toolchains. They are shrink/rename/optimize tools, **not** runtime secrecy boundaries; no AI-resistance benchmark is claimed. Keep rules are required for reflection/serialization. |
| **Obfuscator-LLVM** | LLVM-based C/C++ obfuscation research project; repository points to an LLVM-4.0 branch [S10]. | **Not verified** for current maintenance or independent resistance. License was not shown on the fetched repository page; research/compiler-integration effort. |
| **Tigress** | C source-to-source obfuscator with control/data/function/integrity/anti-analysis transforms; research use free for non-profits, commercial license from University of Arizona, source not open [S11]. | **Vendor/project claims; not independently verified.** No reproducible resistance benchmark fetched; anti-analysis transforms conflict with NREA's no-analyzer-disruption boundary. |
| **javascript-obfuscator / Terser** | Free JS obfuscation (renaming, string arrays, control-flow flattening, dead code, optional anti-debug/self-defending) and Terser compression/mangling [S12][S13]. | javascript-obfuscator's README states free output is still JavaScript and "fully vulnerable" to automated LLM analysis; VM/anti-LLM defenses are a paid cloud API (vendor claim / not independently verified) [S12]. Terser is explicitly a minifier/compressor; property mangling is unsafe [S13]. |
| **Obfuscar** | MIT-licensed basic .NET obfuscation: metadata renaming and string hiding; README warns it parses untrusted metadata with low-level APIs [S14]. | NREA measured it: identifiers 24/24 → 0/24 and constants 7/7 → 0/7 in decompiled output, **but** decompiler-assisted functional reconstruction still passed 2/2 tasks in all 3 runs (`docs/dotnet-reconstruction.md`). String hiding is documented as reversible (`docs/protection-research.md`). |
| **Jscrambler** | Commercial client-side JS protection: polymorphic obfuscation, code locks, anti-tampering, runtime protection, anti-monkey-patching, watermarking; vendor claims it "defeats AI-assisted analysis" and makes LLM comprehension "virtually impossible" [S15]. | **Vendor claim / not independently verified.** No independent reproducible benchmark was found on the fetched pages; commercial/closed; pricing and deployment details not verified here. |
| **Easy Anti-Cheat / BattlEye** | Adjacent game anti-cheat: EAC is a layered anti-cheat service with free/core/advanced/premier tiers [S16]; BattlEye describes kernel-based protection, backend-controlled dynamic scanning, and global bans [S17]. | **Adjacent, not equivalent.** Anti-cheat targets cheating/fair play, not IP confidentiality or release hygiene. Proprietary; kernel components conflict with NREA's no-kernel scope. Vendor claims not independently verified. |

### 2.2 Compiler and platform hardening

| Approach | Official documentation says | NREA evidence / honest limit |
|---|---|---|
| **Unity IL2CPP + managed stripping** | IL2CPP is Unity's AOT pipeline converting C# IL to C++ and then native code; managed stripping removes unreachable managed code via the Unity linker, with attributes/`link.xml` preserving code [S18]. | **MEASURED:** IL2CPP on Unity 6000.6.11f1: shipping size −29.54% vs Mono baseline, self-test 5/5, backup folder with 159 C++ files and a 77.9 MB PDB flagged/removed; module absent on 6000.7.0f1. Mono stripping on 6000.7.0f1: player −25.0%, 118 → 54 managed DLLs, self-test 5/5 (`docs/benchmark-results.md`). IL2CPP is native code, not unreadable; stripping is not obfuscation. |
| **.NET Native AOT / trimmed / single-file** | Native AOT compiles IL to native code with no JIT and requires trimming; limitations include no dynamic loading/Reflection.Emit/C++/CLI/COM and reflection-related trim risks. Single-file bundles managed DLLs, and Microsoft notes it can be inspected with ILSpy; compression is not encryption [S19][S20][S21]. | **MEASURED:** all variants passed 24 self-test checks; baseline 190,204 bytes / 65 ms / 16,400 KB vs Native AOT 1,035,698 bytes / 35 ms / 5,464 KB and 9/24 plaintext identifiers. Single-file/trimmed retain IL and identifiers; Obfuscar is incompatible with single-file (`docs/benchmark-results.md`). Not obfuscation. |
| **Native strip / LTO / visibility / RELRO / stack protector** | GCC documents `-s`, `-flto`, `-fvisibility=hidden`, `-fstack-protector-strong`, `-fhardened`; GNU `strip` removes symbols/debug sections; GNU ld documents RELRO/NOW and related linker mitigations [S22][S23]. | **MEASURED:** 30,288 → 14,552 bytes (−52.0%), 37 → 0 symbols, 8 → 0 debug sections, `strings` 285 → 86 lines, tracked identifiers 7/7 → 1/7 (runtime salt remains). Ubuntu 24.04 already defaults to several mitigations, so the measured delta came mainly from stripping, visibility, and LTO (`docs/benchmark-results.md`). Exploit mitigations are not confidentiality. |
| **Java build hardening (`javac -g:none`)** | Removing debug attributes removes `SourceFile`/`LineNumberTable`/`LocalVariableTable`; bytecode and names remain inspectable. | **MEASURED:** JAR 8,192 → 7,207 bytes (−12.02%), `NREA-JAR-002` 3/3 classes → 0, self-test 17/17, 10/10 benchmark runs. Logic remains inspectable with `javap`/decompilers (`docs/java-hardening.md`). |
| **WebAssembly** | Open binary instruction format with a pretty-printable textual format (WAT) for viewing/debugging [S24]. | **MEASURED:** 393-byte WASM module, 3,030-byte WAT; 19/19 functional checks; JS baseline reconstructed 3/3 in all runs, WAT 3/3, 3/3, 2/3 (`docs/wasm-protection.md`). WASM is not an obfuscation boundary. |

### 2.3 Integrity, provenance, and supply chain

| Tool / standard | Role (official source) | Relation to NREA and limits |
|---|---|---|
| **Sigstore / Cosign** | Keyless signing with Fulcio/Rekor transparency log, hardware/KMS keys, BYO PKI, container/artifact signing, offline bundle verification [S25]. | Complementary. NREA uses local offline Ed25519 manifests; Cosign is detected only, with **no** Sigstore transparency-log/OIDC integration (`docs/support-matrix.md`, `docs/external-tools.md`). |
| **in-toto / SLSA** | in-toto is an open framework/standard for software supply-chain integrity; SLSA is a framework of standards/controls and levels for artifact integrity and provenance [S26][S27]. | NREA emits a simplified local in-toto Statement v1 / SLSA-style provenance statement; it is **not** full SLSA compliance, has no public transparency log, and does not prove build-environment honesty (`docs/provenance.md`). |
| **CycloneDX** | ECMA-424 standard for BOMs: SBOM, SaaSBOM, CBOM, VEX, HBOM, AI/ML-BOM [S28]. | NREA emits a file-inventory CycloneDX SBOM (`nrea sbom`); Syft is an optional dependency-level adapter and was not installed here (`docs/support-matrix.md`). |
| **Gitleaks / TruffleHog / Semgrep** | Secret scanning (Gitleaks MIT, feature-complete/security-patches-only warning; TruffleHog AGPL-3.0 with 800+ secret types and live credential validation) [S29][S30]; Semgrep is SAST/SCA/secrets with a Community Edition and commercial platform [S31]. | Only Gitleaks has a live-tested NREA adapter (8.30.1, bounded, redacted); TruffleHog/Semgrep are not integrated. NREA's built-in scanner is pattern/heuristic-based (`docs/external-tools.md`). |
| **Syft / OSV-Scanner / Trivy** | Syft generates SBOMs (CycloneDX/SPDX, signed in-toto attestations) [S32]; OSV-Scanner queries the OSV database for dependency vulnerabilities, with offline mode [S33]; Trivy scans vulnerabilities, misconfigurations, secrets, SBOMs, and licenses across images/filesystems/repos [S34]. | NREA adapters are optional; Syft/OSV/Trivy were not installed here and are reported UNKNOWN/SKIPPED. OSV/Trivy adapters perform version checks only, not full scans (`docs/external-tools.md`, `docs/benchmark-results.md`). |

### 2.4 AI-assisted reverse engineering and software-understanding research

| Verified paper (arXiv) | Reported finding | Relevance to NREA's claims |
|---|---|---|
| **LLM4Decompile** (2024, EMNLP) [S36] | Open LLM series (1.3B–33B) for decompilation; reports over 100% improvement in re-executability rate over GPT-4o and Ghidra on HumanEval/ExeBench. | LLMs can materially lower decompilation/reconstruction cost; binary/native code is not a secrecy boundary. |
| **Rethinking Neural Decompilation: Candidate Selection as the Hidden Bottleneck** (2026, ICICS) [S37] | Reports 88.8% pass@1 on obfuscated binaries after fine-tuning on 362,647 OLLVM samples; argues correct reconstructions often exist in sampling space and that prior claims about LLM4Decompile checkpoints on obfuscated inputs were too pessimistic. | Obfuscation resistance is model/method/budget-dependent and can erode with fine-tuning and candidate selection. |
| **Deconstructing Obfuscation: a four-dimensional framework for evaluating LLM assembly code deobfuscation** (2025) [S38] | Evaluates seven commercial LLMs on bogus control flow, instruction substitution, control-flow flattening, and combined techniques; reports universal failure on combined techniques and proposes a three-tier resistance model. | Important counterweight: sophisticated assembly obfuscation can still defeat current LLM analysis in some settings; results are setting-specific, not absolute. |
| **Benchmarking LLMs for IoC Recovery under Adversarial Code Obfuscation and Encryption** (2026) [S39] | 336 JavaScript programs across 12 obfuscation/encryption levels (including XOR and AES-256); LLMs perform well on renaming/Base64, while encryption severely degrades recovery. | Encryption/stronger concealment raises analysis cost, but client-side decryption keys and plaintext remain observable at runtime. |
| **How Far Have We Gone in Binary Code Understanding Using Large Language Models** (2024, ICSME) [S40] and **An Empirical Study on the Effectiveness of LLMs for Binary Code Understanding** (2025) [S41] | Benchmarks for function-name recovery and binary summarization across architectures/optimization levels; LLMs can understand binary code to a certain extent while showing clear limitations. | Supports measuring model-specific reconstruction rather than assuming either "LLMs cannot read binaries" or "obfuscation is useless". |
| **CodeSteer: Post-Hoc Attention Steering of Large Language Models for Robust Code Understanding under Obfuscation** (2026 preprint) [S42] | Reports LLM accuracy degradation on obfuscated code and improvement from attention steering toward program dependencies, often approaching unobfuscated accuracy. | Inference-time methods can erode obfuscation advantages; NREA's benchmark results should be read as a snapshot, not a permanent boundary. |

### 2.5 Asset protection and licensing

- **Server-side entitlement:** NREA's reference demo uses a Node stdlib server plus thin client,
  signed Ed25519 license tokens, rate limiting, and bounded request bodies; it passes 14/14 tests,
  and the thin client has 0 architecture findings while the intentionally insecure embedded-logic
  example has 1 (`docs/benchmark-results.md`, `docs/server-isolation.md`). NREA recommends keeping
  pricing, entitlement, and authoritative state server-side.
- **Commercial DRM / licensing:** VMProtect, WinLicense, Enigma Protector, and .NET Reactor bundle
  serial/license systems with protection [S1][S3][S4][S6]. Denuvo sells game anti-piracy/anti-leak/
  anti-cheat services [S5]. Steam DRM is notably candid: its official documentation says the
  wrapper "by itself is not an anti-piracy solution", protects against "extremely casual piracy",
  "has some obfuscation, but it is easily removed by a motivated attacker", and recommends
  enhancing legitimate copies with Steamworks features [S35].
- **Encryption at rest vs runtime extraction:** NREA `nrea assets encrypt/decrypt` uses AES-256-GCM
  with AAD and fail-closed authentication; measured 245-byte asset → 760-byte envelope, byte-identical
  decrypt, tamper/wrong-key fail closed (`docs/asset-protection.md`). It protects private storage
  (backups/object stores), **not** a client that legitimately decrypts and uses the asset; NREA does
  not implement DRM, license enforcement, or a client decryption runtime (`docs/asset-protection.md`).

## 3. Comparison matrix

Legend: evidence/claims are qualified in the cells. "Local-first" means the core function can run
offline without a vendor service; "Openness" describes source/license availability.

| Category / representative | Primary goal | Protection model | Measured resistance evidence | Transparency / reproducibility | Openness / license | Local-first | Supported ecosystems | Key limitations |
|---|---|---|---|---|---|---|---|---|
| **NREA** | Reduce release exposure; at-rest integrity/provenance; stage third-party hardening; measure AI exposure | Remove/archive non-runtime files; SHA-256 manifest + Ed25519; local provenance; Terser/js-obfuscator/Obfuscar adapters; build-hardening evidence | **MEASURED:** 0/17 removed items recovered (5/5 residual); small JS reconstructed all 11 cases in 8/9 runs across variants; .NET obfuscated 2/2 every run; WAT 3/3,3/3,2/3; tamper detected 5/5 | High for NREA scope: scripts, raw JSON, docs; internal self-review only, no independent audit | MIT | Yes (optional LLM benchmark is opt-in/paid) | Generic releases, JS/TS, .NET, Unity (Mono verified; IL2CPP 6000.6.11f1), Java auditing/`-g:none`, WASM, native guidance; Electron experimental | Not a binary protector/DRM/virtualizer; no anti-debug/anti-VM/runtime anti-tamper; `protect` leaves runtime binaries byte-identical; obfuscation fails small fixtures; no transparency log/full SLSA; published macOS x86_64 runtime not verified (arm64 CI tests/smoke measured) |
| **VMProtect** | Prevent cracking/RE; licensing | VM virtualization, packing, debugger/VM detection, memory protection, serials | Vendor claim only; no independent benchmark fetched | Closed, vendor docs | Commercial proprietary | Yes (vendor notes activation can use network) | Windows/macOS/Linux native, .NET; x86/x64/ARM64 per vendor [S1] | Anti-debug/anti-VM conflicts with NREA boundaries; overhead/compat unknown; closed |
| **Themida / WinLicense** | Windows app protection; WinLicense adds licensing | SecureEngine, VM emulation, mutation, anti-debug/monitor/memory patching, license control | Vendor claim only; vendor itself notes dump/attack risk [S2] | Closed, vendor docs | Commercial proprietary | Yes | Windows native EXE/DLL x86/x64 [S2][S3] | Anti-debug/anti-monitor/memory-patching features; no independent benchmark; compatibility tuning required |
| **Enigma Protector** | Windows licensing/protection | Encryption/compression, mutation, PCODE VM, trial/license, anti-debug/VM/process checks | Vendor claim only; no independent benchmark fetched | Closed, vendor docs | Commercial proprietary | Yes | Windows EXE/DLL/.NET [S4] | Anti-debug/anti-VM/process monitoring; closed; no reproducible evidence |
| **Denuvo** | Game anti-piracy/anti-leak/anti-cheat | Proprietary anti-piracy/DRM reinforcement; online intelligence/enforcement services | Vendor claim only ("no performance impact", blocks cracks); no independent benchmark fetched [S5] | Closed, per-title | Commercial proprietary | Partly/no (service integration) | PC/console/mobile games [S5] | Per-title commercial, opaque, not general release hygiene; DRM/online service components |
| **.NET Reactor** | .NET obfuscation + licensing | NecroBit encrypted IL, virtualization, native stub, anti-tamper/debug, string/control-flow obfuscation | Vendor claim ("completely stops decompiling"); no independent benchmark fetched [S6] | Closed, vendor docs | Commercial proprietary | Yes | .NET/Mono/Unity/Xamarin/Blazor per vendor [S6] | Vendor absolute claim unverified; reflection/compat risk; closed |
| **DashO** | Java/Android/Kotlin app hardening | Overload renaming, control-flow obfuscation, string/resource encryption, tamper/debug/root/emulator checks, watermarking | Vendor claim only; no independent benchmark fetched [S7] | Closed, vendor docs | Commercial proprietary | Yes (build-time) | Java, Android, Kotlin [S7] | Runtime checks add overhead/compat risk; mobile/JVM focus; closed |
| **ProGuard / R8** | Shrink/optimize/obfuscate JVM/Android bytecode | Shrinking, optimization, renaming; R8 DEX/resource shrinking and obfuscation | No resistance benchmark claimed; optimization/size tooling | Open source, documented, widely used | ProGuard GPL-2.0 with exceptions; R8 BSD-3 (recorded in `docs/competitive-analysis.md`) | Yes | Java/JVM, Android [S8][S9] | Not runtime secrecy; keep rules for reflection; no string/control-flow encryption or virtualization in OSS core |
| **Obfuscator-LLVM / Tigress** | Native/C obfuscation research | Compiler/source-level transforms (OLLVM passes; Tigress control/data/function/integrity/anti-analysis) | No independent benchmark fetched; Tigress research project [S10][S11] | OLLVM repo/wiki; Tigress docs, source not open | OLLVM license not re-verified; Tigress free non-profit, commercial license U. Arizona | Yes | C/C++/native; Tigress Linux/macOS/Windows/Android/WASM [S10][S11] | Integration/build complexity; anti-analysis transforms conflict with NREA; OLLVM repo shows older LLVM-4.0 branch |
| **javascript-obfuscator / Terser** | JS size/readability obfuscation | Renaming, string arrays, flattening, dead code (free); Terser compress/mangle | README says free package "fully vulnerable" to LLM analysis [S12]; NREA measured 8/9 small-fixture full reconstruction runs, larger fixture 1/4 and 0/4 under 16k-token budget (`docs/benchmark-results.md`) | Open source + NREA raw evidence | BSD-2-Clause [S12][S13] | Local free modes; obfuscator.io Pro uses cloud API | JS/TS browser/Node [S12][S13] | Still JavaScript; larger/slower; Pro anti-LLM claims unverified; anti-debug/self-defending conflict with NREA |
| **Obfuscar** | Basic .NET obfuscation | Metadata renaming + reversible string hiding | NREA: identifiers 24/24 → 0/24, constants 7/7 → 0/7, but decompiler-assisted reconstruction 2/2 every run (`docs/dotnet-reconstruction.md`) | Open source, MIT | MIT [S14] | Yes | .NET assemblies [S14] | IL/logic decompilable; reflection/strong-name issues; incompatible with single-file |
| **Jscrambler** | Commercial client-side JS protection | Polymorphic obfuscation, code locks, anti-tamper, runtime protection, watermarking | Vendor claim ("defeats AI-assisted analysis", "virtually impossible"); no independent benchmark fetched [S15] | Closed, vendor claims | Commercial proprietary | Not verified (commercial deployment) | Web JS stacks/Node per vendor [S15] | Vendor claims unverified; runtime/anti-debug features; closed; pricing not compared |
| **Easy Anti-Cheat / BattlEye** | Game anti-cheat (adjacent) | Client + backend detection, kernel-based protection (BattlEye), bans | Vendor claims only [S16][S17] | Closed | Commercial/licensed, terms not public on fetched pages | No (service/kernel client) | Online games [S16][S17] | Not IP protection/DRM; kernel components conflict with NREA's no-kernel scope |
| **Compiler/platform hardening** | Reduce attack surface, remove debug/symbol exposure, raise native/AOT reconstruction cost | IL2CPP/AOT, trimming, single-file, strip/LTO/visibility/RELRO/stack protector, WASM | **MEASURED** for NREA fixtures (IL2CPP, Mono stripping, .NET variants, native, WASM, Java); not proof against determined analysts | Documented recipes + raw evidence; external toolchains | Unity proprietary; .NET SDK MIT; GCC/binutils GPL-family; WebAssembly open standard [S18]–[S24] | Yes | Unity, .NET, C/C++, Java, WebAssembly | Not obfuscation; reflection/compat limits; IL2CPP module/version constraints; constants remain; WAT readable |
| **Integrity/supply-chain tools** | Sign, attest, SBOM, secret/SAST/vulnerability hygiene | Cosign/Sigstore keyless+Rekor; in-toto/SLSA; CycloneDX; Gitleaks/TruffleHog/Semgrep; Syft/OSV/Trivy | Standards/tools widely used; NREA local provenance measured; only Gitleaks live-tested by NREA | Open specs/tools; some rely on network services/DBs | Cosign Apache-2.0; Gitleaks MIT; TruffleHog AGPL-3.0; Semgrep LGPL-2.1 CE + commercial; Syft/OSV/Trivy Apache-2.0; in-toto/SLSA/CycloneDX open [S25]–[S34] | Mostly yes; keyless/Rekor and vuln DBs may need network | Containers, binaries, repos, SBOMs, multi-language | Not code confidentiality/obfuscation; integration/config effort; NREA adapters limited (no transparency log, no full SLSA, optional tools missing = UNKNOWN) |

## 4. What NREA measured vs what competitors claim

### 4.1 NREA's own measured results (MEASURED)

| Capability | Measured result | Evidence |
|---|---|---|
| Release-exposure reduction | generic-release 11→5 files, findings 7→0, deterministic oracle 8/8→1/8; javascript-demo 7→3, 5→0, 7/7→2/7; dotnet-demo 8→4, 7→0, 7/7→2/7 | `docs/benchmark-results.md` |
| Presence/exposure benchmark (Nexus Auto, 3 runs) | Baseline 22/22 every run; protected 19/22 every run; 0/17 removed sensitive items recovered; 5/5 residual runtime items recovered; reported cost $0.14214 across 3 runs; 3 protected failures per run reported | `docs/benchmark-results.md`, `docs/ai-shield-reconstruction.md` |
| Small JS functional reconstruction (`function_io`, 3 runs) | Baseline 3/3 every run; Terser 3/3 every run; javascript-obfuscator 2/3, 3/3, 3/3 (across all three variants, all 11 cases were reconstructed in 8/9 runs; the failure was 16k-token reasoning-budget exhaustion) | `docs/benchmark-results.md`, `docs/ai-shield-reconstruction.md` |
| Larger JS fixture (4 tasks/16 cases, 3 runs, 16k max tokens) | Baseline 4/4 every run; Terser 4/4 every run; default obfuscation 1/4 every run; strong2 0/4 every run; failures dominated by reasoning-budget exhaustion/incomplete answers, one read timeout; larger budget not tested | `docs/benchmark-results.md`, `docs/js-large-benchmark.md` |
| .NET decompiler-assisted reconstruction (ILSpy 11.3.0.10298) | Protected 2/2 every run; Obfuscar-obfuscated 2/2 every run; identifiers 24/24→0/24, constants 7/7→0/7; obfuscated decompiled text not directly compilable but logic substantially recoverable | `docs/dotnet-reconstruction.md`, `docs/benchmark-results.md` |
| WebAssembly | 393-byte WASM, 19/19 functional checks; WAT disassembly 3,030 bytes; JS baseline 3/3 all runs; WAT 3/3, 3/3, 2/3; reported cost $0.033805 across 3 runs | `docs/wasm-protection.md`, `docs/benchmark-results.md` |
| Java `-g:none` | JAR 8,192→7,207 bytes (−12.02%); `NREA-JAR-002` 3/3→0; self-test 17/17; 10/10 benchmark runs; archive exposures remain | `docs/java-hardening.md` |
| Unity hardening | Mono stripping: 95,943,354→71,942,402 bytes (−25.0%), 118→54 managed DLLs, self-test 5/5. IL2CPP (6000.6.11f1): shipping 67,841,903 bytes (−29.54% vs Mono), self-test 5/5; backup folder with 159 C++ files + 77.9 MB PDB flagged/removed | `docs/benchmark-results.md` |
| .NET deployment variants | All variants pass 24 self-test checks; baseline 190,204 bytes / 65 ms / 16,400 KB / 24 identifiers vs Native AOT 1,035,698 bytes / 35 ms / 5,464 KB / 9 identifiers; single-file/trimmed retain IL/identifiers | `docs/benchmark-results.md` |
| Native GCC hardening | 30,288→14,552 bytes (−52.0%); symbols 37→0; debug sections 8→0; `strings` 285→86; tracked identifiers 7/7→1/7 (runtime salt remains) | `docs/benchmark-results.md` |
| Integrity/provenance/tamper | All five protected outputs verified; provenance passed for all three benchmark fixtures; controlled modification detected in all five | `docs/benchmark-results.md` |
| Asset encryption at rest | 245-byte asset → 760-byte AES-256-GCM envelope; decrypt byte-identical; tamper/wrong-key fail closed; 11 unit + 10 CLI tests | `docs/asset-protection.md` |
| Server-side isolation demo | 14/14 tests; thin client 0 architecture findings; insecure embedded-logic example 1 finding | `docs/benchmark-results.md` |
| Human benchmark | Harness ready; **NOT MEASURED** (no participant sessions recorded) | `docs/support-matrix.md`, `docs/benchmark-results.md` |

### 4.2 Competitor claims reviewed (not independently verified here)

- **VMProtect, Themida/WinLicense, Enigma Protector, .NET Reactor, DashO, Denuvo, Jscrambler, and
  BattlEye/EAC** publish strong protection claims (virtualization, anti-debug, "impossible"
  reconstruction, "completely stops decompiling", "defeats AI-assisted analysis", "no performance
  impact"). These are **vendor claims / not independently verified**; no reproducible public
  reconstruction-success benchmark was found on the pages fetched for this document [S1]–[S7],
  [S15]–[S17].
- **javascript-obfuscator** is unusually candid: its own README says the free package remains
  JavaScript and is "fully vulnerable" to automated LLM analysis, while paid cloud VM/anti-LLM
  defenses are vendor claims requiring a token [S12]. NREA's measurements on small fixtures are
  consistent with the free-package limitation.
- **Steam DRM** is candid in the opposite direction: it explicitly says the wrapper is not an
  anti-piracy solution and is easily removed by a motivated attacker [S35].
- **ProGuard/R8** are shrink/optimize/obfuscation tools, not absolute-protection products; their
  documentation makes no LLM-resistance claim [S8][S9].
- NREA's claims are deliberately narrower: exposure reduction, tamper evidence, and measured
  reconstruction cost on first-party synthetic fixtures. NREA also reports its failures (three
  protected-task failures in the presence benchmark, reasoning-budget exhaustion, and 2/2 .NET
  reconstruction after obfuscation).

## 5. When to choose another tool, and complementary combinations

| Need | Better primary choice | Why / how it complements NREA |
|---|---|---|
| Native hot-spot algorithm protection against manual RE/patching | VMProtect, Themida/Code Virtualizer, Tigress, OLLVM, or a commercial protector | NREA does not rewrite/virtualize native binaries. Evaluate anti-debug/anti-VM conflict, compatibility, and overhead; no absolute guarantee. Use NREA for release hygiene/manifest before or after, not as a substitute. |
| Android/iOS/mobile app hardening | Guardsquare DexGuard/iXGuard, PreEmptive DashO, R8/ProGuard | NREA has no mobile platform adapter or RASP. R8/ProGuard shrink/rename; commercial tools add runtime checks. |
| Stronger .NET protection than renaming | .NET Reactor, DashO/Dotfuscator, or Native AOT for compatible apps | NREA's Obfuscar adapter is basic and incompatible with single-file; NREA does not automate AOT/trimming or strong-name re-signing. |
| Stronger JS obfuscation/anti-tamper | javascript-obfuscator Pro/obfuscator.io, Jscrambler | NREA wraps free local modes only; stronger modes are cloud-gated or commercial. Still not an absolute boundary; keep authoritative logic server-side. |
| License enforcement, DRM, piracy deterrence | Platform DRM (Steam/console), Denuvo, commercial license servers (VMProtect/WinLicense/.NET Reactor/Enigma), custom server-side entitlement | NREA is not DRM and does not enforce licenses. NREA's server-isolation demo is a reference pattern, not a product. |
| Anti-cheat / fair-play enforcement | EAC, BattlEye, server-authoritative game logic | NREA is not anti-cheat and avoids kernel components. Use anti-cheat separately if required. |
| Public transparency log, OIDC identity, enterprise supply-chain policy | Sigstore/Cosign, in-toto/SLSA, CycloneDX, Gitleaks/TruffleHog/Semgrep, Syft/OSV/Trivy | NREA's local signed JSON/SBOM adapters complement but do not replace transparency logs, full SLSA, or broad vulnerability/SAST coverage. |
| Release exposure reduction + local tamper evidence + measured AI exposure | NREA | Choose NREA when the problem is accidental source/debug/config exposure, release integrity, or honest measurement on JS/.NET/Unity/Java/WASM fixtures. |

Recommended complementary combinations:

1. **NREA + platform hardening + server-side authority:** `nrea scan/protect` → build with Unity
   IL2CPP or .NET Native AOT/trimming and R8/ProGuard for Java/Android → `nrea harden` only for
   JS/.NET friction where appropriate → `nrea verify`/`nrea attest` → platform code signing → keep
   entitlement, pricing, and secrets on a server you control.
2. **NREA + supply-chain ecosystem:** use NREA for local release-directory manifests/provenance and
   CycloneDX file inventory; add Sigstore/Cosign + in-toto/SLSA for OIDC-backed public provenance,
   plus Gitleaks/TruffleHog/Semgrep and Syft/OSV/Trivy for broader secret, SAST, SBOM, and
   vulnerability coverage.
3. **NREA + commercial protector (only when justified):** use a commercial protector for selected
   high-value native code, but treat its anti-debug/anti-VM/overhead/compat tradeoffs as a separate
   security decision. NREA's scanner cannot inspect protected binary internals or guarantee
   compatibility with the protector.
4. **NREA + server-side licensing/entitlement:** combine release hygiene and at-rest asset
   encryption with server-authoritative license tokens/entitlement. Never ship secrets or
   authoritative logic in the client; client-side checks are patchable.

## 6. Research gaps and open problems for NREA

- **No native binary rewriting, packing, or virtualization.** `nrea scan` reports native
  binary rewriting as unsupported; `nrea harden` supports JS and .NET adapters only. Native
  hardening is a recipe/script, and the runtime salt string remains in the measured binary
  (`docs/support-matrix.md`, `docs/benchmark-results.md`).
- **Obfuscation does not stop strong reasoning models on small fixtures.** NREA measured 8/9 full
  reconstruction runs on the small JS fixture and 2/2 every run after Obfuscar on .NET
  (`docs/benchmark-results.md`, `docs/dotnet-reconstruction.md`). The larger JS fixture showed
  reduced completed answers under a fixed 16k-token budget (default 1/4, strong2 0/4), but failures
  were dominated by budget exhaustion/timeouts, not proven semantic impossibility; a larger budget
  was not tested (`docs/js-large-benchmark.md`).
- **Single model family and small synthetic fixtures.** Results use Nexus Auto routing (observed
  `deepseek-v4p1-flash-1214-ultrafast`, `glm-5p3`/`glm-5p3-flash`) with three runs; no multi-vendor
  model matrix, larger real-world codebases, or statistical power. The human benchmark is ready but
  **NOT MEASURED** (`docs/benchmark-results.md`, `docs/support-matrix.md`).
- **WebAssembly is not an obfuscation boundary.** NREA tested text WAT disassembly only; a model or
  agent with code execution could instantiate the module directly. Obfuscated-WASM and dynamic
  analysis remain unmeasured (`docs/wasm-protection.md`).
- **Unity version constraints.** IL2CPP was verified only on Unity 6000.6.11f1; the module was
  absent on 6000.7.0f1, and other versions (including the declared minimum 2022.3) are untested.
  The Unity GUI window was compiled but not clicked interactively; published macOS x86_64 binary runtime is not measured (macOS arm64 CI tests/smoke and x86_64 cross-build architecture are measured)
  (`docs/support-matrix.md`, `docs/benchmark-results.md`).
- **.NET automation and compatibility gaps.** Native AOT/trimming/single-file are documented and
  measured by scripts, not automated by `nrea harden`; Obfuscar is incompatible with single-file;
  strong-name re-signing, reflection/serialization `Skip*` configuration, and JS mapping archives
  are missing or limited (`docs/protection-research.md`, `docs/benchmark-results.md`).
- **Java/Electron limits.** Java `-g:none` removes debug attributes only; archive exposures remain
  and NREA does not rewrite JARs. Electron/ASAR auditing is experimental and does not inspect V8
  bytecode (`docs/java-hardening.md`, `docs/support-matrix.md`).
- **Supply-chain integration is partial.** Only Gitleaks was live-tested; Syft/OSV/Trivy/Cosign were
  not installed here. NREA provenance is local signed JSON, with no transparency log, key
  revocation, OIDC, or full SLSA compliance (`docs/provenance.md`, `docs/external-tools.md`).
- **Security/engineering residuals.** `docs/security-review.md` and `docs/archive/security-review-round5.md`
  record residual local TOCTOU/cleanup issues, descendant-process cleanup limits, dry-run side
  effects from external adapters/version probes, and historical evidence path mentions. No
  independent external security audit or coverage-guided fuzzing campaign has been performed
  (`docs/security-review.md`).
- **Out-of-scope by design, not a roadmap gap:** no DRM/license enforcement, anti-debug/anti-VM,
  runtime anti-tamper, kernel drivers, or analyzer disruption. Client checks remain patchable; keep
  secrets and authoritative decisions server-side (`docs/protection-audit.md`).

## Sources

All URLs below were fetched on **2026-12-16 (UTC)**. Vendor pages are public documentation/marketing,
not independent test reports.

**Official product, project, and standard pages**

- [S1] VMProtect overview — https://vmpsoft.com/vmprotect/overview
- [S2] Themida overview — https://www.oreans.com/Themida.php
- [S3] WinLicense / Oreans products — https://www.oreans.com/WinLicense.php
- [S4] Enigma Protector overview — https://enigmaprotector.com/en/about.html
- [S5] Irdeto Denuvo — https://irdeto.com/video-games/ and https://irdeto.com/video-games/denuvo-anti-piracy
- [S6] .NET Reactor — https://www.eziriz.com/dotnet_reactor.htm and https://www.eziriz.com/reactor_features.htm
- [S7] PreEmptive DashO — https://www.preemptive.com/products/dasho/overview/
- [S8] ProGuard — https://www.guardsquare.com/proguard ; license — https://raw.githubusercontent.com/Guardsquare/proguard/master/LICENSE
- [S9] Android R8 optimization — https://developer.android.com/build/shrink-code
- [S10] Obfuscator-LLVM — https://github.com/obfuscator-llvm/obfuscator
- [S11] Tigress — https://tigress.wtf/ and https://tigress.wtf/tigress-download.html
- [S12] javascript-obfuscator — https://github.com/javascript-obfuscator/javascript-obfuscator
- [S13] Terser — https://github.com/terser/terser
- [S14] Obfuscar — https://github.com/obfuscar/obfuscar
- [S15] Jscrambler Code Integrity / LLM-Resilient Code Protection — https://jscrambler.com/code-integrity/ and https://jscrambler.com/llm-resilient-code-protection/
- [S16] Easy Anti-Cheat — https://www.easy.ac/ and https://www.easy.ac/services
- [S17] BattlEye — https://www.battleye.com/
- [S18] Unity IL2CPP / managed code stripping — https://docs.unity3d.com/Manual/IL2CPP.html and https://docs.unity3d.com/Manual/ManagedCodeStripping.html
- [S19] .NET Native AOT — https://learn.microsoft.com/en-us/dotnet/core/deploying/native-aot/
- [S20] .NET trimming — https://learn.microsoft.com/en-us/dotnet/core/deploying/trimming/trim-self-contained
- [S21] .NET single-file — https://learn.microsoft.com/en-us/dotnet/core/deploying/single-file/overview
- [S22] GCC option summary — https://gcc.gnu.org/onlinedocs/gcc/Option-Summary.html
- [S23] GNU strip / GNU ld options — https://sourceware.org/binutils/docs/binutils/strip.html and https://sourceware.org/binutils/docs/ld/Options.html
- [S24] WebAssembly — https://webassembly.org/
- [S25] Sigstore Cosign — https://github.com/sigstore/cosign
- [S26] in-toto — https://in-toto.io/
- [S27] SLSA — https://slsa.dev/
- [S28] CycloneDX — https://cyclonedx.org/
- [S29] Gitleaks — https://github.com/gitleaks/gitleaks
- [S30] TruffleHog — https://github.com/trufflesecurity/trufflehog
- [S31] Semgrep — https://semgrep.dev/ ; license file — https://raw.githubusercontent.com/semgrep/semgrep/develop/LICENSE
- [S32] Syft — https://github.com/anchore/syft
- [S33] OSV-Scanner — https://github.com/google/osv-scanner
- [S34] Trivy — https://github.com/aquasecurity/trivy
- [S35] Steam DRM — https://partner.steamgames.com/doc/features/drm

**Research papers (arXiv records fetched 2026-12-16 UTC)**

- [S36] LLM4Decompile — https://arxiv.org/abs/2403.05286
- [S37] Rethinking Neural Decompilation: Candidate Selection as the Hidden Bottleneck — https://arxiv.org/abs/2611.02788
- [S38] Deconstructing Obfuscation — https://arxiv.org/abs/2505.19887
- [S39] Benchmarking LLMs for IoC Recovery under Adversarial Code Obfuscation and Encryption — https://arxiv.org/abs/2605.06910
- [S40] How Far Have We Gone in Binary Code Understanding Using Large Language Models — https://arxiv.org/abs/2404.09836
- [S41] An Empirical Study on the Effectiveness of Large Language Models for Binary Code Understanding — https://arxiv.org/abs/2504.21803
- [S42] CodeSteer — https://arxiv.org/abs/2609.26102

**NREA repository sources**

`docs/support-matrix.md`, `docs/benchmark-results.md`, `docs/protection-research.md`,
`docs/protection-audit.md`, `docs/security-review.md`, `docs/archive/security-review-round5.md`,
`docs/ai-shield-reconstruction.md`, `docs/js-large-benchmark.md`, `docs/dotnet-reconstruction.md`,
`docs/wasm-protection.md`, `docs/java-hardening.md`, `docs/asset-protection.md`,
`docs/provenance.md`, `docs/external-tools.md`, `docs/server-isolation.md`, and
`docs/competitive-analysis.md` (branch `feat/protection-cycle5`, 2026-12-16 UTC).

**Claims not verified / remaining unknowns**

- Vendor protection, anti-debug, anti-LLM, and performance claims for VMProtect, Themida/WinLicense,
  Enigma Protector, Denuvo, .NET Reactor, DashO, Jscrambler, BattlEye, EAC, and obfuscator.io Pro
  were not independently tested. No pricing comparison was performed; pricing figures were not
  collected for this document.
- Denuvo internals, anti-cheat internals, and per-title/commercial contract terms are not public
  on the fetched pages. EAC tier details beyond the high-level service page were not verified.
- Obfuscator-LLVM license was not shown on the fetched repository page and is marked not
  re-verified here; R8 license is recorded from the repository's `docs/competitive-analysis.md`.
- NREA's published macOS x86_64 runtime (arm64 CI tests/smoke measured), human benchmark, Syft/OSV/Trivy/Cosign adapters, Unity GUI interaction,
  and Unity versions other than the verified 6000.6.11f1/6000.7.0f1 builds remain unverified or
  not measured, as documented in `docs/support-matrix.md` and `docs/benchmark-results.md`.
