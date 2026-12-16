# Deep research findings (Firecrawl, 2026-12-16 UTC)

This document records a deep research pass performed with the connected Firecrawl
search/scrape/research-paper tools. Every external URL below was fetched or returned by
Firecrawl on 2026-12-16 UTC. Claims from papers are attributed to their authors; vendor claims
are labelled as vendor claims and were not independently benchmarked here. No new product
protection claim is made from this research.

## 1. Executive findings

1. **Frontier LLMs with decompiler MCP tools substantially weaken native obfuscation.**
   A 2026 study evaluated a frontier model (GPT 5.5) on 40 C programs with 18 Tigress
   transformations and Ghidra/Binary Ninja MCP access; with extra-high reasoning effort it
   reconstructed functionally equivalent programs for up to **91.7%** of evaluated binaries, while
   virtualization was the strongest single protection at **78.8%** execution pass rate
   (arXiv:2604.08083 is a separate BinDeObfBench paper; the 40-program GPT-5.5/Tigress study is
   "From Binary to Source Code: Measuring LLMs Reverse Engineering Capabilities on Obfuscated
   Binaries", Firecrawl research index id `1426678635401294839`). Layering transformations helped
   but depended on the selected techniques and order.
2. **Pass@1 on obfuscated code is often high without deobfuscation.** An execution-based study of
   seven code LLMs across C++, Go, Java and JavaScript, five obfuscation methods and three inference
   protocols found direct inference on obfuscated code often matched or exceeded inference on
   restored code; higher-capability models retained about **90% Pass@1** on obfuscated translation
   inputs ("Robustness and Trade-offs for Code LLMs on Protected Code", research index id
   `2005290509458044340`). Obfuscation must be evaluated with execution/functional metrics, not
   only static similarity.
3. **Reasoning capability matters more than model scale for binary deobfuscation.** BinDeObfBench
   (2,108,736 obfuscated programs across pre-compilation, compile-time and post-compilation
   transformations) reports that at severe Level-6 obfuscation DeepSeek-R1 retained **62.89%**
   semantic fidelity versus 58.30% for ChatDEOB and 54.62% for ReCopilot
   (arXiv:2604.08083; "Can LLMs Deobfuscate Binary Code? A Systematic Analysis...").
4. **Structural complexity is predictive of deobfuscation failure, not a guarantee.** A 2026 study
   trained a CatBoost classifier on 56 structural features (12,372 Binary Ninja samples) and
   reached balanced accuracy 0.8660 / failure recall 0.8215; failure was associated with code and
   decision logic concentrated in large functions, many conditionals, few explicit loops/parameters
   (arXiv:2612.19865, "Predicting LLM Deobfuscation Failure from Structural Code Complexity").
   The authors explicitly note these are associations, not causal effects.
5. **Symbolic-execution artifacts can improve LLM deobfuscation.** A study using KLEE artifacts
   (SMT constraints, path statistics, test cases) found GPT-4.1-mini strongest overall and
   consistent semantic-preservation gains across models when symbolic artifacts were included
   ("Can LLMs Recover Program Semantics? A Systematic Evaluation with Symbolic Execution",
   research index id `143627247249990162`). This reinforces that any client-only protection is
   only a cost-raiser.
6. **Agentic reverse-engineering tooling is now mainstream.** Public collections list Ghidra MCP,
   IDA Pro MCP, Binary Ninja MCP, radare2/jadx/Frida skills and autonomous RE agents (e.g.
   `https://github.com/zhuyansen/awesome-ai-reverse-engineering`, `mrexodia/ida-pro-mcp`,
   `LaurieWired/GhidraMCP`). Research also studies prompt-injection attacks against RE agents
   (arXiv:2605.30667, arXiv:2605.30677). NREA explicitly does **not** implement prompt injection,
   decoy instructions, analyzer disruption or parser-exhaustion traps.
7. **BLA-style "anti-LLM" obfuscation is both ineffective and ethically out of scope.** SentinelLABS
   analyzed BLA (Blind LLM Agents) on 2026-11-30 and found its decoy artifacts, decoy code paths
   and parser resource-exhaustion traps (fake Rust compiler paths, Electron fuse sentinels, Dart
   snapshot hashes, oversized Go build info) slowed but did not stop AI-assisted analysis; its
   traps became reliable detection signatures, and 210 matching files from 101 sources were found
   in three weeks (vendor/research blog, not peer-reviewed:
   `https://www.sentinelone.com/labs/blinding-llm-agents-open-source-tool-aims-to-defeat-ai-assisted-reverse-engineering/`).
   NREA excludes deceptive instructions, parser exhaustion and analyzer disruption by policy.

## 2. Competitor and ecosystem notes

- **Obfuz** (MIT, `https://github.com/focus-creative-games/obfuz`, docs
  `https://www.obfuz.com/en/docs/intro`): Unity 2019+ obfuscation with symbol/constant/expression/
  call/control-flow obfuscation, variable memory encryption, randomized encryption VM, static and
  dynamic decryption, polymorphism, garbage code, watermarking (v4 notes some features disabled),
  IL2CPP and Mono support; roadmap mentions anti-memory-dump/anti-debugging and code virtualization.
  These vendor/project claims were not independently benchmarked by NREA; anti-debug/anti-memory
  features conflict with NREA's defensive boundaries.
- **BitMono** (open-source .NET obfuscator using AsmResolver, docs
  `https://bitmono.readthedocs.io/en/latest/`, NuGet `BitMono.Obfuscation`): protection modules
  across .NET Framework/modern .NET/Mono/Unity, Unity build integration, plugin/module engine.
  Complementary to NREA's `nrea harden`/Obfuscar integration and a candidate for future adapter
  research (not integrated).
- **Guardsquare DexGuard / iXGuard** (`https://www.guardsquare.com/ixguard`,
  `https://www.guardsquare.com/dexguard`): commercial polymorphic obfuscation, virtualization/
  encryption, RASP/integrity checks, JavaScript obfuscation in hybrid apps. Vendor claims only;
  RASP/anti-debug features are outside NREA scope.
- **BLA** (`https://github.com/qybaihe/bla` as referenced by SentinelLABS): "Counter-REA"
  obfuscator using decoys and parser exhaustion; see section 1.7. NREA should track it as a threat
  model input and detection signature source, not emulate its traps.

## 3. Platform documentation findings mapped to NREA engineering

- **Electron fuses** (`https://www.electronjs.org/docs/latest/tutorial/fuses`): package-time
  toggles in the Electron binary include `runAsNode` (default enabled), `cookieEncryption` (default
  disabled), `nodeOptions` (default enabled), `nodeCliInspect` (default enabled),
  `embeddedAsarIntegrityValidation` (default disabled), `onlyLoadAppFromAsar` (default disabled).
  **Actionable gap:** NREA's Electron/ASAR adapter audits archive contents but does not inspect
  Electron fuses in shipped binaries. A future bounded fuse-state check can flag insecure defaults
  without executing the app.
- **Unreal IoStore** (`https://dev.epicgames.com/documentation/unreal-engine/zen-loader-in-unreal-engine?lang=en-US`):
  `.utoc` describes container chunks, compression format and whether chunks are encrypted.
  **Actionable gap:** NREA's Unreal adapter covers classic `.pak` layouts 8A/8B/9/10/11 but not
  IoStore `.utoc`/`.ucas`; adding bounded `.utoc` metadata auditing is a clear next step.
- **Godot PCK encryption** (`https://docs.godotengine.org/en/stable/engine_details/development/compiling/compiling_with_script_encryption_key.html`,
  `https://docs.godotengine.org/en/4.7/tutorials/export/exporting_projects.html`): PCK encryption
  uses a 256-bit script encryption key; official docs describe compiling export templates with
  `SCRIPT_AES256_ENCRYPTION_KEY` and exporting with `GODOT_SCRIPT_ENCRYPTION_KEY`. NREA's PCK parser
  currently audits format v1/v2 metadata and fails closed on unsupported/encrypted entries; docs
  should continue to state that PCK encryption is not DRM and keys shipped to clients are
  extractable.
- **Android DEX format** (`https://source.android.com/docs/core/runtime/dex-format`): DEX defines
  `debug_info_item` (DWARF3-inspired line/local variable state machine) and `class_def_item`
  source-file metadata; R8/ProGuard shrinking/renaming/optimization is documented at
  `https://source.android.com/docs/core/perf/r8-optimization`. **Actionable gap:** NREA's Android
  adapter audits ZIP/manifest/resources but not `classes*.dex` debug info; a bounded DEX
  `debug_info_item`/`SourceFile` presence check would close a major mobile exposure gap.
- **Unity AssetBundle format and IL2CPP metadata**: Unity documents the AssetBundle file format
  and compression (`https://docs.unity3d.com/6000.1/Documentation/Manual/assetbundles-file-format.html`,
  `https://docs.unity.com/en-us/engine/6000.5/manual/assets-and-media/assets-managing-runtime/assetbundles-section/creating/compression-format`);
  community research documents `UnityFS` headers and `global-metadata.dat` structure, including
  metadata loaders/encryption caveats (e.g. `https://imbushuo.net/blog/archives/505/`,
  `https://tulach.cc/protecting-unity-s-il2cpp-builds/`). These are not official guarantees; a
  future NREA Unity AssetBundle header/compression/encryption-state auditor is a candidate next
  feature (bounded metadata only, no decryption).
- **SLSA / in-toto provenance**: SLSA v1.2 FAQ and build-provenance spec
  (`https://slsa.dev/spec/v1.2/faq`, `https://slsa.dev/spec/v1.2/build-provenance`) describe
  in-toto attestations and build-definition verification. NREA's local signed in-toto/SLSA-style
  provenance is aligned in shape but lacks transparency-log integration and independent
  verification infrastructure; document honestly.
- **Unity AssetBundle encryption**: official Unity docs document `AssetBundle.LoadFromStream` /
  `LoadFromStreamAsync` and older "Protecting Content" guidance recommending encrypting bundles and
  decrypting before load; there is no built-in secret boundary because client code must hold the
  key (`https://docs.unity.com/en-us/engine/6000.5/script-reference/unityengine/assetbundle/loadfromstream`,
  `https://docs.unity3d.com/540/Documentation/Manual/protectingcontent.html`). NREA guidance should
  frame bundle encryption as at-rest/obfuscation friction plus server-authoritative key delivery,
  not secrecy.

## 4. Buildathon rules verified from the official page

Scraped `https://ultra-fast-buildathon.fireworks.ai/` on 2026-12-16 UTC:

- Build week Dec 14–20, 2026; submissions due **Mon Dec 21, 2026, 07:59 UTC** on HackerSquad.
- Two tracks (Indie, Startup); up to five team members; each builder registers with the Nexus email.
- New project started during the build week; must use Fireworks Nexus (required).
- Demo video must include a **human speaker** explaining the project (native language allowed);
  AI-generated voiceover is strictly prohibited and makes the submission ineligible.
- Key dates: Dec 15 kickoff, Dec 16 live build/office hours, Dec 17 early demos, Dec 18 prototype
  showcase/HackerSquad submissions open, Dec 19 submission walkthrough, Dec 20 submission office
  hours, Dec 21 07:59 UTC due, wrap-up 18:00, judging 18:30.
- Booster: daily challenges Dec 15–19 at 17:00 UTC, post on LinkedIn/X and submit before 23:00 UTC
  for Ultra-fast enablement.

These match `docs/SUBMISSION-CHECKLIST.md`; no rule change was found.

## 5. Actionable engineering proposals for NREA (prioritized)

| Priority | Proposal | Rationale / source | Effort |
|---|---|---|---|
| P0 | Add tool-assisted evaluation mode to AI Shield (authorized, local-only decompiler outputs; no prompt injection) and report failure classes + budgets | Frontier LLM + Ghidra/Binary Ninja MCP reconstructs up to 91.7% of obfuscated native programs; current NREA benchmarks are text-only | Medium |
| P0 | Keep 99% claims out of marketing; report per-mechanism denominators, repeated trials, failure classes and upper confidence bounds | 0/12 success still has ~22.1% upper 95% bound; papers show high semantic recovery despite obfuscation | Low (policy) |
| P1 | Android DEX debug-info auditing (`classes*.dex`: `debug_info_item`, `SourceFile`, Kotlin metadata presence) | Official DEX format; current Android adapter explicitly lacks DEX analysis | Medium |
| P1 | Electron fuse-state auditing in the Electron adapter (read `@electron/fuses` sentinels bounded; flag insecure defaults) | Official Electron fuses docs; current adapter is ASAR-only | Medium |
| P1 | Unreal IoStore `.utoc` metadata auditing (bounded header/chunk/encryption flags; no decryption) | Official Zen Loader docs; current Unreal adapter is `.pak`-only | Medium |
| P1 | Server-authority analyzer expansion using Architecture adapter signals in `nrea plan` | Our own measured finding: client-side pricing/entitlement logic is recoverable; server boundary is the only strong control | Low-Medium |
| P2 | Asset vault key IDs/keyring rotation + streaming evidence refresh | Chunked streaming format exists; key rotation/key IDs remain listed limitations | Medium |
| P2 | Web Shield: add SRI/CSP recommendations and bundle-size/obfuscation cost reporting; evaluate Electron/JS source maps in CI | Web adapter already detects SRI/CSP; deeper reporting is low risk | Low |
| P2 | Benchmark suite: add Android/iOS/Web/Unreal/Godot/architecture functional scenarios; add statistical confidence intervals and multi-budget sweep | Regression suite covers 6 scenarios/18 variants now; new adapters need measured compatibility baselines | Medium |

## 6. What not to build (explicit boundaries)

Based on the research and NREA policy, do **not** implement: decoy instructions or fake
credentials aimed at misleading analysts; parser/resource-exhaustion traps; prompt injection;
anti-debug/anti-VM/sandbox detection; analyzer disruption; DRM/access-control bypass; or claims
that client-side obfuscation provides secrecy. BLA-style traps are both ineffective against a
capable analyst and create detection signatures; NREA's differentiation is honest measurement,
release-exposure reduction, verified build hardening, integrity/provenance and server-authoritative
architecture guidance.

## 7. Sources (accessed 2026-12-16 UTC via Firecrawl)

- https://arxiv.org/abs/2604.08083 (BinDeObfBench)
- https://arxiv.org/abs/2612.19865 (Predicting LLM Deobfuscation Failure from Structural Code Complexity)
- Firecrawl research index ids: `1426678635401294839` (From Binary to Source Code), `2005290509458044340` (Robustness and Trade-offs for Code LLMs on Protected Code), `143627247249990162` (Can LLMs Recover Program Semantics?), `7810629984954917490` (Can LLMs Deobfuscate Binary Code?), `795183985213412532` (Automatically Attacking Software Reverse Engineering AI Agents)
- https://arxiv.org/abs/2605.30667 and https://arxiv.org/abs/2605.30677 (prompt-injection attacks on RE agents; cited as threat context only)
- https://github.com/zhuyansen/awesome-ai-reverse-engineering, https://github.com/mrexodia/ida-pro-mcp, https://github.com/LaurieWired/GhidraMCP
- https://www.sentinelone.com/labs/blinding-llm-agents-open-source-tool-aims-to-defeat-ai-assisted-reverse-engineering/
- https://github.com/focus-creative-games/obfuz, https://www.obfuz.com/en/docs/intro
- https://bitmono.readthedocs.io/en/latest/, https://www.nuget.org/packages/BitMono.Obfuscation/
- https://www.guardsquare.com/ixguard, https://www.guardsquare.com/dexguard
- https://www.electronjs.org/docs/latest/tutorial/fuses
- https://dev.epicgames.com/documentation/unreal-engine/zen-loader-in-unreal-engine?lang=en-US
- https://docs.godotengine.org/en/stable/engine_details/development/compiling/compiling_with_script_encryption_key.html
- https://source.android.com/docs/core/runtime/dex-format, https://source.android.com/docs/core/perf/r8-optimization
- https://docs.unity.com/en-us/engine/6000.5/script-reference/unityengine/assetbundle/loadfromstream, https://docs.unity3d.com/540/Documentation/Manual/protectingcontent.html
- https://ultra-fast-buildathon.fireworks.ai/
