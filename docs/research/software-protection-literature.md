# Software protection literature review: actionable findings for NREA

Date: 2026-12-16 (UTC). Branch: `feat/protection-cycle6`. This is a research review and engineering
recommendation document; it is not a product claim, does not change code, and used no paid LLM calls
or paid services. Other agents edited other paths concurrently; in-progress working-tree features
are noted only where relevant and are not counted as independently verified here.

**Verification rule.** Every URL cited below was fetched on **2026-12-16 UTC**. Labels used:
**PEER-REVIEWED** (published venue stated on the fetched page), **PREPRINT** (arXiv page does not
establish peer review), **OFFICIAL DOC** (compiler, platform, standard or project documentation),
**VENDOR CLAIM** (tool vendor documentation), **NREA MEASURED** (existing repository evidence),
**ANALYSIS** (this review's judgment or arithmetic). Numbers attributed to papers are author-reported
unless marked NREA MEASURED. No citation here should be read as a guarantee of protection.

## 1. Executive findings

| # | Finding | What NREA should do |
|---|---|---|
| 1 | General-purpose black-box obfuscation is impossible under strong definitions; practical obfuscation is a cost/effort layer, not a secrecy boundary. | Keep positioning honest: reduce exposure, raise analysis cost, preserve tamper evidence; never sell "unbreakable" or "99%" claims. |
| 2 | LLM-assisted RE is improving quickly on decompilation, disassembly and agentic tool use; results depend heavily on model, budget, task type, prompt and tool access. | Benchmark by failure class and budget, not one pass rate; require execution/behavioral checks, not compile-only or format-only scoring. |
| 3 | Legitimate compiler/linker hardening is valuable for memory-safety exploitation and release hygiene, but most flags do not hide logic or constants. | Audit actual binary indicators; emit tested recipes and compatibility gates; separate exploit mitigations from IP-protection claims. |
| 4 | Supply-chain integrity works best when provenance is verifiable, identities are pinned and update metadata resists rollback/freeze; a local self-signed statement alone is only tamper evidence. | Deepen in-toto/SLSA conformance, reproducible-build checks and trusted-key guidance; do not imply a private transparency log. |
| 5 | Client-side enforcement is a recognized weakness (CWE-602); TEEs shift trust to hardware/firmware/vendor attestation and have their own attack surface. | Strengthen server-authority analysis and evidence; treat TEEs as an optional architecture caveat, never as a default promise. |
| 6 | Encryption at rest protects storage, not a client that can decrypt; white-box and runtime extraction attacks show why. | Keep asset vault scope explicitly storage confidentiality; add manifest-bound AAD/key separation; do not build DRM or client secrecy claims. |
| 7 | Modern RE toolchains are cheap and complementary: static decompilers, dynamic instrumentation, debuggers and LLM/MCP bridges. | Remove avoidable metadata, archive symbols privately, test real compatibility, and focus protection budget on server-side authority. |
| 8 | NREA's own measurements show small synthetic JS/.NET/WASM logic is reconstructed reliably; large-JS failures at 16k tokens were mostly budget exhaustion. | Treat current results as cost measurements on tiny fixtures; expand denominators, models, budgets and negative-result reporting before any broad claim. |

## 2. Software obfuscation and its limits

| Mechanism / question | Verified source (fetched 2026-12-16 UTC) | Key takeaway | What it means for NREA |
|---|---|---|---|
| Black-box obfuscation theory | Barak et al., *On the (Im)possibility of Obfuscating Programs*, CRYPTO 2001 extended abstract, [ePrint 2001/069](https://eprint.iacr.org/2001/069) (**PEER-REVIEWED**) | Even weak formalizations of virtual-black-box obfuscation are impossible for general programs; authors construct inherently unobfuscatable function families. | This rules out "impossible to reverse" marketing, not practical transformations; NREA should describe obfuscation as increasing effort/cost. |
| Mixed boolean-arithmetic (MBA) | *MBA-Blast: Unveiling and Simplifying Mixed Boolean-Arithmetic Obfuscation*, USENIX Security 2021, [USENIX page](https://www.usenix.org/conference/usenixsecurity21/presentation/liu-binbin) (**PEER-REVIEWED**) | Authors exploit 1-bit/n-bit behavior to simplify MBA expressions; evaluated about 10,000 MBA expressions and report high success with low overhead. | MBA is not a durable boundary against automated simplification; do not add MBA as a headline NREA protection without independent measurement. |
| MBA simplification | Reichenwallner & Meerwald-Stadler, *Simplification of General Mixed Boolean-Arithmetic Expressions: GAMBA*, [arXiv:2305.06763](https://arxiv.org/abs/2305.06763), EuroS&PW 2023 DOI (**PREPRINT/workshop paper per page**) | Algebraic rewriting extends SiMBA and simplifies nonlinear MBA expressions; authors report outperforming peer tools on public datasets. | Treat arithmetic obfuscation as a speed bump; measure cost to solve rather than claiming resistance. |
| Opaque predicates | Tofighi-Shirazi et al., *Defeating Opaque Predicates Statically through Machine Learning and Binary Analysis*, [arXiv:1909.01640](https://arxiv.org/abs/1909.01640), 3rd International Workshop on Software PROtection 2019 (**PREPRINT/workshop paper per page**) | Authors report up to 98% accuracy detecting/deobfuscating state-of-the-art opaque-predicate patterns on their evaluation set, combining binary analysis and ML. | A single transformation is often detectable; report per-mechanism measurements, not a combined "obfuscation score". |
| Control-flow flattening (CFF) and combined transforms | Tkachenko, Suskevic & Adolphi, *Deconstructing Obfuscation: A four-dimensional framework for evaluating Large Language Models assembly code deobfuscation capabilities*, [arXiv:2505.19887](https://arxiv.org/abs/2505.19887) (**PREPRINT**) | Seven commercial LLMs across bogus control flow, instruction substitution, CFF and their combination showed wide variation; authors rank bogus control flow low, CFF moderate, substitution/combined high resistance and report failure on combined transforms. | Some combined transforms may raise LLM cost, but this is one preprint with assembly tasks; do not generalize to all languages or tool-using agents. |
| Virtualization-based protectors | *Pushan: Trace-Free Deobfuscation of Virtualization-Obfuscated Binaries*, [arXiv:2603.18355](https://arxiv.org/abs/2603.18355) (**PREPRINT**, v2 Nov 2026); *VirtSC: Combining Virtualization Obfuscation with Self-Checksumming*, [arXiv:1909.11404](https://arxiv.org/abs/1909.11404), ACM DOI 10.1145/3338503.3357723 (**workshop paper per page**) | Pushan authors claim trace-free CFG recovery and C pseudocode from Tigress, VMProtect and Themida samples; VirtSC reports ~43% average overhead for 100% self-checksumming coverage plus large virtualization overhead and notes self-checksumming alone can be pattern-matched and disabled. | Virtualization is expensive and still analyzed by specialized research; NREA's non-goal of binary virtualization/rewriting is sound. Do not imply vendor protectors are absolute. |
| String encoding / hiding | Obfuscar docs summarized in `docs/protection-research.md`; NREA .NET result in `docs/benchmark-results.md` (**NREA MEASURED** for NREA run) | NREA's Obfuscar run hid identifiers (plaintext known identifiers 24/24 -> 1/24) yet ILSpy output still yielded 2/2 reconstructed function tasks in all 3 runs. | String hiding/renaming is reversible or bypassed by runtime observation; never place secrets, license authority or keys in strings. |
| Research obfuscator baseline | [Tigress C obfuscator](https://tigress.wtf/) (**OFFICIAL DOC**) | Academic tool supports control/data/function transformations and integrity/anti-analysis options; useful for controlled evaluation. | Use as an authorized test generator for future benchmarks; exclude anti-analysis features from NREA outputs and claims. |

**Actionable takeaway.** NREA should stop treating "obfuscated" as a binary property and report a
mechanism-level cost profile: artifact size, build time, runtime/memory overhead, compatibility,
symbol/string reduction, and measured analyst/LLM cost. Obfuscation is defense-in-depth only.

## 3. LLM-assisted reverse engineering and obfuscation resilience

| Source (fetched 2026-12-16 UTC) | Type | Verified finding | Engineering implication |
|---|---|---|---|
| Tan et al., *LLM4Decompile: Decompiling Binary Code with Large Language Models*, [arXiv:2403.05286](https://arxiv.org/abs/2403.05286), EMNLP 2024 | **PEER-REVIEWED** | Trained 1.3B-33B decompilers; authors report >100% re-executability improvement over GPT-4o/Ghidra on HumanEval and ExeBench, and +16.2% from refining Ghidra output. | LLM decompilation is a real baseline; NREA benchmarks should include decompiler-assisted arms, not only raw text prompts. |
| She, Zhao & Wang, *WaDec: Decompiling WebAssembly Using Large Language Model*, [arXiv:2406.11346](https://arxiv.org/abs/2406.11346), ASE 2024 | **PEER-REVIEWED** | Fine-tuned Wasm decompiler reports 52.11% recompilability, 43.55% re-execution and 27.15% output consistency on its benchmark. | Wasm is not opaque; measure correctness/execution, and expect imperfect but improving automated recovery. |
| Rong et al., *Disassembling Obfuscated Executables with LLM*, [arXiv:2407.08924](https://arxiv.org/abs/2407.08924) | **PREPRINT** | DisasLLM uses an LLM classifier to detect misdecoded instructions in junk-byte-obfuscated binaries and reports outperforming prior disassembly tools on its samples. | Junk-byte/linear-disassembly tricks are being addressed; avoid overfitting tests to one disassembler failure. |
| Zhang et al., *Constraint-Guided Multi-Agent Decompilation for Executable Binary Recovery*, [arXiv:2604.23940](https://arxiv.org/abs/2604.23940) | **PREPRINT** | On 1,641 ExeBench binaries, authors report 84-97% re-executability with multi-agent constraint refinement; compile-only validation had 91-99% compilation but 0% behavioral correctness. | Critical measurement lesson: compile-only checks are misleading; require differential execution/behavioral equivalence tests. |
| Mächtle et al., *Rethinking Neural Decompilation: Candidate Selection as the Hidden Bottleneck*, [arXiv:2611.02788](https://arxiv.org/abs/2611.02788), ICICS 2026 per page | **PREPRINT/venue stated on page** | Reports pass@100 93% on HumanEval-Decompile and 88.8% pass@1 on obfuscated binaries after fine-tuning on 362,647 OLLVM samples plus candidate selection. | Sampling/search and selection matter; a model's single greedy answer understates capability. Budget and selection policy must be recorded. |
| Radey, West & Fawaz, *Challenges and Future Directions in Agentic Reverse Engineering Systems*, [arXiv:2604.14317](https://arxiv.org/abs/2604.14317), accepted at SAGAI 2026 per page | **PREPRINT/workshop** | Analysis of static/dynamic/hybrid agents reports failures on obfuscation, timing and unusual architectures, plus token constraints and missing program guardrails. | Agentic tool use is a separate threat arm; NREA's text-only harness does not measure it. Treat agent results separately. |
| Hu et al., *Potential and Challenges of Large Language Models for Reverse Engineering*, [arXiv:2509.21821](https://arxiv.org/abs/2509.21821) | **PREPRINT/survey** | Systematic survey of 48 peer-reviewed/published articles as of 2026-07-01; documents fragmented tasks, targets and evaluation practices, and calls for reproducible protocols. | Align NREA reporting with this gap: hashes, prompts, budgets, model identity, raw answers and negative results. |
| Benkraouda et al., *Reveree: Diagnosing LLM Reverse-Engineering Agents*, [arXiv:2609.01185](https://arxiv.org/abs/2609.01185) | **PREPRINT** | Evaluates 9 frontier models on 88 CTF challenges; failures concentrate in comprehension stages, extra budget/persistence rescues few, and memorization coexists with genuine analysis. | Track milestone/stage progress and contamination, not just final answer; a larger token budget is not a universal fix. |
| Morales, Pastrana & Tapiador, *Benchmarking Large Language Models for IoC Recovery under Adversarial Code Obfuscation and Encryption*, [arXiv:2605.06910](https://arxiv.org/abs/2605.06910) | **PREPRINT** | On 336 JavaScript programs and 12 obfuscation/encryption levels, LLMs handled lightweight transforms well but encryption-based concealment sharply degraded IoC detection. | Nuance: encryption can defeat a static LLM reading text, but the key must exist in the client to run; runtime/tool-using analysis can recover it. Do not confuse IoC detection with function reconstruction. |

**Actionable takeaway.** The literature supports a nuanced claim only: obfuscation and encryption can
raise analysis cost and change failure modes under specific models, budgets and tools. It does not
support "prevents LLM reconstruction". NREA's AI Shield should measure **budget exhaustion, timeouts,
contract/format mismatch, semantic/value errors, execution equivalence, abstention and cost** as
separate outcomes, and should add a tool-using/decompiler-assisted arm when paid testing is approved.

## 4. Legitimate compiler, linker and platform hardening

| Control | Source (fetched 2026-12-16 UTC) | What it actually does | Honest limits / NREA action |
|---|---|---|---|
| Clang CFI | [Clang Control Flow Integrity](https://clang.llvm.org/docs/ControlFlowIntegrity.html) (**OFFICIAL DOC**) | `-fsanitize=cfi` checks indirect calls/casts/virtual calls; aborts on violation; most schemes require LTO; hidden LTO visibility needed. | Not all targets/DSOs covered by default; Clang docs cite <1% overhead for virtual-call CFI on Chromium and up to 15% size increase. Audit CFI indicators; do not claim it hides logic. |
| MSVC Control Flow Guard | [Microsoft Learn: Control Flow Guard](https://learn.microsoft.com/en-us/windows/win32/secbp/control-flow-guard) (**OFFICIAL DOC**) | `/guard:cf` restricts valid indirect-call targets; OS terminates on check failure; `dumpbin /headers /loadconfig` shows Guard/CF Instrumented/FID table. | Docs warn omitting CFG on some code opens gaps. Add PE load-config checks to native scanner. |
| Stack protection | [MSVC /GS](https://learn.microsoft.com/en-us/cpp/build/reference/gs-buffer-security-check); [GCC instrumentation options](https://gcc.gnu.org/onlinedocs/gcc/Instrumentation-Options.html) (**OFFICIAL DOC**) | Stack cookies/canaries detect some return-address/exception-handler overwrites; GCC documents `-fstack-protector-strong` and stack-clash protection. | Only selected functions/patterns; not a confidentiality or anti-tamper mechanism. Detect `__stack_chk_fail`/security cookie metadata; keep source-level secure coding. |
| DEP / NX and ASLR | [Microsoft DEP](https://learn.microsoft.com/en-us/windows/win32/memory/data-execution-prevention); [/DYNAMICBASE](https://learn.microsoft.com/en-us/cpp/build/reference/dynamicbase-use-address-space-layout-randomization); [/HIGHENTROPYVA](https://learn.microsoft.com/en-us/cpp/build/reference/highentropyva) (**OFFICIAL DOC**) | DEP marks data pages non-executable; ASLR randomizes image/heap/stack addresses; high-entropy VA improves 64-bit entropy. | Exploit mitigations, not IP protection; DEP has compatibility caveats for JIT/dynamic code. Audit PE `DllCharacteristics`/`DYNAMIC_BASE`/`HIGH_ENTROPY_VA`/`NX_COMPAT`. |
| RELRO / immediate binding | [GNU ld options](https://sourceware.org/binutils/docs/ld/Options.html) (**OFFICIAL DOC**) | `-z relro` creates `PT_GNU_RELRO`; `-z now` binds symbols at load; `-z noexecstack` marks non-executable stack. | Reduces some GOT/relocation attacks; does not hide code/strings. Check ELF program headers/dynamic flags (`BIND_NOW`, `GNU_RELRO`). |
| FORTIFY_SOURCE | [GCC Object Size Checking](https://gcc.gnu.org/onlinedocs/gcc/Object-Size-Checking.html); [GCC instrumentation options](https://gcc.gnu.org/onlinedocs/gcc/Instrumentation-Options.html) (**OFFICIAL DOC**) | `_FORTIFY_SOURCE` uses object-size builtins for checked libc calls; GCC `-fhardened` documents a bundle including FORTIFY_SOURCE, PIE, RELRO/NOW, stack protector, stack-clash and CET on x86 GNU/Linux. | Requires optimization and libc support; only catches some overflows. GCC notes `-fhardened` is GNU/Linux-only and its flag list can change. |
| LTO / ThinLTO | [Clang ThinLTO](https://clang.llvm.org/docs/ThinLTO.html) (**OFFICIAL DOC**) | ThinLTO performs whole-program analysis using compact module summaries and parallel backends, supporting incremental builds; can inline/eliminate unused code and shrink output. | Not obfuscation; may increase build time/memory. NREA measured delta on Ubuntu 24.04 came mainly from stripping, visibility and LTO because several hardening defaults were already on (`docs/native-hardening.md`). |
| PGO and BOLT | [GCC `-fprofile-generate`/`-fprofile-use`](https://gcc.gnu.org/onlinedocs/gcc/Instrumentation-Options.html); [LLVM BOLT README](https://github.com/llvm/llvm-project/tree/main/bolt) (**OFFICIAL DOC**) | PGO optimizes using representative profiles; BOLT is a post-link layout optimizer needing symbols and usually relocations (`--emit-relocs`), operating on x86-64/AArch64 ELF. | Performance tools, not protection; BOLT requires symbol table, conflicting with full stripping unless symbols are retained for optimization. Document the tradeoff. |
| Stripping / visibility / debug archival | [GNU strip](https://sourceware.org/binutils/docs/binutils/strip.html); [GNU ld options](https://sourceware.org/binutils/docs/ld/Options.html); `docs/native-hardening.md` (**OFFICIAL DOC + NREA MEASURED**) | `strip -s` removes symbols; `--only-keep-debug` plus `--add-gnu-debuglink` splits private debug info; linker `-s` strips at link; NREA's recipe also used `-fvisibility=hidden`. | Removes names/debug metadata, not behavior, strings or constants. NREA measured native size 30,288 -> 14,552 bytes (-52.0%), symbols 37 -> 0, debug sections 8 -> 0, tracked identifiers 7/7 -> 1/7; runtime salt string remained (`docs/native-hardening.md`). |
| Reproducible builds | [Reproducible Builds: Definitions](https://reproducible-builds.org/docs/definition/) (**OFFICIAL DOC**) | Same source, environment and instructions should yield bit-for-bit identical artifacts; verified by cryptographic hashes. | Supports provenance and tamper detection, not secrecy. Add a two-build hash comparison report; do not label a single local build reproducible. |
| Unity IL2CPP and managed stripping | [Unity IL2CPP](https://docs.unity3d.com/Manual/IL2CPP.html); [Unity managed code stripping](https://docs.unity3d.com/Manual/ManagedCodeStripping.html) (**OFFICIAL DOC**) | IL2CPP converts C# IL to C++ then compiles native; managed stripping statically removes unreachable code, only seeing build-time code and using attributes/link.xml to preserve members. | Native code remains reversible; stripping is not obfuscation and runtime-generated code is invisible to the linker. NREA's verified IL2CPP result is on Unity 6000.6.11f1 only; keep scope explicit. |
| .NET Native AOT / trimming | [Microsoft Native AOT overview](https://learn.microsoft.com/en-us/dotnet/core/deploying/native-aot/); [Trim self-contained apps](https://learn.microsoft.com/en-us/dotnet/core/deploying/trimming/trim-self-contained) (**OFFICIAL DOC**) | Native AOT compiles IL to native code, has no dynamic loading or `Reflection.Emit`, requires trimming, and has reflection/COM/plugin limitations; native debug files are separate by default. | Raises decompilation effort for suitable apps, not a secrecy boundary; constants/logic remain. NREA measured Native AOT 1.04 MB and self-test 24/24, but 9/24 plaintext identifiers remained. Add trim/AOT warning checks to recipe guidance. |
| R8 / ProGuard | [Android Developers: Shrink, obfuscate, optimize](https://developer.android.com/build/shrink-code) (**OFFICIAL DOC**) | R8 removes unreachable code/resources, optimizes, and shortens class/field/method names; keep rules preserve reflection/JNI/etc.; full mode is default; stack traces need retracing. | Not a secrecy boundary; keep rules and reflection are compatibility risks; mapping file is sensitive and must be archived privately. At review time NREA's Android audit is metadata/AXML only (working-tree docs), not DEX rewriting. |
| WebAssembly | [WebAssembly Security](https://webassembly.org/docs/security/); [MDN WebAssembly concepts](https://developer.mozilla.org/en-US/docs/WebAssembly/Guides/Concepts); Lehmann et al., *Everything Old is New Again: Binary Security of WebAssembly*, USENIX Security 2020, [USENIX page](https://www.usenix.org/conference/usenixsecurity20/presentation/lehmann) (**OFFICIAL DOC + PEER-REVIEWED**) | Wasm provides sandboxing, structured control-flow/type checks and bounds checks; WAT has a 1:1 relationship with the binary. Lehmann et al. show memory-unsafe source vulnerabilities can carry into Wasm with attack primitives and likely practical feasibility. | Sandboxing is integrity/safety, not confidentiality; WAT is readable. NREA measured WAT reconstruction 3/3, 3/3, 2/3; keep WASM classified as a deployment target, not obfuscation. |

## 5. Runtime integrity, attestation and supply chain

| Source / mechanism | Verified takeaway | What it means for NREA |
|---|---|---|
| [SLSA specification v1.2](https://slsa.dev/spec/v1.2/) (**OFFICIAL DOC**, Approved) and [SLSA v1.1 security levels](https://slsa.dev/spec/v1.1/levels) (**OFFICIAL DOC**, page marked Retired) | Build track L0-L3: L1 provenance exists but is trivial to bypass/forge; L2 signed provenance from a hosted build platform deters unsophisticated tampering; L3 hardened build platform targets tampering during the build. | NREA's local in-toto/SLSA-style attestation is closer to L1-style evidence; do not call it SLSA L3 or claim build-platform isolation. Add a "conformance level: local/self-attested" label. |
| [in-toto](https://in-toto.io/) and [Statement v1 spec](https://github.com/in-toto/attestation/blob/main/spec/v1/statement.md) (**OFFICIAL DOC**) | Attestations bind subjects by digest to a predicate type and predicate; the framework makes steps transparent (what, by whom, in what order). | Improve NREA statement compatibility (canonical field names, digest-only subject matching, explicit predicate type) and test against third-party verifiers where feasible. |
| [Sigstore overview](https://docs.sigstore.dev/) and [Cosign repository](https://github.com/sigstore/cosign) (**OFFICIAL DOC**) | Sigstore/Cosign supports keyless signing via Fulcio identity certificates and Rekor transparency log; verification checks signature, expected identity/issuer and log inclusion. Cosign README notes registry-stored signatures and offline verification needing a trusted root (often fetched via TUF). | Optional Cosign interoperability should pin expected identity/issuer and verify bundles/trusted root; missing tool or missing trusted root must remain UNKNOWN/FAIL, not OK. Do not describe NREA's local key as a transparency log. |
| [The Update Framework](https://theupdateframework.io/) and [TUF spec 1.0.37](https://theupdateframework.github.io/specification/latest/) (**OFFICIAL DOC**) | TUF uses root/targets/snapshot/timestamp roles, thresholds and metadata versions/expiry to resist rollback, freeze, mix-and-match and key-compromise attacks on update repositories. | If NREA adds update/asset metadata verification, borrow TUF's version/expiry/threshold model or document why not; a single manifest signature does not stop rollback or freeze. |
| [Microsoft SignTool](https://learn.microsoft.com/en-us/windows/win32/seccrypto/signtool) (**OFFICIAL DOC**) | Signs, verifies and timestamps PE/scripts/catalogs; verification checks trusted issuer, revocation and optional policy; SHA-256 recommended. | Keep OS code signing (Authenticode/Developer ID) as a separate optional layer from NREA manifest signatures; report it as not integrated until actually tested. |
| [CWE-602: Client-Side Enforcement of Server-Side Security](https://cwe.mitre.org/data/definitions/602.html) (**OFFICIAL/STANDARDS**) | A product that relies on the client to protect server-side security can be bypassed by modifying the client; mitigations duplicate checks server-side and treat client checks as UX/telemetry. | Client-side manifest/integrity checks are tamper evidence, not proof of trust; NREA must say so in every verification feature. |
| Reproducible builds (source in section 4) | Bit-for-bit reproducibility lets independent parties check that an artifact matches source/instructions; it does not prove the source is benign or the builder uncompromised. | Add `repro` evidence as a distinct check, never as a substitute for signing or code review. |

## 6. Server-authoritative architecture, secure multi-party and TEE limits

- **Why client-side licensing fails.** CWE-602 is explicit: checks implemented in the client can be
  removed or changed by the client; server-side duplication is the mitigation. NREA's server-isolation
  demo already shows the right pattern: thin client, server-computed pricing/entitlements, signed
  short-lived tokens, revocation and quota (`docs/server-isolation.md`; 28/28 tests NREA MEASURED).
  Its `NREA-ARCH-001` finding is a keyword heuristic, not semantic proof; upgrade it carefully (section 9).
- **Remote attestation is an architecture, not a magic flag.** IETF [RFC 9334 (RATS)](https://www.rfc-editor.org/rfc/rfc9334.html)
  (**OFFICIAL STANDARD, Informational**) defines Attester, Verifier, Relying Party, Evidence,
  Endorsements, Reference Values and appraisal policies. Trust depends on protecting the attesting
  environment/root of trust and choosing fresh evidence; attestation results are inputs to a relying
  party's policy, not a guarantee of correct application behavior.
- **TEE caveats.** [A Survey of Published Attacks on Intel SGX](https://arxiv.org/abs/2006.13598)
  (**PREPRINT/technical report**) catalogues SGX attacks in seven categories and defenses;
  [Wang & Oswald, *Confidential Computing on Heterogeneous CPU-GPU Systems*](https://arxiv.org/abs/2408.11601),
  accepted by ACM Computing Surveys per page (**PEER-REVIEWED/venue stated on page**), reviews attacks
  on CPU TEEs and emerging GPU TEE risks. TEEs can reduce trust in the host OS/hypervisor, but shift
  trust to CPU/GPU vendors, firmware, attestation infrastructure and side-channel mitigations. They do
  not prevent an authorized client from seeing plaintext it is allowed to use, nor fix weak app logic.
- **What NREA should do.** Keep server isolation as the primary recommendation for secrets,
  entitlements, pricing and authoritative state. Do not add "TEE protected" claims or build a TEE
  runtime. If documenting TEEs, state the threat model and residual risks and require remote
  attestation policy/verifier design, not just "run in enclave".

## 7. Asset protection: encryption at rest, DRM limits, watermarking and tracing

| Topic | Verified source (fetched 2026-12-16 UTC) | Takeaway for NREA |
|---|---|---|
| White-box / runtime key extraction | Bos, Hubain, Michiels & Teuwen, *Differential Computation Analysis: Hiding your White-Box Designs is Not Enough*, [ePrint 2015/753](https://eprint.iacr.org/2015/753), CHES 2016 major revision (**PEER-REVIEWED**) | Authors extracted secret keys from all publicly available non-commercial white-box programs in their study using execution traces and correlation analysis, without reverse-engineering lookup tables. This supports treating client-side decryption/hiding as an effort layer, not secrecy. |
| Watermarking / fingerprinting | Liu & Zhandry, *Composability in Watermarking Schemes*, [arXiv:2410.10712](https://arxiv.org/abs/2410.10712) (**PREPRINT/theory**) | Provably secure software watermarking is currently limited to specific cryptographic constructions; general software marks are not automatically robust. Watermarking/fingerprinting can support after-the-fact tracing, not prevention, and may fail under removal/collusion/transcoding. |
| Encryption at rest vs runtime | NREA `docs/asset-protection.md` and `docs/support-matrix.md` (**NREA docs; not re-run in this review**) | AES-256-GCM streaming/chunked encryption is documented for private assets at rest (1 MiB chunks, fresh nonce per chunk, header/index/final AAD binding, bounded memory). It is explicitly not DRM and does not hide an asset from a client allowed to decrypt it. |
| DRM threat model | CWE-602 plus the two sources above (**ANALYSIS**) | Any client-delivered key or plaintext is observable in memory/output; patched clients can skip checks. NREA should not build DRM, license enforcement runtimes, packers or client decryption runtimes; it should provide storage encryption, signed distribution metadata and server-side delivery authorization. |

**Actionable asset-vault ideas (defensive only).** Bind ciphertext to the signed asset manifest digest
and asset identity via AAD; use per-asset key derivation/domain separation and a key-id header for
rotation; add a verify-and-decrypt command that checks manifest signature + asset hash + stream AAD
before writing plaintext; add tests for truncation, chunk reorder, cross-file splice, wrong AAD/key-id
and manifest mismatch. State in CLI help and reports: "storage confidentiality only; not client
secrecy or DRM." For tracing, if NREA ever adds optional watermark metadata, keep it in signed
distribution metadata, label it deterrence/provenance rather than forensic certainty, and do not
modify third-party assets without rights.

## 8. Reverse-engineering tool ecosystem: what extracts what, and what raises cost

| Tool / family | Source (fetched 2026-12-16 UTC) | What it extracts or enables | Honest defense implication |
|---|---|---|---|
| Ghidra | [NSA Ghidra repository](https://github.com/NationalSecurityAgency/ghidra) (**OFFICIAL DOC/open source**) | Disassembly, decompilation, graphing, scripting (Java/Python), interactive and automated/headless analysis across formats/architectures. | Stripped symbols still leave decompilable behavior and strings; removing debug/symbol metadata raises effort but not impossibility. |
| IDA Pro | [Hex-Rays IDA Pro](https://hex-rays.com/ida-pro) (**VENDOR CLAIM/OFFICIAL DOC**) | Disassembler, multiple decompilers, debugger, scripting, IDA MCP for AI assistants; vendor cites 70+ processor families and 15+ decompilers. | Commercial decompilers plus MCP make static analysis fast; assume capable analyst access. |
| Binary Ninja | [Binary Ninja](https://binary.ninja/) (**VENDOR CLAIM/OFFICIAL DOC**) | Interactive decompiler/disassembler/debugger, C++/Python/Rust APIs, MCP/AI-assisted analysis per vendor. | Automation lowers cost; focus on removing accidental exposure and protecting authoritative logic server-side. |
| Frida | [Frida docs](https://frida.re/docs/home/) and [JavaScript API](https://frida.re/docs/javascript-api/) (**OFFICIAL DOC/open source**) | Dynamic instrumentation and hooking across Windows/macOS/Linux/iOS/Android; inspect and modify live process behavior. | Runtime string decryption, key delivery and client checks are observable at runtime; static obfuscation alone is not a boundary. |
| x64dbg | [x64dbg](https://x64dbg.com/) (**OFFICIAL DOC/open source**) | Windows x64/x86 debugger with memory map, symbols, scripting, plugins, patching and import reconstruction. | Patching/bypassing client branches is practical; client integrity is tamper evidence only. |
| ILSpy | [ILSpy repository](https://github.com/icsharpcode/ILSpy) (**OFFICIAL DOC/open source**) | Cross-platform .NET decompiler to C#, whole-project decompilation, metadata explorer, ReadyToRun support, CLI. | .NET renaming/string hiding does not stop decompiler-assisted reconstruction (NREA measured 2/2 tasks on Obfuscar output). |
| JADX | [JADX repository](https://github.com/skylot/jadx) (**OFFICIAL DOC/open source**) | DEX/APK to Java, resource/AndroidManifest decoding, deobfuscation and mappings; warns it cannot decompile 100% of code in most cases. | R8/ProGuard raises effort; keep rules/mapping files are sensitive and decompilation remains imperfect but useful. |
| radare2 | [radare2 repository](https://github.com/radareorg/radare2) (**OFFICIAL DOC/open source**) | CLI reversing framework with disassembly, emulation, debugging, plugins (r2ghidra, r2frida, r2ai) and broad format/architecture support including PE/ELF/Mach-O/WASM/MSIL. | Free multi-format tooling makes basic inspection cheap; symbol/string hygiene matters more than obscure formats. |
| GhidraMCP / IDA MCP / Binary Ninja MCP | [GhidraMCP repository](https://github.com/LaurieWired/GhidraMCP) (**open-source tool, not peer-reviewed**); IDA/Binary Ninja MCP noted on vendor pages above | MCP servers expose decompile/rename/list methods/classes/imports/exports to LLM agents; GhidraMCP supports headless PyGhidra analysis. | Agentic analysis is already productized. NREA must not claim text-only benchmark results cover MCP/tool-using agents. |

**What actually raises cost (evidence-weighted):** removing shipped source, source maps, PDBs/DWARF,
build paths, dev configs and internal docs; minimizing exported symbols; not embedding secrets or
authoritative decisions; compatibility-gated hardening that does not break the app; signed manifests
and provenance for tamper evidence; server-side enforcement; and, modestly, well-tested obfuscation
that increases analyst/LLM token and time cost. **What does not:** anti-debug/anti-VM tricks, prompt
injection or analyzer exhaustion (out of scope and brittle), hiding secrets in client code, compile-
only checks, or treating a single 0/N result at one token budget as "resistance".

## 9. NREA original technology opportunities

Prioritized for feasibility on NREA's Rust CLI + staged-artifact architecture. Effort: S (days),
M (1-2 weeks), L (multi-week). Status/impact are estimates; each item needs tests and measured
evidence before being marked Supported. Concurrent working-tree changes on this branch are not
credited here.

| # | Opportunity | Effort / impact | Feasibility, honest limits and acceptance test |
|---|---|---|---|
| 1 | **Native PE/ELF/Mach-O metadata and hardening auditor** | M / High | Parse bounded headers/sections/load commands to report debug sections, symbol tables, DWARF/PDB paths, build-id/UUID, RPATH/RUNPATH, compiler comment, PE CFG/GS/ASLR/NX/high-entropy indicators, ELF RELRO/NOW/PIE/NX/CET notes, Mach-O hardened-runtime/code-signature load commands. No disassembly or rewriting. Test on gcc/clang/MSVC fixtures plus corrupt/oversized inputs; fail closed. |
| 2 | **Policy-driven protection planner with explicit guarantees and non-guarantees** | M / High | Extend policy/presets into a dry-run plan that maps detected stack/findings to actions, expected effect, compatibility gate, required manual build flags, private-archive steps, verification and rollback. Include a machine-readable "not protected against" list. Test with JS/.NET/native/Unity fixtures and assert zero writes on dry-run. |
| 3 | **Server-authority analyzer v2 (beyond keyword heuristic)** | M-H / High | Replace/extend `NREA-ARCH-001` with confidence-tiered signals: JS/TS AST or bounded token analysis for client-side entitlement/pricing/license branches and embedded constants; configurable server roots; correlate with endpoints/signing keys; emit review checklist rather than proof. Test true/false positives on `fixtures/server-isolation-demo` client/server/insecure example. |
| 4 | **Manifest-bound asset vault hardening** | S-M / Medium | Build on existing chunked AES-256-GCM work: bind asset digest/identity/version in AAD, per-asset key derivation or key-id header, verify-and-decrypt that checks signed manifest first, rotation guidance, and cross-file/chunk-splice tests. Keep help/report text explicit: storage confidentiality only, not DRM/client secrecy. |
| 5 | **AI Shield multi-budget, multi-model and tool-arm protocol** | M (+ paid runs) / High | Pre-register paired variants and tasks; sweep budgets (e.g., 16k/32k; 64k only with explicit owner spend approval), prompts and at least two model families/routes; add decompiler-assisted and tool-using arms separately; record `finish_reason`, failure class, tokens, cost, observed model, hashes and raw answers. No paid calls in unit tests. |
| 6 | **AI Shield diagnostic classifier v2** | S / Medium-High | Extend existing failure classes with deterministic diagnostics: `contract_mismatch_semantic_equivalent` (e.g., numeric correct but casing/enum label differs), `partial_correct`, `abstained_unknown`, `truncated_artifact`, `execution_verified`. Unit-test with recorded fixture responses; keep strict primary score and report diagnostic separately (no silent re-score). |
| 7 | **Cross-runtime app-side verifier conformance kit** | M / Medium-High | Publish shared manifest/signature test vectors and fail-closed rules (missing manifest, bad key, canonicalization, wrong domain, tampered file) for JS/.NET and planned Python/Go/Java verifiers. Require pinned trusted public key outside artifact; document that client verification is tamper evidence, not server authority. |
| 8 | **Provenance and reproducibility verifier** | M-L / High | Add a two-build hash comparison command/report (SOURCE_DATE_EPOCH, toolchain, inputs, artifact hashes, `MEASURED`/`NOT MEASURED`), align attestation fields closer to in-toto Statement v1 / SLSA provenance, and optionally verify Sigstore bundles/trusted roots via installed external tools. Never claim SLSA L3 or a transparency log without actual platform evidence. |
| 9 | **Tested hardening recipe generator (no binary rewriting)** | M / Medium-High | Emit per-stack recipes and indicator checks for GCC/Clang/MSVC, .NET trim/AOT, Unity IL2CPP/stripping, R8/ProGuard and Wasm; include compatibility command, expected tradeoffs (BOLT needs symbols; stripping hurts symbolication; CFI needs LTO/visibility), and "re-run tests" gate. |

**What NREA should NOT build or claim.** No anti-debug, anti-VM/sandbox detection, malware
concealment, prompt injection or deceptive instructions aimed at LLMs, analyzer disruption/exhaustion,
DRM/license bypass or client DRM runtime, kernel components/rootkits, arbitrary binary rewriting or
virtualization. Do not claim "99% protection", "prevents LLM reconstruction", "impossible to reverse",
"encrypted assets are secret on the client", "signed manifest proves trustworthiness", "TEE makes the
client trusted", or "SLSA L3/Cosign integrated" before the corresponding evidence exists.

## 10. The 99% research challenge: how to measure honestly

**Why "99%" is misleading.** A percentage has meaning only with a defined population, unit, task,
model/tool, budget, prompt and scoring rule. Changing any one can move results dramatically: NREA's
large-JS default obfuscation moved from 3/12 at 16k tokens to 10/12 at 32k tokens on the same task
suite (`docs/llm-budget-research.md`). Strict scoring can count a numerically correct answer with
lowercase currency as a failure. A vendor or project can produce a high "protection rate" by selecting
easy fixtures, counting budget exhaustion as resistance, or reporting only successful tasks. NREA
should not publish any aggregate "protection %" across heterogeneous fixtures, tasks, models and budgets.

**Define threat models first.**

| ID | Adversary / capability | What to measure | Out of scope for that model |
|---|---|---|---|
| T1 | Casual file/string inspection | Presence of known source/symbols/secrets; time to find | Decompiler/agent behavior |
| T2 | Static analyst with Ghidra/IDA/ILSpy/JADX | Recovered identifiers, decompiled recompilability and behavioral equivalence | Runtime hooks/patches |
| T3 | Dynamic analyst with debugger/Frida/x64dbg | Runtime strings, key/decision extraction, patch/bypass effort | Server-side enforcement |
| T4 | Text-only LLM at fixed budget | Exact function I/O, failure class, tokens/cost/time | Tool-using agents, humans |
| T5 | Decompiler-assisted or tool-using LLM/agent | Execution-verified behavioral recovery, number of tool calls/steps, budget | Text-only scores |
| T6 | Modified client against server | Server rejects forged/expired/revoked tokens and unauthorized actions | Client obfuscation quality |
| T7 | Supply-chain tamper | Manifest/signature/provenance failure detection and false-alarm rate | Code secrecy |

**Denominators and reporting.** For each variant and threat model, report: number of independent runs;
tasks passed / tasks attempted; cases exact / cases attempted; failure-class counts; cost and wall
time; artifact/task hashes; model identity/route, prompt/version, max tokens and tool permissions.
Never drop failed variants, timeouts or provider errors. Keep `UNKNOWN`/abstention as failure for
strict pass rate, with a separate abstention count. Report contract mismatches and semantic/value
errors separately (NREA's 32k strong2 run: 0/12 strict, but 6 of 7 completed wrong-answer tasks were
numerically/structurally correct with casing or enum-label differences; 5/12 were budget-exhausted).

**Per-mechanism metrics (do not collapse into one score).** (a) exposure: known-item oracle and
findings before/after; (b) metadata: symbols, debug sections, source paths, plaintext identifiers;
(c) functional reconstruction: exact `function_io` task/case pass rates by failure class; (d)
decompiler output: compile rate, differential execution equivalence on held-out inputs, semantic
similarity only as secondary; (e) analysis cost: input/output/reasoning tokens, reported USD, wall
time, tool steps; (f) runtime compatibility: functional test pass/fail, latency, peak memory; (g)
integrity: tamper detection, false positives, trusted-key handling; (h) human performance (when
measured): time, accuracy, confidence, participant count.

**Repeated trials and statistics.** Record independent runs, not one lucky sample. With zero
successes in n independent representative trials, the exact one-sided 95% upper confidence bound on
success probability is `1 - 0.05^(1/n)`: **n=3 -> 63.2%**, **n=12 -> 22.1%** (**ANALYSIS**, derived
from binomial bound). To bound a success rate below 1% at 95% confidence with zero observed successes
requires about **298 trials** (`ln(0.05)/ln(0.99)`); any observed success requires more. For non-zero
counts report Wilson or Clopper-Pearson intervals and raw counts, not only percentages. Pre-register
the number of runs and models; if sweeping many models/budgets/tasks, label exploratory results and
adjust or clearly caveat multiplicity. Report negative results and unresolved cells (NREA's strong2
F3/F4 at 32k remain unresolved between semantic difficulty and budget need; 65,536 was not tested).

**NREA's current measured baseline (do not over-read it).** On tiny synthetic fixtures with Nexus
Auto routing to one observed model: small JS baseline/Terser 3/3 every run, default obfuscated 8/9
task passes and strong2 7/9 (failures were 16k reasoning-budget exhaustion); .NET ILSpy output after
Obfuscar 2/2 every run; WASM WAT 3/3, 3/3, 2/3 (one run had arithmetic errors); large JS at 32k
default 10/12, strong2 0/12 strict with mixed budget/contract/value failures; reported cost
$0.82763174 for 7 runs (`docs/benchmark-results.md`, `docs/llm-budget-research.md`). These are
indicative cost/measurement results on public synthetic fixtures, not statistical protection claims.

**Next protocol (when spend is approved).** Freeze fixture/task/prompt hashes; run paired baseline and
hardened variants across at least two budgets and two model families/routes with >=3 independent runs
per cell; add one decompiler-assisted arm and one tool-using/agent arm; require execution-based
differential verification for decompiled outputs; record all failures and costs; publish a table with
raw counts, failure classes, confidence intervals and a "not tested / not claimed" column. Keep human
measurement separate until real participant sessions exist. The honest target is not "99% protected";
it is "under threat model T, on artifact class A, with tool/model/budget B, we measured C passes out
of N runs, costing D, with these failure modes and limits."

## 11. Source verification notes and unverified claims

- All links above were fetched directly on 2026-12-16 UTC; web search was unavailable/cancelled, so
  sources were found through direct official URLs and the arXiv API, then key pages were opened.
- **Do not treat as established:** vendor marketing counts (IDA processor/decompiler numbers,
  Binary Ninja feature claims), preprint claims (Pushan commercial-obfuscator recovery, LLM papers'
  reported pass rates, SGX attack survey completeness), and paper-reported percentages have not been
  independently replicated by NREA. The theoretical watermarking limitation is about provable
  security, not a claim that every watermark is useless.
- **Not measured by this review:** TEE performance/attestation, Cosign/transparency-log integration,
  SLSA conformance, reproducible builds, R8/DEX rewriting, BOLT/PGO gains, real macOS runtime, and
  tool-using LLM agents. NREA working-tree native scanner/chunked vault updates were not re-run here.
- **No secrets or personal paths** are included; all repository references are relative paths.
