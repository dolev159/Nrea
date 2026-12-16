# Protection Research — License-Compatible Defensive Compiler and Platform Hardening

Date: 2026-12-16 (UTC). Scope: established, license-compatible defensive hardening approaches for
JavaScript, .NET, Unity, and native binaries, plus measurement methodology for functional
reconstruction. This document is research and recommendation; it is not a claim that every approach
is implemented in NREA. Public documentation was fetched directly on 2026-12-16 (web search was
unavailable in this environment); "unknown" marks facts not verified from a primary source or not
tested on NREA's build machines. No paid services are recommended without owner approval.

## 0. Sources consulted (verification date 2026-12-16 UTC)

- Obfuscar repository and license (MIT): <https://github.com/obfuscar/obfuscar>,
  <https://github.com/obfuscar/obfuscar/blob/master/LICENSE>
- Obfuscar documentation — overview/configuration/options: <https://docs.obfuscar.com/>,
  <https://docs.obfuscar.com/getting-started/configuration.html>
- .NET Native AOT overview:
  <https://learn.microsoft.com/en-us/dotnet/core/deploying/native-aot/>
- .NET trimming self-contained apps:
  <https://learn.microsoft.com/en-us/dotnet/core/deploying/trimming/trim-self-contained>
- .NET known trimming incompatibilities:
  <https://learn.microsoft.com/en-us/dotnet/core/deploying/trimming/incompatibilities>
- .NET single-file deployment:
  <https://learn.microsoft.com/en-us/dotnet/core/deploying/single-file/overview>
- C# compiler code-generation options (`DebugType`, `Deterministic`, `Optimize`):
  <https://learn.microsoft.com/en-us/dotnet/csharp/language-reference/compiler-options/code-generation>
- Common MSBuild project properties (`DebugType`, `DebugSymbols`, `Deterministic`):
  <https://learn.microsoft.com/en-us/visualstudio/msbuild/common-msbuild-project-properties>
- Unity IL2CPP scripting back end:
  <https://docs.unity3d.com/Manual/IL2CPP.html>
- Unity managed code stripping:
  <https://docs.unity3d.com/Manual/ManagedCodeStripping.html>
- Terser repository and license (BSD-2-Clause):
  <https://github.com/terser/terser>, <https://github.com/terser/terser/blob/master/LICENSE>
- javascript-obfuscator repository and license (BSD-2-Clause):
  <https://github.com/javascript-obfuscator/javascript-obfuscator>,
  <https://github.com/javascript-obfuscator/javascript-obfuscator/blob/master/LICENSE.BSD>
- GCC option summary, optimization, code generation, and instrumentation options:
  <https://gcc.gnu.org/onlinedocs/gcc/Option-Summary.html>,
  <https://gcc.gnu.org/onlinedocs/gcc/Optimize-Options.html>,
  <https://gcc.gnu.org/onlinedocs/gcc/Code-Gen-Options.html>,
  <https://gcc.gnu.org/onlinedocs/gcc/Instrumentation-Options.html>
- GNU binutils `strip`: <https://sourceware.org/binutils/docs/binutils/strip.html>
- GNU ld command-line options (`-s`, `-z relro/now`, `cet-report`, `ibt`, ...):
  <https://sourceware.org/binutils/docs/ld/Options.html>

Where this document references NREA implementation status, it is based on the working tree at the
date above (branch `feat/executable-protection`, uncommitted changes included) and is labelled
accordingly. Measured numbers come only from repository evidence files and are cited with their path.

---

## 1. .NET

### 1.1 Obfuscar (MIT)

**What it does (documented):** Obfuscar is a basic .NET assembly obfuscator that renames metadata
(types, methods, properties, events, fields, namespaces) using overloading to minimize names, making
decompiled code harder to follow. Version 3.0 moved from Mono.Cecil to `System.Reflection.Metadata`
and requires absolute paths in configuration (relative paths and `$(...)` substitution are rejected);
NREA generates an absolute-path XML config, which matches this requirement. Obfuscar's README warns
that it parses untrusted metadata with low-level PE/metadata APIs and should only be run on trusted
assemblies (relevant to NREA: only run on your own release artifacts).

**Options used by NREA's `dotnet-obfuscar` adapter** (`crates/nrea-harden/src/harden.rs`):

| Setting | Value in NREA | Documented effect / caveat |
|---|---|---|
| `KeepPublicApi` | `false` | Public types/members are also renamed (with `HidePrivateApi=true`, everything eligible is obfuscated). Highest disruption risk for reflection, serialization, DI, public SDK contracts. |
| `HidePrivateApi` | `true` | Private/internal API is hidden (renamed). |
| `RenameProperties` | `true` | Properties (and accessors) renamed. Can break serializers/reflection; `SkipProperty` or `SkipSpecialName` can exclude. |
| `RenameFields` | `true` | Fields renamed. Can break reflection/serialization. |
| `RenameEvents` | `true` | Events (and add/remove accessors) renamed. |
| `HideStrings` | `true` | Replaces `LDSTR` with calls to a lookup method backed by an XOR-encoded UTF-8 buffer built in a static constructor. Documentation explicitly says this is reversible and **must not be used to store confidential information**; small performance penalty. |
| `OptimizeMethods` | `true` | Enables Obfuscar's method optimization setting (as configured in NREA). Exact IL transformations are not detailed in the fetched configuration page; treat as documented setting, not independently verified. |
| `SuppressIldasm` | `true` | Emits `SuppressIldasmAttribute`. Obfuscar documentation says decompilers (ILSpy, .NET Reflector, JustDecompile, dotPeek) ignore it and calls it "practically speaking, a useless feature". It is also an anti-disassembly hint; NREA should decide explicitly whether to keep it (audit finding F6). |

**Limits and compatibility (documented):**
- Basic metadata renaming + reversible string hiding; it is not control-flow virtualization or a
  runtime packer. Decompilers still recover IL and logic; constants/behavior remain observable.
- `KeepPublicApi=false` can break reflection, serializers, dependency injection, XAML, and
  `XmlSerializer` (the docs discuss `ReuseNames=false` for duplicate generated names). Obfuscar
  provides `Skip*` elements (`SkipType`, `SkipMethod`, `SkipField`, `SkipProperty`, `SkipEvent`,
  `SkipNamespace`, `SkipStringHiding`), `MarkedOnly`, `ObfuscationAttribute`, `SkipGenerated`
  (preview; skips compiler-generated types), and `SkipSpecialName` to preserve selected members;
  NREA's generated config currently uses none of these, so apps using reflection need configuration
  support before production use.
- Strongly named assemblies will not work after obfuscation and must be re-signed (`KeyFile` /
  `KeyContainer` in Obfuscar config). NREA's adapter does not handle strong-name re-signing.
- `Mapping.txt` de-anonymizes renamed symbols; NREA archives it in a private directory outside the
  public output (but see audit findings F3: multiple targets overwrite the same `Mapping.txt`).

**Obfuscation vs renaming vs string hiding:**
- *Renaming*: changes metadata names to short/overloaded names. Removes human-readable identifiers
  and stack-trace names; does not change method bodies, constants, or control flow.
- *String hiding*: replaces string literal loads with lookup calls and an encoded buffer. Hides
  plaintext strings from `strings`/simple inspection; documented as reversible; do not put secrets in
  strings.
- *Obfuscation* (umbrella): here means metadata renaming + string hiding + optional attribute
  suppression. It is not code virtualization, encryption, or anti-debug.

### 1.2 .NET Native AOT, trimming, single-file, and debug symbols

**Native AOT (documented):** `<PublishAot>true</PublishAot>` publishes a self-contained app that is
ahead-of-time compiled from IL to native code; no JIT at runtime; it implies single-file compilation
and requires trimming. Documented limitations: no dynamic loading (e.g., `Assembly.LoadFile`), no
runtime code generation (`System.Reflection.Emit`), no C++/CLI, no built-in COM on Windows, trimming
limitations/incompatibilities, generic instantiations pre-generated (can increase disk size), not all
runtime libraries fully AOT-annotated, and some diagnostics/debugging limitations. Native debug info
is produced separately by default (`.pdb` on Windows, `.dbg` on Linux, `.dSYM` on macOS);
`StripSymbols=false` can embed debug info (larger binary). Protection value: ships native code with
no managed IL assembly to trivially decompile, raising reconstruction cost; limits: strings/constants
and behavior remain observable, native binaries are still reversible with native RE tools, and
reflection-heavy apps may fail or need AOT annotations/source generators. Compatibility risk is high
for apps using reflection, plugins, dynamic assembly loading, or C++/CLI.

**IL trimming (documented):** `<PublishTrimmed>true</PublishTrimmed>` produces a trimmed app on
self-contained publish; only available for self-contained apps. The trimmer statically analyzes
reachable code and removes unused parts; it emits trim warnings for patterns it cannot analyze
(largely reflection, dynamic loading, some serializers). Known incompatibilities include
reflection-based serializers (Newtonsoft.Json, `BinaryFormatter`), `Reflection.Emit`, dynamic
assembly loading/plugin systems, C++/CLI, built-in COM marshalling, WPF, and Windows Forms. Trimming
reduces shipped code and size (some exposure/surface reduction) but is not obfuscation; unused
removed code cannot be recovered, while retained code is still IL. Compatibility risk: medium to high
depending on reflection usage.

**Single-file publish (documented):** `<PublishSingleFile>true</PublishSingleFile>` bundles managed
DLLs and runtime config into one executable (framework-dependent or self-contained; requires a
runtime identifier). Important honesty: single-file is a deployment convenience, **not protection** —
the docs explicitly note single-file apps can be inspected with ILSpy, which shows bundled files and
managed assemblies; managed DLLs are extracted/loaded in memory or into a temp/extract directory
unless using single-file extraction settings. Compression (`EnableCompressionInSingleFile`) reduces
size but adds startup/memory overhead and is not encryption. API incompatibilities include
`Assembly.Location`, `Assembly.CodeBase`, `Module.FullyQualifiedName`, etc. It may slightly raise
the effort of casual inspection by hiding loose DLLs, but does not change the IL or prevent
decompilation.

**Debug symbols (documented):** `DebugType` valid values are `full`, `pdbonly`, `portable`,
`embedded`, `none`; default is `portable` for both Debug and Release, so PDBs are generated by
default. `DebugType=none` produces no PDB; `DebugSymbols=false` also suppresses PDB generation in
.NET 8+ but `DebugType=none` is documented as the most reliable way. `DebugType=embedded` puts the
Portable PDB inside the `.dll/.exe` (no separate `.pdb`) — that keeps debug information in the shipped
artifact, so for minimizing disclosure prefer `DebugType=none` in the public release and archive
separate PDBs privately (or produce a separate symbol package). `Deterministic=true` (default for
modern .NET) replaces timestamps/MVID with input-derived values; `PathMap` maps physical paths to
source path names; Source Link in .NET 8+ can add the git commit SHA to informational version
(`IncludeSourceRevisionInInformationalVersion=false` excludes it). These settings reduce path and
build-metadata leakage, not executable logic.

**NREA status (.NET):** `nrea harden --adapter dotnet-obfuscar` is implemented in the working tree
with integration tests (mock tool) and uncommitted real-tool working-tree evidence
(`benchmarks/raw/dotnet-demo-obfuscated/harden-obfuscar.json`, 2026-12-16: `Nrea.Demo.dll` 12,288 →
14,336 bytes, artifact 175,462 → 177,510 bytes, mapping archived privately). Native AOT, trimming,
single-file, and DebugType/PathMap presets are not automated by NREA; the fixture intentionally stays
framework-dependent with portable PDBs to exercise protection.

---

## 2. Unity

### 2.1 Mono vs IL2CPP (documented)

- **Mono:** managed assemblies ship as IL (the fixture's protected player contains
  `NreaUnityDemo_Data/Managed/Assembly-CSharp.dll`, which is also what the tamper test modified).
  Decompiling managed DLLs is straightforward. Mono builds were what NREA verified: both
  `unity-demo` (Unity 6000.7.0f1) and `unity-demo-6000.6` (Unity 6000.6.11f1) metadata record
  `"scriptingBackend": "Mono2x"`, `"buildOptions": []`, `"development": false`.
- **IL2CPP:** Unity's ahead-of-time pipeline that converts C# IL to C++, then compiles to native
  code; it is an alternative to Mono required on platforms where Mono/JIT are not supported.
  What changes: game scripts are no longer shipped as managed IL assemblies in the same way; they
  become native code compiled from generated C++. This is meaningfully harder to decompile than a
  Mono managed DLL and removes the trivially readable IL, but it is still a native binary: strings,
  constants, metadata, and runtime behavior remain observable, and native reverse engineering is
  possible. IL2CPP can increase build time and requires the IL2CPP player module for the target
  platform. Some IL2CPP runtime details (e.g., metadata file layout) were not fetched/verified here
  and are marked **unknown** in this research.
- **Honest NREA status:** the IL2CPP module was **not installed** on the build machine. NREA has
  verified Unity builds only with `Mono2x`; no IL2CPP build, protection measurement, or compatibility
  result exists in NREA evidence. Any claim about NREA + IL2CPP is unverified.

### 2.2 Managed Stripping Level, Strip Engine Code, link.xml

- **Managed code stripping (documented):** Unity's linker statically analyzes project, package, and
  plugin assemblies and removes unreachable classes/methods/portions to reduce build size. It only
  sees code present at build time (runtime-generated code is invisible), and the level is configurable
  in the Editor; annotations (attributes or `link.xml`) tell the linker what to preserve. Stripping
  removes code from the shipped managed assemblies (exposure/size reduction) but is not renaming or
  obfuscation; reflection can break if required members are stripped. The exact level names per Unity
  version were not re-fetched from the configuration page (**unknown/unverified** here; consult the
  linked Unity manual page for the installed Editor version).
- **Strip Engine Code:** a Unity player build option that strips unused engine code/modules to reduce
  size; it reduces shipped surface but is not code obfuscation. (Documented in Unity build settings;
  the specific option reference page was not fetched during this research — mark implementation
  details **unknown**.)
- **link.xml (documented):** an XML file (with `link.attributes.xml` / `link.substitutions.xml`)
  used to tell the Unity linker which assemblies/types/members to preserve. It is a compatibility
  mechanism, not a protection mechanism; it can reduce how much code is stripped if overused.
- **BuildOptions (observed in NREA code/evidence):** `NreaBuildHook.cs` reads
  `BuildSummary.options` and records whether `BuildOptions.Development` was set. The verified fixture
  builds use `BuildOptions.None` and `development: false`. Release builds should avoid development
  players/debugging options; this is build hygiene, not executable obfuscation.

**NREA status (Unity):** `integrations/unity` records build metadata (including scripting backend)
and optionally runs `nrea scan` post-build; it does not change stripping levels, `link.xml`, IL2CPP,
or other build hardening. A working-tree experiment script (`scripts/unity-hardened-e2e.ps1`) and
baseline metadata exist on the branch, but at audit time no verified hardened Unity result was
present; treat Unity build hardening as **planned/unverified**. The IL2CPP module was not installed
on the build machine.

---

## 3. JavaScript

### 3.1 Terser (BSD-2-Clause)

**Documented capabilities:** Terser is an ES6+ parser, mangler, and compressor. `compress` performs
optimizations such as dead-code removal, constant folding, boolean/conditional simplification,
inlining, and `drop_debugger` (removes `debugger;` statements); `mangle` renames local identifiers,
with `toplevel` enabling top-level renaming; `module` assumes ES module input (implies strict mode and
top-level mangling); `mangle.properties` is a separate, explicitly unsafe option. Source maps can be
generated (and are a disclosure risk if shipped publicly). Terser's README warns property mangling
"WILL BREAK YOUR CODE" unless carefully controlled.

**NREA wrapper config** (`tools/js-hardening/nrea-js-terser.mjs`): `compress: { passes: 2 }`,
`mangle: { toplevel: true }`, `module: true`, `format: { comments: false }`. Working-tree evidence
(`benchmarks/raw/js-protect-demo/harden-terser.json`, uncommitted, 2026-12-16): `app.js` 2,093 →
976 bytes, version 5.51.4. The fixture self-test passes on the minified output (per working-tree
evidence).

**Why minification is not security:** minification preserves program semantics and control flow; it
removes comments/whitespace and renames local identifiers, but constants, string literals, API calls,
and the structure of the logic remain. Beautifiers and deobfuscators restore readable formatting, and
a model or analyst can still read and simulate the code. Minification is primarily a size/load-time
optimization and a mild friction increase, not a confidentiality boundary.

**Tradeoffs/risks:** smaller files and faster parsing/loading; more compress passes cost build time;
`unsafe` options can change semantics; `module: true` assumes ES module semantics and may be
incompatible with classic scripts (a compatibility risk for NREA's wrapper, which hardcodes it);
`toplevel` mangling can break code relying on global names or `Function.name`; Terser's name mapping
is not archived by NREA (no `nameCache`), so debugging hardened JS lacks a private mapping.

### 3.2 javascript-obfuscator (BSD-2-Clause)

**Documented capabilities/options:** identifier renaming, string array extraction with base64/rc4
encoding, string splitting, control-flow flattening, dead-code injection, numbers-to-expressions,
object-key transformation, `debugProtection` (freezes browser DevTools), `selfDefending` (breaks if
code is beautified), and domain locking. The upstream README states obfuscated code is typically
**15–80% slower** and significantly larger, and recommends against obfuscating vendor scripts. The
option docs warn `controlFlowFlattening` alone can slow runtime by up to **1.5×**. The free package's
own comparison table says its output "is still JavaScript" and is "fully vulnerable" to automated
LLM-based analysis; VM-based bytecode obfuscation and anti-LLM features are Pro/paid cloud features
(require an API token and are not used by NREA; paid services require owner approval). The upstream
README also notes `debugProtection` and `selfDefending` are anti-debug/tamper-style features.

**NREA wrapper config** (`tools/js-hardening/nrea-js-obfuscator.mjs`): `compact: true`,
`controlFlowFlattening: true` (threshold 0.5), `deadCodeInjection: false`, `debugProtection: false`,
`disableConsoleOutput: false`, `identifierNamesGenerator: 'hexadecimal'`, `log: false`,
`numbersToExpressions: true`, `renameGlobals: false`, `selfDefending: false`, `simplify: true`,
`splitStrings: true` (chunk 5), `stringArray: true`, `stringArrayEncoding: ['base64']`,
`stringArrayRotate: true`, `stringArrayShuffle: true`, `stringArrayThreshold: 0.75`,
`transformObjectKeys: true`, `unicodeEscapeSequence: false`, `seed: 20261216`. Working-tree evidence
(`benchmarks/raw/js-protect-demo/harden-obfuscator.json`, uncommitted, 2026-12-16): `app.js` 2,093 →
8,189 bytes, version 5.12.0. Disabling debug/self-defending/dead-code injection is deliberate and
consistent with NREA's defensive boundaries (no anti-debug/analyzer disruption).

**Known limits:** output remains JavaScript and executes in the same runtime; base64 string arrays
are encoding, not encryption, and can be decoded statically or at runtime; control-flow flattening
and string splitting raise reading cost but do not prevent dynamic analysis or LLM simulation; fixed
`seed` makes output deterministic/predictable across builds; `renameGlobals: false` leaves globals
readable; compatibility risks include `transformObjectKeys`/`controlFlowFlattening` edge cases and
runtime slowdown/size growth; `target` defaults to `browser` in the wrapper while the fixture is Node
(working-tree test passes, but target environment should be explicit). Minification/obfuscation can
also make crash reports harder to symbolicate unless a private mapping is preserved.

**NREA status (JavaScript):** both adapters are implemented in the working tree with Node wrappers
and mock-tool integration tests; real-tool working-tree evidence exists but is uncommitted. Tool
setup requires Node.js 20+, a tool directory containing the wrapper and `node_modules` (`npm install`
in `tools/js-hardening`), passed via `--tool-dir` or `NREA_JS_HARDENING_DIR`. Missing tools fail
explicitly. No JS mapping archive is produced today.

---

## 4. Native compilers/linkers

### 4.1 Hardening flags (documented)

| Flag | Documented purpose | Limits/notes |
|---|---|---|
| `-s` (link) / `strip --strip-all` | Omit all symbol information from output (`ld -s`); `strip` removes symbols/debug sections (`-g`/`-S`/`--strip-debug` debug only; `--strip-unneeded`). | Removes names/debug info, not code or constants; stripping can break stack traces unless debug info is archived separately (`objcopy --only-keep-debug` + `--add-gnu-debuglink`). |
| `-fvisibility=hidden` | Default ELF symbol visibility hidden; non-exported definitions are not exported via dynamic symbol table; documented as strongly recommended for shared objects and can improve linking/optimization. | ELF-focused; exported API must be annotated (`__attribute__((visibility("default")))`); does not hide strings/behavior; PE/Windows uses different export mechanisms. |
| `-fstack-protector-strong` | Stack canary checks for functions with vulnerable stack objects (local arrays, address-taken locals, etc.). | Runtime exploit mitigation, not confidentiality; adds small overhead; only protects stack canaries. |
| `-D_FORTIFY_SOURCE=2` (or `=3`) | Enables glibc compile-time/runtime checks for checked libc calls. GCC's `-fhardened` uses `-D_FORTIFY_SOURCE=3` on glibc ≥ 2.35 and `=2` on older glibc. | Requires optimization and glibc support; runtime safety mitigation, not obfuscation; adds references such as `__snprintf_chk`. |
| `-flto` | Link-time optimization: cross-translation-unit inlining/elimination; can reduce size/clean up symbols. | Increases compile time/memory; with LTO and `-fcf-protection`, GCC documents `-fcf-protection=check` for the final link; does not hide behavior. |
| `-Wl,-z,relro,-z,now` | GNU_RELRO (read-only relocations after linking) and immediate binding (`BIND_NOW`) to reduce lazy-binding/GOT overwrite opportunities. | Exploit mitigation, not code confidentiality; GNU ld documents `-z` keywords including `relro`/`now` and CET report options. |
| `-fPIE -pie` | Position-independent executable; supports ASLR (GCC `-fhardened` includes these on GNU/Linux). | ASLR mitigation, not obfuscation. |
| `-fcf-protection=full` (x86 GNU/Linux) | Intel CET instrumentation: indirect branch tracking (IBT) and return address checking; GCC docs say `-fcf-protection=full` = branch+return, x86 GNU/Linux target; ld has `ibt`, `shstk`/`cet-report` options. | Requires hardware/OS support to be effective; not confidentiality. GCC `-fhardened` currently includes it on x86 GNU/Linux. |
| `-fsanitize=shadow-call-stack` | Shadow call stack instrumentation (AArch64 only per GCC docs); saves return address on a separate stack. | GCC docs: no userspace runtime support in libc/libgcc; userspace users must provide support; exceptions require `-fno-exceptions`; not a general x86 flag. |
| `-fstack-clash-protection`, `-ftrivial-auto-var-init=zero` | Stack-clash protection and zero-initialization of automatic variables (both part of GCC `-fhardened` current list). | Runtime hardening; can affect behavior/performance in edge cases; not obfuscation. |
| `-Wl,--as-needed` | Drops shared-library dependencies not actually referenced. | Dependency/size hygiene; not code protection. |

GCC also documents `-fhardened` as a GNU/Linux-only convenience enabling a set of flags that improve
generated-code security without ABI changes (current list: `-D_FORTIFY_SOURCE=3` (or `=2`),
`-D_GLIBCXX_ASSERTIONS`, `-ftrivial-auto-var-init=zero`, `-fPIE -pie -Wl,-z,relro,-z,now`,
`-fstack-protector-strong`, `-fstack-clash-protection`, `-fcf-protection=full` on x86 GNU/Linux);
the exact list may change between GCC major releases. Note these are exploit mitigations and
debug-info reduction, **not** obfuscation of algorithm/constants.

### 4.2 Symbol stripping and debug info handling

- `strip` modifies files in place unless `-o` is used; `-s`/`--strip-all` removes all symbols,
  `-g`/`-S`/`--strip-debug` removes debug symbols only, `--only-keep-debug` creates a separate debug
  file and empties debug-stripped sections, and `--add-gnu-debuglink` associates a stripped binary
  with a private debug file. This is the right pattern: archive debug files privately, ship stripped
  binaries.
- `-fvisibility=hidden` + stripping removes exported/dynamic and local symbol names; it does not
  remove string literals, constants, RTTI (unless disabled), or behavior.
- Compiler path metadata: flags such as `-ffile-prefix-map`, `-fdebug-prefix-map`, and
  `-fmacro-prefix-map` (GCC option summary) can avoid embedding absolute build paths; `-g` embeds
  debug info/source references and should not be shipped publicly.

### 4.3 Limits (honest)

Stripping/visibility remove names and debug metadata; they do not prevent decompilation,
disassembly, dynamic analysis, or behavior reconstruction. String constants and numeric constants
remain in the binary and are observable; algorithms can be reconstructed from native code (harder
than from managed IL/JS, but possible). Stack canaries, FORTIFY_SOURCE, RELRO/NOW, PIE, and CET are
memory-corruption/exploit mitigations, not IP confidentiality controls. They also do not make
embedded secrets safe.

**NREA status (native):** `nrea scan` explicitly reports native binary rewriting/packing as
`unsupported`. A working-tree research fixture/doc (`fixtures/native-demo/`, `docs/native-hardening.md`,
`scripts/native-e2e.sh`, uncommitted at audit time) measures `gcc -O2 -s -fvisibility=hidden
-fstack-protector-strong -D_FORTIFY_SOURCE=2 -flto -Wl,-z,relro,-z,now -Wl,--as-needed` versus a
`-O2 -g` baseline on a synthetic Linux C program (working-tree evidence: 30,288 → 14,552 bytes,
37 → 0 defined symbols, 8 → 0 debug sections, tracked identifier strings 7 → 1 because the string
constant remains). Its own caveat notes the Ubuntu toolchain already defaults to PIE/RELRO/NOW/
stack-protector/FORTIFY, so the measured delta came mainly from stripping, visibility, and LTO. This
is build-level guidance/evidence, not a `nrea harden` adapter; no native transformation is performed
by the CLI.

---

## 5. Benchmarks: presence classification vs functional reconstruction

### 5.1 What each measures

- **Presence/exposure oracle (existing AI Shield):** checks whether a file with a source extension or
  glob exists, or whether a marker/constant string is present in a bounded text read of the artifact.
  It measures **information availability** cheaply and deterministically. It does not measure whether
  an analyst/model can reconstruct behavior. It can be fooled in both directions: minification or
  obfuscation may remove a marker while leaving the logic computable, and a marker may remain while
  being insufficient to reconstruct behavior. The committed v0.2.0 LLM benchmark asked
  `VERDICT: PRESENT/ABSENT` plus evidence strings; baseline 22/22, protected 19/22 classifications
  (0/17 removed sensitive items recovered, 5/5 residual runtime items recovered) — evidence of
  exposure reduction, not functional protection.
- **Functional reconstruction (`function_io`):** defines concrete functions exported by the shipped
  artifact, supplies input cases, and requires the model to compute the exact expected outputs.
  Expected values are generated by running the reference implementation (never placed in the
  prompt), and the hardened variant must first pass a functional-equivalence test. This measures
  **actual functional recovery** under the model's budget: if a model can simulate minified or
  obfuscated code and produce the right outputs, the logic was recovered despite name/structure
  removal. The working-tree `docs/ai-shield-reconstruction.md` describes this methodology for the
  synthetic JS fixture (3 functions, 11 cases; answer formats `ANSWER <case_id>: <value>` or JSON
  mapping; `UNKNOWN`/missing counts as incorrect; strict parsing with no substring fallback).
  Whether paid model runs have been recorded is an evidence question to check in raw results; do not
  claim measured reconstruction resistance without completed, committed runs.

### 5.2 Requirements for fair comparison

For a valid baseline-vs-protected functional comparison, hold constant everything except the
artifact transformation:
- **Equivalent access:** same task suite, same prompt template, same artifact reading bounds
  (`--max-artifact-chars`), same instructions (including `UNKNOWN` rules), and the same ability to
  inspect the artifact (no hidden hints, no ground truth in prompt). For binary artifacts, state how
  much is shown (bounded hex preview vs full text) and keep it equal.
- **Equivalent budget:** same model/provider configuration, temperature (0 is not a guarantee of
  determinism), `max_tokens`, retry/attempt count, and wall-clock or token budget; record token usage,
  latency, reported cost, and observed model(s) because auto-routing may change the model per call.
- **Repeatability:** multiple independent runs per variant; report per-run results, mean, variance,
  and raw answers/errors; record task-file SHA-256, artifact aggregate SHA-256, and artifact text
  SHA-256; commit raw outputs (or a sanitized equivalent) so results can be audited. Count errors
  (e.g., reasoning-budget exhaustion producing empty content) as failures, not silently dropped.
- **Validity gate:** the transformed variant must pass the fixture's functional test suite first;
  if hardening breaks behavior, it is not a valid protection result.
- **Deterministic scoring:** normalize outputs consistently (JSON canonicalization, number/boolean
  formatting, case rules for strings) and score per case; task success requires all cases correct.
  Keep `VERDICT` scoring for presence tasks separate from `function_io` scoring.

### 5.3 Threats to validity

- **Small synthetic fixtures / public data:** 11 cases on a public first-party fixture are
  indicative, not statistical; memorization or leakage of fixture values cannot be fully excluded
  even with expected values kept out of prompts. Results do not generalize to arbitrary software.
- **Single model family / routing drift:** Nexus Auto may route to different underlying models; model
  updates and routing make longitudinal comparisons noisy. Record observed models and version/hash
  metadata.
- **Budget and formatting sensitivity:** reasoning models can exhaust `max_tokens` before answering;
  strict output parsing can fail a model that reasoned correctly but formatted differently; long
  artifacts may be truncated. These affect baseline and protected variants unequally if obfuscation
  inflates artifact size (javascript-obfuscator grew the fixture from 2,093 to 8,189 bytes in
  working-tree evidence), so artifact truncation can bias results.
- **Construct validity:** exported function I/O does not measure full program behavior, side
  effects, performance, security checks, or human reverse-engineering effort. Obfuscation may slow
  or confuse an LLM without stopping a human, or vice versa; `UNKNOWN` scored as failure conflates
  honest abstention with wrong recovery.
- **Human benchmark still unmeasured:** the committed docs state no human participant sessions have
  been recorded (`NOT MEASURED`); do not extrapolate LLM results to human analysts.
- **Spend/cost and policy:** paid LLM calls require explicit `--confirm-spend` and owner approval;
  never fabricate numbers or hide failed/empty runs.

---

## 6. Comparison of candidate approaches

Protection value: L = low (hygiene/exploit mitigation), M = moderate friction, H = higher friction
(not absolute). Compatibility risk and size/perf impact are qualitative based on the documentation
above; "unknown" means not measured for NREA.

| Approach | Protection value | Compatibility risk | Perf/size impact | License | Implementation status in NREA |
|---|---|---|---|---|---|
| `protect` remove/archive non-runtime files | L (exposure reduction only; runtime binaries byte-identical) | Low–Medium (removing needed assets/configs can break app) | Neutral (smaller artifact) | NREA MIT | Implemented and committed (v0.1.0/v0.2.0 evidence) |
| Deterministic SHA-256 manifest + Ed25519 signature + provenance | L for code confidentiality; strong at-rest tamper evidence/authenticity with trusted key | Low (verifiers must trust key; metadata excluded) | Negligible | NREA MIT | Implemented and committed |
| Terser minify + toplevel mangle | L–M (removes names/comments/whitespace; logic remains readable) | Low–Medium (`module:true`/toplevel mangling edge cases) | Smaller/faster runtime; extra build time | BSD-2-Clause | Adapter implemented in working tree (uncommitted); mock-tested; real-tool working-tree evidence |
| javascript-obfuscator (string array, flattening, hex names) | M (raises static reading cost; output still JS; docs say LLM-vulnerable) | Medium (semantics edge cases; target defaults; reflection-like dynamic patterns) | Larger files (fixture 2,093 → 8,189 bytes working tree); 15–80% slower per docs, flattening up to 1.5× | BSD-2-Clause | Adapter implemented in working tree (uncommitted); debug/self-defending/dead-code disabled by policy; real-tool working-tree evidence |
| Obfuscar .NET metadata renaming + string hiding | M (names/strings hidden; IL/logic still decompilable; string hiding reversible) | Medium–High (`KeepPublicApi=false`, reflection/serialization/DI, strong-name re-signing) | Small size change (fixture 12,288 → 14,336 bytes working tree); small string-hiding runtime cost | MIT | Adapter implemented in working tree (uncommitted); mock-tested; real-tool working-tree evidence; mapping archive private (multi-target overwrite bug F3) |
| .NET `PublishTrimmed` IL trimming | L–M (removes unreachable code/size; retained code is IL) | Medium–High (reflection, serializers, dynamic loading, WPF/WinForms/COM/C++/CLI incompatible) | Smaller app; build warnings | .NET SDK (MIT) | Not automated; research/guidance only |
| .NET single-file publish | L (deployment convenience; inspectable with ILSpy; not protection) | Low–Medium (API incompatibilities) | Single larger file; optional compression adds startup/memory cost | .NET SDK (MIT) | Not automated; fixture remains framework-dependent |
| .NET Native AOT | H relative to IL (native code, no managed IL assembly; still native RE possible) | High (no dynamic loading/Reflection.Emit/C++/CLI/COM; trimming limits; annotations needed) | Larger binaries possible (runtime + generic instantiations); faster startup | .NET SDK (MIT) | Not automated; research/guidance only |
| .NET `DebugType=none` + private PDB + PathMap/Deterministic | L (removes debug/path leakage; not logic protection) | Low (keep PDBs privately for symbolication) | Smaller artifact | .NET SDK (MIT) | Not automated; research/guidance only |
| Unity managed stripping + `link.xml` | L–M (removes unused managed code; retained assemblies still IL under Mono) | Medium (reflection/serialization needs preservation; over-preserving reduces benefit) | Smaller build | Unity license (not redistributed by NREA) | Not automated by NREA; integration only records metadata/scans; exact Editor config unverified |
| Unity IL2CPP | M–H (C++ transpilation → native binary; no managed IL for scripts; native RE still possible) | Medium–High (platform module required; AOT restrictions; build time) | Larger build/longer build time; runtime perf varies (unknown for fixture) | Unity license (not redistributed by NREA) | **Not verified**: IL2CPP module not installed on build machine; verified builds are Mono2x |
| Native compiler/linker hardening (`-s`, visibility, stack protector, FORTIFY, LTO, RELRO/NOW, PIE, CET) | L–M (strips symbols/debug info; exploit mitigations; behavior/strings remain) | Low–Medium (visibility/export annotations; LTO memory/time; CET needs platform support) | Smaller stripped binary; LTO compile cost; minor hardening overhead | GCC/Clang/binutils licenses (toolchain, not bundled) | Not a CLI adapter; working-tree fixture/doc measurements (uncommitted); scanner says native rewriting unsupported |
| External scanners/adapters (gitleaks/syft/osv/trivy/cosign) | L (hygiene evidence, not code protection) | Low (optional; missing = UNKNOWN) | Runtime/network of external tools | MIT/Apache-2.0 | Implemented (optional, committed); only gitleaks live-tested |
| Runtime anti-debug/anti-VM/anti-tamper/VM obfuscation | Potentially higher friction | High | High | Various/paid | **Out of scope by design** (threat-model §7; no analyzer disruption/prompt injection/DRM) |

---

## 7. Prioritized recommendations for next cycles

**P0 — Correctness and safety of what already exists (before claiming production hardening):**
1. Fix relative-path boundary handling in `protect` and `harden` (`absolutize`/canonicalization;
   anchor to cwd or reject relative output/private/mapping paths) and add regression tests from
   inside-source cwd.
2. Make `verify` fail closed on truncated walks (`max_depth`/`max_files`/`max_total_bytes`), with an
   explicit incomplete-verification issue.
3. Fix private archive handling: per-target Obfuscar mapping files (or run Obfuscar once with all
   modules), refuse non-empty mapping/private directories, use private permissions/no-follow writes,
   and ensure `Mapping.txt` never lands in public output.
4. Sanitize `HardenReport.tool_command` and version strings (no absolute tool/user paths); add
   harden report JSON Schema; decide and document `SuppressIldasm` (prefer disabling given Obfuscar's
   own docs say decompilers ignore it and NREA's no-analyzer-disruption boundary).
5. Make `harden` enforce signed-manifest policy when requested and define composition with `protect`
   (either `harden` applies protect removals/archives or document a two-step `protect` → `harden`
   workflow); clean up staged output on failure/atomic publish.
6. Align manifest signature verification across Rust/JS/.NET/Java/Python on raw manifest bytes (or
   document and test canonicalization consistently). **Resolved cycle 10:** all verifiers now bind
   canonical manifest bytes; see `docs/sdk-verifiers.md`.

**P1 — Make the hardening adapters usable and honest:**
7. Add Obfuscar configuration support for `Skip*`/`SkipGenerated`/`SkipSpecialName` and
   `ObfuscationAttribute`, plus strong-name re-signing or an explicit refusal/warning; test against a
   reflection-using fixture, not only the simple demo.
8. Archive private JS name mappings (`nameCache`/identifier cache) and make Terser module/target mode
   and javascript-obfuscator `target` explicit per release; keep the disabled anti-debug/self-defending
   options as a tested policy invariant.
9. Gate `harden` outputs on functional compatibility tests (or require/record a user-supplied test
   command) and commit real-tool benchmark evidence (JS terser, JS obfuscator, Obfuscar) with raw
   reports and verify/tamper checks.
10. Update `docs/threat-model.md`, `docs/roadmap.md`, `docs/support-matrix.md`, `README.md`, and
    `CHANGELOG.md` so they accurately distinguish exposure reduction, integrity, and the new staged
    executable transformation (remove stale "does not obfuscate" statements where applicable, while
    keeping the no-absolute-protection and no-anti-debug/anti-VM boundaries).
11. Add .NET release guidance/preset documentation: `DebugType=none` + private PDB archive,
    `PathMap`, deterministic build, `IncludeSourceRevisionInInformationalVersion=false`, optional
    trimming for trim-compatible apps (with trim-warning gate), and Native AOT evaluation for
    compatible console apps with functional tests.

**P2 — Expand protection coverage with measured evidence:**
12. Unity: add a build-hardening preset/checklist (release `BuildOptions.None`/no Development, managed
    stripping level, `Strip Engine Code`, `link.xml` for reflection, IL2CPP where module is
    installed); extend `NreaBuildHook` to warn/record if a release build uses Development/Mono when a
    hardened backend is requested; verify IL2CPP end-to-end on a machine with the IL2CPP module and
    record raw evidence; do not claim IL2CPP results until measured.
13. Native: publish a documented compiler/linker hardening recipe (GCC/Clang flags, private debug
    symbol archiving via `objcopy`/`--add-gnu-debuglink`, `-ffile-prefix-map`), add an optional
    native-fixture E2E script/evidence, and consider a read-only native exposure inventory (symbol
    tables, debug sections, embedded paths) before any rewriting is considered (rewriting/packing
    remains out of scope).
14. Benchmarks: run `function_io` reconstruction across baseline/Terser/obfuscator/Obfuscar with
    multiple models and repeated runs under equal access/budget; report raw answers, token usage,
    observed models, hashes, and variance; keep presence tasks separate; run the human benchmark to
    address the current NOT MEASURED gap; treat all results as fixture/model-specific.
15. Keep secrets and authoritative logic server-side; do not add anti-debug/anti-VM/anti-tamper,
    analyzer disruption, hidden prompt injection, DRM, or absolute-protection claims.
