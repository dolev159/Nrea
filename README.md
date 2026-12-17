<div align="center">

<img src="docs/assets/nrea-banner.webp" alt="NREA — Anti-Reverse Engineering: mechanical scorpion emblem on a dark circuit-board background" width="100%" />

<br />

<img src="docs/assets/nrea-emblem.webp" alt="NREA scorpion emblem" width="138" />

# NREA

### Protect what you ship. Verify what you protect. Prove what remains.

**An open-source, local-first release security toolkit for the AI era.**

Find accidentally exposed code and sensitive artifacts. Prepare cleaner releases without modifying your originals. Harden executable code with established tools. Verify integrity and provenance. Measure what AI analysts can actually recover.

[![CI](https://github.com/dolev159/Nrea/actions/workflows/ci.yml/badge.svg)](https://github.com/dolev159/Nrea/actions/workflows/ci.yml)
[![Secret scan](https://github.com/dolev159/Nrea/actions/workflows/secret-scan.yml/badge.svg)](https://github.com/dolev159/Nrea/actions/workflows/secret-scan.yml)
[![Release](https://img.shields.io/github/v/release/dolev159/Nrea?display_name=tag&label=release)](https://github.com/dolev159/Nrea/releases)
[![License: MIT](https://img.shields.io/badge/license-MIT-f97316.svg)](LICENSE)
[![Built with Rust](https://img.shields.io/badge/built_with-Rust-475569?logo=rust)](Cargo.toml)

**[Download](https://github.com/dolev159/Nrea/releases/latest)** · **[Quick start](#-quick-start)** · **[See the evidence](#-measured-not-marketed)** · **[Platform support](#-built-with-developers-and-game-studios-in-mind)** · **[Contribute](#-build-with-us)**

</div>

---

## Your release is the attack surface.

You might have removed your source repository from the download. But what about debug symbols, source maps, development configuration, internal notes, exposed assets, or unexpected build metadata?

**NREA helps you answer four questions before you ship:**

1. **What are we exposing?** Scan the actual release package, not just the source tree.
2. **What can we safely remove?** Create a separate, auditable staging copy and preserve private artifacts.
3. **Can we harden the runtime code too?** Transform JavaScript and .NET runtime code in a staged copy, or apply documented Unity/.NET/native build hardening — with compatibility tests.
4. **Can we prove the result?** Verify signatures and integrity, run the app, and benchmark what AI models can actually reconstruct.

<table>
<tr><th align="center">01 · DISCOVER</th><th align="center">02 · PROTECT</th><th align="center">03 · VERIFY</th><th align="center">04 · PROVE</th></tr>
<tr><td>Find source, symbols, maps, internal files and classified assets.</td><td>Stage a cleaner distribution and optionally harden runtime code. Keep originals untouched.</td><td>Check hashes, Ed25519 signatures, provenance and tampering.</td><td>Compare before/after exposure and functional reconstruction with reproducible AI Shield tasks.</td></tr>
</table>

> [!IMPORTANT]
> **What NREA does today:** release exposure reduction, reversible staging, integrity/signatures/provenance, verified executable-code hardening adapters (JavaScript Terser/javascript-obfuscator, .NET Obfuscar, plus verified Unity Mono/IL2CPP, .NET single-file/trimmed/AOT and native gcc hardening evidence), Java/JAR and Electron/ASAR exposure auditing, signed asset distribution metadata, and measured AI exposure + functional-reconstruction benchmarks.
> **What it does not do:** guarantee protection against decompilation or AI reconstruction, rewrite/virtualize arbitrary binaries, or hide secrets on an untrusted client. Our own measurements show that minification/obfuscation did not stop functional reconstruction of small synthetic logic by a strong reasoning model; server-side authority remains the real boundary. NREA includes no anti-debug, anti-VM, prompt injection, analyzer disruption or DRM bypass. See [capabilities and limitations](docs/support-matrix.md).

## ⚡ Quick start

**Download a standalone CLI** for your platform from [GitHub Releases](https://github.com/dolev159/Nrea/releases/latest). The latest published release is **v0.9.0**; published binaries exist for Windows, Linux and macOS and [validation coverage differs](docs/support-matrix.md).

> [!NOTE]
> Release v0.9.0 includes executable hardening (`nrea harden`), Java/JAR, Electron/ASAR + fuses, Tauri v2, Unreal `.pak` + IoStore, Unity AssetBundles (UnityFS) + IL2CPP metadata, Godot PCK, Android APK + DEX/AAB auditing, iOS IPA, Python release auditing plus wheel/zipapp verification, Web Shield (with SRI/crossorigin/CSP/large-bundle advisories and offline SRI stamping), native PE/ELF/Mach-O + exports auditing (including extensionless Mach-O and Windows DLL contracts), `nrea plan`, chunked AES-256-GCM asset encryption with keyring/rotation, signed asset metadata, app-side JS/Java/Python/.NET/Go verifiers, Unity IL2CPP verification, statistical AI Shield reporting, offline/tool-assisted evaluation mode, CLI shell completions, incremental baselines, optional project config, strict report schemas, large-build benchmark, signed release metadata and offline Linux signed installation, Java/WASM/.NET/JS reconstruction benchmarks and the honest limitations described below.

Or build from source with stable Rust and Cargo:

```bash
git clone https://github.com/dolev159/Nrea.git
cd Nrea
cargo build --locked --release -p nrea-cli
# Windows: target\release\nrea.exe
# Linux/macOS: target/release/nrea
```

**Development checkout:** [Desktop installer prerequisites](docs/installation.md#desktop-signed-install-development-checkout)
explain what can be tested on Windows x64 and why Intel macOS needs a separate dependency set.

**Try it against your own built release directory:**

```bash
nrea doctor
nrea scan ./release --profile standard --html exposure.html --sarif exposure.sarif
nrea protect ./release --output ./protected --dry-run
nrea protect ./release --output ./protected --profile standard
nrea verify ./protected
nrea compare ./release ./protected --json comparison.json
nrea ai scan ./protected --json ai-exposure.json
```

The `protect` command writes a new staged copy; it **does not edit** `./release`. Start with `--dry-run` and check the proposed actions before applying. To authenticate the release, generate signing keys and use `--sign-key` / `--public-key` as documented in the [full workflow](docs/release-candidate.md) and [provenance guide](docs/provenance.md).

**Incremental CI adoption (included in v0.9.0):** Save a reviewed scan of a known-good build outside the release directory. Use that same trusted scan report for both comparisons:

```bash
nrea scan ./known-good --json baseline.json
nrea scan ./release --baseline baseline.json --json current.json
nrea ai scan ./release --baseline baseline.json --json ai-current.json
```

Suppressing a finding does not remove its cause. Run a full scan before shipping.

**Optional project configuration:** Project defaults (`profile`, `policy`, `fail_on`) can be stored in an optional `nrea.config.json` (auto-discovered in the current directory) or passed with global `--config <path>`; explicit CLI flags always override config values. Auto-discovered config/policy files are trusted project input — in CI pass explicit flags, a trusted `--config` path, or `--no-config` alone to disable auto-discovery (`--config` and `--no-config` cannot be combined), and protect those files as base-branch files. See the [CLI reference](docs/cli-reference.md) for fields, precedence and fail-closed validation.

**Want to harden executable code as well?** `nrea harden` transforms actual runtime files in a new staged copy using optional, explicitly installed tools (missing tools fail with a clear error):

```bash
# JavaScript (Terser or javascript-obfuscator; see tools/js-hardening)
nrea harden ./protected --output ./hardened --adapter js-terser --target app.js --tool-dir tools/js-hardening
nrea harden ./protected --output ./hardened-obf --adapter js-obfuscator --target app.js --tool-dir tools/js-hardening

# .NET (Obfuscar.GlobalTool; private Mapping.txt is archived outside the public output)
nrea harden ./protected --output ./hardened-dotnet --adapter dotnet-obfuscar --target MyApp.dll --tool-dir tools/.tools/obfuscar
```

**Want to see the whole pipeline first?** This first-party demo builds a real .NET example, stages it, runs compatibility checks, verifies signatures and provenance, simulates tampering, and generates AI Shield evidence:

```powershell
powershell -ExecutionPolicy Bypass -File scripts/demo.ps1
```

Linux/WSL end-to-end example: `bash scripts/linux-e2e.sh`. Hardening benchmarks: `scripts/run-harden-benchmarks.ps1`. Unity: `scripts/unity-e2e.ps1`, `scripts/unity-il2cpp-e2e.ps1`, `scripts/unity-il2cpp-real-e2e.ps1`, and `scripts/unity-assetbundle-real-e2e.ps1`. Contributors can run all mandatory gates with `powershell -ExecutionPolicy Bypass -File scripts/verify-all.ps1` (or `bash scripts/verify-all.sh`) and verify published release assets with `scripts/verify-release.ps1` — see [testing](docs/testing.md).

## 🦂 NREA AI Shield

**AI assistants can inspect a release in seconds. What can they actually learn — and reconstruct — from yours?**

NREA AI Shield is a reproducible evaluation workflow for *authorized, first-party* release artifacts. It combines:

- a deterministic information-exposure oracle,
- an optional real-LLM benchmark harness with explicit spend acknowledgement,
- **functional reconstruction tasks** (`function_io`) that test whether a model can compute exact outputs of released functions, not just whether a filename is present,
- and a runnable human evaluation harness and protocol.

```bash
nrea ai scan ./release --json before.json
nrea ai benchmark ./release --protected ./protected \
  --tasks benchmarks/tasks/dotnet-demo.json --json ai-comparison.json
# Functional reconstruction against actual executable code (JS fixture):
python scripts/run-ai-benchmark.py --provider fireworks --model auto \
  --release fixtures/js-protect-demo/release \
  --tasks benchmarks/tasks/js-protect-demo.json --confirm-spend \
  --max-tokens 16384 --out baseline.json
```

**Development checkout, no provider required:** run `python scripts/summarize-ai-runs.py --input benchmarks/raw --fail-on-skipped --markdown summary.md` to separate [complete, partial, incorrect and inconclusive reconstructions](docs/statistical-methods.md#functional-outcomes). A timeout is not evidence that the code is protected.

The CLI oracle measures **presence and recoverability of known information**. The optional LLM harness tests real model responses and requires explicit permission before model spending. Human task packs and a local session runner exist, but human participant outcomes have not yet been measured.

<details>
<summary><strong>What counts as a fair AI benchmark?</strong></summary>

Same first-party tasks, known ground truth and artifact inputs, recorded model identifiers and budgets, raw responses, and clear distinctions between measured results and unmeasured capabilities. A correct answer that a removed file is absent is **not** proof that executable business logic cannot be reconstructed — which is why NREA measures functional reconstruction separately. See the [methodology](docs/benchmark-methodology.md).

</details>

## 📊 Measured, not marketed

**Offline experiments (v0.9.0):** [Run three offline experiments](EVIDENCE-INDEX.md) on client-side rule exposure, Python build paths and native linking. The thin client omits the selected rule declarations but still exposes input names. A clean object file can regain a build path at link time. [Platform limits and release checks](ENGINEERING-STATUS.md).

**Published first-party synthetic fixture results — 16 December 2026, nrea 0.2.0.** Raw evidence lives in [`benchmarks/raw/`](benchmarks/raw/) and dashboards in [`benchmarks/results/`](benchmarks/results/).

### Release exposure and compatibility

| Fixture | Exposure findings | Known information exposed (oracle) | Runtime compatibility |
|:--|:--:|:--:|:--|
| Generic release | **7 → 0** | **8/8 → 1/8** | Not an executable fixture |
| JavaScript (small) | **5 → 0** | **7/7 → 2/7** | Self-test 5/5 before and after |
| .NET | **7 → 0** | **7/7 → 2/7** | Self-test 5/5 before and after |
| Unity player (6000.7.0f1 Mono hardened) | **1 → 0** | Not measured | Self-test 5/5 before and after |
| Unity player (6000.6.11f1 Mono / IL2CPP) | **1 → 0** | Not measured | Self-test 5/5 both; IL2CPP shipping size **−29.5%**, benchmark 5/5 both |

### Executable-code hardening (MEASURED)

| Target | Transformation | Size / metadata result | Functional compatibility |
|:--|:--|:--|:--|
| JavaScript small fixture | Terser 5.51.4 minify+mangle / javascript-obfuscator 5.12.0 | `app.js` 2,093 → **976 B** (−53%) / **8,189 B** (+291%); median test 98 → 94 / 101 ms; ~53 MB peak | 10/10 benchmark runs and 11/11 checks pass for both; manifests verify |
| .NET fixture | Obfuscar 3.0.2 | plaintext known identifiers **24/24 → 1/24**; `Mapping.txt` archived privately | Self-test 10/10 runs; median 74 → 81 ms; ~17 MB peak |
| .NET deployment | Single-file / trimmed / **Native AOT** | AOT **1.04 MB**, **35 ms**, **5.4 MB** peak vs baseline 190 KB, 65 ms, 16.4 MB | Self-test 24/24 for all variants |
| Unity 6000.7.0f1 | Managed Stripping High + Strip Engine Code (Mono2x) | Player **95.9 → 71.9 MB** (−25.0%), managed DLLs **118 → 54** | Self-test 5/5 both; median 2572 → 2403 ms; peak **110,268 → 89,668 KiB** |
| Unity 6000.6.11f1 | IL2CPP Release + High stripping + Strip Engine Code | Shipping files **96.3 → 67.8 MB** (−29.5%), `Assembly-CSharp.dll` absent | Self-test 5/5 both; benchmark 5/5 both; median 2862 → 2332 ms; peak **104,212 → 78,860 KiB** |
| [Rust shared library (development)](docs/native-auditing.md#rust-shared-library-replay) | Strip symbols, then export only the public C ABI | Stripping alone retained **3/3** named exports; restricting the ABI left **1/3** | **13/13** quote cases passed in each build on Linux x86_64 |
| Native C (gcc 13.3) | `-s -fvisibility=hidden -fstack-protector-strong -D_FORTIFY_SOURCE=2 -flto -Wl,-z,relro,-z,now` | **30,288 → 14,552 B** (−52%), symbols **37 → 0**, debug sections **8 → 0**, 7/7 → 1/7 tracked identifiers | Identical outputs on all vectors |

**Development checkout:** [Replay the native path checks](EVIDENCE-INDEX.md#automated-elf-replay) on Linux. A remapped object alone did not keep the source directory out of the linked ELF. [Compare Mach-O, Windows PE and PDB results](EVIDENCE-INDEX.md#desktop-path-replay): check the symbols you share separately from the executable.

### What AI models actually reconstruct (MEASURED, honest)

**Exposure classification (Nexus Auto, 3 independent runs, 4,096-token budget):** baseline **22/22** correct classifications in every run; prepared release **19/22** in every run. All **5/5 items that remained** were still identified; **0/17 removed items** were recovered because they were absent from the prepared artifact. Total reported cost across all 3 runs: **$0.14214**. These are classification outcomes, **not** a reverse-engineering resistance rate.

**Functional reconstruction (`function_io`, Nexus Auto, 3 runs, 16,384-token budget):**

| Target | Baseline | Terser / minified | Obfuscated (default) | Strong profile |
|:--|:--|:--|:--|:--|
| Small JS functions (12 cases) | **3/3** every run | **3/3** every run | **3/3, 3/3, 2/3** | **2/3, 3/3, 2/3** |
| Larger JS module (16 cases, 7.8 KB readable) | **4/4** every run | **4/4** every run | **1/4** every run | **0/4** every run |
| .NET decompiled output (11 cases) | **2/2** every run | — | **2/2** every run (Obfuscar) | — |
| Java source vs `javap` bytecode (14 cases, 3 tasks) | **2/3** tasks / 10/14 cases at 16k tokens; **3/3 tasks / 14/14 cases** at 32k tokens (source and javap) | — | — | — |

**Honest conclusion:** minification and obfuscation did **not** prevent a strong reasoning model from functionally reconstructing small synthetic functions, and Obfuscar renaming/string hiding did not stop decompiler-assisted reconstruction of the .NET fixture. On the larger JS fixture at the fixed 16k-token budget, default obfuscation passed 1/4 and strong2 0/4 per run, dominated by reasoning-budget exhaustion and timeouts. A follow-up at 32,768 tokens (`docs/llm-budget-research.md`, 7 runs, $0.82763174) showed default obfuscation rose to 10/12 task passes and strong2 stayed 0/12 strictly — but 6 of its 7 completed wrong-answer tasks were numerically/structurally correct with lowercase currency codes or `same` vs `none`, so strong2 did not semantically block F1/F2 numeric reconstruction at that budget either (F3/F4 remain unresolved/budget-limited). These are measured limits, not protection guarantees. **Keep secrets, licensing authority, game economy and sensitive business decisions server-side**; NREA includes a [server-isolation reference demo and guidance](docs/support-matrix.md) for that architecture.

<div align="center">

<img src="docs/assets/dashboard-preview.png" alt="NREA HTML evidence dashboard showing exposure findings and verification results" width="100%" />

<sub>Self-contained HTML reports: scan findings, action logs, integrity status, comparisons and benchmark results.</sub>

</div>

[Full results, limitations and raw evidence](docs/benchmark-results.md) · [Methodology](docs/benchmark-methodology.md) · [Raw JSON](benchmarks/raw/) · [Reproduce checkout hashes](docs/checkout-replay.md)

**Offline evaluation:** [Offline AI Shield verdicts](docs/tool-assisted-evaluation.md#release-inventory-development) record the release hash and decline to score incomplete inventories. Use [`--require-match`](docs/tool-assisted-evaluation.md#gate-fixture-expectations) to fail CI when fixture expectations diverge. An absent literal does not establish that an algorithm is secret.

## 🔐 More than a scanner

| Capability | What you get |
|:--|:--|
| **Release exposure scanner** | Source, source maps, debug symbols, dev configs, internal files, metadata, secrets patterns and sensitive asset inventory. Optional Gitleaks adapter. |
| **WebAssembly metadata (experimental)** | `nrea scan` checks `.wasm` custom section names for diagnostic names, debug data and map references [without executing modules](docs/wasm-protection.md#built-in-metadata-check). |
| **Java / JAR auditing** | Bounded JAR/WAR inspection: shipped `.java` sources inside archives, class debug attributes (`SourceFile`/`LineNumberTable`), dev configs and docs. No JAR rewriting; recommends `-g:none` / R8. |
| **Electron / ASAR auditing (experimental)** | Optional adapter for real ASAR archives (source maps, shipped source, dev configs, docs, marker/secret patterns) plus bounded Electron fuse-state auditing (runAsNode/nodeOptions/nodeCliInspect/cookieEncryption/ASAR integrity/onlyLoadAppFromAsar defaults and insecure states). Optional: [verify packed files and blocks against a header pin](integrations/electron/integrity.md). |
| **Unreal Engine auditing (experimental)** | Built-in `nrea scan` audits bounded `.pak` path/metadata and unencrypted/uncompressed text-like entries (`NREA-PAK-001..010`; layouts 8A/8B/9/10/11) plus `.utoc` header/compression metadata (`NREA-IOSTORE-001..003`); the standalone adapter additionally performs `.ucas` presence checks. Fail-closed corrupt/encrypted/frozen/unknown containers; no decryption or rewriting. |
| **Godot PCK auditing** | Built-in bounded `.pck` parsing (format v1/v2): shipped `.gd`/`.cs` scripts, debug/dev configs, internal docs, secret markers (redacted); fail-closed corrupt/empty/oversized/duplicate/unsupported; no PCK decryption or rewriting. |
| **Unity AssetBundle auditing (experimental)** | Bounded `UnityFS` metadata auditing: header/version/compression/encryption flags, bounded in-memory LZ4/LZ4HC blocks-info decompression (output capped at declared size/16 MiB), block/node metadata parsing, unencrypted-readable and compressed/encrypted/unsupported partial advisories, fail-closed corrupt/unsupported; no data-block decompression, decryption or rewriting. Real Unity 6000.6.11f1 `BuildPipeline.BuildAssetBundles` validation (3 real bundles) parsed all three completely (block counts 1/1/5, 2 nodes each: `BuildPlayer-Demo.sharedAssets`, `BuildPlayer-Demo`, 3 `NREA-UNITYFS-001` medium findings, exit 0). |
| **Unity IL2CPP metadata auditing (experimental)** | Bounded `global-metadata.dat` header/metadata auditing: full parsing on versions 27/29/31; partial version-108 observation (500-byte header/41 sections, bounded string table, string-literal offset/data sample, image names; type/method/field/attribute tables not decoded) on a real Unity 6000.6.11f1 IL2CPP Release build (21,515 strings, 3,538 literals/92,201 bytes, 49 images; `complete=false`, `partial_version=true`); shipped debug symbols/managed DLL exposures; corrupt/unsupported versions (including v112) fail closed; no disassembly/decompilation/decryption or rewriting. Layout inspection found the backup folder/PDB/159 generated sources (`NREA-IL2CPP-005` high). |
| **Tauri v2 release auditing (experimental)** | Bounded config/capabilities/frontend scan: CSP, global Tauri API, updater pubkey, asset scope, broad permissions, shipped source/maps/dev configs/docs/secret markers (redacted); hardened fixture 0 findings; no runtime/updater-signature verification or rewriting. |
| **Android APK auditing (experimental)** | Bounded ZIP + binary AXML manifest inspection plus bounded `classes*.dex` debug/source metadata inspection (`debug_info_item`, `source_file`, embedded path strings redacted, multi-dex): debuggable/cleartext/backup flags, shipped sources/maps, ProGuard mapping, dev configs/docs, redacted secret markers, native `.so` metadata; fail-closed corrupt/encrypted/oversized; no bytecode decompilation, signing verification or rewriting. |
| **Python zipapp verification (experimental)** | [Check a `.pyz` before launch](docs/python-auditing.md#zipapp-inventory-verification) against a trusted file inventory and optional archive digest, without executing or extracting it. |
| **Python wheel verification (experimental)** | [Check a wheel before installation](docs/python-auditing.md#wheel-record-verification) against its SHA-256 RECORD and an optional independent archive digest. No extraction or imports. |
| **Python release auditing (experimental)** | Shipped `.py` source, `__pycache__`/`.pyc` inventory, bounded `.pyc` header/string inspection for embedded source paths (redacted), dev configs/docs/tests and redacted secret markers; no bytecode decompilation or rewriting. |
| **iOS IPA auditing (experimental)** | Bounded ZIP + XML/binary plist + provisioning-profile inspection: development/expired provisioning, get-task-allow/file-sharing/ATS flags, dSYM/source/map/config/docs/secret exposures, native binary metadata; redacted values; no Mach-O disassembly or signing verification. |
| **Web Shield bundle auditing (experimental)** | Production web bundle checks: source maps and `sourcesContent` ([inline counts and esbuild replay](docs/web-auditing.md#inline-map-replay) experimental), `sourceMappingURL`, shipped TS/JSX/Vue sources, dev build markers, secrets (redacted), client-side pricing/entitlement architecture advisory; bounded in-memory scan, no rewriting. Separate [offline SRI stamping and verification](docs/web-auditing.md#offline-sri-stamping-and-verification) for local JS and CSS (experimental). |
| **Native PE/ELF/Mach-O metadata auditing** | Built-in bounded parser: PE debug sections/CodeView PDB (basename only)/COFF symbols/export directory, ELF `.debug*`/`.symtab`/`.dynsym`/`.gnu_debuglink`, Mach-O thin/fat 32/64-bit `__DWARF`/`__debug*` sections and `LC_SYMTAB`; exported-symbol advisories (`NREA-NATIVE-006/007`); fail-closed corrupt/unsupported; no disassembly/decompilation or binary rewriting. Optional: [standalone Linux linker policy check](docs/elf-link-policy.md). |
| **Policy protection planner (`nrea plan`)** | Turns a scan report + policy + detected platform into a deterministic JSON/Markdown action plan with priorities, reversible/automated flags, platform-specific build/hardening guidance and server-isolation recommendations. Advisory only; never executes commands or rewrites artifacts. |
| **Secure Architecture analyzer (experimental)** | Multi-language static heuristics (JS/TS, Python, Java/Kotlin, C#, Swift) for client-side pricing/licensing/secret/gating logic and server-authority evidence; heuristic, not semantic proof. |
| **Reversible staging** | Private archive for selected symbols/maps/assets, explicit action log and unchanged original output. |
| **Executable-code hardening (`nrea harden`)** | JavaScript Terser/javascript-obfuscator and .NET Obfuscar adapters in a staged copy; private mapping archive; manifest + optional signature; missing tools fail explicitly. |
| **Integrity + signatures** | Deterministic SHA-256 manifest, optional Ed25519 signing, trusted-key verification and tamper detection; app-side verifiers for JavaScript (Node), Java (JDK 21), Python (`cryptography`) and .NET (pluggable Ed25519 callback). |
| **Provenance** | Signed in-toto Statement v1 / SLSA-style attestations with local verification. |
| **Signed asset distribution metadata** | `nrea assets manifest/verify`: per-asset sensitivity/distribution (`public`/`authenticated`/`private`), SHA-256 inventory and Ed25519 signature. |
| **Local MCP server (experimental)** | [Read-only stdio MCP tools](docs/mcp-server.md) (`nrea_scan`, `nrea_verify`, `nrea_plan`, `nrea_doctor`) with root-confined paths, no shell, bounded summaries and temp cleanup; no write/protect tools exposed. |
| **Post-quantum additions (experimental)** | Optional [ML-DSA-65 manifest signature](docs/post-quantum-signing.md) over canonical manifest bytes and a bounded [ML-KEM-768 + HKDF-SHA256 + AES-256-GCM file envelope](docs/post-quantum-envelope.md), Node >= 24 stdlib only; separate from the Rust Ed25519/AES-256-GCM core and not independently audited. |
| **Asset encryption at rest (chunked)** | `nrea assets keygen/encrypt/decrypt`: bounded-memory chunked AES-256-GCM streaming (1 MiB chunks, per-chunk nonce, authenticated header/index/final binding, legacy envelope still decrypts), AAD, `0600` key files created exclusively; tamper/truncate/reorder/wrong-key fail closed. Protects at rest only, not client extraction. |
| **AI Shield** | Deterministic exposure oracle, opt-in LLM exposure harness, `function_io` functional-reconstruction benchmark, human task pack and local session runner. |
| **Developer-ready reports** | JSON, SARIF 2.1.0 and standalone HTML dashboard with severity charts, finding filters and benchmark sections. Optional: [SARIF filename encoding and location limits](docs/ci-integration.md#sarif-artifact-locations-development). |
| **CI integrations** | GitHub composite action, .NET MSBuild targets, Unity Editor package/build hook, JavaScript verification helper, app-side manifest verifiers. |
| **Supply chain** | CycloneDX file inventory; optional Gitleaks adapter; Syft CycloneDX JSON strict validation with bounded component-count/spec summary in capability detail and optional `external_sbom` report field (SBOM not embedded; invalid => UNKNOWN); availability detection for OSV-Scanner, Trivy and Cosign (missing tools reported UNKNOWN/SKIPPED). |
| **npm tarball gate (experimental)** | [Check the actual package](integrations/npm/README.md) against an exact inventory, install-hook policy and optional independent SHA-512 pin before promotion. |

**Manifest validation:** `verify` and `attest` reject malformed file digests before accepting a [manifest](schemas/manifest.schema.json). Attestation binds the manifest bytes; verify the files separately.

For signed workflows and additional CLI commands, see [the release candidate workflow](docs/release-candidate.md), [provenance documentation](docs/provenance.md), and [`nrea --help`](crates/nrea-cli/src/main.rs).

## 🎮 Built with developers and game studios in mind

NREA works on **release artifacts**, not on an abstract promise that every binary format can be rewritten.

**Java development check:** [Replay the fixture answers](docs/java-reconstruction.md#runtime-only-verification-development-checkout) with a Java runtime and Python, without `javac` or `javap`. This checks behavior, not AI reconstruction.

**Android update:** The Android row below covers the original APK fixture. The [adapter](docs/android-auditing.md) also checks AAB base protobuf flags. Both formats passed an AAPT2 replay with stub attributes, not a full Gradle build or device test.

| Platform / integration | Current status |
|:--|:--|
| Generic release folders | **Supported** — Windows and Linux workflows tested |
| .NET | **Supported** — .NET 10 publish demo, MSBuild targets, manifest verifier, Obfuscar and single-file/trimmed/Native AOT hardening evidence |
| Unity | **Verified** on Unity 6000.7.0f1 Mono hardened build and Unity 6000.6.11f1 Mono + IL2CPP builds; real Unity 6000.6.11f1 metadata v108 is partially observed (header/sections, 21,515 strings, 3,538 literals, 49 image names; other tables not decoded); other versions/settings not established |
| JavaScript / TypeScript | **Supported** — audit fixture, Terser/javascript-obfuscator hardening adapters, Node Ed25519 manifest verifier |
| Go builds | **Experimental** - [metadata gate](integrations/go-build/README.md) checks for missing `-trimpath`, dirty VCS stamps and local replacements without printing build arguments. Linux runtime replay; Windows and macOS cross-builds only. |
| Java / JAR | **Supported** - bounded JAR/WAR auditing with real javac 21 fixture; no bytecode rewriting. **Experimental:** [pinned JAR signer gate](docs/java-auditing.md#pinned-jar-signer-gate) |
| Electron / ASAR | **Experimental** - adapter tested on a synthetic real ASAR archive; no real Electron runtime tested. Optional: [run the fixture with external Node dependencies](fixtures/electron-demo/README.md#run-node-tests-outside-the-checkout-development). |
| Unreal Engine | **Experimental** - built-in `.pak` path/metadata and `.utoc` metadata auditing verified on synthetic fixture; standalone adapter adds bounded content extraction and `.ucas` checks; no decryption or rewriting; not tested with real Unreal editor/runtime output |
| Godot PCK | **Supported (auditing)** - bounded PCK format v1/v2 parsing verified on synthetic fixture; no PCK encryption/rewriting; not tested with real Godot editor/export output |
| Android APK / AAB | **Experimental** — synthetic multi-DEX, path and Kotlin marker checks. [Development replay](docs/android-auditing.md#d8-and-bundletool-replay) also checks D8 debug and source metadata in an AAPT2 APK and a bundletool AAB. No Gradle, signing, device execution, decompilation or rewriting. |
| Go app-side verification | **Experimental** — [pinned-key verifier](integrations/go-verifier/README.md) for unmodified signed staging directories; stricter than CLI verification. |
| Python | **Experimental** - `.py`/`.pyc` release auditing verified on synthetic fixture; no bytecode decompilation; `.pyc` remains recoverable |
| iOS IPA | **Experimental** - bounded ZIP + plist/provisioning audit verified on synthetic fixture; no Mach-O disassembly or signing verification; not tested on real Xcode output |
| Web bundles | **Experimental** - production bundle/source-map/dev-marker/architecture plus HTML SRI/crossorigin/CSP/large-bundle advisories verified on synthetic fixture; heuristic checks, no rewriting |
| React Native / Hermes | **Experimental** - [bundle and sidecar canary gate](integrations/react-native/README.md) tested with a real Hermes compiler; no device or Metro validation |
| Native binaries | **Supported (auditing)** - bounded PE/ELF/Mach-O metadata parser verified on real MSVC/GCC fixtures and synthetic Mach-O thin/fat fixtures. Additional checks cover [extensionless macOS app executables](docs/native-auditing.md#macos-app-bundles) and [Windows DLL export contracts](integrations/windows/README.md); no disassembly or binary rewriting |
| Unity AssetBundles | **Experimental** - UnityFS header/blocks-info metadata verified on synthetic bundles and on a real Unity 6000.6.11f1 build (3 bundles; LZ4HC blocks-info decompressed in memory, all 3 parsed completely with node paths); LZMA/LZHAM, malformed LZ4 and encrypted/unknown bundles remain partial/uninspected; no data-block decompression/decryption or serialized asset parsing |
| Unity Addressables | **Experimental (synthetic fixture only)** - [Addressables catalog/settings exposure scanner](docs/unity-addressables-auditing.md) (`NREA-ADDR-001..009`); not validated against real Addressables builds or binary catalogs |
| Unity IL2CPP metadata | **Experimental** - bounded `global-metadata.dat` auditing verified on synthetic versions 27/29/31; real Unity 6000.6.11f1 metadata version 108 partially observed (header/41 sections, 21,515 strings, 3,538 literals, 49 images, image names; other tables not decoded; `complete=false`); corrupt/unsupported v112 fail closed; layout backup/PDB findings; no disassembly or decryption |
| Tauri v2 | **Experimental** - config/capabilities/frontend audit verified on synthetic insecure/hardened fixtures; no real Tauri build or updater-signature verification |
| Asset protection | **Supported** — asset inventory/classification, private archiving, signed asset distribution metadata |
| macOS | **Supported (arm64 source build: full cargo tests + CLI smoke; x86_64 cross-build architecture asserted)**; published v0.9.0 x86_64 binary not runtime-verified on Intel |
| Kotlin, Swift and other platforms | **Planned / not yet verified** |

[Read the full, test-linked support matrix](docs/support-matrix.md).

**Docs:** [Documentation index](docs/index.md) · [FAQ](docs/FAQ.md) · [Evidence-linked leaderboard](docs/leaderboard.md) · [Submission write-up](docs/SUBMISSION.md) · [CLI reference](docs/cli-reference.md) · [CI integration](docs/ci-integration.md) · [Tool-assisted evaluation](docs/tool-assisted-evaluation.md)

**Development checkout:** [Check SDK interoperability](docs/sdk-verifiers.md#portable-interoperability-check) against independently signed fixtures or your locally built Rust CLI. No provider account needed.

## 🧠 Our approach

```text
                    YOUR RELEASE
                         |
                 +-------v-------+
                 | Scan + policy |
                 +-------+-------+
                         |
                 +-------v-------+
                 | Dry-run plan  |
                 +-------+-------+
                         |
            +------------v------------+
            | Isolated staging copy   |----> Private archive
            +------------+------------+
                         |
            +------------v------------+
            | Optional code hardening |  (Terser / obfuscator / Obfuscar)
            +------------+------------+
                         |
                 +-------v--------+
                 | Manifest + sign|
                 +-------+--------+
                         |
            +------------v------------+
            | Verify + AI benchmark   |
            +------------+------------+
                         |
                JSON · SARIF · HTML
```

Everything runs **locally by default**. NREA does not need a cloud account for its core scan/protect/verify workflow. LLM calls are **optional** and may incur provider charges. The project is **MIT licensed** and developed in Rust.

**Verify downloads before execution:** `bash scripts/verify-release.sh --version latest --skip-smoke` checks all expected release files without running them. For Linux, [pin an independently trusted digest](docs/release-verification.md#linux--macos--wsl-bash) before allowing smoke checks. Same-release checksums alone do not establish publisher identity. With an independently provisioned key, signature and minimum version, [verify the complete binary set](docs/release-verification.md#publisher-signature-and-rollback-floor) before smoke tests. This opt-in check does not mean published releases are signed.

**Linux x86-64 signed local install:** [Install a signed local set](docs/installation.md#offline-signed-install-on-linux) without executing it. A private version record blocks downgrades and same-version replacements while intact.

### Protection profiles and commands

`audit` (read-only) · `standard` (reversible cleanup and manifest) · `hardened` (requires signed manifest and tighter gates) · `custom` (developer policy). `nrea harden` is a separate explicit command with its own adapter selection; a stronger-sounding profile or an obfuscated output is **not** proof of stronger binary protection. Confirm actual app behavior after changes.

## ❓ FAQ

<details>
<summary><strong>Does NREA make my program impossible to reverse engineer?</strong></summary>

No. Client-side programs remain observable and potentially analyzable. NREA reduces avoidable release exposure, adds integrity/tamper evidence, and offers verified executable-code hardening adapters (JavaScript, .NET) plus build-hardening evidence (Unity Mono/IL2CPP, .NET AOT, native gcc). Our own benchmarks show that obfuscation and minification did not stop functional reconstruction of small synthetic logic by a strong model, and decompiler-assisted .NET reconstruction succeeded after Obfuscar. For secrets, licensing authority, game economy and sensitive business logic, a trusted server-side architecture remains essential.

</details>

<details>
<summary><strong>Does NREA intentionally confuse LLMs?</strong></summary>

No. NREA AI Shield measures what AI tools can identify and reconstruct in prepared artifacts. Its workflow does not include prompt injection, fabricated analyst instructions, analyzer disruption, anti-debug/anti-VM tricks or exhaustion tactics. Its published benchmarks should not be mistaken for a verified defense against decompiling unchanged binaries.

</details>

<details>
<summary><strong>Does `nrea harden` work without installing external tools?</strong></summary>

No — hardening adapters require the corresponding optional tool (`tools/js-hardening` npm dependencies for Terser/javascript-obfuscator, or Obfuscar.GlobalTool for .NET). Missing tools fail explicitly; NREA never reports a missing tool as clean. The source artifact is never modified and the original remains your rollback.

</details>

<details>
<summary><strong>Is NREA production-ready for my game?</strong></summary>

It is an early open-source release. Try it on a non-production build first, review every proposed removal or transformation, run your own compatibility and performance tests, and evaluate its documented limits. Never treat a client integrity check or obfuscation as a substitute for server authority.

</details>

## 🤝 Build with us

NREA is an early project. The most useful contributions are concrete: real compatibility fixtures, new platform integrations, false-positive reproductions, security reviews, actionable benchmark tasks and clearer documentation.

**If NREA solves a real release-security problem for you, consider starring the repository** ⭐ — it helps other developers discover and test the project.

[**Open an issue**](https://github.com/dolev159/Nrea/issues/new/choose) · [**Contributing guide**](CONTRIBUTING.md) · [**Security policy**](SECURITY.md) · [**Roadmap**](docs/roadmap.md) · [**Latest release**](https://github.com/dolev159/Nrea/releases/latest)

### Built with Fireworks Nexus

Created for the **Fireworks Ultra-fast Buildathon 2026** using OpenCode and Fireworks Nexus Auto. The [AI disclosure](docs/AI-DISCLOSURE.md), [Nexus build log](docs/nexus-build-log.md) and [reproducible evidence](docs/evidence/SESSIONS.md) document how the project was built and evaluated.

---

<div align="center">

**NREA — Protect. Verify. Prove.**

[MIT License](LICENSE) · [Third-party notices](THIRD_PARTY_NOTICES.md) · [Full technical documentation](docs/architecture.md) · [Competitor comparison](docs/competitor-comparison.md) · [Research literature](docs/research/software-protection-literature.md)

</div>
