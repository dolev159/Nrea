# Engineering checkpoint · 2026-12-17

Base `13a1c62233789e1ec986cc31e065099216f154d3` · [base CI](https://github.com/dolev159/Nrea/actions/runs/49934924297) · [published v0.8.0](https://github.com/dolev159/Nrea/releases/tag/v0.8.0). This branch covers fixture permissions, benchmark inputs, evidence and documentation, **not** a new binary release.

**MEASURED on Linux x86-64:** `bash scripts/verify-all.sh` initially had 34 passes, 4 failures and 5 skips. After `npm ci --prefix tools/electron-asar --ignore-scripts` and restoring executable modes, 37 passed, 1 failed, 5 skipped. These count steps, not test cases. The Java suite needs a full JDK with `javap`. Rust was not on the harness PATH; PowerShell end-to-end runs were not included. Separate `cargo fmt --check` passed; registry access blocked local Clippy and workspace tests. Check the exact head's Actions results separately. No release approval or independent security review is implied.

On a fresh checkout run `bash fixtures/native-audit-demo/self-test.sh`: **MEASURED 4/4** existing ELF files runnable, each passing 5/5 checks; bytes unchanged. [New experiments](EVIDENCE-INDEX.md) · [Next gates](MASTER-ROADMAP.md) · [Budget](BUDGET-TRACKER.md) · [Trust boundaries](THREAT-MODEL.md) · [Comparisons](COMPETITIVE-MATRIX.md).

## Platform decisions

Use the [test-linked matrix](docs/support-matrix.md) for evidence. **VERIFIED** applies only to the named fixture and operation. **PARTIAL** means a subset, **EXPERIMENTAL** a limited adapter, **PLANNED** no validated integration, **UNSUPPORTED** no dedicated workflow claimed. Unless a verifier is named, integrity means only the generic staged-file manifest, not platform signing, live runtime validation or updates. “Build” means the external toolchain, not NREA rewriting binaries. Timing and overhead are **NOT MEASURED** for this checkpoint; “prior” links to [historical fixture measurements](docs/benchmark-results.md), not ecosystem-wide performance.

| Ecosystem | Scope | Exposure / transformation | Compatibility, integrity and next test |
|---|---|---|---|
| Windows PE, EXE, DLL | VERIFIED metadata | MSVC debug, symbols and exports; no PE rewrite | Exercise signed DLL loads and Authenticode separately. |
| Linux ELF and shared libraries | VERIFIED metadata | GCC exports and debug records; Zig build path experiment | CLI self-tests; prior C timings. Add shared-library ABI checks. |
| macOS Mach-O | EXPERIMENTAL | Synthetic thin/fat metadata; no rewriting | Run signed binaries on Intel and Apple Silicon, verify actual architecture. |
| C | VERIFIED fixture | GCC flags, Zig build remapping | [Functional comparisons](EVIDENCE-INDEX.md); vary SDK roots. |
| Rust / C++ | PARTIAL | Native-format metadata only | Build language-specific samples; measure panic traces, exceptions and ABI. |
| C# / .NET | VERIFIED fixture | Publish, trim, Native AOT; optional Obfuscar | Prior timings; verifier needs signature callback. Test reflection-heavy apps. |
| Unity Mono | VERIFIED fixture | Managed stripping and engine stripping at build | Prior Windows player timings; exercise serialized assets. |
| Unity IL2CPP | PARTIAL | Release build tested; real metadata version 108 unsupported | Prior player timings; require a real metadata acceptance case. |
| Unreal Engine | EXPERIMENTAL | Synthetic pak / IoStore metadata only | Test a cooked game, package mounting and load times. |
| Godot | PARTIAL | Synthetic PCK script/config audit only | Test real editor export and startup. |
| Java | VERIFIED fixture | JAR debug/source checks; `javac -g:none` at build | JDK 21 verifier; repeat full tooling checks on Linux. |
| Kotlin | PARTIAL | DEX marker advisory, not language analysis | Test release builds with reflection and R8. |
| Android APK / DEX | EXPERIMENTAL | Synthetic manifest and bytecode metadata only | Test signed Gradle multi-DEX install and startup. |
| Android AAB | UNSUPPORTED | No bundle-specific claim | Validate split generation and delivery separately. |
| iOS IPA | EXPERIMENTAL | Synthetic plist and provisioning audit only | Real signed Xcode archive and device test needed. |
| Swift | PLANNED | No dedicated transformation | Inspect symbols in real builds; test app launch. |
| Python | EXPERIMENTAL | Source and bytecode audit; CPython path remapping at build | [Module self-test](EVIDENCE-INDEX.md); Python verifier requires cryptography. Test wheels. |
| JavaScript / TypeScript | PARTIAL | Source/map detection; Terser or obfuscator on emitted JS | Prior JS timings. Exercise browser bundles and preserve private maps. |
| Node.js | VERIFIED fixture | JS staging and client-only checks | Ed25519 verifier; test packaged dependencies and ESM/CJS. |
| Electron | EXPERIMENTAL | ASAR and fuse audit only | Test installed desktop app with native add-ons. |
| Tauri | EXPERIMENTAL | Config, capabilities and web assets only | Build and verify an actual signed update. |
| WebAssembly | EXPERIMENTAL | AssemblyScript demo; not a general transformer | Test browser loading and measure boundary costs. |
| Go | UNSUPPORTED | Generic native metadata only | Add a real Go toolchain fixture and size comparison. |
| Flutter / Dart | UNSUPPORTED | No dedicated AOT or asset adapter | Exercise release builds and debug-symbol handling. |
| React Native | UNSUPPORTED | No dedicated Hermes integration | Test bundles and private source maps on device. |
