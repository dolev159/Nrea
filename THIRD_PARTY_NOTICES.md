# Third-Party Notices

NREA itself is licensed under the **MIT License** (see root `LICENSE`). This file lists the actual
third-party components used by NREA and their licenses.

Verification date: **2026-12-16** (UTC). Crate versions were verified against the committed
`Cargo.lock` and crates.io metadata. The authoritative dependency list is `Cargo.lock`.

## Rust crate dependencies

| Crate | Version in Cargo.lock | License (SPDX) | Use |
|---|---|---|---|
| `serde` | 1.0.230 | MIT OR Apache-2.0 | Serialization/deserialization of manifests, reports, config |
| `serde_json` | 1.0.157 | MIT OR Apache-2.0 | JSON report/manifest encoding |
| `sha2` | 0.10.9 | MIT OR Apache-2.0 | SHA-256 hashing for deterministic manifests |
| `hex` | 0.4.3 | MIT OR Apache-2.0 | Hex encoding/decoding of hashes and signatures |
| `ed25519-dalek` | 2.2.0 | **BSD-3-Clause** | Ed25519 manifest/provenance signing and verification |
| `clap` | 4.6.10 | MIT OR Apache-2.0 | CLI argument parsing (`nrea-cli`) |
| `regex` | 1.13.2 | MIT OR Apache-2.0 | Built-in secret/pattern scanning |
| `rand_core` | 0.6.4 | MIT OR Apache-2.0 | OS randomness for key generation |
| `getrandom` | 0.2.17 | MIT OR Apache-2.0 | OS entropy backend |
| `sysinfo` | 0.40.5 | MIT | Peak memory sampling in benchmarks |
| `zip` | 9.5.1 | MIT | Bounded JAR/WAR archive inspection |
| `aes-gcm` | 0.11.1 | Apache-2.0 OR MIT | AES-256-GCM authenticated encryption at rest for private assets |

Notes:
- `ed25519-dalek` is **BSD-3-Clause**; its transitive dependencies (for example `curve25519-dalek`,
  `signature`, `zeroize`, `curve25519-dalek-derive`, `digest`, `subtle`, `crypto-common`,
  `block-buffer`, `generic-array`, `typenum`, `zeroize`) carry compatible MIT/Apache-2.0/BSD-3-Clause
  licenses. Re-verify the full tree with `cargo metadata`/`cargo deny` when upgrading.
- Anything not present in `Cargo.lock` is not a Rust dependency of NREA.

## Optional external tools (NOT vendored)

NREA invokes the following tools **only if they are already installed** on the machine and found on
`PATH`. NREA does not bundle, vendor, link, or redistribute them, and does not require them to build
or run. Their own licenses govern their use:

| Tool | Upstream project | License (verified 2026-12-16) | Role when present |
|---|---|---|---|
| Gitleaks | https://github.com/gitleaks/gitleaks | MIT | Optional secret scanning adapter (live-tested with 8.30.1) |
| Syft | https://github.com/anchore/syft | Apache-2.0 | Optional SBOM capability check |
| OSV-Scanner | https://github.com/google/osv-scanner | Apache-2.0 | Optional detection (version check only) |
| Trivy | https://github.com/aquasecurity/trivy | Apache-2.0 | Optional detection (version check only) |
| Cosign | https://github.com/sigstore/cosign | Apache-2.0 | Optional detection (version check only) |

If these tools are absent, NREA's built-in scanning and verification features continue to work;
external-tool capabilities are reported as UNKNOWN/SKIPPED rather than downloaded automatically.

## Optional hardening / analysis tools (not vendored; installed by the user)

| Tool | Version tested | License | Role |
|---|---|---|---|
| Terser | 5.51.4 | BSD-2-Clause | Optional JS minify/mangle adapter (`tools/js-hardening`, installed via npm; node_modules git-ignored) |
| javascript-obfuscator | 5.12.0 | BSD-2-Clause | Optional JS identifier/string/control-flow obfuscation adapter (debug/self-defending tricks disabled) |
| Obfuscar.GlobalTool | 3.0.2 | MIT | Optional .NET symbol/string obfuscation adapter (`tools/.tools`, git-ignored) |
| ILSpy CLI (ilspycmd) | 11.3.0.10298 | MIT | Optional decompiler used only in the decompiler-assisted .NET reconstruction benchmark (`tools/.tools`, git-ignored) |
| @electron/asar | 4.3.4 | MIT | Optional ASAR archive listing/extraction for the Electron adapter (`tools/electron-asar`; transitive BlueOak-1.0.0/MIT packages per lockfile) |
| AssemblyScript | 0.28.21 | Apache-2.0 | Optional WASM benchmark fixture compiler (`tools/wasm-hardening`, node_modules git-ignored) |
| wabt | 1.0.39 | Apache-2.0 | Optional `wasm2wat` disassembly for the WASM reconstruction benchmark |
| parse5 | 8.0.0 | MIT | HTML parser for optional offline SRI helper; transitive entities 6.0.1 (BSD-2-Clause) per `integrations/web/sri/package-lock.json` |
| Vite | 7.3.8 | MIT | Optional build replay only; not required by the SRI helper |

These tools are not bundled in NREA releases; adapters fail explicitly when a required tool is missing.
`node_modules` and `.tools` directories are git-ignored.

## Other ecosystem components

- **.NET MSBuild integration + verifier:** NREA's own targets and `NreaVerifier.cs`; no third-party
  NuGet packages are used by the verifier demo.
- **Unity UPM editor package:** NREA's own package source; uses only Unity built-in Editor assemblies
  (`UnityEditor`, `UnityEngine`); no third-party Unity packages are redistributed.
- **JavaScript verifier/wrapper:** NREA's own code; uses only Node.js built-in modules (`node:crypto`,
  `node:fs`, `node:path`, `node:test`); no npm dependencies.
- **Python harness/validator scripts:** standard library only; `scripts/validate-schemas.py` optionally
  requires the third-party `jsonschema` Python package (MIT) if installed by the user.

## Not included

NREA does not include, link, or redistribute code from BLA, Obfuz, BitMono, ProGuard, R8,
JavaScript Obfuscator, or any commercial protector listed in `docs/competitive-analysis.md`.
Those projects are discussed for comparison only.

## Reporting / updates

When a dependency is added, removed, or upgraded, update this file and keep the verification date
current. Do not list crates or tools that NREA does not use.
