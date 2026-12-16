# NREA protection plan

- Plan ID: `58809d5641810dcbf0e6527bed20b3901ddf8eafe967beb405462415ee851977`
- Source artifact: `insecure` (scan report profile `unknown`, schema `1.0`)
- Planning policy: `standard` — Balanced: staged removal/archival with nrea protect, hardening guidance, server-side isolation, manifest verification, and functional benchmark.
- Platform: `js` (detected `js`, source `auto`; signals: `path:ext:.js/.ts`)
- Risk level: **high**
- Planner: `nrea-plan 0.5.0` (advisory only; nothing is executed or modified)

## Summary

Findings: 4 (critical 0, high 4, medium 0, low 0, info 0)
Actions: 10 (P0 4, P1 5, P2 1, P3 0; automated by NREA: 4)

### Findings by rule

| Rule | Count |
| --- | ---: |
| `NREA-ARCHA-001` | 1 |
| `NREA-ARCHA-002` | 1 |
| `NREA-ARCHA-003` | 1 |
| `NREA-ARCHA-004` | 1 |

### Actions by category

| Category | Count |
| --- | ---: |
| `harden` | 2 |
| `server-isolation` | 5 |
| `verify` | 1 |
| `benchmark` | 1 |
| `manual-review` | 1 |

## Actions

### P0 — server-isolation — Enforce feature gates, roles, and admin authorization server-side (`ACT-2e7c3e5df4fd`)

- Targets: `client/feature-gate.js`
- Rules: `NREA-ARCHA-004`
- Reversible: yes; automated by NREA: no
- Rationale: Static heuristic detected client-side feature gating or role/admin checks (NREA-ARCHA-004; heuristic, not semantic proof). Enforce feature gates, roles, and administrative authorization on the server; use client checks only for UI hints and never as the trust boundary. See docs/architecture-assessment.md.

### P0 — server-isolation — Move licensing and entitlement authority server-side (`ACT-1a0e5242d414`)

- Targets: `client/licensing.js`
- Rules: `NREA-ARCHA-002`
- Reversible: yes; automated by NREA: no
- Rationale: Static heuristic detected client-side licensing/entitlement authority (NREA-ARCHA-002; heuristic, not semantic proof). Move license validation, tier/seat/expiry, and entitlement decisions to a server you control; issue short-lived signed entitlements and verify them on every protected endpoint. See docs/architecture-assessment.md.

### P0 — server-isolation — Move pricing and business calculations server-side (`ACT-240ecf76b7f3`)

- Targets: `client/pricing.js`
- Rules: `NREA-ARCHA-001`
- Reversible: yes; automated by NREA: no
- Rationale: Static heuristic detected client-side pricing/business logic (NREA-ARCHA-001; heuristic, not semantic proof). Make a server you control authoritative for pricing, discounts, tax, and quotes; treat client calculations as display hints and validate every amount server-side. See docs/architecture-assessment.md and docs/server-isolation.md.

### P0 — manual-review — Rotate exposed secret material and remove it from the release (`ACT-e639d87ab500`)

- Targets: `client/config.js`
- Rules: `NREA-ARCHA-003`
- Reversible: no; automated by NREA: no
- Rationale: Treat this value as compromised: rotate/revoke it immediately, remove the file or value from the release, and load secrets server-side at runtime. nrea protect can remove the file from a staged copy but cannot revoke a leaked credential.

### P1 — harden — Apply stronger JavaScript obfuscation with javascript-obfuscator (`ACT-8094e1061949`)

- Targets: `client/config.js`, `client/feature-gate.js`, `client/licensing.js`, `client/pricing.js`
- Rules: `NREA-ARCHA-001`, `NREA-ARCHA-002`, `NREA-ARCHA-003`, `NREA-ARCHA-004`
- Reversible: yes; automated by NREA: yes
- Rationale: Transform runtime bundles with nrea harden js-obfuscator (identifier renaming, string array, control-flow flattening). Requires javascript-obfuscator on PATH or --tool-dir; run functional tests and benchmark after hardening. Obfuscation raises effort only and is not a boundary.
- Command: `nrea harden <release-dir> --output <hardened-dir> --adapter js-obfuscator --target client/config.js --dry-run --profile standard`

### P1 — harden — Minify and mangle JavaScript runtime bundles with Terser (`ACT-78b0b25ac8f0`)

- Targets: `client/config.js`, `client/feature-gate.js`, `client/licensing.js`, `client/pricing.js`
- Rules: `NREA-ARCHA-001`, `NREA-ARCHA-002`, `NREA-ARCHA-003`, `NREA-ARCHA-004`
- Reversible: yes; automated by NREA: yes
- Rationale: Transform runtime bundles with nrea harden js-terser (Terser minify + identifier mangling) to raise reconstruction effort. Requires Terser on PATH or --tool-dir; run functional tests after hardening. Minification is not secrecy.
- Command: `nrea harden <release-dir> --output <hardened-dir> --adapter js-terser --target client/config.js --dry-run --profile standard`

### P1 — server-isolation — Move pricing, entitlement, and secret logic server-side (`ACT-1ae42089dcba`)

- Targets: `client/config.js`, `client/feature-gate.js`, `client/licensing.js`, `client/pricing.js`
- Rules: `NREA-ARCHA-001`, `NREA-ARCHA-002`, `NREA-ARCHA-003`, `NREA-ARCHA-004`
- Reversible: yes; automated by NREA: no
- Rationale: Client-side pricing, entitlement, licensing, and secret logic in JavaScript/Electron can be read and patched. Keep authoritative decisions and secrets on a server you control; treat client checks as tamper evidence only. See docs/server-isolation.md and fixtures/server-isolation-demo/.

### P1 — server-isolation — Move secrets out of the client and rotate exposed values (`ACT-2e03bc796145`)

- Targets: `client/config.js`
- Rules: `NREA-ARCHA-003`
- Reversible: no; automated by NREA: no
- Rationale: Remove secret values from client artifacts, inject secrets server-side at runtime, and rotate every exposed credential. nrea protect can remove files from a staged copy but cannot revoke a leaked secret.

### P1 — verify — Verify staged release manifest and signatures (`ACT-2415f36dff4a`)

- Targets: `nrea-manifest.json`
- Rules: (none)
- Reversible: yes; automated by NREA: yes
- Rationale: Verify file hashes, missing/unexpected files, and signature trust on the staged output after protection. Supply a trusted --public-key to establish signature trust; validity alone is not trust.
- Command: `nrea verify <staged-dir>`

### P2 — benchmark — Measure functional compatibility and timing on the staged release (`ACT-0643f0760cac`)

- Targets: `<staged-dir>`
- Rules: (none)
- Reversible: yes; automated by NREA: yes
- Rationale: Run a functional smoke test (for example a --self-test entry point) and measure size and timing on the staged output before shipping. Hardening and obfuscation can break runtime behavior.
- Command: `nrea benchmark <staged-dir> --command "<self-test-command>" --json <benchmark.json>`

## Capabilities

- **Built-in exposure scanner (nrea scan)** (`supported`): Produced the input findings. The planner only reads the scan report.
- **Staged protection (nrea protect)** (`supported`): Copies runtime files to a new output, removes/archives exposure files, writes a deterministic SHA-256 manifest, and never modifies the source artifact.
- **JavaScript hardening (nrea harden js-terser / js-obfuscator)** (`supported`): Transforms JS runtime bundles in a staged copy using external Terser or javascript-obfuscator; requires the tool on PATH or --tool-dir. Raises reconstruction effort only.
- **.NET hardening (nrea harden dotnet-obfuscar)** (`supported`): Transforms managed assemblies in a staged copy using external Obfuscar; requires Obfuscar on PATH or --tool-dir. Incompatible with single-file publish.
- **Deterministic manifest, Ed25519 signing, and verification** (`supported`): nrea protect writes and optionally signs nrea-manifest.json; nrea verify checks file hashes and signature validity, with trust only when a trusted public key is supplied.
- **Functional compatibility and benchmark (nrea benchmark)** (`supported`): Runs a caller-provided smoke-test command and measures size, timing, and peak memory on the staged output.
- **Asset encryption at rest and key rotation (nrea assets)** (`supported`): nrea assets keygen/encrypt/decrypt/rotate use AES-256-GCM chunked streaming, keyring decryption (--keyring, up to 64 keys), and copy-then-swap re-encryption without a plaintext temporary file; nrea assets manifest/verify cover asset integrity and optional Ed25519 signatures. At-rest protection only: decrypted client assets remain extractable at runtime, and rotation does not revoke the old key.
- **Server-side isolation guidance** (`supported`): Reference demo and docs in fixtures/server-isolation-demo/ and docs/server-isolation.md; moving logic or secrets to a server is a product/architecture change not automated by NREA.
- **JavaScript/TypeScript release auditing** (`supported`): Built-in JS/TS release scanning; nrea harden supports js-terser and js-obfuscator adapters.
- **Native binary, fuse, DEX, and archive rewriting** (`unsupported`): NREA never rewrites native binaries, Electron fuse flags, DEX bytecode, or packaged archives (JAR/WAR/APK/IPA/ASAR/PAK/PCK/IoStore); rebuild/repackage them with the platform toolchain.
- **Runtime anti-debug, anti-tamper, or absolute client protection** (`unsupported`): NREA provides exposure reduction and tamper evidence only; client-side protection cannot make software impossible to analyze.

## Limitations

- This plan is advisory: nrea plan reads a scan report and never modifies, executes, or protects artifacts.
- Actions marked automated_by_nrea require you to run the listed command; nrea plan executes no commands automatically.
- Client-side protection cannot make software impossible to analyze. A determined analyst with the artifact can always observe its behavior; keep secrets and authoritative business decisions server-side.
- NREA does not rewrite native binaries, add packers, or virtualize code; stripping native debug symbols requires rebuilding with your compiler/linker.
- External hardening adapters require the corresponding tool on PATH or --tool-dir; missing tools fail explicitly and are never reported as clean.
- Server-side isolation is an architecture/product change; the plan only points to docs/server-isolation.md and the reference demo.
- NREA reports exposure and tamper evidence; it does not prove that a client is trustworthy.
- Terser and javascript-obfuscator raise reconstruction effort only; small functions remain reconstructible and runtime behavior is observable.

## Next commands

1. `nrea harden <release-dir> --output <hardened-dir> --adapter js-obfuscator --target client/config.js --dry-run --profile standard`
2. `nrea harden <release-dir> --output <hardened-dir> --adapter js-terser --target client/config.js --dry-run --profile standard`
3. `nrea verify <staged-dir>`
4. `nrea benchmark <staged-dir> --command "<self-test-command>" --json <benchmark.json>`
