# NREA protection plan

- Plan ID: `74f083583be442773a6ff37f231637e910735235a11420e0dcc5d37624bdb220`
- Source artifact: `Game` (scan report profile `unknown`, schema `1.0`)
- Planning policy: `standard` — Balanced: staged removal/archival with nrea protect, hardening guidance, server-side isolation, manifest verification, and functional benchmark.
- Platform: `unreal` (detected `unreal`, source `auto`; signals: `rule:NREA-IOSTORE-001`, `rule:NREA-PAK-001`, `rule:NREA-PAK-003`, `rule:NREA-PAK-004`, `rule:NREA-PAK-005`, `rule:NREA-PAK-006`, `rule:NREA-PAK-007`, `rule:NREA-PAK-010`, `path:ext:.pak`, `path:ext:.utoc`, `path:marker:unreal-paks`)
- Risk level: **high**
- Planner: `nrea-plan 0.5.0` (advisory only; nothing is executed or modified)

## Summary

Findings: 20 (critical 0, high 9, medium 6, low 0, info 5)
Actions: 23 (P0 9, P1 8, P2 1, P3 5; automated by NREA: 2)

### Findings by rule

| Rule | Count |
| --- | ---: |
| `NREA-IOSTORE-001` | 1 |
| `NREA-PAK-001` | 2 |
| `NREA-PAK-003` | 2 |
| `NREA-PAK-004` | 1 |
| `NREA-PAK-005` | 2 |
| `NREA-PAK-006` | 5 |
| `NREA-PAK-007` | 2 |
| `NREA-PAK-010` | 5 |

### Actions by category

| Category | Count |
| --- | ---: |
| `remove` | 12 |
| `strip-debug` | 2 |
| `build-config` | 1 |
| `verify` | 1 |
| `benchmark` | 1 |
| `manual-review` | 6 |

## Actions

### P0 — remove — Exclude build and import/export artifacts from the release (`ACT-3c9db950b93b`)

- Targets: `Intermediate/Build/Win64/Game.pch`
- Rules: `NREA-PAK-004`
- Reversible: yes; automated by NREA: no
- Rationale: Rebuild the package or archive without build artifacts and import/export libraries; NREA does not rewrite archives.

### P0 — remove — Exclude staging and build directories from the release (`ACT-6f9e9224ce87`)

- Targets: `Intermediate/Build/Win64/Game.pch`
- Rules: `NREA-PAK-005`
- Reversible: yes; automated by NREA: no
- Rationale: Rebuild the package or archive without staging directories; NREA does not rewrite archives.

### P0 — remove — Exclude staging and build directories from the release (`ACT-475bf2f35d6f`)

- Targets: `Saved/Logs/Game.log`
- Rules: `NREA-PAK-005`
- Reversible: yes; automated by NREA: no
- Rationale: Rebuild the package or archive without staging directories; NREA does not rewrite archives.

### P0 — remove — Rebuild the archive without development configuration (`ACT-d8a83bc03355`)

- Targets: `Config/local.env`
- Rules: `NREA-PAK-006`
- Reversible: yes; automated by NREA: no
- Rationale: Ship only production configuration with no secrets or internal endpoints; rebuild the archive without development configuration entries. NREA does not rewrite archives.

### P0 — remove — Rebuild the archive without development configuration (`ACT-bd511da82869`)

- Targets: `Content/Paks/Game-Windows.pak!Config/local.env`
- Rules: `NREA-PAK-006`
- Reversible: yes; automated by NREA: no
- Rationale: Ship only production configuration with no secrets or internal endpoints; rebuild the archive without development configuration entries. NREA does not rewrite archives.

### P0 — remove — Rebuild the archive without shipped source files (`ACT-4b94ccedf667`)

- Targets: `Content/Paks/Game-Windows.pak!Source/Game/Pricing.cpp`
- Rules: `NREA-PAK-003`
- Reversible: yes; automated by NREA: no
- Rationale: Keep source in the private repository and rebuild the archive without source entries; NREA does not rewrite archives.

### P0 — remove — Rebuild the archive without shipped source files (`ACT-0ecdf4b4db10`)

- Targets: `Source/Game/Inventory.cpp`
- Rules: `NREA-PAK-003`
- Reversible: yes; automated by NREA: no
- Rationale: Keep source in the private repository and rebuild the archive without source entries; NREA does not rewrite archives.

### P0 — strip-debug — Rebuild the archive without debug symbols or mappings (`ACT-e02d4d8aafc2`)

- Targets: `Binaries/Win64/Game.pdb`
- Rules: `NREA-PAK-001`
- Reversible: yes; automated by NREA: no
- Rationale: Rebuild the archive without debug symbol files, mapping files, or debug attributes; NREA does not rewrite archives. Keep mapping files private for symbolication.

### P0 — strip-debug — Rebuild the archive without debug symbols or mappings (`ACT-ae721d38bc82`)

- Targets: `Content/Paks/Game-Windows.pak!Binaries/Win64/Game.pdb`
- Rules: `NREA-PAK-001`
- Reversible: yes; automated by NREA: no
- Rationale: Rebuild the archive without debug symbol files, mapping files, or debug attributes; NREA does not rewrite archives. Keep mapping files private for symbolication.

### P1 — remove — Rebuild the archive without development configuration (`ACT-e9b4c95d761f`)

- Targets: `Config/DefaultEditor.ini`
- Rules: `NREA-PAK-006`
- Reversible: yes; automated by NREA: no
- Rationale: Ship only production configuration with no secrets or internal endpoints; rebuild the archive without development configuration entries. NREA does not rewrite archives.

### P1 — remove — Rebuild the archive without development configuration (`ACT-7f47c35dcd04`)

- Targets: `Content/Paks/Game-Windows.pak!Config/DefaultEditor.ini`
- Rules: `NREA-PAK-006`
- Reversible: yes; automated by NREA: no
- Rationale: Ship only production configuration with no secrets or internal endpoints; rebuild the archive without development configuration entries. NREA does not rewrite archives.

### P1 — remove — Rebuild the archive without development configuration (`ACT-d20266b48a48`)

- Targets: `Game.uproject`
- Rules: `NREA-PAK-006`
- Reversible: yes; automated by NREA: no
- Rationale: Ship only production configuration with no secrets or internal endpoints; rebuild the archive without development configuration entries. NREA does not rewrite archives.

### P1 — remove — Rebuild the archive without internal documentation (`ACT-2555a43eacf6`)

- Targets: `Content/Paks/Game-Windows.pak!docs/dev-notes.md`
- Rules: `NREA-PAK-007`
- Reversible: yes; automated by NREA: no
- Rationale: Internal design/developer notes reveal business rules to human and AI analysts; rebuild the archive without documentation entries. NREA does not rewrite archives.

### P1 — remove — Rebuild the archive without internal documentation (`ACT-d8915d2f5b94`)

- Targets: `docs/dev-notes.md`
- Rules: `NREA-PAK-007`
- Reversible: yes; automated by NREA: no
- Rationale: Internal design/developer notes reveal business rules to human and AI analysts; rebuild the archive without documentation entries. NREA does not rewrite archives.

### P1 — build-config — Review IoStore encryption/signing and keep authoritative assets server-side (`ACT-ecda9f1710af`)

- Targets: `Content/Paks/Game-Windows.utoc`
- Rules: `NREA-IOSTORE-001`
- Reversible: yes; automated by NREA: no
- Rationale: The .utoc container is unencrypted (Encrypted flag not set); paired .ucas chunk data can be read without a decryption key. Review pak/IoStore container encryption and signing for the release, ship only client-safe content, serve authoritative assets and logic from a server you control, and do not treat a key shipped to clients as secrecy. NREA audits IoStore metadata read-only and does not encrypt, decrypt, or rewrite containers.
- Snippet:

```text
# Review Unreal packaging:
# - Enable IoStore container encryption/signing where appropriate for the release.
# - Ship only client-safe assets; keep authoritative logic and secrets server-side.
# - A key shipped to clients is not secrecy.
```

### P1 — verify — Verify staged release manifest and signatures (`ACT-2415f36dff4a`)

- Targets: `nrea-manifest.json`
- Rules: (none)
- Reversible: yes; automated by NREA: yes
- Rationale: Verify file hashes, missing/unexpected files, and signature trust on the staged output after protection. Supply a trusted --public-key to establish signature trust; validity alone is not trust.
- Command: `nrea verify <staged-dir>`

### P1 — manual-review — Scan Unreal pak/IoStore containers with the Unreal adapter and rebuild without exposed artifacts (`ACT-887ef1b60ad0`)

- Targets: `Binaries/Win64/Game.pdb`, `Config/DefaultEditor.ini`, `Config/local.env`, `Content/Paks/Game-Windows.pak!Binaries/Win64/Game.pdb`, `Content/Paks/Game-Windows.pak!Config/DefaultEditor.ini`, `Content/Paks/Game-Windows.pak!Config/local.env`, `Content/Paks/Game-Windows.pak!Source/Game/Pricing.cpp`, `Content/Paks/Game-Windows.pak!docs/dev-notes.md`, `Content/Paks/Game-Windows.utoc`, `Game.uproject`, `Intermediate/Build/Win64/Game.pch`, `Saved/Logs/Game.log`, `Source/Game/Inventory.cpp`, `docs/dev-notes.md`
- Rules: `NREA-IOSTORE-001`, `NREA-PAK-001`, `NREA-PAK-003`, `NREA-PAK-004`, `NREA-PAK-005`, `NREA-PAK-006`, `NREA-PAK-007`, `NREA-PAK-010`
- Reversible: yes; automated by NREA: no
- Rationale: The Unreal adapter (experimental) inspects directory exposures, pak layouts, and IoStore .utoc/.ucas metadata read-only (NREA-PAK-* and NREA-IOSTORE-001..003); NREA does not decrypt, extract, or rewrite pak/IoStore containers. Use Shipping packaging, exclude debug symbols, sources, staging directories, and editor configs, review container encryption/signing where appropriate, and keep authoritative assets and logic server-side.
- Command: `node integrations/unreal/scan-unreal.mjs <release-dir> --json <unreal-scan.json>`

### P2 — benchmark — Measure functional compatibility and timing on the staged release (`ACT-0643f0760cac`)

- Targets: `<staged-dir>`
- Rules: (none)
- Reversible: yes; automated by NREA: yes
- Rationale: Run a functional smoke test (for example a --self-test entry point) and measure size and timing on the staged output before shipping. Hardening and obfuscation can break runtime behavior.
- Command: `nrea benchmark <staged-dir> --command "<self-test-command>" --json <benchmark.json>`

### P3 — manual-review — Remove synthetic fixture markers before production release (`ACT-1199192f4f17`)

- Targets: `Config/local.env`
- Rules: `NREA-PAK-010`
- Reversible: yes; automated by NREA: no
- Rationale: This marker identifies a synthetic fixture or test placeholder; exclude it from real production artifacts.

### P3 — manual-review — Remove synthetic fixture markers before production release (`ACT-d36b60520bad`)

- Targets: `Content/Paks/Game-Windows.pak!Config/local.env`
- Rules: `NREA-PAK-010`
- Reversible: yes; automated by NREA: no
- Rationale: This marker identifies a synthetic fixture or test placeholder; exclude it from real production artifacts.

### P3 — manual-review — Remove synthetic fixture markers before production release (`ACT-0fd94066551e`)

- Targets: `Content/Paks/Game-Windows.pak!docs/dev-notes.md`
- Rules: `NREA-PAK-010`
- Reversible: yes; automated by NREA: no
- Rationale: This marker identifies a synthetic fixture or test placeholder; exclude it from real production artifacts.

### P3 — manual-review — Remove synthetic fixture markers before production release (`ACT-e04b84447bdb`)

- Targets: `Saved/Logs/Game.log`
- Rules: `NREA-PAK-010`
- Reversible: yes; automated by NREA: no
- Rationale: This marker identifies a synthetic fixture or test placeholder; exclude it from real production artifacts.

### P3 — manual-review — Remove synthetic fixture markers before production release (`ACT-20671beb1f3d`)

- Targets: `docs/dev-notes.md`
- Rules: `NREA-PAK-010`
- Reversible: yes; automated by NREA: no
- Rationale: This marker identifies a synthetic fixture or test placeholder; exclude it from real production artifacts.

## Capabilities

- **Built-in exposure scanner (nrea scan)** (`supported`): Produced the input findings. The planner only reads the scan report.
- **Staged protection (nrea protect)** (`supported`): Copies runtime files to a new output, removes/archives exposure files, writes a deterministic SHA-256 manifest, and never modifies the source artifact.
- **JavaScript hardening (nrea harden js-terser / js-obfuscator)** (`supported`): Transforms JS runtime bundles in a staged copy using external Terser or javascript-obfuscator; requires the tool on PATH or --tool-dir. Raises reconstruction effort only.
- **.NET hardening (nrea harden dotnet-obfuscar)** (`supported`): Transforms managed assemblies in a staged copy using external Obfuscar; requires Obfuscar on PATH or --tool-dir. Incompatible with single-file publish.
- **Deterministic manifest, Ed25519 signing, and verification** (`supported`): nrea protect writes and optionally signs nrea-manifest.json; nrea verify checks file hashes and signature validity, with trust only when a trusted public key is supplied.
- **Functional compatibility and benchmark (nrea benchmark)** (`supported`): Runs a caller-provided smoke-test command and measures size, timing, and peak memory on the staged output.
- **Asset encryption at rest and key rotation (nrea assets)** (`supported`): nrea assets keygen/encrypt/decrypt/rotate use AES-256-GCM chunked streaming, keyring decryption (--keyring, up to 64 keys), and copy-then-swap re-encryption without a plaintext temporary file; nrea assets manifest/verify cover asset integrity and optional Ed25519 signatures. At-rest protection only: decrypted client assets remain extractable at runtime, and rotation does not revoke the old key.
- **Server-side isolation guidance** (`supported`): Reference demo and docs in fixtures/server-isolation-demo/ and docs/server-isolation.md; moving logic or secrets to a server is a product/architecture change not automated by NREA.
- **Unreal Engine pak/IoStore release auditing** (`experimental`): Pak and IoStore metadata adapter integrations/unreal/scan-unreal.mjs (NREA-PAK-* and NREA-IOSTORE-001..003); synthetic fixtures only, read-only, no decryption, content extraction, or pak/IoStore rewriting.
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
- Unreal pak/IoStore auditing is experimental and read-only; no pak/IoStore decryption, content extraction, or rewriting. Encrypted IoStore contents are not inspected, and a key shipped to clients is not secrecy.

## Next commands

1. `node integrations/unreal/scan-unreal.mjs <release-dir> --json <unreal-scan.json>`
2. `nrea verify <staged-dir>`
3. `nrea benchmark <staged-dir> --command "<self-test-command>" --json <benchmark.json>`
