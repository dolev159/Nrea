# NREA protection plan

- Plan ID: `86d60c34a63b288575c7f1ceaddd9911812d9927d9bac19a1beb64c8d2a6c66e`
- Source artifact: `baseline` (scan report profile `standard`, schema `1.0`)
- Planning policy: `standard` — Balanced: staged removal/archival with nrea protect, hardening guidance, server-side isolation, manifest verification, and functional benchmark.
- Platform: `native` (detected `native`, source `auto`; signals: `rule:NREA-NATIVE-001`, `rule:NREA-NATIVE-002`, `rule:NREA-NATIVE-004`, `path:ext:native-binary`)
- Risk level: **high**
- Planner: `nrea-plan 0.5.0` (advisory only; nothing is executed or modified)

## Summary

Findings: 6 (critical 0, high 2, medium 3, low 1, info 0)
Actions: 9 (P0 2, P1 5, P2 2, P3 0; automated by NREA: 3)

### Findings by rule

| Rule | Count |
| --- | ---: |
| `NREA-INT-001` | 1 |
| `NREA-NATIVE-001` | 1 |
| `NREA-NATIVE-002` | 2 |
| `NREA-NATIVE-004` | 2 |

### Actions by category

| Category | Count |
| --- | ---: |
| `strip-debug` | 5 |
| `build-config` | 1 |
| `verify` | 2 |
| `benchmark` | 1 |

## Actions

### P0 — strip-debug — Rebuild native binaries without debug sections and symbol tables (`ACT-10ee1a707177`)

- Targets: `linux/native-audit-debuglink.elf`
- Rules: `NREA-NATIVE-002`
- Reversible: yes; automated by NREA: no
- Rationale: NREA only audits PE/ELF debug metadata read-only and never rewrites native binaries. Rebuild with stripped symbols (for example the verified GCC flags in docs/native-hardening.md), remove loose .pdb/.debug files, and keep secrets and authoritative logic server-side.
- Snippet:

```text
gcc -O2 -s -fvisibility=hidden -fstack-protector-strong -D_FORTIFY_SOURCE=2 -flto -Wl,-z,relro,-z,now -Wl,--as-needed -o <binary> <source>
```

### P0 — strip-debug — Rebuild native binaries without debug sections and symbol tables (`ACT-c4208e40f2e7`)

- Targets: `win/native-audit-debug.exe`
- Rules: `NREA-NATIVE-002`
- Reversible: yes; automated by NREA: no
- Rationale: NREA only audits PE/ELF debug metadata read-only and never rewrites native binaries. Rebuild with stripped symbols (for example the verified GCC flags in docs/native-hardening.md), remove loose .pdb/.debug files, and keep secrets and authoritative logic server-side.
- Snippet:

```text
gcc -O2 -s -fvisibility=hidden -fstack-protector-strong -D_FORTIFY_SOURCE=2 -flto -Wl,-z,relro,-z,now -Wl,--as-needed -o <binary> <source>
```

### P1 — strip-debug — Rebuild native binaries without debug sections and symbol tables (`ACT-eca88fa13996`)

- Targets: `linux/native-audit-debug.elf`
- Rules: `NREA-NATIVE-001`
- Reversible: yes; automated by NREA: no
- Rationale: NREA only audits PE/ELF debug metadata read-only and never rewrites native binaries. Rebuild with stripped symbols (for example the verified GCC flags in docs/native-hardening.md), remove loose .pdb/.debug files, and keep secrets and authoritative logic server-side.
- Snippet:

```text
gcc -O2 -s -fvisibility=hidden -fstack-protector-strong -D_FORTIFY_SOURCE=2 -flto -Wl,-z,relro,-z,now -Wl,--as-needed -o <binary> <source>
```

### P1 — strip-debug — Rebuild native binaries without debug sections and symbol tables (`ACT-26afb1b86c6e`)

- Targets: `linux/native-audit-debug.elf`
- Rules: `NREA-NATIVE-004`
- Reversible: yes; automated by NREA: no
- Rationale: NREA only audits PE/ELF debug metadata read-only and never rewrites native binaries. Rebuild with stripped symbols (for example the verified GCC flags in docs/native-hardening.md), remove loose .pdb/.debug files, and keep secrets and authoritative logic server-side.
- Snippet:

```text
gcc -O2 -s -fvisibility=hidden -fstack-protector-strong -D_FORTIFY_SOURCE=2 -flto -Wl,-z,relro,-z,now -Wl,--as-needed -o <binary> <source>
```

### P1 — strip-debug — Rebuild native binaries without debug sections and symbol tables (`ACT-fcc6adff0b13`)

- Targets: `linux/native-audit-symbols.elf`
- Rules: `NREA-NATIVE-004`
- Reversible: yes; automated by NREA: no
- Rationale: NREA only audits PE/ELF debug metadata read-only and never rewrites native binaries. Rebuild with stripped symbols (for example the verified GCC flags in docs/native-hardening.md), remove loose .pdb/.debug files, and keep secrets and authoritative logic server-side.
- Snippet:

```text
gcc -O2 -s -fvisibility=hidden -fstack-protector-strong -D_FORTIFY_SOURCE=2 -flto -Wl,-z,relro,-z,now -Wl,--as-needed -o <binary> <source>
```

### P1 — build-config — Rebuild native binaries stripped and without debug metadata (`ACT-e584bc10b06d`)

- Targets: `.`, `linux/native-audit-debug.elf`, `linux/native-audit-debuglink.elf`, `linux/native-audit-symbols.elf`, `win/native-audit-debug.exe`
- Rules: `NREA-INT-001`, `NREA-NATIVE-001`, `NREA-NATIVE-002`, `NREA-NATIVE-004`
- Reversible: yes; automated by NREA: no
- Rationale: NREA audits PE/ELF/Mach-O metadata read-only (debug sections, symbols, PE export-directory names and ELF .dynsym defined exports) and never rewrites native binaries. Rebuild with stripped symbols (for example the verified GCC flags in docs/native-hardening.md), export only reviewed public API (PE .def/__declspec(dllexport); ELF -fvisibility=hidden), remove loose .pdb/.debug files, and keep secrets and authoritative logic server-side. Exported-symbol findings are Low advisories, not secrets; Mach-O exports trie parsing is not supported.
- Snippet:

```text
gcc -O2 -s -fvisibility=hidden -fstack-protector-strong -D_FORTIFY_SOURCE=2 -flto -Wl,-z,relro,-z,now -Wl,--as-needed -o <binary> <source>
# Windows/MSVC: rebuild Release without debug symbols, export only reviewed public API, and do not ship .pdb files.
```

### P1 — verify — Verify staged release manifest and signatures (`ACT-2415f36dff4a`)

- Targets: `nrea-manifest.json`
- Rules: (none)
- Reversible: yes; automated by NREA: yes
- Rationale: Verify file hashes, missing/unexpected files, and signature trust on the staged output after protection. Supply a trusted --public-key to establish signature trust; validity alone is not trust.
- Command: `nrea verify <staged-dir>`

### P2 — verify — Generate and sign an integrity manifest (`ACT-2b4b4eb133b2`)

- Targets: `nrea-manifest.json`
- Rules: `NREA-INT-001`
- Reversible: yes; automated by NREA: yes
- Rationale: No nrea-manifest.json was found at the release root. Stage the release with nrea protect to write a deterministic SHA-256 manifest; hardened policy signs it with Ed25519 and requires a trusted public key for verification.
- Command: `nrea protect <release-dir> --output <staged-dir> --dry-run --profile standard`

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
- **Native PE/ELF/Mach-O metadata auditing** (`experimental`): Built-in bounded PE/ELF/Mach-O metadata auditing, including PE export-directory names (NREA-NATIVE-006) and ELF .dynsym defined exports (NREA-NATIVE-007) as Low advisories; no disassembly, Mach-O exports trie parsing, or binary rewriting.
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
- Native auditing covers PE/ELF/Mach-O metadata only; exported-symbol findings are Low advisories, not secrets, Mach-O exports trie parsing is unsupported, and binaries are never rewritten.

## Next commands

1. `nrea protect <release-dir> --output <staged-dir> --dry-run --profile standard`
2. `nrea protect <release-dir> --output <staged-dir> --profile standard`
3. `nrea verify <staged-dir>`
4. `nrea benchmark <staged-dir> --command "<self-test-command>" --json <benchmark.json>`
5. `nrea compare <release-dir> <staged-dir> --json <compare.json>`
