# NREA architecture

NREA is a local-first Rust workspace. One CLI (`nrea`) scans a release directory, stages a cleaner copy, virtualizes a documented logic subset, signs integrity metadata, and verifies the result offline.

This page is the current 1.2.0 map. The longer historical note is [architecture.md](architecture.md).

## Crates

```text
                         nrea-cli
     scan / protect / vm / verify / plan / harden / assets / ai
                              |
        +---------------------+----------------------+
        |                     |                      |
   nrea-scan            nrea-protect             nrea-vm
   exposure +           staged copy              .nrea / marked JS /
   format metadata      never mutates source     supported WASM
        |                     |                      |
        |                     |               AES-256-GCM + Ed25519
        |                     |               native strip + seal
        +----------+----------+----------------------+
                   |
            nrea-integrity
            SHA-256 manifest, Ed25519 sign/verify,
            local in-toto/SLSA-style provenance
                   |
               nrea-core
        policy, bounded walk, safe joins, hashing
                   |
              nrea-report
        canonical JSON, SARIF 2.1.0, HTML
```

Supporting crates: `nrea-plan` (advisory plans), `nrea-harden` (optional Terser / javascript-obfuscator / Obfuscar wrappers), `nrea-assets` (signed asset manifests and AES-256-GCM at rest), `nrea-benchmark` (functional timing and the deterministic exposure oracle).

## What each command does

| Command | Effect |
|---|---|
| `nrea scan` | Read-only walk. Reports sources, maps, symbols, dev configs, notes, secret-like patterns, asset classes, and format metadata (PCK, pak, JAR, WASM, PE/ELF/Mach-O). |
| `nrea protect` | Copies runtime files to a new directory, archives or removes prohibited files, writes `nrea-manifest.json`. Optional `--sign-key`. |
| `nrea protect --vm` | Also compiles virtualizable logic to `.nreavm` and seals native binaries. |
| `nrea vm run` | Executes a signed module. Fails closed on a bad signature, bad ciphertext, or a bad self-checksum. |
| `nrea verify` | Rehashes the tree, checks the Ed25519 signature when asked, and checks the native integrity manifest when present. |
| `nrea ai scan` | Deterministic exposure oracle. It does not call an LLM. |

## Virtualization boundary

`protect --vm` virtualizes:

- `.nrea` modules
- JavaScript whose first meaningful marker is `// nrea-vm`
- WASM modules in the documented i32/i64 subset

For ELF, PE, and Mach-O artifacts in the staged copy, NREA strips debug and non-dynamic symbol metadata where the rewrite does not relocate loadable segments, then writes `nrea-native-integrity.json`. That is binary stripping plus a signed integrity manifest. It is not x86_64 or ARM64 lifting.

## Trust boundaries

1. The source release directory is read-only input. `protect` refuses to write inside it.
2. The staged directory is untrusted until `verify` succeeds against a public key obtained out of band.
3. The client device is untrusted. A valid signature proves file integrity at rest, not that the running process is unmodified.
4. Signing keys stay off the release. The private key JSON is a local secret.
5. External tools (gitleaks, syft, osv-scanner, trivy, cosign) are optional. A missing tool is `UNKNOWN` or `SKIPPED`, never clean.

## Filesystem rules

- Walks are sorted, bounded, and do not follow symlinks or Windows reparse points.
- Relative paths are checked component by component.
- Dry-run writes no release files.
- Reports store the release basename, not absolute paths.

## Reports

`nrea scan --json`, `--sarif`, and `--html` write the same finding set. JSON schema version is `1.0`. SARIF is 2.1.0. HTML escapes dynamic text.

Exit codes: `0` success, `1` policy or verification gate, `2` usage or IO error, `3` incomplete scan when strict completeness is on.
