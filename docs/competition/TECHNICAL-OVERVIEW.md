# Technical overview

NREA is a Rust workspace with one CLI, `nrea`. Current workspace version: `1.3.1`.

## Pipeline

1. `scan` walks a release directory with policy limits and fail-closed completeness.
2. `plan` writes an advisory remediation plan. It does not modify files.
3. `protect` copies runtime files into a new directory, removes or archives prohibited files, optionally virtualizes `.nrea`, `// nrea-vm` JavaScript, and a documented WASM subset, strips native debug metadata where safe, and can write an Ed25519-signed manifest.
4. `verify` checks hashes, unexpected files, signatures, and native seals.
5. Reports: JSON, SARIF 2.1.0, and a self-contained HTML dashboard.

Native handling is stripping plus a signed seal. It is not native lifting.

## Trust boundary

The CLI is local-first. Reports stay on disk. SHA-256 checks integrity. Authenticity requires a trusted public key supplied out of band. A user-controlled client is not a confidentiality boundary.

## Evidence Wave 2 reproduced

- Five consecutive `cargo test --workspace` runs: 58 suites, 473 passed, 0 failed.
- Atlas Board: findings 7 → 0, smoke PASS, tamper FAIL.
- Tideclock: findings 7 → 2, smoke PASS, tamper FAIL.
- Cask Meter: findings 9 → 3, smoke PASS, tamper FAIL; post-protect scan incomplete because of an empty `.gnu_debuglink` name.
- Scanner corpus F1 0.976832 matched the committed summary.
- Scientific eval, three seeds: plaintext 100/100, sealed static 0/100, runtime 100/100. External LLMs **NOT_MEASURED**.

Details: [V2-EVIDENCE-INDEX.md](../V2-EVIDENCE-INDEX.md), [ARCHITECTURE.md](../ARCHITECTURE.md), [THREAT-MODEL.md](../THREAT-MODEL.md).
