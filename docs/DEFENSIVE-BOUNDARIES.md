# Defensive boundaries

NREA is a defensive developer product for software the operator owns or is authorized to test.

## In scope

- Release integrity: hashes, signed manifests, unexpected-file detection, fail-closed verify.
- Supply-chain checks: version consistency, pinned CI actions, checksum-verified installers, secret scanning.
- Accidental exposure detection: sources, maps, debug metadata, development configs, internal docs, secret-like assignments.
- Secure packaging: staged copies that do not modify the original tree.
- Verification: signed releases, provenance, SBOM inventory.

## Out of scope

- Malware concealment, EDR evasion, analyzer disruption, hidden prompt injection, DRM bypass, credential theft, exploit or cheat tooling, and kernel components.
- Absolute client-side secrecy or anti-cheat.

## What must stay on a trusted server

- Signing private keys and asset encryption keys.
- License issuance and entitlement decisions.
- Authoritative pricing, inventory, and game-economy rules.
- Secrets that would be catastrophic if copied from a client.

Client-side VM modules, obfuscation, stripping, and local verify checks raise analysis cost and provide tamper evidence. A determined analyst with the runtime can still study the interpreter. See [LIMITATIONS.md](LIMITATIONS.md), [server-isolation.md](server-isolation.md), and [threat-model-v2.md](threat-model-v2.md).
