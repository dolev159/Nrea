# Threat model

This is the 1.3.1 threat model for NREA as a defensive release-integrity tool. The historical write-up is [threat-model.md](threat-model.md). IDs below match that document.

## Assets

| ID | Asset |
|---|---|
| A1 | Proprietary logic the developer intended to keep off the public artifact |
| A2 | Accidental non-runtime files: sources, maps, PDBs, dSYMs, dev configs, notes |
| A3 | Credentials embedded in a release |
| A4 | Proprietary assets (levels, data tables, art) |
| A5 | Release bytes (binaries, assets, configs) |
| A6 | Publisher identity: Ed25519 public key and signed manifests |
| A7 | Build pipeline and dependency set |
| A8 | Server-side entitlement and economy decisions |
| A10 | Analyst and CI tooling that consumes NREA reports |

## Adversaries

| ID | Adversary | Capability |
|---|---|---|
| T2 / T3 | Human or LLM analyst | Reads everything shipped to the client, including memory of a running process |
| T4 | Accidental publisher | Ships sources, maps, symbols, or notes in a release directory or pack |
| T5 / T6 | Tamperer | Changes a file, swaps an asset, or republishes extra files |
| T7 | Secret recovery | Extracts keys that were embedded in client text |
| T10 | Client patcher | Hooks the process after files have been verified |

NREA does not model kernel attackers, malware operators, or people attacking software they are not authorized to protect.

## Controls

| Threat | Control | Residual risk |
|---|---|---|
| T4 accidental exposure | `nrea scan` plus `protect` staging | Archives NREA does not rewrite (PCK, pak, ASAR, APK) keep their contents |
| T2 / T3 reconstruction | Removing maps/symbols; virtualizing the documented logic subset | The interpreter and any logic left in native code remain analyzable |
| T5 tampering | SHA-256 manifest and Ed25519 signature | A stolen signing key forges manifests. Verification must use an out-of-band public key |
| T7 secrets | Pattern rules `NREA-SEC-*` | Pattern scanners miss novel encodings. Rotate anything that shipped |
| T10 client patch | Native integrity manifest detects changed files at rest | It does not detect hooks in a running process |

`nrea-vm` fails closed when the module signature, ciphertext, or self-checksum is wrong. With `--strict-runtime` it also fails closed if a debugger is attached (Linux `TracerPid`, macOS `proc_pidinfo`, Windows `IsDebuggerPresent`). Those checks raise the cost of casual inspection. They are not anti-cheat, not anti-VM, and not a claim that analysis is impossible.

## Explicit non-goals

NREA does not implement malware concealment, EDR evasion, analyzer disruption, hidden prompt injection, credential theft, DRM bypass, exploit or cheat tooling, or kernel components.

Client-side protection cannot keep a secret from the person who runs the client. License authority, pricing, and multiplayer economy belong on a server the developer controls.

## What a signature proves

A trusted `nrea verify` result means the files match the signed manifest and, when present, the native integrity seal. It does not prove:

- the build machine was honest
- the player is honest
- the process has not been hooked
- the logic cannot be understood

## Independent review

This document is project documentation. It is not a third-party certification. Reviewers should reproduce the commands in [COMPETITION-DEMO.md](COMPETITION-DEMO.md) and read [LIMITATIONS.md](LIMITATIONS.md).
