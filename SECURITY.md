# Security policy

NREA is a defensive release-integrity toolkit for software the operator owns or is explicitly authorized to test.

## Supported versions

| Version | Supported |
|---|---|
| 1.3.x | Yes |
| 1.2.x | Best effort |
| 1.1.x | Best effort |
| 0.x | No |

## Reporting a vulnerability

Do not open a public issue for a defect that could harm users. Use GitHub private vulnerability reporting:

https://github.com/dolev159/Nrea/security/advisories/new

Include the version or commit, reproduction steps, impact, and a suggested fix if you have one. Do not include real credentials or third-party data.

## In scope

- Path traversal, symlink or junction escape, or writes outside the output directory.
- Manifest or signature verification bypass, hash confusion, or acceptance of a tampered manifest.
- Secret leakage in reports, logs, or committed examples.
- HTML, SARIF, or JSON injection in generated reports.
- Unbounded reads or resource exhaustion in the scanner.
- A scan reported as clean when inputs were skipped or only partially inspected.

## Out of scope

- Malware concealment, EDR evasion, analyzer disruption, hidden prompt injection, credential theft, DRM or access-control bypass, exploit or cheat development, and kernel components.
- "Bypassing client-side verification" by itself. Local verification is tamper evidence. An attacker who controls the device can ignore the check. Report it when the tool accepts a modified artifact while claiming the signature and hashes match.
- Recovering logic from a virtualized module by studying the interpreter. That residual risk is documented.

## Native sealing and the VM

`nrea protect --vm` strips debug and symbol metadata where safe and signs `nrea-native-integrity.json`. That is not native-code virtualization. `nrea-vm` fails closed on a bad module signature, a bad ciphertext tag, or a bad self-checksum. `--strict-runtime` also fails closed when a debugger is attached. Those checks are not anti-cheat and not anti-VM.

## Known limitations

See [docs/LIMITATIONS.md](docs/LIMITATIONS.md). Reports are generated locally. NREA does not upload telemetry.
