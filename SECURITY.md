# Security policy

NREA is a defensive software-protection toolkit for legitimate software owned by the developer or
explicitly authorized for testing.

## Supported versions

| Version | Supported |
|---|---|
| 0.1.x (pre-release) | Yes, best effort during the buildathon |

## Reporting a vulnerability

Please do **not** open a public issue for a security defect that could harm users. Use GitHub's
private vulnerability reporting for the repository, or contact the maintainers through a private
channel listed on the repository profile. Include: affected version/commit, reproduction steps,
impact, and any suggested fix. Do not include real credentials or third-party data.

## Scope and boundaries

In scope:
- Path traversal, symlink/junction escape, staging-boundary escape, or writes outside the output directory.
- Manifest/signature verification bypasses, hash/signature confusion, tampered manifest acceptance.
- Secret leakage in reports, logs, or evidence files.
- HTML/SARIF/JSON output injection (XSS in generated dashboards).
- Unbounded traversal/resource exhaustion in the scanner or benchmark runner.
- False "clean" reporting when scans are incomplete or required tools are missing.

Out of scope (and intentionally not implemented):
- Malware concealment, antivirus/EDR evasion, anti-debug or anti-VM behavior, analyzer disruption,
  hidden prompt injection, credential theft, DRM/access-control bypass, exploit or cheat development,
  kernel components/rootkits.
- "Bypassing NREA's own client-side verification" as a standalone bug without a concrete impact on
  users of the tool: local verification is documented as tamper evidence, not an unbypassable boundary.

## Known limitations

- NREA cannot prevent a determined analyst from understanding software that runs on their machine.
- Local manifest verification can be bypassed by an attacker who controls the client; use signed
  manifests with a trusted public key and server-side authoritative checks where trust matters.
- Built-in secret scanning is pattern-based.
- Reports are generated locally; no telemetry or cloud upload occurs.
