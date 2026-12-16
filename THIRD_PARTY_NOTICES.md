# Third-Party Notices

NREA itself is licensed under the **MIT License** (the root `LICENSE` file will carry the full
text). This file lists planned and
used third-party components and their licenses.

Verification date: **2026-12-16** (UTC). Crate versions and licenses were checked against the
crates.io API on that date. NREA is in early development; the Rust workspace crates
(`nrea-core`, `nrea-scan`, `nrea-integrity`, `nrea-protect`, `nrea-report`, `nrea-benchmark`,
`nrea-cli`) are planned/under construction, so the dependency list below reflects planned direct
dependencies and should be re-verified against `Cargo.lock` once the workspace is built.

## Planned Rust crate dependencies

| Crate | Latest stable (crates.io, 2026-12-16) | License (SPDX) | Planned use |
|---|---|---|---|
| `serde` | 1.0.230 | MIT OR Apache-2.0 | Serialization/deserialization of manifests, reports, and config |
| `serde_json` | 1.0.157 | MIT OR Apache-2.0 | JSON report/manifest encoding |
| `sha2` | 0.11.3 | MIT OR Apache-2.0 | SHA-256 hashing for deterministic manifests |
| `hex` | 0.4.3 | MIT OR Apache-2.0 | Hex encoding/decoding of hashes and signatures |
| `ed25519-dalek` | 3.0.0 | **BSD-3-Clause** | Ed25519 manifest signing and verification |
| `clap` | 4.6.10 | MIT OR Apache-2.0 | CLI argument parsing (`nrea-cli`) |

Notes:
- `ed25519-dalek` is **BSD-3-Clause**, not MIT/Apache-2.0. Its transitive dependencies
  (for example `curve25519-dalek`, `signature`, `zeroize`) carry their own licenses; re-verify
  the full tree with `cargo deny`/`cargo metadata` once `Cargo.lock` exists.
- Exact pinned versions in NREA may differ from the latest stable versions listed above; the
  authoritative list is the workspace `Cargo.lock` once committed. Anything not present there
  is not a dependency of NREA.

## Optional external tools (NOT vendored)

NREA may invoke the following tools **only if they are already installed** on the machine and
found on `PATH`. NREA does not bundle, vendor, link, or redistribute them, and does not require
them to build or run. Their own licenses govern their use:

| Tool | Upstream project | License (verified 2026-12-16) | Role when present |
|---|---|---|---|
| Gitleaks | https://github.com/gitleaks/gitleaks | MIT | Optional secret scanning complement |
| Syft | https://github.com/anchore/syft | Apache-2.0 | Optional SBOM generation |
| OSV-Scanner | https://github.com/google/osv-scanner | Apache-2.0 | Optional dependency vulnerability scanning |
| Trivy | https://github.com/aquasecurity/trivy | Apache-2.0 | Optional vulnerability/misconfiguration scanning |
| Cosign | https://github.com/sigstore/cosign | Apache-2.0 | Optional external signing/verification ecosystem |

If these tools are absent, NREA's built-in scanning and verification features continue to work;
external-tool integrations are skipped (or reported as unavailable) rather than downloaded
automatically.

## Other ecosystem components

- **.NET MSBuild integration:** ships as NREA's own MSBuild targets/props files; it does not
  redistribute third-party assemblies unless listed here in the future.
- **Unity UPM editor package (experimental):** ships as NREA's own package source; it does not
  redistribute third-party Unity packages.
- **JS/TS auditing:** implemented in NREA's own crates; no third-party JavaScript obfuscator or
  analyzer is bundled.

## Not included

NREA does not include, link, or redistribute code from BLA, Obfuz, BitMono, ProGuard, R8,
JavaScript Obfuscator, or any commercial protector listed in `docs/competitive-analysis.md`.
Those projects are discussed for comparison only.

## Reporting / updates

When a dependency is added, removed, or upgraded, update this file (or generate it from
`Cargo.lock` license metadata) and keep the verification date current. Do not list crates or
tools that NREA does not use; mark uncertain entries as planned/verify until confirmed.
