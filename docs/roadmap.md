# NREA public roadmap

Status labels match `docs/support-matrix.md`: Supported / Experimental / Planned / Unsupported.
Dates are targets, not promises; every item needs an acceptance test and honest evidence before it
is marked Supported.

## v0.1.x — hardening the verified core (current)

- [x] Exposure scanning, staged hardening, deterministic manifests, Ed25519 signatures, tamper reports.
- [x] Provenance attestation (`nrea attest`, `verify --provenance`) with in-toto/SLSA-style JSON.
- [x] Real Unity 6000.7.0f1 batchmode build integration + policy ignore globs.
- [x] Optional gitleaks adapter + syft/osv/trivy/cosign detection with honest UNKNOWN/SKIPPED.
- [x] AI Shield deterministic oracle + real Nexus Auto LLM benchmark with raw evidence and variance runs.
- [x] Linux (WSL2 Ubuntu 24.04) clean-PATH verification and Windows standalone check.
- [ ] Human software-understanding sessions (harness ready; NOT MEASURED until real sessions run).
- [ ] Peak-memory measurement in functional benchmarks (in progress).
- [ ] Second Unity version verification (6000.6.11f1).

## v0.2 — deeper platform coverage

- **Java / JAR auditing** (Planned): real Java fixture + compiled JAR debug-info inspection (source,
  line tables, SourceFile attributes) with optional `javap` adapter. No support claim from extension
  rules alone.
- **Electron auditing** (Planned): ASAR-aware inventory and source-map/dev-config checks with a real
  first-party Electron fixture.
- **macOS verification** (Planned): run the full test suite and clean-PATH pipeline on a macOS runner
  and attach evidence to `docs/support-matrix.md`.
- **Native binary exposure auditing** (Experimental → Planned): ELF/PE/Mach-O section and symbol-table
  inventory (debug sections, symbol names, embedded source paths) without rewriting binaries.
- **SBOM + vulnerability adapters** (Planned): parse Syft CycloneDX output into the report, run
  OSV-Scanner/Trivy when installed and map vulnerabilities into findings with tool/version evidence.
- **Sigstore/Cosign interoperability** (Planned): verify and emit bundles compatible with
  transparency-log ecosystems; keep local Ed25519 provenance as the zero-dependency default.

## v0.3 — developer experience and adoption

- Shell completions and man pages for `nrea`.
- GitHub Action marketplace-ready examples (scan, protect, verify, attest, upload dashboard).
- Policy presets for common stacks (Unity, .NET, Node/Electron, JVM) with documented tradeoffs.
- Richer dashboard: historical comparison between runs, SARIF ingestion, per-asset sensitivity editor.
- Optional application-side verification SDKs for more runtimes (Go, Python, Java) using the same
  manifest/signature format.

## Non-goals (architectural boundaries, never planned)

Malware concealment, antivirus/EDR evasion, anti-debug/anti-VM/sandbox detection, analyzer
interference or exhaustion, hidden prompt injection, deceptive embedded instructions, credential
theft, DRM/access-control bypass, exploit or cheat development, kernel components/rootkits, and any
claim of absolute client-side protection.
