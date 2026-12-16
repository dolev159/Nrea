# Changelog

All notable changes to NREA are documented here. The format follows Keep a Changelog; versions use
SemVer once 1.0 ships.

## [0.1.0-rc.1] — 2026-12-16

### Added
- Rust workspace: `nrea-core`, `nrea-scan`, `nrea-integrity`, `nrea-protect`, `nrea-report`,
  `nrea-benchmark`, `nrea-cli`.
- CLI: `init`, `keygen`, `doctor`, `scan`, `protect` (dry-run/staging), `verify`, `compare`,
  `benchmark`, `sbom`, `report`, and `ai scan|benchmark|compare|report`.
- Exposure scanner: source files, debug symbols, source maps (with `sourcesContent` detection),
  dev configs, internal docs, sensitive metadata, built-in secret patterns, asset inventory and
  classification, architecture advisory.
- Protection pipeline: profiles (audit/standard/hardened/custom), policy JSON schema, bounded
  symlink/junction-safe traversal, staging boundary checks, private archive for symbols/maps/sensitive
  assets, deterministic action log, deterministic SHA-256 manifest, Ed25519 signing.
- Verification: manifest + file integrity (missing/modified/unexpected), signature verification with
  trusted public key, clear tamper reports and exit codes.
- Reporting: canonical JSON schema, SARIF 2.1.0, self-contained escaped HTML dashboard.
- AI Shield: deterministic baseline-vs-protected information-exposure benchmark on first-party
  fixtures, task suites, optional LLM harness (`scripts/run-ai-benchmark.py`, not run by default),
  human task pack.
- Fixtures: synthetic generic release, JavaScript demo (source map exposure), .NET 10 console demo
  with real publish output and `--self-test`.
- Integrations: .NET MSBuild targets, Unity UPM Editor package (experimental), JavaScript wrapper,
  GitHub composite action + example workflow.
- Benchmark runner + raw evidence under `benchmarks/raw/` and dashboards under `benchmarks/results/`.
- CI workflow for formatting, linting, tests, schema validation, and secret scanning.
- Docs: threat model, competitive analysis, architecture, support matrix, benchmark methodology and
  results, build log, Nexus log, AI disclosure, launch drafts, demo video script, release gates.

### Known limitations
- Unity package is experimental and not verified in a real Unity Editor.
- LLM and human reconstruction benchmarks are NOT MEASURED (harness ready, no paid model spend or human sessions).
- Peak memory is NOT MEASURED.
- No binary rewriting/virtualization/packing; defensive boundaries exclude anti-debug/anti-VM.
- Clean-machine installation on a separate OS/VM is not yet verified (gate G23 pending).
- External supply-chain tools are optional adapters; not installed here => UNKNOWN/SKIPPED.
