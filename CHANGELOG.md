# Changelog

All notable changes to NREA are documented here. The format follows Keep a Changelog; versions use
SemVer once 1.0 ships.

## [0.1.0] — 2026-12-16

### Added
- Rust workspace: `nrea-core`, `nrea-scan`, `nrea-integrity`, `nrea-protect`, `nrea-report`,
  `nrea-benchmark`, `nrea-cli`.
- CLI: `init`, `keygen`, `doctor`, `scan`, `protect` (dry-run/staging), `verify`, `attest`, `compare`,
  `benchmark`, `sbom`, `report`, and `ai scan|benchmark|compare|report`.
- Exposure scanner: source files, debug symbols, JSON source maps (with `sourcesContent` detection;
  XML/non-JSON `.map` runtime files not false-flagged), dev configs, internal docs, sensitive metadata,
  built-in secret patterns, asset inventory and classification, architecture advisory.
- Optional external adapters: bounded gitleaks secret scan (redacted, relative paths, temp report
  deleted), syft CycloneDX check when installed, honest UNKNOWN/SKIPPED when missing.
- Protection pipeline: profiles (audit/standard/hardened/custom), policy JSON schema with
  `ignore_globs`, bounded symlink/junction-safe traversal, staging boundary checks, private archive
  for symbols/maps/sensitive assets, deterministic action log, deterministic SHA-256 manifest,
  Ed25519 signing.
- Verification: manifest + file integrity (missing/modified/unexpected), signature verification with
  trusted public key (malformed key fails closed), clear tamper reports and exit codes.
- Provenance: `nrea attest` emits signed in-toto Statement v1 / SLSA-style provenance;
  `nrea verify --provenance` checks statement, manifest digest binding, signature and trusted key.
- Reporting: canonical JSON schemas, SARIF 2.1.0, polished self-contained escaped HTML dashboard with
  severity chart, sticky navigation, and client-side finding filters.
- AI Shield: deterministic baseline-vs-protected information-exposure benchmark, task suites, human
  task pack, and LLM harness with ground-truth verdict scoring. Real Nexus Auto run recorded:
  baseline 22/22 recovered, protected 19/22 classifications, 0/17 removed sensitive items recovered,
  5/5 residual runtime items recovered, $0.0555 reported cost; raw answers committed.
- Fixtures: synthetic generic release, JavaScript demo, .NET 10 console demo with real publish output
  and `--self-test`, and a real Unity 6000.7.0f1 project with batchmode Windows Standalone player build.
- Integrations: Unity UPM Editor package + build hook (verified on Unity 6000.7.0f1), .NET MSBuild
  targets + app-side verifier, JavaScript wrapper + Ed25519 verifier, GitHub composite action.
- Benchmark runner + raw evidence (`benchmarks/raw/`) and dashboards (`benchmarks/results/`), plus
  Windows and Linux clean-PATH end-to-end scripts.
- CI workflow, release workflow, issue templates, security tests, provenance tests, schema validation.
- Docs: threat model, competitive analysis, architecture, support matrix, benchmark methodology and
  results, provenance, external tools, build log, Nexus log, AI disclosure, launch drafts, demo video
  script, release gates, Linux verification record.

### Fixed
- `verify --public-key <malformed>` failed open; now fails closed with exit 1.
- `protect` no longer creates an empty output directory before refusing a truncated walk.
- Raw reports no longer include absolute tool/temp/command paths.
- Scanner no longer flags non-JSON `.map` runtime files (e.g. Mono `settings.map`).

### Known limitations
- Human reconstruction benchmark is NOT MEASURED (protocol ready).
- Peak memory is NOT MEASURED.
- macOS not verified; Unity GUI window not clicked interactively and other Unity versions untested.
- No binary rewriting/virtualization/packing; defensive boundaries exclude anti-debug/anti-VM.
- External tools other than gitleaks not installed here => UNKNOWN/SKIPPED.
- Provenance is local signed JSON, not a transparency-log service.
