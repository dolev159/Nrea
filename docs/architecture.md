# NREA architecture

NREA is a local-first Rust workspace with platform-specific integrations. It separates policy,
scanning, protection actions, integrity, reporting, and benchmarking so each capability can be tested
and extended without pretending one implementation can safely transform every executable format.

```
                 +-----------------------------+
                 |          nrea-cli           |
                 | init/doctor/keygen/scan/... |
                 +--------------+--------------+
                                |
        +-----------------------+-----------------------+
        |                       |                       |
  +-----v------+         +------v-------+        +------v-------+
  | nrea-scan  |         | nrea-protect |        | nrea-benchmark|
  | exposure   |<--------| dry-run plan |        | compare       |
  | assets     |  scan   | staging copy |        | functional/perf|
  | tools      |         | + nrea-vm    |        | exposure oracle|
  +-----+------+         +------+-------+        +------+-------+
        |                       |                       |
        |                +------v-------+               |
        |                |nrea-integrity|               |
        |                |SHA-256 manifest               |
        |                |Ed25519 sign  |               |
        |                |verify/tamper |               |
        |                +------+-------+               |
        |                       |                       |
  +-----v-----------------------v-----------------------v-------+
  |                       nrea-core                              |
  | model, policy/profiles, glob rules, bounded fs traversal,   |
  | safe join/staging boundary, hashing, UTC time               |
  +-------------------------------------------------------------+
                                |
  +-----------------------------v-----------------------------+
  | nrea-report: canonical JSON, SARIF 2.1.0, safe HTML       |
  +-----------------------------------------------------------+
```

## Trust boundaries and filesystem safety

- **Source artifact is read-only.** `protect` never modifies the source directory; it copies runtime
  files into a new/empty output directory and refuses outputs inside the source, outputs containing
  the source, and non-empty outputs.
- **Bounded traversal.** `nrea-core::fsutil::walk` is deterministic (sorted), bounded by policy
  limits (`max_depth`, `max_files`, `max_total_bytes`, `max_file_read_bytes`), refuses filesystem
  roots, and never follows symlinks or Windows reparse points (junctions/mount points); skipped
  entries are reported in `completeness.skipped`.
- **Staging boundary.** Every relative path is validated component-by-component (no `..`, no absolute
  paths, no prefixes). Copies and metadata writes are checked against canonicalized roots with
  `ensure_within`; the private archive directory must be outside the public output directory.
- **Dry-run writes zero bytes.** Dry-run plans actions and predicts findings without creating
  directories or files.
- **Process safety.** External tools and functional benchmark commands run with timeouts, no shell
  interpolation, and no inherited stdin; long-running children are killed.

## Data flow

1. **Policy** (`nrea.policy.json`, schema v1.0): profile, limits, scan rules, protect actions, asset
   classification globs, architecture keywords, verification gate. Unknown profile => usage error.
2. **Scan** produces a `ScanReport` (schema v1.0): findings with rule id, severity, category, path,
   origin, evidence, remediation; summary counts; asset records; capability statuses; completeness;
   limitations. No absolute paths; only the root basename is recorded.
3. **Protect** consumes the scan and policy, plans `ProtectionAction`s, copies files to staging,
   archives symbols/maps/sensitive assets to a sibling private directory, removes prohibited files
   from public output, writes deterministic `nrea-manifest.json`, optionally signs
   `nrea-manifest.sig.json` (Ed25519 over canonical manifest bytes), writes `nrea-actions.json`, and
   rescans the staged output for an actual after-summary.
4. **Verify** reads the manifest, hashes every non-metadata file, reports missing/modified/unexpected
   files, verifies the signature if present, and distinguishes cryptographic validity from trust
   (`--public-key` required for `signature_trusted: true`).
5. **Compare/Benchmark** produce before/after deltas, functional self-test results with per-run raw
   timings, and AI Shield baseline-vs-protected exposure results.
6. **Report** renders JSON/SARIF/self-contained HTML with all dynamic content HTML-escaped.

## AI Shield

- `nrea ai scan` runs the exposure scanner plus optional task-suite markers and reports AI-oriented
  exposure categories and recommendations.
- `nrea ai benchmark` evaluates identical tasks against baseline and protected artifacts with a
  deterministic information-exposure oracle. Task definitions are hashed (SHA-256), artifact content
  is hashed (aggregate SHA-256), and results are labelled MEASURED (oracle) vs NOT MEASURED (LLM/human).
- `scripts/run-ai-benchmark.py` is an explicit, opt-in LLM harness requiring `--confirm-spend` and an
  API key environment variable. It supports OpenAI-compatible endpoints (Fireworks, OpenAI, DeepSeek,
  local), Anthropic, and Google. No calls are made automatically.
- `benchmarks/tasks/human-tasks.md` mirrors the task definitions for human participants with a fixed
  15-minute budget and hidden variant labels.

## Defensive boundaries (not flags)

NREA does not implement malware concealment, AV/EDR evasion, anti-VM/sandbox detection,
analyzer interference or exhaustion, hidden prompt injection, deceptive embedded instructions,
credential theft, DRM/access-control bypass, exploit/cheat development, or kernel/rootkit components.
`nrea-vm` may fail closed when a debugger is attached (`--strict-runtime`) and when a signed module
or release manifest fails integrity checks. Those guards raise casual-analysis cost; they are not
anti-cheat and they do not claim absolute protection.

## Provenance and external adapters (added in 0.1.0)

- **Provenance:** `nrea-integrity::provenance` creates an in-toto Statement v1 with an SLSA-style
  provenance v1 predicate whose subject digest binds `nrea-manifest.json` bytes, signs canonical
  statement bytes with Ed25519, and writes `nrea-provenance.json` at the artifact root (excluded from
  the manifest as `nrea-*` metadata). `nrea verify --provenance [--public-key]` re-checks schema/type
  fields, statement hash, manifest digest binding, signature, and trusted key. Details:
  [provenance.md](provenance.md).
- **External adapters:** `nrea-scan::external` runs bounded optional adapters only when
  `policy.scan.secret_scan` is true: gitleaks (60 s timeout, redacted findings, relative paths, temp
  report deleted), syft CycloneDX JSON strict validation with bounded component-count/spec summary
  in capability detail and optional `external_sbom` report field (SBOM not embedded; invalid output
  => `unknown`), and version checks for
  osv-scanner/trivy/cosign. Missing or failed tools are `unknown`/`skipped`, never clean. Details:
  [external-tools.md](external-tools.md).
- **Policy ignore globs:** `scan.ignore_globs` suppresses findings for explicit paths (for example
  vendored runtime frameworks with known false positives) and records the suppressed count in
  `completeness.notes`. The source-map rule only flags JSON source maps, not XML `.map` runtime files.
- **App-side verifiers:** `integrations/javascript/verify-manifest.mjs` (Node built-in Ed25519 +
  SHA-256, full manifest/file/signature/trusted-key checks) and `integrations/dotnet/NreaVerifier.cs`
  (manifest/file integrity with pluggable Ed25519 callback, fail-closed when authenticity is required).
- **Unity:** `integrations/unity/` was verified with a real Unity 6000.7.0f1 batchmode Windows
  Standalone build; the fixture policy `fixtures/unity-demo/nrea.policy.json` ignores
  `**/MonoBleedingEdge/**` to suppress known gitleaks false positives in vendored Mono files.

## Compatibility strategy

Platform-specific work is delegated to established native tooling and integrations rather than
rewriting mature compilers: .NET release build/PDB handling and MSBuild targets; Unity Editor package
using documented Editor APIs; JavaScript/TypeScript release auditing; future adapters only with real
fixtures and acceptance tests. See [support-matrix.md](support-matrix.md).
